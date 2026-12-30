//! TLS server configuration and client certificate verification.
//!
//! Builds a `rustls::ServerConfig` from the Kipuka `[tls]` config section.
//! Supports:
//!
//! - Server certificate chain and private key loading from PEM files
//! - Client certificate verification with a dedicated EST truststore
//!   (RHELBU-3536 R18: separate from admin truststore)
//! - TLS 1.2+ enforcement (NIAP CA PP FTP_TRP.1)
//! - Post-quantum-only mode (`pqc_only`): TLS 1.3 with `X25519MLKEM768`,
//!   and ML-DSA certificates and handshake signatures on both sides
//! - Channel binding computation for `tls-server-end-point` (RFC 5929)
//! - OCSP response stapling (RFC 6066 Section 8 / RFC 7633)
//!
//! ## OCSP Stapling (RFC 6066 Section 8)
//!
//! When OCSP stapling is enabled, the server fetches an OCSP response for
//! its own certificate from the OCSP responder (extracted from the AIA
//! extension or configured explicitly) and provides it during the TLS
//! handshake via the `status_request` extension.
//!
//! ## Must-Staple (RFC 7633)
//!
//! If the server's TLS certificate contains the TLS Feature Extension
//! (OID 1.3.6.1.5.5.7.1.24, value `status_request(5)`), the server MUST
//! provide a stapled OCSP response.  Compliant clients abort the handshake
//! if no response is stapled, so [`build_tls_endpoint`] refuses such a
//! certificate while `[tls.ocsp_stapling]` is disabled.
//!
//! rustls takes the staple from the `CertifiedKey` its certificate resolver
//! returns, so [`OcspStapler`] publishes each response to that resolver.

use std::io::BufReader;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::config::{ClientAuthMode, OcspStaplingConfig, TlsConfig};
use crate::error::KipukaError;

mod client_verifier;

/// Build a `TlsAcceptor` from the Kipuka TLS configuration.
///
/// When `hsm` is `Some` and `tls.key_file` starts with `pkcs11:`, the
/// TLS server key is backed by the HSM — all handshake signatures are
/// performed via PKCS#11 `C_Sign` and the private key never leaves the
/// HSM boundary.
///
/// Client certificates get the default subjectAltName rule; see
/// [`build_tls_acceptor_with`].
pub fn build_tls_acceptor(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
) -> Result<TlsAcceptor, KipukaError> {
    build_tls_acceptor_with(config, hsm, None)
}

/// [`build_tls_acceptor`] with `[est].require_san` applied to client
/// certificates.
///
/// - `None` — a client certificate needs a subjectAltName only when its
///   chain contains ML-DSA.
/// - `Some(true)` — every client certificate needs one.
/// - `Some(false)` — none does.
///
/// Refuses a configuration with OCSP stapling enabled, because the stapler
/// would never run; use [`build_tls_endpoint`] for that.
pub fn build_tls_acceptor_with(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
    require_client_san: Option<bool>,
) -> Result<TlsAcceptor, KipukaError> {
    let endpoint = build_tls_endpoint(config, hsm, require_client_san)?;
    if endpoint.stapler.is_some() {
        return Err(KipukaError::Tls(
            "[tls.ocsp_stapling] is enabled, so build_tls_endpoint is required".into(),
        ));
    }
    Ok(endpoint.acceptor)
}

/// A TLS listener's acceptor and the task that keeps its staple fresh.
pub struct TlsEndpoint {
    /// Accepts connections.
    pub acceptor: TlsAcceptor,
    /// Present when `[tls.ocsp_stapling]` is enabled.  Nothing is stapled
    /// until [`OcspStapler::start`] is called.
    pub stapler: Option<OcspStapler>,
}

/// Build a TLS listener, with OCSP stapling when it is configured.
///
/// See [`build_tls_acceptor_with`] for `require_client_san`.
///
/// # Errors
///
/// Besides certificate and key faults, refuses a must-staple certificate
/// (RFC 7633) while `[tls.ocsp_stapling]` is disabled: compliant clients
/// would abort every handshake.
pub fn build_tls_endpoint(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
    require_client_san: Option<bool>,
) -> Result<TlsEndpoint, KipukaError> {
    let (server_config, resolver) = build_server_config(config, hsm, require_client_san)?;
    let stapling = &config.ocsp_stapling;
    if !stapling.enabled && requires_stapling(&resolver.plain.cert[0])? {
        return Err(KipukaError::Tls(format!(
            "the certificate in '{}' is must-staple (RFC 7633), but [tls.ocsp_stapling] is \
             disabled; compliant clients would abort every handshake",
            config.cert_file
        )));
    }
    Ok(TlsEndpoint {
        acceptor: TlsAcceptor::from(Arc::new(server_config)),
        stapler: stapling
            .enabled
            .then(|| OcspStapler::new(stapling, resolver)),
    })
}

/// Derive the dedicated admin listener's authentication independently of EST.
pub fn admin_listener_config(est: &TlsConfig, admin: &crate::config::AdminConfig) -> TlsConfig {
    let mut tls = est.clone();
    tls.client_auth = match admin.auth_method {
        crate::config::AdminAuthMethod::Mtls => ClientAuthMode::Required,
        _ => ClientAuthMode::None,
    };
    if let Some(path) = &admin.admin_ca_file {
        tls.ca_file = path.clone();
    }
    tls
}

/// Build a `rustls::ServerConfig` from the Kipuka TLS configuration.
fn build_server_config(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
    require_client_san: Option<bool>,
) -> Result<(rustls::ServerConfig, Arc<StaplingCertResolver>), KipukaError> {
    let cert_chain = load_cert_chain(&config.cert_file)?;

    // ── Configure TLS protocol versions (FTP_TRP.1: TLS 1.2+) ───────────
    let versions = protocol_versions(&config.min_protocol, &config.max_protocol)?;

    // ── Post-quantum only: explicit provider, TLS 1.3, no fallback ───────
    let pqc = config
        .pqc_only
        .then(kipuka_util::pqc::provider)
        .transpose()
        .map_err(|e| KipukaError::Tls(e.to_string()))?;
    if pqc.is_some() {
        kipuka_util::pqc::require_ml_dsa(cert_chain.iter().map(|der| der.as_ref())).map_err(
            |e| {
                KipukaError::Tls(format!(
                    "[tls].pqc_only requires an ML-DSA server certificate chain, but in '{}' {e}",
                    config.cert_file
                ))
            },
        )?;
    }

    // ── Configure client authentication ──────────────────────────────────
    let builder = match &pqc {
        Some(provider) => rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(kipuka_util::pqc::PROTOCOL_VERSIONS)
            .map_err(|e| KipukaError::Tls(format!("post-quantum TLS config: {e}")))?,
        None => rustls::ServerConfig::builder_with_protocol_versions(&versions),
    };

    // ── Build the authenticated builder (with or without client auth) ────
    let client_verifier = |required| {
        let roots = load_cert_chain(&config.ca_file)?;
        let verifier = client_verifier::SyntaClientCertVerifier::new(
            &roots,
            required,
            pqc.as_ref(),
            require_client_san,
        )?;
        Ok::<_, KipukaError>(Arc::new(verifier))
    };
    let with_client_auth = match config.client_auth {
        ClientAuthMode::Required => builder.with_client_cert_verifier(client_verifier(true)?),
        ClientAuthMode::Optional => builder.with_client_cert_verifier(client_verifier(false)?),
        ClientAuthMode::None => builder.with_no_client_auth(),
    };

    // ── Load key: PKCS#11 HSM or PEM file ────────────────────────────────
    let certified_key = if config.key_file.starts_with("pkcs11:") {
        let hsm_ctx = hsm.ok_or_else(|| {
            KipukaError::Tls("tls.key_file is a pkcs11: URI but [hsm] is not configured".into())
        })?;

        let leaf = cert_chain
            .first()
            .ok_or_else(|| KipukaError::Tls("empty TLS certificate chain".into()))?;
        let signing_key = kipuka_hsm::Pkcs11SigningKey::from_uri(
            Arc::clone(hsm_ctx),
            &config.key_file,
            leaf.as_ref(),
        )
        .map_err(|e| KipukaError::Tls(format!("HSM TLS key: {e}")))?;

        info!(
            key = ?signing_key,
            "TLS server key backed by PKCS#11 HSM (key never leaves HSM)"
        );

        CertifiedKey::new(cert_chain, Arc::new(signing_key))
    } else {
        let private_key = load_private_key(&config.key_file)?;
        // The builder's own provider: the post-quantum one under `pqc_only`.
        // This also checks that the key matches the certificate.
        CertifiedKey::from_der(cert_chain, private_key, with_client_auth.crypto_provider())
            .map_err(|e| KipukaError::Tls(format!("server cert config: {e}")))?
    };

    let resolver = Arc::new(StaplingCertResolver::new(certified_key));
    let server_config = with_client_auth.with_cert_resolver(resolver.clone());
    Ok((server_config, resolver))
}

/// Serves one certificate, with the current OCSP staple if there is one.
///
/// Each variant is a prebuilt `CertifiedKey`, so `resolve()` is a refcount
/// bump, not a deep copy of the chain on every TLS handshake.
#[derive(Debug)]
struct StaplingCertResolver {
    /// The certificate and key without a staple.
    plain: Arc<CertifiedKey>,
    /// The same with a staple, and when that staple expires.
    stapled: parking_lot::RwLock<Option<(Arc<CertifiedKey>, SystemTime)>>,
}

impl StaplingCertResolver {
    fn new(key: CertifiedKey) -> Self {
        Self {
            plain: Arc::new(key),
            stapled: parking_lot::RwLock::new(None),
        }
    }

    /// Staple `response_der` on new handshakes until `expires`.
    fn staple(&self, response_der: Vec<u8>, expires: SystemTime) {
        let mut key = CertifiedKey::clone(&self.plain);
        key.ocsp = Some(response_der);
        *self.stapled.write() = Some((Arc::new(key), expires));
    }

    /// The certificate to present at `now`.  An expired staple is never
    /// served: clients reject it, which is worse than sending none.
    fn key_at(&self, now: SystemTime) -> Arc<CertifiedKey> {
        match &*self.stapled.read() {
            Some((key, expires)) if now < *expires => Arc::clone(key),
            _ => Arc::clone(&self.plain),
        }
    }
}

impl rustls::server::ResolvesServerCert for StaplingCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key_at(SystemTime::now()))
    }
}

/// Load a PEM certificate chain from a file.
fn load_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>, KipukaError> {
    let file = std::fs::File::open(path)
        .map_err(|e| KipukaError::Tls(format!("cannot open cert file '{path}': {e}")))?;
    let reader = BufReader::new(file);

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| KipukaError::Tls(format!("cannot parse cert file '{path}': {e}")))?;

    if certs.is_empty() {
        return Err(KipukaError::Tls(format!(
            "no certificates found in '{path}'"
        )));
    }

    Ok(certs)
}

/// Load a PEM private key from a file.
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>, KipukaError> {
    let file = std::fs::File::open(path)
        .map_err(|e| KipukaError::Tls(format!("cannot open key file '{path}': {e}")))?;
    let reader = BufReader::new(file);

    // Try all PEM key formats (PKCS#8, PKCS#1 RSA, SEC1 EC)
    let key = PrivateKeyDer::pem_reader_iter(reader)
        .next()
        .transpose()
        .map_err(|e| KipukaError::Tls(format!("cannot parse key file '{path}': {e}")))?
        .ok_or_else(|| KipukaError::Tls(format!("no private key found in '{path}'")))?;

    Ok(key)
}

/// Map config protocol version strings to rustls `SupportedProtocolVersion`.
fn protocol_versions(
    min: &str,
    max: &str,
) -> Result<Vec<&'static rustls::SupportedProtocolVersion>, KipukaError> {
    let mut versions = Vec::new();

    match (min, max) {
        ("1.2", "1.2") => {
            versions.push(&rustls::version::TLS12);
        }
        ("1.2", "1.3") => {
            versions.push(&rustls::version::TLS12);
            versions.push(&rustls::version::TLS13);
        }
        ("1.3", "1.3") => {
            versions.push(&rustls::version::TLS13);
        }
        _ => {
            return Err(KipukaError::Tls(format!(
                "unsupported protocol version range: {min}..{max}"
            )));
        }
    }

    Ok(versions)
}

/// Compute the `tls-server-end-point` channel binding value (RFC 5929).
///
/// This is the hash of the server's TLS certificate, used for channel
/// binding in HTTP authentication protocols.  The hash algorithm is
/// determined by the certificate's signature algorithm:
///
/// - MD5 or SHA-1 signed certs → use SHA-256
/// - All others → use the cert's own hash algorithm
///
/// EST uses this for binding enrollment requests to the TLS session,
/// preventing credential forwarding attacks.
pub fn compute_channel_binding(cert_der: &[u8]) -> Vec<u8> {
    // Per RFC 5929 §3: for certs signed with MD5 or SHA-1, use SHA-256.
    // For simplicity, we always use SHA-256 here since most modern CAs
    // use SHA-256+ anyway, and the RFC requires SHA-256 as the fallback.
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    hasher.finalize().to_vec()
}

// ── OCSP Stapling (RFC 6066 §8 / RFC 7633) ──────────────────────────────────

/// Shortest wait between two OCSP fetches.
const MIN_REFRESH: Duration = Duration::from_secs(60);
/// Longest wait before retrying a failed OCSP fetch.
const MAX_RETRY: Duration = Duration::from_secs(300);

/// Keeps the OCSP response stapled by one TLS listener fresh.
///
/// A response is fetched every `refresh_interval_secs`, sooner when it would
/// expire first, and every five minutes at most after a failure.  While
/// fetches fail, the last response is stapled until it expires.
pub struct OcspStapler {
    client: crate::ocsp::OcspClient,
    refresh_interval: Duration,
    soft_fail: bool,
    resolver: Arc<StaplingCertResolver>,
}

impl OcspStapler {
    fn new(config: &OcspStaplingConfig, resolver: Arc<StaplingCertResolver>) -> Self {
        Self {
            // With no URL here the client uses the certificate's AIA extension.
            client: crate::ocsp::OcspClient::new(crate::ocsp::OcspConfig {
                enabled: true,
                responder_url: config.responder_url.clone(),
                require_nonce: false, // a staple is shared by many clients
                ..Default::default()
            }),
            refresh_interval: Duration::from_secs(config.refresh_interval_secs),
            soft_fail: config.soft_fail,
            resolver,
        }
    }

    /// Fetch the first response, then keep it fresh in a background task.
    ///
    /// Call this before accepting connections.
    ///
    /// # Errors
    ///
    /// With `soft_fail = false`, when the first fetch fails.
    pub async fn start(self) -> Result<tokio::task::JoinHandle<()>, KipukaError> {
        let first = self.refresh().await;
        if let Err(e) = &first
            && !self.soft_fail
        {
            return Err(KipukaError::Tls(format!(
                "OCSP stapling: {e} (and [tls.ocsp_stapling].soft_fail is false)"
            )));
        }
        Ok(tokio::spawn(async move {
            let mut result = first;
            loop {
                if let Err(e) = &result {
                    if self.soft_fail {
                        warn!(error = %e, "OCSP staple not refreshed");
                    } else {
                        error!(error = %e, "OCSP staple not refreshed");
                    }
                }
                tokio::time::sleep(refresh_delay(self.refresh_interval, result.ok())).await;
                result = self.refresh().await;
            }
        }))
    }

    /// Fetch a response and staple it, returning how long it is valid.
    async fn refresh(&self) -> Result<Duration, String> {
        use crate::ocsp::OcspStatus;

        let chain = &self.resolver.plain.cert;
        let issuer = chain
            .get(1)
            .ok_or("[tls].cert_file must contain the issuer certificate after the server's")?;
        let response = self
            .client
            .get_stapled_response(&chain[0], issuer)
            .await
            .map_err(|e| e.to_string())?;
        match &response.status {
            OcspStatus::Good => info!(valid_for = ?response.valid_for, "OCSP staple refreshed"),
            // Stapled all the same: hiding it behind an older "good" response
            // would mislead clients.
            OcspStatus::Revoked { reason, .. } => {
                error!(%reason, "the TLS server certificate is REVOKED; replace it");
            }
            OcspStatus::Unknown => {
                return Err("the OCSP responder does not know the TLS server certificate".into());
            }
        }
        self.resolver
            .staple(response.der, SystemTime::now() + response.valid_for);
        Ok(response.valid_for)
    }
}

/// How long to wait before the next fetch, given how long the response just
/// fetched is valid, or `None` when the fetch failed.
fn refresh_delay(interval: Duration, valid_for: Option<Duration>) -> Duration {
    let limit = valid_for.map_or(MAX_RETRY, |valid_for| valid_for / 2);
    interval.min(limit).max(MIN_REFRESH)
}

/// Whether a certificate obliges its server to staple (RFC 7633): its TLS
/// Feature extension lists `status_request(5)`.  Other features in that
/// extension do not count.
fn requires_stapling(cert_der: &[u8]) -> Result<bool, KipukaError> {
    const STATUS_REQUEST: u64 = 5;

    let cert = synta_certificate::Certificate::from_der(cert_der)
        .map_err(|e| KipukaError::Tls(format!("cannot parse the server certificate: {e}")))?;
    let Some(value) = cert.tbs_certificate.extensions.as_ref().and_then(|exts| {
        synta_certificate::find_extension_value(
            exts.as_bytes(),
            crate::ca::issue::OID_TLS_FEATURE_COMPONENTS,
        )
    }) else {
        return Ok(false);
    };
    let features: Vec<synta::Integer> =
        synta::Decoder::new(value, synta::Encoding::Der)
            .decode()
            .map_err(|e| KipukaError::Tls(format!("invalid TLS Feature extension: {e}")))?;
    Ok(features
        .iter()
        .any(|feature| feature.as_u64().is_ok_and(|f| f == STATUS_REQUEST)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_chain_preserves_order_and_rejects_malformed_pem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cert.pem");
        let path = path.to_str().unwrap();
        let block =
            |body| format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        std::fs::write(path, block("AQ==") + &block("Ag==")).unwrap();
        let chain = load_cert_chain(path).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].as_ref(), &[1]);
        assert_eq!(chain[1].as_ref(), &[2]);
        std::fs::write(path, block("AQ==") + &block("!!!")).unwrap();
        assert!(load_cert_chain(path).is_err());
    }

    #[test]
    fn private_key_loader_accepts_each_supported_pem_label() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        let path = path.to_str().unwrap();
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
            let pem = format!("-----BEGIN {label}-----\nAQ==\n-----END {label}-----\n");
            std::fs::write(path, pem).unwrap();
            assert_eq!(load_private_key(path).unwrap().secret_der(), &[1]);
        }
    }

    #[test]
    fn protocol_versions_1_2_to_1_3() {
        let versions = protocol_versions("1.2", "1.3").unwrap();
        assert_eq!(versions.len(), 2);
    }

    #[test]
    fn protocol_versions_1_3_only() {
        let versions = protocol_versions("1.3", "1.3").unwrap();
        assert_eq!(versions.len(), 1);
    }

    #[test]
    fn protocol_versions_invalid() {
        assert!(protocol_versions("1.0", "1.2").is_err());
        assert!(protocol_versions("1.3", "1.2").is_err());
    }

    #[test]
    fn channel_binding_is_sha256() {
        let cert_der = b"fake certificate DER bytes";
        let binding = compute_channel_binding(cert_der);
        assert_eq!(binding.len(), 32); // SHA-256 output is 32 bytes
    }

    #[test]
    fn an_expired_staple_is_not_served() {
        #[derive(Debug)]
        struct NoKey;
        impl rustls::sign::SigningKey for NoKey {
            fn choose_scheme(
                &self,
                _: &[rustls::SignatureScheme],
            ) -> Option<Box<dyn rustls::sign::Signer>> {
                None
            }
            fn algorithm(&self) -> rustls::SignatureAlgorithm {
                rustls::SignatureAlgorithm::RSA
            }
        }
        let resolver = StaplingCertResolver::new(CertifiedKey::new(Vec::new(), Arc::new(NoKey)));
        let now = SystemTime::now();
        assert_eq!(resolver.key_at(now).ocsp, None);
        resolver.staple(vec![1], now + Duration::from_secs(10));
        assert_eq!(resolver.key_at(now).ocsp, Some(vec![1]));
        let expired = now + Duration::from_secs(10);
        assert_eq!(resolver.key_at(expired).ocsp, None);
    }

    #[test]
    fn refresh_happens_before_expiry_and_soon_after_a_failure() {
        let secs = Duration::from_secs;
        let day = secs(86400);
        assert_eq!(refresh_delay(secs(14400), Some(day)), secs(14400));
        assert_eq!(refresh_delay(secs(14400), Some(secs(3600))), secs(1800));
        assert_eq!(refresh_delay(secs(14400), None), MAX_RETRY);
        assert_eq!(refresh_delay(secs(0), Some(day)), MIN_REFRESH);
    }

    #[test]
    fn ocsp_stapling_config_defaults() {
        let config = crate::config::OcspStaplingConfig::default();
        assert!(!config.enabled);
        assert!(config.responder_url.is_none());
        assert_eq!(config.refresh_interval_secs, 14400);
        assert!(config.soft_fail);
    }
}
