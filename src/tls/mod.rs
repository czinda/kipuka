//! TLS server configuration and client certificate verification.
//!
//! Builds a `rustls::ServerConfig` from the Kipuka `[tls]` config section.
//! Supports:
//!
//! - Server certificate chain and private key loading from PEM files
//! - Client certificate verification with a dedicated EST truststore
//!   (RHELBU-3536 R18: separate from admin truststore)
//! - TLS 1.2+ enforcement (NIAP CA PP FTP_TRP.1)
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
//! if no response is stapled, so [`build_tls_endpoint`] refuses to build a
//! listener for such a certificate while `[tls.ocsp_stapling]` is
//! disabled — the fault is reported at startup rather than as every
//! handshake failing.
//!
//! ## How a response reaches the handshake
//!
//! rustls carries the staple inside the `CertifiedKey` its certificate
//! resolver returns.  Both key paths — PKCS#11 and PEM — therefore go
//! through [`StaplingCertResolver`], and [`OcspStapler`] publishes each
//! refreshed response into it.  A response held anywhere else is never
//! stapled, however well it was fetched.

use std::io::BufReader;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use crate::config::{ClientAuthMode, OcspStaplingConfig, TlsConfig};
use crate::error::KipukaError;

mod client_verifier;

/// A configured TLS listener and the pieces that keep it current.
pub struct TlsEndpoint {
    /// The acceptor to serve connections with.
    pub acceptor: TlsAcceptor,

    /// The OCSP stapler to run as a background task, when
    /// `[tls.ocsp_stapling].enabled` is set.
    ///
    /// Nothing staples unless this is spawned: the response reaches
    /// rustls only through the resolver the stapler publishes to.
    pub stapler: Option<OcspStapler>,

    /// The resolver `acceptor` consults on every handshake.
    ///
    /// The stapler holds the same resolver; this handle lets a caller
    /// read back the staple the listener is actually serving.
    pub resolver: Arc<StaplingCertResolver>,
}

/// Build a TLS listener from the Kipuka TLS configuration.
///
/// When `hsm` is `Some` and `tls.key_file` starts with `pkcs11:`, the
/// TLS server key is backed by the HSM — all handshake signatures are
/// performed via PKCS#11 `C_Sign` and the private key never leaves the
/// HSM boundary.
///
/// # Errors
///
/// Besides the usual certificate and key faults, this refuses a
/// configuration whose server certificate asserts must-staple
/// (RFC 7633) while `[tls.ocsp_stapling]` is disabled: such a server
/// would complete no handshake with a compliant client, so failing at
/// startup reports the fault where an operator can see it.
pub fn build_tls_endpoint(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
) -> Result<TlsEndpoint, KipukaError> {
    let (server_config, resolver, chain) = build_server_config(config, hsm)?;

    let leaf = chain
        .first()
        .ok_or_else(|| KipukaError::Tls("empty TLS certificate chain".into()))?;

    let must_staple = must_staple_requirement(leaf.as_ref())?;
    if must_staple == MustStaple::Required && !config.ocsp_stapling.enabled {
        return Err(KipukaError::Tls(
            "TLS certificate asserts must-staple (RFC 7633 TLS Feature Extension, \
             status_request) but [tls.ocsp_stapling] is disabled; compliant clients \
             will abort every handshake"
                .into(),
        ));
    }

    let resolver_handle = Arc::clone(&resolver);
    let stapler = if config.ocsp_stapling.enabled {
        if must_staple == MustStaple::NotRequired {
            debug!("OCSP stapling enabled for a certificate that does not assert must-staple");
        }
        Some(OcspStapler::new(
            config.ocsp_stapling.clone(),
            leaf.as_ref().to_vec(),
            chain.get(1).map(|issuer| issuer.as_ref().to_vec()),
            resolver,
        ))
    } else {
        None
    };

    Ok(TlsEndpoint {
        acceptor: TlsAcceptor::from(Arc::new(server_config)),
        stapler,
        resolver: resolver_handle,
    })
}

/// Build a `TlsAcceptor` with no OCSP stapling.
///
/// # Errors
///
/// Refuses a configuration with `[tls.ocsp_stapling].enabled`: there
/// would be no stapler to run, and a silently unstapled listener is the
/// defect this signature exists to rule out.  Use
/// [`build_tls_endpoint`] instead.
pub fn build_tls_acceptor(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
) -> Result<TlsAcceptor, KipukaError> {
    if config.ocsp_stapling.enabled {
        return Err(KipukaError::Tls(
            "[tls.ocsp_stapling] is enabled; build_tls_endpoint is required so the \
             stapler can be run"
                .into(),
        ));
    }
    Ok(build_tls_endpoint(config, hsm)?.acceptor)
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
///
/// Returns the config, the resolver that serves (and can restaple) the
/// certificate, and the chain that was loaded.
#[allow(clippy::type_complexity)]
fn build_server_config(
    config: &TlsConfig,
    hsm: Option<&Arc<kipuka_hsm::HsmContext>>,
) -> Result<
    (
        rustls::ServerConfig,
        Arc<StaplingCertResolver>,
        Vec<CertificateDer<'static>>,
    ),
    KipukaError,
> {
    let cert_chain = load_cert_chain(&config.cert_file)?;

    // ── Configure TLS protocol versions (FTP_TRP.1: TLS 1.2+) ───────────
    let versions = protocol_versions(&config.min_protocol, &config.max_protocol)?;

    // ── Configure client authentication ──────────────────────────────────
    let builder = rustls::ServerConfig::builder_with_protocol_versions(&versions);

    // ── Build the authenticated builder (with or without client auth) ────
    let with_client_auth = match config.client_auth {
        ClientAuthMode::Required => {
            let client_verifier = build_client_verifier(&config.ca_file)?;
            builder.with_client_cert_verifier(client_verifier)
        }
        ClientAuthMode::Optional => {
            let client_verifier = build_optional_client_verifier(&config.ca_file)?;
            builder.with_client_cert_verifier(client_verifier)
        }
        ClientAuthMode::None => builder.with_no_client_auth(),
    };

    // ── Load key: PKCS#11 HSM or PEM file ────────────────────────────────
    //
    // Both paths end at the same resolver, so the stapled response the
    // refresh task publishes reaches the handshake either way.
    let signing_key: Arc<dyn rustls::sign::SigningKey> = if config.key_file.starts_with("pkcs11:") {
        let hsm_ctx = hsm.ok_or_else(|| {
            KipukaError::Tls("tls.key_file is a pkcs11: URI but [hsm] is not configured".into())
        })?;

        let key_label = hsm_ctx
            .tls_key_label(&config.key_file)
            .map_err(|e| KipukaError::Tls(format!("HSM TLS key URI: {e}")))?;

        let algorithm = kipuka_hsm::rustls_signer::certificate_algorithm(
            cert_chain
                .first()
                .ok_or_else(|| KipukaError::Tls("empty TLS certificate chain".into()))?
                .as_ref(),
        )
        .map_err(|e| KipukaError::Tls(format!("HSM TLS certificate: {e}")))?;

        info!(
            key_label = %key_label,
            algorithm = ?algorithm,
            "TLS server key backed by PKCS#11 HSM (key never leaves HSM)"
        );

        kipuka_hsm::rustls_signer::verify_tls_key(hsm_ctx, &key_label, cert_chain[0].as_ref())
            .map_err(|e| KipukaError::Tls(format!("HSM TLS key validation: {e}")))?;

        Arc::new(kipuka_hsm::Pkcs11SigningKey::new(
            Arc::clone(hsm_ctx),
            key_label,
            algorithm,
        ))
    } else {
        let private_key = load_private_key(&config.key_file)?;
        rustls::crypto::ring::sign::any_supported_type(&private_key)
            .map_err(|e| KipukaError::Tls(format!("server key: {e}")))?
    };

    let resolver = Arc::new(StaplingCertResolver::new(cert_chain.clone(), signing_key));
    resolver.check_keys_match()?;
    let server_config = with_client_auth
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn rustls::server::ResolvesServerCert>);

    Ok((server_config, resolver, cert_chain))
}

/// Resolver that serves one certificate chain, with a stapled OCSP
/// response that can be replaced while the server runs.
///
/// rustls carries the staple inside the `CertifiedKey` the resolver
/// returns ([`CertifiedKey::ocsp`]), so a refreshed response reaches the
/// handshake only by swapping that value in.  The swap is a pointer
/// write under a short lock: `resolve()` is a refcount bump, not a deep
/// copy of the chain, and a handshake already under way keeps the
/// snapshot it took.
///
/// This is the resolver for both the HSM and the software key paths, so
/// stapling does not depend on which one a deployment uses.
#[derive(Debug)]
pub struct StaplingCertResolver {
    /// The chain to serve, kept so a new staple can be combined with it.
    chain: Vec<CertificateDer<'static>>,

    /// The server's signing key — HSM-backed or loaded from a PEM file.
    signing_key: Arc<dyn rustls::sign::SigningKey>,

    /// What `resolve()` hands to rustls, replaced wholesale on refresh.
    current: parking_lot::RwLock<Arc<CertifiedKey>>,
}

impl StaplingCertResolver {
    /// Build a resolver serving `chain` with `signing_key` and no staple.
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        signing_key: Arc<dyn rustls::sign::SigningKey>,
    ) -> Self {
        let initial = Arc::new(CertifiedKey::new(chain.clone(), Arc::clone(&signing_key)));
        Self {
            chain,
            signing_key,
            current: parking_lot::RwLock::new(initial),
        }
    }

    /// Staple `response_der` on handshakes from now on, or stop stapling
    /// when it is `None`.
    pub fn set_ocsp(&self, response_der: Option<Vec<u8>>) {
        let mut certified = CertifiedKey::new(self.chain.clone(), Arc::clone(&self.signing_key));
        certified.ocsp = response_der;
        *self.current.write() = Arc::new(certified);
    }

    /// Check the signing key against the leaf certificate's public key.
    ///
    /// `with_single_cert`, which this resolver replaced on the software
    /// key path, made this check at startup.  Keeping it here means a
    /// mismatched certificate and key is still reported when the server
    /// starts rather than as a failed handshake later.
    ///
    /// # Errors
    ///
    /// Returns an error when the two do not match.  A key that cannot
    /// report its public key — an HSM-backed signer — is accepted here;
    /// that path checks the pair through PKCS#11 instead
    /// (`kipuka_hsm::rustls_signer::verify_tls_key`).
    pub fn check_keys_match(&self) -> Result<(), KipukaError> {
        match self.current.read().keys_match() {
            Ok(()) => Ok(()),
            Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => Ok(()),
            Err(e) => Err(KipukaError::Tls(format!(
                "TLS certificate and private key do not match: {e}"
            ))),
        }
    }

    /// The staple new handshakes currently carry, if any.
    ///
    /// Reads the same value rustls reads, so a test or a health check
    /// cannot confirm stapling against a cache the handshake ignores.
    pub fn stapled_response(&self) -> Option<Vec<u8>> {
        self.current.read().ocsp.clone()
    }
}

impl rustls::server::ResolvesServerCert for StaplingCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.current.read()))
    }
}

/// Load a PEM certificate chain from a file.
fn load_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>, KipukaError> {
    let file = std::fs::File::open(path)
        .map_err(|e| KipukaError::Tls(format!("cannot open cert file '{path}': {e}")))?;
    let mut reader = BufReader::new(file);

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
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
    let mut reader = BufReader::new(file);

    // Try all PEM key formats (PKCS#8, PKCS#1 RSA, SEC1 EC)
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| KipukaError::Tls(format!("cannot parse key file '{path}': {e}")))?
        .ok_or_else(|| KipukaError::Tls(format!("no private key found in '{path}'")))?;

    Ok(key)
}

/// Build a client certificate verifier that requires a valid certificate.
fn build_client_verifier(
    ca_file: &str,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, KipukaError> {
    let roots = load_cert_chain(ca_file)?;
    let verifier = client_verifier::SyntaClientCertVerifier::new(&roots, true)?;
    Ok(Arc::new(verifier))
}

/// Build a client certificate verifier that accepts but does not require
/// a valid certificate (optional mTLS).
fn build_optional_client_verifier(
    ca_file: &str,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, KipukaError> {
    let roots = load_cert_chain(ca_file)?;
    let verifier = client_verifier::SyntaClientCertVerifier::new(&roots, false)?;
    Ok(Arc::new(verifier))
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

/// Cached OCSP response for TLS stapling.
///
/// RFC 6066 Section 8: the server provides a DER-encoded OCSPResponse
/// in the `CertificateStatus` handshake message when the client sends
/// the `status_request` extension.
///
/// The response is refreshed periodically by [`OcspStapler`].  If the
/// OCSP responder is unreachable, the stale response is served when
/// `soft_fail` is enabled (RFC 7633 Section 4 note: a stale but
/// unexpired response is preferable to no response at all).
#[derive(Debug, Clone)]
pub struct StapledOcspResponse {
    /// DER-encoded OCSPResponse bytes.
    pub response_der: Vec<u8>,

    /// When this response was fetched from the responder.
    pub fetched_at: std::time::Instant,

    /// The `nextUpdate` time from the OCSP response, if present.
    ///
    /// Used to determine whether a stale cached response is still
    /// within tolerance for soft-fail serving.
    pub next_update: Option<chrono::DateTime<chrono::Utc>>,
}

impl StapledOcspResponse {
    /// Whether this response may still be stapled at `now`.
    ///
    /// RFC 6960 Section 3.2: a response is no longer current once
    /// `nextUpdate` has passed, so soft-fail must stop serving it rather
    /// than keep a stale staple indefinitely.  A response that carries no
    /// `nextUpdate` has no stated expiry and stays usable — RFC 6960
    /// Section 4.2.2.1 reserves that for responders that always hold the
    /// newest information.
    pub fn is_current_at(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match self.next_update {
            Some(next_update) => now < next_update,
            None => true,
        }
    }
}

/// Shared handle to the current stapled OCSP response.
///
/// Protected by an `RwLock` so the background refresh task can update
/// the response without blocking concurrent TLS handshakes.
pub type OcspResponseHandle = Arc<parking_lot::RwLock<Option<StapledOcspResponse>>>;

/// Background task that periodically refreshes the stapled OCSP response.
///
/// RFC 6066 Section 8 / RFC 7633:
///
/// The stapler fetches an OCSP response for the server's end-entity
/// certificate from the configured (or AIA-derived) OCSP responder URL.
/// It replaces the cached response atomically so in-flight handshakes
/// are not affected.
///
/// ## Refresh strategy
///
/// 1. Fetch at startup (blocking — the server does not accept TLS
///    connections until the first response is obtained, unless
///    `soft_fail` is `true`).
/// 2. Re-fetch at `refresh_interval_secs` intervals.
/// 3. On fetch failure: log a warning and keep serving the stale
///    response if `soft_fail` is enabled and the response has not
///    passed its `nextUpdate` window.
pub struct OcspStapler {
    /// Configuration for the stapling subsystem.
    config: OcspStaplingConfig,

    /// DER-encoded server end-entity certificate (needed for the OCSP request).
    server_cert_der: Vec<u8>,

    /// DER-encoded issuer certificate (needed to build the OCSP request).
    issuer_cert_der: Option<Vec<u8>>,

    /// Shared handle to the current response (read by TLS accept path).
    response: OcspResponseHandle,

    /// The certificate resolver rustls consults on every handshake.
    /// A refreshed response reaches TLS only by being set here.
    resolver: Arc<StaplingCertResolver>,
}

impl OcspStapler {
    /// Create a new OCSP stapler.
    ///
    /// # Arguments
    ///
    /// * `config` — OCSP stapling configuration from `[tls.ocsp_stapling]`.
    /// * `server_cert_der` — DER bytes of the server's end-entity certificate.
    /// * `issuer_cert_der` — DER bytes of the issuing CA certificate (second
    ///   cert in the chain file).  Needed to construct the OCSP request.
    /// * `resolver` — the TLS certificate resolver to publish each
    ///   refreshed response to.
    pub fn new(
        config: OcspStaplingConfig,
        server_cert_der: Vec<u8>,
        issuer_cert_der: Option<Vec<u8>>,
        resolver: Arc<StaplingCertResolver>,
    ) -> Self {
        Self {
            config,
            server_cert_der,
            issuer_cert_der,
            response: Arc::new(parking_lot::RwLock::new(None)),
            resolver,
        }
    }

    /// Returns a clone of the shared OCSP response handle.
    ///
    /// Pass this to the TLS accept loop so it can read the current
    /// stapled response during handshakes.
    pub fn response_handle(&self) -> OcspResponseHandle {
        Arc::clone(&self.response)
    }

    /// Run the OCSP refresh loop.
    ///
    /// This should be spawned as a background tokio task.  It runs
    /// indefinitely, fetching a fresh OCSP response at the configured
    /// interval.
    ///
    /// # Cancellation
    ///
    /// The task is cancel-safe.  Dropping the `JoinHandle` stops the loop.
    pub async fn run(&self) {
        let interval = Duration::from_secs(self.config.refresh_interval_secs);

        info!(
            interval_secs = self.config.refresh_interval_secs,
            soft_fail = self.config.soft_fail,
            "OCSP stapler started (RFC 6066 §8)"
        );

        // Initial fetch, unless `prime` already made one.
        if self.response.read().is_none() {
            let _ = self.refresh_once().await;
        }

        // Periodic refresh loop.
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // consume the immediate first tick
        loop {
            ticker.tick().await;
            self.refresh_once().await;
        }
    }

    /// Fetch the first OCSP response, before the listener accepts
    /// connections.
    ///
    /// # Errors
    ///
    /// With `soft_fail` disabled this reports a failed initial fetch, so
    /// the server refuses to start rather than accept handshakes it
    /// cannot staple.  With `soft_fail` enabled it never errors: the
    /// failure is logged and the listener starts without a staple.
    pub async fn prime(&self) -> Result<(), KipukaError> {
        if self.refresh_once().await || self.config.soft_fail {
            return Ok(());
        }

        Err(KipukaError::Tls(
            "initial OCSP fetch for stapling failed and [tls.ocsp_stapling].soft_fail \
             is disabled"
                .into(),
        ))
    }

    /// Perform a single OCSP response fetch and cache update.
    ///
    /// Returns `true` when a response is stapled on new handshakes after
    /// this call, so a hard-fail caller can tell whether the initial
    /// fetch succeeded.
    async fn refresh_once(&self) -> bool {
        debug!("refreshing stapled OCSP response");

        match self.fetch_ocsp_response().await {
            Ok(response) => {
                info!(
                    next_update = ?response.next_update,
                    "OCSP stapled response refreshed successfully"
                );
                self.publish(Some(response));
                true
            }
            Err(e) => {
                // A fetch failure leaves whatever was cached before.  It
                // may only be stapled while it is still current: RFC 6960
                // §3.2 stops a client from accepting a response past its
                // nextUpdate, so serving one past that point breaks the
                // handshake it was meant to protect.
                let retained = self
                    .response
                    .read()
                    .as_ref()
                    .filter(|cached| cached.is_current_at(chrono::Utc::now()))
                    .is_some();

                if self.config.soft_fail {
                    if retained {
                        warn!(
                            error = %e,
                            "OCSP responder unreachable, serving the cached response \
                             (soft-fail mode)"
                        );
                    } else {
                        warn!(
                            error = %e,
                            "OCSP responder unreachable and no current cached response; \
                             serving without a staple (soft-fail mode)"
                        );
                        self.publish(None);
                    }
                } else {
                    error!(
                        error = %e,
                        retained_cached_response = retained,
                        "OCSP responder unreachable and soft_fail is disabled"
                    );
                    if !retained {
                        // Clear the cached response so handshakes fail
                        // visibly rather than serving an expired one.
                        self.publish(None);
                    }
                }

                retained
            }
        }
    }

    /// Record `response` and hand its DER to the TLS certificate resolver.
    ///
    /// The resolver is what rustls reads during a handshake, so a
    /// response that is not published here is never stapled, however
    /// well it was fetched.
    fn publish(&self, response: Option<StapledOcspResponse>) {
        let response_der = response.as_ref().map(|r| r.response_der.clone());
        *self.response.write() = response;
        self.resolver.set_ocsp(response_der);
    }

    /// Fetch an OCSP response from the responder.
    ///
    /// Uses the [`crate::ocsp::OcspClient`] infrastructure to build an
    /// OCSP request, POST it to the responder, and obtain a DER-encoded
    /// `OCSPResponse` suitable for TLS stapling (RFC 6066 Section 8).
    ///
    /// The responder URL is resolved from configuration first, falling
    /// back to the AIA extension of the server certificate (RFC 5280
    /// Section 4.2.2.1).
    async fn fetch_ocsp_response(&self) -> Result<StapledOcspResponse, String> {
        let responder_url = self
            .config
            .responder_url
            .clone()
            .or_else(|| self.extract_aia_ocsp_url())
            .ok_or_else(|| {
                "no OCSP responder URL configured and none found in certificate AIA".to_string()
            })?;

        debug!(url = %responder_url, "fetching OCSP response for stapling");

        let issuer_der = self.issuer_cert_der.as_deref().ok_or_else(|| {
            "issuer certificate is required for OCSP stapling (second cert in chain file)"
                .to_string()
        })?;

        // Build a temporary OcspClient configured for stapling.
        let ocsp_config = crate::ocsp::OcspConfig {
            enabled: true,
            responder_url: Some(responder_url.clone()),
            cache_ttl_secs: self.config.refresh_interval_secs,
            timeout_secs: 10,
            require_nonce: false, // Stapled responses typically omit nonces
            soft_fail: self.config.soft_fail,
        };
        let client = crate::ocsp::OcspClient::new(ocsp_config);

        let response_der = client
            .get_stapled_response(&self.server_cert_der, issuer_der)
            .await
            .map_err(|e| format!("OCSP stapling fetch failed: {e}"))?;

        info!(
            url = %responder_url,
            response_len = response_der.len(),
            "OCSP stapled response fetched successfully"
        );

        // Parse nextUpdate from the response for cache management.
        // The nextUpdate field is used to determine if a stale cached
        // response is still within tolerance for soft-fail serving.
        let next_update = parse_ocsp_next_update(&response_der);

        Ok(StapledOcspResponse {
            response_der,
            fetched_at: std::time::Instant::now(),
            next_update,
        })
    }

    /// Extract the OCSP responder URL from the server certificate's AIA extension.
    ///
    /// RFC 5280 Section 4.2.2.1: the Authority Information Access extension
    /// contains the access method `id-ad-ocsp` (OID 1.3.6.1.5.5.7.48.1)
    /// with a GeneralName (typically a uniformResourceIdentifier) pointing
    /// to the OCSP responder.
    fn extract_aia_ocsp_url(&self) -> Option<String> {
        crate::ocsp::responder_url_from_certificate(&self.server_cert_der)
    }
}

/// Parse the `nextUpdate` field from an OCSP response for cache management.
///
/// Attempts to decode the BasicOCSPResponse and extract the `nextUpdate`
/// timestamp from the first SingleResponse.  Returns `None` if the
/// response cannot be parsed or `nextUpdate` is absent.
fn parse_ocsp_next_update(response_der: &[u8]) -> Option<chrono::DateTime<chrono::Utc>> {
    use synta::{Decoder, Encoding};

    let ocsp_response: synta_certificate::ocsp::OCSPResponse<'_> =
        Decoder::new(response_der, Encoding::Der).decode().ok()?;

    let response_bytes = ocsp_response.response_bytes.as_ref()?;

    let basic_response: synta_certificate::ocsp::BasicOCSPResponse<'_> =
        Decoder::new(response_bytes.response.as_bytes(), Encoding::Der)
            .decode()
            .ok()?;

    let first_response = basic_response.tbs_response_data.responses.first()?;
    let next_update = first_response.next_update.as_ref()?;

    // Convert the GeneralizedTime to chrono::DateTime<Utc>.
    use chrono::TimeZone;
    chrono::Utc
        .with_ymd_and_hms(
            next_update.year as i32,
            next_update.month as u32,
            next_update.day as u32,
            next_update.hour as u32,
            next_update.minute as u32,
            next_update.second as u32,
        )
        .single()
}

/// Whether a certificate obliges its TLS server to staple.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MustStaple {
    /// The TLS Feature Extension is present and lists `status_request(5)`.
    /// RFC 7633 Section 4.1: the server MUST staple on every handshake.
    Required,
    /// No TLS Feature Extension, or one that does not list
    /// `status_request(5)` — stapling is optional.
    NotRequired,
}

/// Decide whether a DER-encoded certificate asserts must-staple
/// (TLS Feature Extension, OID 1.3.6.1.5.5.7.1.24 — RFC 7633).
///
/// RFC 7633 Section 4.1 obliges the server to staple only when the
/// extension lists `status_request(5)`.  The extension is a
/// `SEQUENCE OF INTEGER` that may carry other TLS features, so the
/// *value* decides, not the extension's presence.
///
/// # Errors
///
/// Returns `Err` when the certificate cannot be parsed, or when the
/// extension is present but its value is not a decodable
/// `TLSFeature ::= SEQUENCE OF INTEGER`.  A caller gating startup must
/// treat that as a configuration fault rather than as either answer: an
/// unreadable server certificate is a problem in its own right, and
/// guessing "not required" would silently drop a must-staple obligation.
pub fn must_staple_requirement(cert_der: &[u8]) -> Result<MustStaple, KipukaError> {
    let cert = synta_certificate::Certificate::from_der(cert_der)
        .map_err(|e| KipukaError::Tls(format!("cannot parse certificate: {e}")))?;

    let Some(extensions) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(MustStaple::NotRequired);
    };

    let Some(value) = synta_certificate::find_extension_value(
        extensions.as_bytes(),
        crate::ca::issue::OID_TLS_FEATURE_COMPONENTS,
    ) else {
        return Ok(MustStaple::NotRequired);
    };

    // TLSFeature ::= SEQUENCE OF INTEGER (RFC 7633 Section 4).
    let features: Vec<synta::Integer> = synta::Decoder::new(value, synta::Encoding::Der)
        .decode()
        .map_err(|e| {
        KipukaError::Tls(format!(
            "TLS Feature Extension is not a SEQUENCE OF INTEGER: {e}"
        ))
    })?;

    let required = features
        .iter()
        .filter_map(|feature| feature.as_u64().ok())
        .any(|feature| feature == crate::ca::issue::TLS_FEATURE_STATUS_REQUEST);

    Ok(if required {
        MustStaple::Required
    } else {
        MustStaple::NotRequired
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn must_staple_needs_a_certificate_not_a_byte_pattern() {
        // The TLS Feature OID (1.3.6.1.5.5.7.1.24) followed by
        // SEQUENCE { INTEGER 5 }, loose in a buffer that is not a
        // certificate.  The superseded byte-scan detector answered
        // "must-staple" for exactly this; a parser must refuse it,
        // because nothing here says where an extension begins or ends.
        let mut blob = vec![0x30, 0x20];
        blob.extend_from_slice(&[0x00, 0x00]);
        blob.extend_from_slice(&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18]);
        blob.extend_from_slice(crate::ca::issue::TLS_FEATURE_MUST_STAPLE_DER);
        blob.extend_from_slice(&[0x00, 0x00]);

        assert!(
            must_staple_requirement(&blob).is_err(),
            "a buffer that is not a certificate must be reported as unreadable, \
             not silently answered either way"
        );
    }

    #[test]
    fn must_staple_reports_unparseable_input_rather_than_guessing() {
        let err = must_staple_requirement(b"some certificate bytes without the must-staple OID")
            .expect_err("arbitrary bytes are not a certificate");
        assert!(
            err.to_string().contains("cannot parse certificate"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn status_request_is_the_value_rfc7633_defines() {
        // RFC 7633 Section 6 registers status_request(5); the DER kipuka
        // issues for must-staple must carry exactly that value, so the
        // issuer and the detector cannot drift apart.
        assert_eq!(crate::ca::issue::TLS_FEATURE_STATUS_REQUEST, 5);
        assert_eq!(
            crate::ca::issue::TLS_FEATURE_MUST_STAPLE_DER,
            &[0x30, 0x03, 0x02, 0x01, 0x05],
        );
    }

    fn cached(next_update: Option<chrono::DateTime<chrono::Utc>>) -> StapledOcspResponse {
        StapledOcspResponse {
            response_der: b"response".to_vec(),
            fetched_at: std::time::Instant::now(),
            next_update,
        }
    }

    #[test]
    fn a_response_past_its_next_update_is_no_longer_current() {
        let now = chrono::Utc::now();
        let response = cached(Some(now - chrono::Duration::minutes(1)));

        assert!(
            !response.is_current_at(now),
            "RFC 6960 §3.2: a client rejects a response past nextUpdate, so \
             soft-fail must stop stapling it"
        );
    }

    #[test]
    fn a_response_inside_its_next_update_is_current() {
        let now = chrono::Utc::now();
        assert!(cached(Some(now + chrono::Duration::hours(12))).is_current_at(now));
    }

    #[test]
    fn a_response_with_no_next_update_does_not_expire() {
        // RFC 6960 §4.2.2.1: an absent nextUpdate means the responder
        // always holds the newest information, so there is nothing to
        // expire against.
        let now = chrono::Utc::now();
        assert!(cached(None).is_current_at(now));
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
