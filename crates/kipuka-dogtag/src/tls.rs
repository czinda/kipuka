//! TLS for the Dogtag CA and KRA clients.
//!
//! By default the clients use native-tls with PEM files. A post-quantum-only
//! deployment, or an agent key held on a PKCS#11 token, needs a rustls
//! configuration instead: native-tls can neither restrict the key exchange nor
//! sign through a token.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::sign::{CertifiedKey, SigningKey};
use url::Url;

use crate::config::DogtagConfig;
use crate::{DogtagError, DogtagResult};

/// How the Dogtag clients do TLS.
#[derive(Debug, Clone, Default)]
pub struct DogtagTls {
    /// TLS 1.3 with `X25519MLKEM768` only, verified by OpenSSL. The server's
    /// certificate chain, its handshake signature and the agent certificate
    /// chain must all be ML-DSA.
    pub pqc_only: bool,
    /// Signs for the agent certificate in place of reading `agent_key_file`.
    /// Required when that setting is a `pkcs11:` URI.
    pub agent_key: Option<Arc<dyn SigningKey>>,
}

impl DogtagTls {
    /// The rustls configuration for connections to `url`, or `None` to keep
    /// the native-tls client.
    ///
    /// With a rustls configuration, only `ca_cert_file` is trusted; native-tls
    /// also trusts the system roots.
    pub(crate) fn client_config(
        &self,
        config: &DogtagConfig,
        url: &Url,
    ) -> DogtagResult<Option<rustls::ClientConfig>> {
        let https = url.scheme() == "https";
        let mtls = https && !config.skip_mtls;
        if mtls && self.agent_key.is_none() && config.agent_key_file.starts_with("pkcs11:") {
            return Err(DogtagError::TlsError(
                "agent_key_file is a PKCS#11 URI but no token signer was provided; \
                 is [hsm] configured?"
                    .into(),
            ));
        }
        if self.pqc_only && !https {
            return Err(DogtagError::ConfigError(
                "tls.pqc_only requires https Dogtag URLs".into(),
            ));
        }
        if !https || (!self.pqc_only && self.agent_key.is_none()) {
            return Ok(None);
        }
        if config.accept_invalid_certs {
            return Err(DogtagError::ConfigError(
                "accept_invalid_certs cannot be used with tls.pqc_only or a PKCS#11 agent key"
                    .into(),
            ));
        }

        let roots = load_certs(&config.ca_cert_file)?;
        let verifier = rustls_native_ossl::OsslServerCertVerifier::builder(&roots)
            .map_err(tls_error)?
            .build();
        let verifier: Arc<dyn ServerCertVerifier> = if self.pqc_only {
            Arc::new(MlDsaOnly(verifier))
        } else {
            Arc::new(verifier)
        };
        let builder = if self.pqc_only {
            let provider =
                kipuka_util::pqc::provider().map_err(|e| DogtagError::TlsError(e.to_string()))?;
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(kipuka_util::pqc::PROTOCOL_VERSIONS)
        } else {
            rustls::ClientConfig::builder_with_provider(ring())
                .with_safe_default_protocol_versions()
        }
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

        let agent_chain = || {
            let chain = load_certs(&config.agent_cert_file)?;
            if self.pqc_only {
                kipuka_util::pqc::require_ml_dsa(chain.iter().map(|der| der.as_ref())).map_err(
                    |e| {
                        DogtagError::TlsError(format!(
                            "tls.pqc_only requires an ML-DSA agent certificate chain, but in \
                             '{}' {e}",
                            config.agent_cert_file
                        ))
                    },
                )?;
            }
            Ok::<_, DogtagError>(chain)
        };
        let mut client = if !mtls {
            builder.with_no_client_auth()
        } else if let Some(key) = &self.agent_key {
            let chain = agent_chain()?;
            builder.with_client_cert_resolver(Arc::new(AgentCert(Arc::new(CertifiedKey::new(
                chain,
                Arc::clone(key),
            )))))
        } else {
            let chain = agent_chain()?;
            let key = PrivateKeyDer::from_pem_file(&config.agent_key_file)
                .map_err(|e| DogtagError::TlsError(format!("Failed to load agent key: {e}")))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(tls_error)?
        };
        client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Some(client))
    }
}

/// The server's usual provider, used for a token key without `pqc_only`.
fn ring() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls_error(e: rustls::Error) -> DogtagError {
    DogtagError::TlsError(e.to_string())
}

fn load_certs(path: &str) -> DogtagResult<Vec<CertificateDer<'static>>> {
    let error = |e| DogtagError::TlsError(format!("Failed to load certificates from {path}: {e}"));
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(error)?;
    if certs.is_empty() {
        return Err(DogtagError::TlsError(format!("no certificate in {path}")));
    }
    Ok(certs)
}

/// Presents the agent certificate whenever the server accepts its algorithm.
#[derive(Debug)]
struct AgentCert(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for AgentCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        schemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(schemes)?;
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The server verifier for `pqc_only`: the inner verifier's path validation,
/// behind a refusal of anything that is not ML-DSA.
#[derive(Debug)]
struct MlDsaOnly<V>(V);

impl<V: ServerCertVerifier> ServerCertVerifier for MlDsaOnly<V> {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity).chain(intermediates);
        kipuka_util::pqc::require_ml_dsa(chain.map(|der| der.as_ref())).map_err(|e| {
            rustls::Error::General(format!("tls.pqc_only refuses the server certificate: {e}"))
        })?;
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(classical_signature(dss))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !kipuka_util::pqc::ML_DSA_SCHEMES.contains(&dss.scheme) {
            return Err(classical_signature(dss));
        }
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        kipuka_util::pqc::ML_DSA_SCHEMES.to_vec()
    }
}

fn classical_signature(dss: &rustls::DigitallySignedStruct) -> rustls::Error {
    rustls::Error::General(format!(
        "tls.pqc_only refuses the {:?} handshake signature: only ML-DSA is accepted",
        dss.scheme
    ))
}
