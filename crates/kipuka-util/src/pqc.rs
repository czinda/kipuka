//! The rustls provider behind `[tls].pqc_only`.
//!
//! OpenSSL (through `rustls-native-ossl`) does the cryptography, restricted to
//! TLS 1.3 and the hybrid `X25519MLKEM768` key exchange. Callers pass this
//! provider to each rustls builder explicitly, so a post-quantum-only
//! configuration never depends on the process default.
//!
//! The key exchange is hybrid; authentication is not. [`require_ml_dsa`] and
//! [`ML_DSA_SCHEMES`] are what each side uses to refuse a classical
//! certificate or handshake signature.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{NamedGroup, SignatureScheme};
use synta_certificate::{Certificate, oids};

/// Protocol versions to use with [`provider`].
pub const PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// Why [`provider`] could not be built.
#[derive(Debug, thiserror::Error)]
#[error(
    "tls.pqc_only needs the X25519MLKEM768 key exchange group, which this OpenSSL does not \
     offer: it requires OpenSSL 3.5 or later, and a system configuration that enables the group"
)]
pub struct PqcUnavailable;

/// Build the post-quantum-only provider.
///
/// The key exchange group comes from the list OpenSSL's configuration allows,
/// so a system crypto policy that disables it is an error, not overridden.
pub fn provider() -> Result<Arc<CryptoProvider>, PqcUnavailable> {
    let mut provider = rustls_native_ossl::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    if provider.kx_groups.is_empty() {
        return Err(PqcUnavailable);
    }
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    Ok(Arc::new(provider))
}

/// The only handshake signature schemes `[tls].pqc_only` accepts.
pub const ML_DSA_SCHEMES: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

/// Why [`require_ml_dsa`] refused a certificate. `position` counts from 0,
/// the end-entity certificate.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NotMlDsa {
    #[error("certificate {position} cannot be parsed")]
    Unparseable { position: usize },
    #[error("the public key of certificate {position} is not ML-DSA")]
    Key { position: usize },
    #[error("certificate {position} is not signed with ML-DSA")]
    Signature { position: usize },
}

/// Require every certificate of a presented chain, end-entity first, to hold
/// an ML-DSA public key and to be signed with ML-DSA.
///
/// The trust anchor is not in `chain`, and need not be: the last certificate
/// here only verifies under an ML-DSA key, so a chain that passes this check
/// and then validates ends at an ML-DSA anchor.
pub fn require_ml_dsa<'a>(chain: impl IntoIterator<Item = &'a [u8]>) -> Result<(), NotMlDsa> {
    let ml_dsa = |oid: &[u32]| [oids::ML_DSA_44, oids::ML_DSA_65, oids::ML_DSA_87].contains(&oid);
    for (position, der) in chain.into_iter().enumerate() {
        let certificate =
            Certificate::from_der(der).map_err(|_| NotMlDsa::Unparseable { position })?;
        let tbs = &certificate.tbs_certificate;
        if !ml_dsa(tbs.subject_public_key_info.algorithm.algorithm.components()) {
            return Err(NotMlDsa::Key { position });
        }
        if !ml_dsa(certificate.signature_algorithm.algorithm.components())
            || !ml_dsa(tbs.signature.algorithm.components())
        {
            return Err(NotMlDsa::Signature { position });
        }
    }
    Ok(())
}
