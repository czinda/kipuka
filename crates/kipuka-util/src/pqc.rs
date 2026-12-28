//! The rustls provider behind `[tls].pqc_only`.
//!
//! OpenSSL (through `rustls-native-ossl`) does the cryptography, restricted to
//! TLS 1.3 and the hybrid `X25519MLKEM768` key exchange. Callers pass this
//! provider to each rustls builder explicitly, so a post-quantum-only
//! configuration never depends on the process default.

use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;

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
