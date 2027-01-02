//! Certificate Authority operations.
//!
//! This module handles CA initialization, certificate issuance, server-side
//! key generation, and the CA backend connection pool for HA routing.
//!
//! Implements:
//! - RFC 7030 §4.2 (simpleenroll/simplereenroll)
//! - RFC 7030 §4.4 (serverkeygen)
//! - CA/B Forum Baseline Requirements for validity and key constraints
//! - NIAP CA PP FCS_CKM.1 for key generation methods

pub mod crl;
pub mod dogtag;
pub mod init;
pub mod issue;
pub mod keygen;
pub mod pool;

pub use dogtag::dogtag_tls;
pub use init::{CaInitError, CaInstance};
pub use issue::{IssuanceError, IssuanceResult};
pub use keygen::{KeyGenError, KeyGenResult, KeyType};
pub use pool::CaBackendPool;

pub(crate) mod protocol;

/// Audit which CA signing keys are present at startup (NIAP CA PP FAU_GEN.1).
///
/// A key is recorded as `key.load` once it has been read and matches the CA
/// certificate or, for an HSM key, once the token has found it. A CA without a
/// usable key is logged and does not stop startup, because one that only
/// forwards to Dogtag never signs locally. Keys are resolved again for each
/// signature; those reads are covered by the event for what was signed.
pub async fn record_key_loads(state: &crate::state::AppState) {
    use crate::audit::{AuditEvent, AuditEventType};

    for ca_cfg in &state.config.cas {
        let Some(ca) = state.get_ca(&ca_cfg.id) else {
            continue;
        };
        let found = crate::ha::health::probe_local_ca(ca_cfg, ca, state.hsm.as_ref()).and_then(
            |()| match (&state.hsm, &ca_cfg.pkcs11_uri) {
                (Some(hsm), Some(uri)) if ca_cfg.is_hsm_backed() => {
                    hsm.tls_key_label(uri).map(drop).map_err(|e| e.to_string())
                }
                _ => Ok(()),
            },
        );
        if let Err(error) = found {
            tracing::warn!(ca_id = %ca.id, %error, "CA signing key is not usable; this CA cannot sign locally");
            continue;
        }
        let source = if ca_cfg.is_hsm_backed() {
            "hsm"
        } else {
            "file"
        };
        crate::audit::record(
            &state.db,
            &state.audit,
            AuditEvent::new(AuditEventType::KeyLoad)
                .with_ca_id(&ca.id)
                .with_detail(format!("source={source}")),
        )
        .await;
    }
}
