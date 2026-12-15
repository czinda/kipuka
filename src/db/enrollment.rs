//! Enrollment request and server-generated key bookkeeping.
//!
//! The `enrollment_requests` and `server_generated_keys` tables are defined in
//! all three backend migrations but were never written to by any code path, so
//! a deployment's inventory of server-side key generation was empty no matter
//! how many keys it had handed out.
//!
//! ## What is recorded, and what is not
//!
//! `server_generated_keys` has no column for key material, and that is
//! deliberate: kipuka does not escrow subscriber private keys. A row records
//! that a key of a given type and size was generated for a given enrollment,
//! and — where an external Key Recovery Authority holds a copy — the
//! identifier under which that authority archived it. Recovery goes through
//! the KRA, never through this table.
//!
//! This supports NIAP CA PP FAU_GEN.1 record-keeping and the CA/B Forum
//! expectation that an issuer can account for keys it generated, without
//! creating a plaintext key store in the CA database.

use sha2::{Digest, Sha256};

use crate::ca::keygen::{EcCurve, KeyType, MlDsaLevel, MlKemLevel};
use crate::error::KipukaError;

/// Where, if anywhere, a copy of the generated private key is held.
#[derive(Debug, Clone)]
pub enum KeyArchival {
    /// No copy was retained. After the response is written the server cannot
    /// recover the key, and neither can anyone with database access.
    NotArchived,
    /// An external Key Recovery Authority holds the key under this identifier.
    External {
        /// Opaque KRA key identifier, used to request recovery from the KRA.
        archive_id: String,
    },
}

/// The algorithm family and strength as stored for inventory purposes.
///
/// `key_size` is the parameter the operator reasons about: modulus bits for
/// RSA, curve bits for ECDSA, and the FIPS 203/204 parameter-set number for
/// ML-KEM and ML-DSA.
fn key_type_columns(key_type: &KeyType) -> (String, i64) {
    match key_type {
        KeyType::Rsa(bits) => ("RSA".to_string(), i64::from(*bits)),
        KeyType::Ecdsa(EcCurve::P256) => ("ECDSA".to_string(), 256),
        KeyType::Ecdsa(EcCurve::P384) => ("ECDSA".to_string(), 384),
        KeyType::MlDsa(level) => (
            "ML-DSA".to_string(),
            match level {
                MlDsaLevel::MlDsa44 => 44,
                MlDsaLevel::MlDsa65 => 65,
                MlDsaLevel::MlDsa87 => 87,
            },
        ),
        KeyType::MlKem(level) => (
            "ML-KEM".to_string(),
            match level {
                MlKemLevel::MlKem512 => 512,
                MlKemLevel::MlKem768 => 768,
                MlKemLevel::MlKem1024 => 1024,
            },
        ),
        KeyType::CompositeMlDsa { ml_dsa, classical } => {
            (format!("Composite-{ml_dsa}-{classical}"), 0)
        }
    }
}

/// Record a completed generation, without letting bookkeeping destroy the key.
///
/// Every `/serverkeygen` path can only inventory a key *after* the certificate
/// has been issued and persisted and the response assembled — the row needs the
/// key type and the archival outcome, which are not known before that. So a
/// failing insert must not propagate: it would turn a successful enrollment
/// into a 5xx, and the response that is dropped with it is the only copy of the
/// subscriber's private key on every `NotArchived` path. The certificate would
/// stay live in `certificates` and in the CA's accounting while its key no
/// longer existed anywhere, leaving the subscriber unable to use it and the CA
/// unable to tell a lost key from a delivered one.
///
/// A missing inventory row is the lesser loss and it is not a silent one: the
/// failure is logged at error level and recorded as a `serverkeygen_inventory_failed`
/// audit event, so FAU_GEN.1 still accounts for the generation and the gap is
/// attributable. Recovery data is never lost this way either — where a key is
/// escrowed it is the external KRA that holds it, and the KRA indexes it
/// independently of this table.
#[allow(clippy::too_many_arguments)]
pub async fn record_server_generated_key_best_effort(
    state: &crate::state::AppState,
    ca_id: &str,
    label: Option<&str>,
    auth_method: &str,
    entity_id: &str,
    csr_der: &[u8],
    key_type: &KeyType,
    archival: &KeyArchival,
) {
    if let Err(error) = record_server_generated_key(
        state,
        ca_id,
        label,
        auth_method,
        entity_id,
        csr_der,
        key_type,
        archival,
    )
    .await
    {
        let (key_type_name, key_size) = key_type_columns(key_type);
        tracing::error!(
            %error,
            ca_id = %ca_id,
            entity_id = %entity_id,
            key_type = %key_type_name,
            key_size,
            "could not inventory a server-generated key; the certificate was issued and \
             the key delivered, so the enrollment stands and only the inventory row is \
             missing"
        );
        state
            .record_audit_event_with_actor(
                "serverkeygen_inventory_failed",
                entity_id,
                &format!(
                    "ca_id={ca_id}, key_type={key_type_name}, key_size={key_size}, error={error}"
                ),
            )
            .await;
    }
}

/// Record a completed server-side key generation.
///
/// Inserts the `enrollment_requests` row describing the request and the
/// `server_generated_keys` row describing the key that was produced for it.
///
/// The id of the enrollment row is read back with a follow-up select rather
/// than `RETURNING`, which is not uniformly available across SQLite, PostgreSQL
/// and MariaDB through the sqlx `Any` driver. Both statements run inside one
/// write transaction and the predicate pins every column the insert set —
/// request type, CSR hash, CA, label, auth method, entity and the timestamp
/// this call generated — so a concurrent enrollment that differs in any of them
/// cannot be selected by mistake. Two requests that match on all of those are
/// genuinely interchangeable rows.
pub async fn record_server_generated_key(
    state: &crate::state::AppState,
    ca_id: &str,
    label: Option<&str>,
    auth_method: &str,
    entity_id: &str,
    csr_der: &[u8],
    key_type: &KeyType,
    archival: &KeyArchival,
) -> Result<(), KipukaError> {
    let csr_hash = hex::encode(Sha256::digest(csr_der));
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let mut tx = crate::db::begin_write(&state.db, state.db_kind).await?;

    sqlx::query(crate::db::pg_sql(
        "INSERT INTO enrollment_requests \
         (request_type, csr_hash, ca_id, label, auth_method, entity_id, status, completed_at) \
         VALUES ('serverkeygen', ?, ?, ?, ?, ?, 'issued', ?)",
    ))
    .bind(&csr_hash)
    .bind(ca_id)
    .bind(label)
    .bind(auth_method)
    .bind(entity_id)
    .bind(&now)
    .execute(&mut *tx)
    .await
    .map_err(|e| KipukaError::Db(format!("enrollment request persistence failed: {e}")))?;

    let enrollment_id: i64 = sqlx::query_scalar(crate::db::pg_sql(
        "SELECT id FROM enrollment_requests \
         WHERE request_type = 'serverkeygen' AND csr_hash = ? AND ca_id = ? \
           AND entity_id = ? AND auth_method = ? AND completed_at = ? \
           AND ((label IS NULL AND ? IS NULL) OR label = ?) \
         ORDER BY id DESC LIMIT 1",
    ))
    .bind(&csr_hash)
    .bind(ca_id)
    .bind(entity_id)
    .bind(auth_method)
    .bind(&now)
    .bind(label)
    .bind(label)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| KipukaError::Db(format!("enrollment request lookup failed: {e}")))?;

    let (key_type_name, key_size) = key_type_columns(key_type);
    let (archived, archive_id) = match archival {
        KeyArchival::NotArchived => (false, None),
        KeyArchival::External { archive_id } => (true, Some(archive_id.as_str())),
    };

    sqlx::query(crate::db::pg_sql(
        "INSERT INTO server_generated_keys \
         (enrollment_id, key_type, key_size, archived, archive_id) \
         VALUES (?, ?, ?, ?, ?)",
    ))
    .bind(enrollment_id)
    .bind(&key_type_name)
    .bind(key_size)
    .bind(archived)
    .bind(archive_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| KipukaError::Db(format!("server-generated key persistence failed: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| KipukaError::Db(format!("enrollment inventory commit failed: {e}")))?;

    tracing::info!(
        ca_id = %ca_id,
        entity_id = %entity_id,
        key_type = %key_type_name,
        key_size,
        archived,
        "recorded server-generated key"
    );

    Ok(())
}
