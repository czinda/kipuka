//! CRL generation from the certificate inventory (RFC 5280 §5).

use std::sync::Arc;

use crate::state::{AppState, CaState};

/// Map a stored revocation reason to its RFC 5280 §5.3.1 code.
///
/// The admin API stores the numeric code; names are accepted as well. Returns
/// `None` for `unspecified`, which RFC 5280 says to express by leaving the
/// extension out, and for a value that is not a reason.
fn reason_code(stored: &str) -> Option<u8> {
    match stored {
        "1" | "keyCompromise" => Some(1),
        "2" | "cACompromise" => Some(2),
        "3" | "affiliationChanged" => Some(3),
        "4" | "superseded" => Some(4),
        "5" | "cessationOfOperation" => Some(5),
        "6" | "certificateHold" => Some(6),
        "8" | "removeFromCRL" => Some(8),
        "9" | "privilegeWithdrawn" => Some(9),
        "10" | "aACompromise" => Some(10),
        _ => None,
    }
}

/// Regenerate the CRL for a single CA.
///
/// Every revoked certificate is listed. A row whose revocation time is missing
/// or unreadable is dated now and logged, rather than left out or allowed to
/// block the CRL for every other certificate.
pub async fn regenerate_crl(state: &AppState, ca: &Arc<CaState>) -> Result<(), String> {
    use synta::ToDer as _;
    use synta_certificate::CertificateListBuilder;

    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(crate::db::pg_sql(
        "SELECT serial, revocation_time, revocation_reason \
             FROM certificates WHERE ca_id = ? AND status = 'revoked'",
    ))
    .bind(&ca.id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| format!("DB query for revoked certs failed: {e}"))?;

    let count = rows.len();

    let ca_cert = synta_certificate::Certificate::from_der(&ca.cert_der)
        .map_err(|e| format!("CA cert parse failed: {e}"))?;
    let issuer_der = ca_cert
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| format!("issuer Name encode failed: {e}"))?;

    let sig_alg_der: &[u8] = match ca.hash_algorithm.as_str() {
        "sha256" => &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ],
        "sha384" => &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05,
            0x00,
        ],
        "sha512" => &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05,
            0x00,
        ],
        // ML-DSA CAs use "none" — the signature algorithm is determined by
        // the key type (FIPS 204).  OID 2.16.840.1.101.3.4.3.18 = id-ml-dsa-65.
        // The actual OID is selected by synta-certificate based on the key.
        "none" => &[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ],
        other => return Err(format!("unsupported hash algorithm for CRL: {other}")),
    };

    let now = time::OffsetDateTime::now_utc();
    let this_update = crate::timestamp::generalized(now);
    let next_update = crate::timestamp::generalized(now + time::Duration::hours(1));

    let mut builder = CertificateListBuilder::new()
        .issuer(&issuer_der)
        .this_update(&this_update)
        .next_update(&next_update)
        .signature_algorithm(sig_alg_der);

    for (serial_hex, rev_time, rev_reason) in &rows {
        let serial_bytes = hex::decode(serial_hex).unwrap_or_default();
        let revocation_date = match rev_time.as_deref().map(crate::timestamp::parse) {
            Some(Ok(time)) => crate::timestamp::generalized(time),
            other => {
                tracing::warn!(
                    ca_id = %ca.id,
                    serial = %serial_hex,
                    error = ?other.and_then(Result::err),
                    "revoked certificate has no usable revocation time; using the current time"
                );
                this_update.clone()
            }
        };
        let reason_code = rev_reason.as_deref().and_then(reason_code);
        builder = builder.revoke(&serial_bytes, &revocation_date, reason_code);
    }

    let tbs_der = builder
        .build()
        .map_err(|e| format!("CRL TBS build failed: {e}"))?;

    let ca_cfg = state
        .config
        .cas
        .iter()
        .find(|c| c.id == ca.id)
        .ok_or_else(|| format!("no CaConfig for CA '{}'", ca.id))?;

    let pem = std::fs::read(&ca_cfg.key_file)
        .map_err(|e| format!("failed to read CA key {}: {e}", ca_cfg.key_file))?;
    let pem_key = synta_certificate::BackendPrivateKey::from_pem(&pem, None)
        .map_err(|e| format!("CA key parse failed: {e}"))?;

    // Sign synchronously and drop the non-Send signer before any await.
    // For ML-DSA CAs (hash_algorithm == "none"), pass "" so synta-certificate
    // uses the key's native algorithm without a separate hash step.
    let (signature, crl_der) = {
        use synta_certificate::PrivateKey as _;
        let effective_hash = if ca.hash_algorithm == "none" {
            ""
        } else {
            &ca.hash_algorithm
        };
        let signer = pem_key.as_signer(effective_hash);
        let sig = signer
            .sign_tbs_erased(&tbs_der)
            .map_err(|e| format!("CRL signing failed: {e}"))?;

        let crl = CertificateListBuilder::assemble(&tbs_der, sig_alg_der, &sig)
            .map_err(|e| format!("CRL assembly failed: {e}"))?;
        (sig, crl)
    };

    let _ = &signature; // suppress unused warning

    {
        let mut cache = ca.crl_cache.lock();
        *cache = Some((crl_der, std::time::Instant::now()));
    }

    tracing::info!(ca_id = %ca.id, revoked_count = count, "CRL regenerated");

    crate::audit::record(
        &state.db,
        &state.audit,
        crate::audit::AuditEvent::new(crate::audit::AuditEventType::CrlGenerate)
            .with_ca_id(&ca.id)
            .with_detail(format!("CRL generated with {count} revoked entries")),
    )
    .await;

    Ok(())
}
