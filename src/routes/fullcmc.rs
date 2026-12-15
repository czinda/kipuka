//! `POST /.well-known/est/fullcmc` — Full CMC Request.
//!
//! RFC 7030 §4.3: EST clients submit a Full CMC request (PKCS#7 SignedData
//! containing a CMC PKIData) for complex enrollment scenarios that require
//! RA intermediation.
//!
//! The signer of the CMC request MUST hold the id-kp-cmcRA EKU
//! (OID 1.3.6.1.5.5.7.3.28) per RHELBU-3536 R15.
//!
//! The server parses the CMC PKIData, extracts certification requests,
//! issues certificates for each one (or proxies to Dogtag if configured),
//! and returns a CMC PKIResponse.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use synta_cmc::builder::PKIResponseBuilder;
use synta_cmc::controls::{extract_sender_nonce, extract_transaction_id};
use synta_cmc::parser;
use synta_cmc::status::CMCFailInfo;

use crate::auth::{AuthMethod, EstAuth};
use crate::error::KipukaError;
use crate::routes::LabelExtractor;
use crate::routes::est::{content_types, decode_est_base64, encode_est_base64};
use crate::state::AppState;

/// Classify an issuance failure as the CMC failure it is.
///
/// RFC 5272 Section 6.1.4 defines `CMCFailInfo` so a requester learns
/// whether to fix their request or to retry it unchanged.
/// [`IssuanceError::is_client_error`] already draws that line for
/// HTTP/CoAP, and this keeps the CMC answer on the same side of it.
///
/// kipuka does not carry "proof of possession failed" as a distinct
/// error — both the PKCS#10 and the CRMF checks report
/// [`IssuanceError::InvalidCsr`] — so a failed proof is reported as
/// `badRequest` rather than `popFailed`.  That is the weaker of the two
/// true statements, and it keeps the status a 400 (a malformed request)
/// rather than the 403 `popFailed` carries, which would read as an
/// authentication failure.
fn cmc_fail_info_for(error: &crate::ca::issue::IssuanceError) -> CMCFailInfo {
    use crate::ca::issue::IssuanceError;

    match error {
        IssuanceError::KeyTooSmall { .. } | IssuanceError::AlgorithmNotAllowed { .. } => {
            CMCFailInfo::BadAlg
        }
        IssuanceError::InvalidCsr(_) | IssuanceError::ProhibitedDnAttribute { .. } => {
            CMCFailInfo::BadRequest
        }
        // Signing, storage and profile configuration are the server's own:
        // the requester can send the same bytes again once it is fixed.
        IssuanceError::SigningError(_)
        | IssuanceError::StorageError(_)
        | IssuanceError::MissingExtension(_)
        | IssuanceError::ValidityTooLong { .. }
        | IssuanceError::UnknownProfile(_) => CMCFailInfo::InternalCaError,
    }
}

/// The distinct `CMCFailInfo` values in `failures`, in first-seen order.
///
/// `CMCFailInfo` is neither `Hash` nor `Ord`, so this cannot be a set.
fn distinct_fail_infos(failures: &[(u32, CMCFailInfo)]) -> Vec<CMCFailInfo> {
    let mut seen: Vec<CMCFailInfo> = Vec::new();
    for (_, fail_info) in failures {
        if !seen.contains(fail_info) {
            seen.push(*fail_info);
        }
    }
    seen
}

/// Map a `CMCFailInfo` to a `KipukaError`.
///
/// Uses `CMCFailInfo::http_status()` to determine the HTTP status code,
/// then selects the appropriate `KipukaError` variant.
///
/// Currently used by tests; will be used in future CMC validation paths.
#[allow(dead_code)]
fn cmc_fail_to_error(fail: CMCFailInfo, detail: &str) -> KipukaError {
    let http_status = fail.http_status();
    match http_status {
        400 => KipukaError::BadRequest(format!("CMC error ({fail:?}): {detail}")),
        403 => KipukaError::Auth(format!("CMC error ({fail:?}): {detail}")),
        404 => KipukaError::NotFound,
        503 => KipukaError::ServiceUnavailable(format!("CMC error ({fail:?}): {detail}")),
        _ => KipukaError::Ca(format!("CMC error ({fail:?}): {detail}")),
    }
}

/// `POST /.well-known/est/fullcmc`
///
/// Accepts a CMC request (PKCS#7 SignedData) and returns a CMC response.
///
/// # Authentication
///
/// Requires mTLS with a certificate carrying the id-kp-cmcRA EKU
/// (OID 1.3.6.1.5.5.7.3.28, RHELBU-3536 R15).
///
/// # Request
///
/// | Header         | Value                                        |
/// |----------------|----------------------------------------------|
/// | Content-Type   | `application/pkcs7-mime; smime-type=CMC-request` |
/// | Body           | Base64-encoded DER PKCS#7 SignedData (CMC PKIData) |
///
/// # Response
///
/// | Header         | Value                                        |
/// |----------------|----------------------------------------------|
/// | Status         | `200 OK`                                     |
/// | Content-Type   | `application/pkcs7-mime; smime-type=CMC-response` |
///
/// # Request body parts
///
/// Both `TaggedRequest` alternatives RFC 5272 Section 3.2.1 defines for
/// enrollment are accepted: `tcr [0]` (PKCS#10) and `crm [1]` (CRMF,
/// RFC 4211).  A CRMF body part must carry a signature proof of
/// possession; `raVerified` is refused, because an RA's assertion is not
/// evidence that the requester holds the private key.  Both are
/// authorized against the label's policy before anything is signed.
///
/// # Errors
///
/// - `400 Bad Request` — malformed CMC request, or every body part
///   failed for a reason the requester caused
/// - `401 Unauthorized` — authentication failed
/// - `403 Forbidden` — signer lacks id-kp-cmcRA EKU, or the requested
///   names are not authorized for the authenticated identity
/// - `500 Internal Server Error` — CA backend error
///
/// A request with a mix of issued and failed body parts is `200 OK`; the
/// PKIResponse carries each body part's own `CMCFailInfo`.
pub async fn post_fullcmc(
    auth: EstAuth,
    label: LabelExtractor,
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, KipukaError> {
    let ca_id = label.ca_id();
    let identity = &auth.0.identity;
    state.admit_enrollment(identity, "fullcmc").await?;

    // Check that fullcmc is enabled in the configuration.
    if !state.config.est.fullcmc {
        return Err(KipukaError::Est("Full CMC is not enabled".into()));
    }

    // Full CMC requires mTLS authentication.
    if auth.0.method != AuthMethod::Mtls {
        return Err(KipukaError::Auth(
            "Full CMC requires mTLS client certificate authentication".into(),
        ));
    }

    // RHELBU-3536 R15: Validate that the signer certificate carries the
    // id-kp-cmcRA Extended Key Usage.
    if !auth.0.has_cmc_ra_eku() {
        tracing::warn!(
            identity = %identity,
            "fullcmc rejected: signer lacks id-kp-cmcRA EKU"
        );
        return Err(KipukaError::Auth(format!(
            "CMC signer certificate must have id-kp-cmcRA EKU ({})",
            crate::auth::CMC_RA_EKU_OID,
        )));
    }

    tracing::info!(
        ca_id = %ca_id,
        label = %label.label,
        identity = %identity,
        "fullcmc request"
    );

    // Decode the base64-encoded CMC request.
    let cmc_request_der = decode_est_base64(&body).map_err(|_e| {
        tracing::debug!(error = %_e, "CMC request base64 decoding failed");
        KipukaError::BadRequest("malformed CMC request".into())
    })?;

    if cmc_request_der.is_empty() {
        return Err(KipukaError::BadRequest("empty CMC request".into()));
    }

    // ── Dogtag CMC passthrough ──────────────────────────────────────────────
    //
    // If a Dogtag backend is configured, forward the raw CMC request to
    // Dogtag's profileSubmitCMCFull endpoint and relay the response.
    // This is a pure passthrough: kipuka does not interpret the CMC
    // message content when Dogtag handles it.
    if let Some(ref dogtag_pool) = state.dogtag {
        let client = dogtag_pool
            .get_client()
            .map_err(|e| KipukaError::ServiceUnavailable(format!("Dogtag CA unavailable: {e}")))?;

        tracing::info!(
            ca_id = %ca_id,
            identity = %identity,
            cmc_size = cmc_request_der.len(),
            "forwarding Full CMC request to Dogtag CA"
        );

        let response_der = client
            .submit_cmc_request(&cmc_request_der)
            .await
            .map_err(|e| KipukaError::Ca(format!("Dogtag CMC passthrough failed: {e}")))?;

        let body = encode_est_base64(&response_der);
        let mut resp = (StatusCode::OK, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(content_types::CMC_RESPONSE),
        );
        resp.headers_mut().insert(
            header::HeaderName::from_static("content-transfer-encoding"),
            HeaderValue::from_static(content_types::TRANSFER_ENCODING_BASE64),
        );

        state
            .record_audit_event(
                "fullcmc_success",
                &format!("ca_id={ca_id}, identity={identity}, backend=dogtag"),
            )
            .await;

        return Ok(resp);
    }

    // ── Direct-signing path (no Dogtag) ─────────────────────────────────────

    // Look up the CA backend.
    let ca = state.get_ca(ca_id).ok_or(KipukaError::NotFound)?;

    // Step 1: Verify the CMS SignedData signature and extract the PKIData content.
    //
    // RFC 5272 §5 requires RA signature verification against the CA's
    // truststore.  When `cmc_truststore_file` is configured, RA certs
    // issued by a different CA or intermediate are accepted. Otherwise
    // the target CA cert is the sole trust anchor.
    let truststore: Vec<Vec<u8>> = if let Some(ref ts_file) = state.config.est.cmc_truststore_file {
        let pem_data = tokio::fs::read(ts_file).await.map_err(|e| {
            KipukaError::Ca(format!("failed to read CMC truststore {ts_file}: {e}"))
        })?;
        let certs: Vec<Vec<u8>> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(&pem_data[..]))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| {
                    KipukaError::Ca(format!(
                        "malformed PEM certificate in CMC truststore {ts_file}: {e}"
                    ))
                })?
                .into_iter()
                .map(|c| c.to_vec())
                .collect();
        if certs.is_empty() {
            return Err(KipukaError::Ca(format!(
                "CMC truststore {ts_file} contains no certificates"
            )));
        }
        certs
    } else {
        vec![ca.cert_der.clone()]
    };
    let cms_result = crate::auth::cms_auth::verify_cms_signed_data(&cmc_request_der, &truststore)?;
    let pki_data_der = cms_result.payload;

    tracing::info!(
        signer_dn = %cms_result.signer_subject_dn,
        sig_alg = %cms_result.signature_algorithm,
        "CMC SignedData signature verified"
    );

    if pki_data_der.is_empty() {
        return Err(KipukaError::BadRequest(
            "CMC SignedData has empty eContent".into(),
        ));
    }

    // Step 2: Parse the PKIData to extract controls and certification requests.
    let pki_data = parser::parse_pki_data(&pki_data_der).map_err(|e| {
        tracing::warn!(error = %e, "CMC PKIData parse failed");
        KipukaError::BadRequest("malformed CMC request".into())
    })?;

    // Step 3: Extract control attributes for audit and response construction.
    let transaction_id = extract_transaction_id(&pki_data.control_sequence);
    let sender_nonce = extract_sender_nonce(&pki_data.control_sequence);

    let control_names: Vec<String> = pki_data
        .control_sequence
        .iter()
        .map(|c| format!("{:?}", c.attr_type))
        .collect();

    tracing::info!(
        ca_id = %ca_id,
        identity = %identity,
        transaction_id = ?transaction_id,
        num_requests = pki_data.req_sequence.len(),
        num_controls = pki_data.control_sequence.len(),
        controls = ?control_names,
        "CMC PKIData parsed"
    );

    if pki_data.req_sequence.is_empty() {
        return Err(KipukaError::BadRequest(
            "CMC request contains no certification requests".into(),
        ));
    }

    // Step 4: Process each certification request.
    //
    // A PKCS#10 body part reaches the same `issue_certificate()` as
    // /simpleenroll; a CRMF body part reaches `issue_crmf_certificate()`,
    // which verifies its proof of possession and then joins the same
    // chokepoint (`issue_verified_request`).
    let ca_cfg = state
        .config
        .cas
        .iter()
        .find(|c| c.id == ca_id)
        .ok_or_else(|| KipukaError::Ca(format!("CA config not found for id={ca_id}")))?;

    // Resolve key material.
    let resolved_key = crate::ca::issue::resolve_signing_key(ca_cfg, state.hsm.as_ref()).await?;

    let profile = crate::ca::issue::EnrollmentProfile {
        max_validity_days: ca
            .validity_days
            .min(crate::ca::issue::cab_forum_max_validity_days()),
        ..crate::ca::issue::EnrollmentProfile::default()
    };

    let mut issued_certs: Vec<Vec<u8>> = Vec::new();
    let mut body_part_ids: Vec<u32> = Vec::new();
    let mut failures: Vec<(u32, CMCFailInfo)> = Vec::new();

    let requests = crate::ca::protocol::cmc_requests(&pki_data)?;
    for entry in &requests {
        let body_part_id = entry.body_part_id;

        // Both alternatives are authorized against the same policy before
        // anything is signed: a CRMF body part that skipped this would be
        // a way around the name binding the PKCS#10 one is held to.
        // RFC 4211 proof of possession is checked inside
        // `issue_crmf_certificate`, and `raVerified` is not accepted in
        // its place — an RA signature is not evidence that the requester
        // holds the private key.
        let issued = match entry.kind {
            crate::ca::protocol::CmcRequestKind::Pkcs10 => {
                crate::auth::enroll_authz::authorize_csr_der(
                    &entry.der,
                    identity,
                    &label.enroll_policy(),
                )
                .map_err(KipukaError::Forbidden)?;
                crate::ca::issue::issue_certificate(
                    &entry.der,
                    &profile,
                    &ca.cert_der,
                    resolved_key.as_signing_key(),
                    &ca.hash_algorithm,
                    ca.ocsp_url.as_deref(),
                    ca.crl_url.as_deref(),
                )
            }
            crate::ca::protocol::CmcRequestKind::Crmf => {
                match synta_certificate::crmf_types::CertReqMsg::from_der(&entry.der) {
                    Ok(request) => {
                        crate::auth::enroll_authz::authorize_cert_template(
                            &request.cert_req.cert_template,
                            identity,
                            &label.enroll_policy(),
                        )
                        .map_err(KipukaError::Forbidden)?;
                        crate::ca::issue::issue_crmf_certificate(
                            &request,
                            &profile,
                            &ca.cert_der,
                            resolved_key.as_signing_key(),
                            &ca.hash_algorithm,
                            ca.ocsp_url.as_deref(),
                            ca.crl_url.as_deref(),
                        )
                    }
                    Err(e) => Err(crate::ca::issue::IssuanceError::InvalidCsr(format!(
                        "CRMF CertReqMsg parse failed: {e}"
                    ))),
                }
            }
        };

        {
            match issued {
                Ok(result) => {
                    tracing::info!(
                        body_part_id,
                        serial = %result.serial_number,
                        subject = %result.subject_dn,
                        request_kind = ?entry.kind,
                        "CMC: certificate issued"
                    );

                    let serial = &result.serial_number;
                    let subject_dn = &result.subject_dn;
                    let issuer_dn = match synta_certificate::Certificate::from_der(&ca.cert_der) {
                        Ok(c) => synta_certificate::format_dn(c.tbs_certificate.subject.0),
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to parse CA certificate for issuer DN");
                            String::from("unknown")
                        }
                    };
                    let not_before_str = result.not_before.format("%Y-%m-%dT%H:%M:%SZ").to_string();
                    let not_after_str = result.not_after.format("%Y-%m-%dT%H:%M:%SZ").to_string();

                    match sqlx::query(crate::db::pg_sql(
                        "INSERT INTO certificates (serial, subject_dn, issuer_dn, not_before, not_after, der_encoded, ca_id, profile, status) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')",
                    ))
                    .bind(serial)
                    .bind(subject_dn)
                    .bind(&issuer_dn)
                    .bind(&not_before_str)
                    .bind(&not_after_str)
                    .bind(&result.certificate_der)
                    .bind(ca_id)
                    .bind(&profile.name)
                    .execute(&state.db)
                    .await
                    {
                        Ok(_) => {
                            issued_certs.push(result.certificate_der);
                            body_part_ids.push(body_part_id);
                        }
                        Err(e) => {
                            tracing::error!(error = %e, serial = %serial, "failed to store CMC-issued certificate in DB");
                            failures.push((body_part_id, CMCFailInfo::InternalCaError));
                            state.record_audit_event(
                                "fullcmc_db_error",
                                &format!("ca_id={ca_id}, serial={serial}, error={e}"),
                            ).await;
                        }
                    }
                }
                Err(e) => {
                    let fail_info = cmc_fail_info_for(&e);
                    if e.is_client_error() {
                        tracing::warn!(body_part_id, error = %e, ?fail_info, "CMC: request rejected");
                    } else {
                        tracing::error!(body_part_id, error = %e, ?fail_info, "CMC: certificate issuance failed");
                    }
                    failures.push((body_part_id, fail_info));
                    state.record_audit_event(
                        "fullcmc_request_failed",
                        &format!("ca_id={ca_id}, identity={identity}, body_part_id={body_part_id}, fail_info={fail_info:?}, error={e}"),
                    ).await;
                }
            }
        }
    }

    // Step 5: Build the PKIResponse.
    let mut resp_builder = PKIResponseBuilder::new();

    if !body_part_ids.is_empty() {
        resp_builder = resp_builder
            .add_status(&body_part_ids)
            .map_err(|e| KipukaError::Ca(format!("CMC response builder failed (status): {e}")))?;
    }

    // RFC 5272 Section 6.1.4: each failed body part reports *why* it failed.
    // Reporting a client's malformed request as `internalCAError` tells the
    // requester to retry unchanged and blames the CA for their own input, so
    // failures are grouped by their own CMCFailInfo.
    for fail_info in distinct_fail_infos(&failures) {
        let ids: Vec<u32> = failures
            .iter()
            .filter(|(_, f)| *f == fail_info)
            .map(|(id, _)| *id)
            .collect();
        resp_builder = resp_builder.add_failed(&ids, fail_info).map_err(|e| {
            KipukaError::Ca(format!("CMC response builder failed (failed status): {e}"))
        })?;
    }

    // Echo the sender nonce as recipient nonce per RFC 5272 §6.6.
    if let Some(nonce) = &sender_nonce {
        resp_builder = resp_builder.recipient_nonce(nonce).map_err(|e| {
            KipukaError::Ca(format!(
                "CMC response builder failed (recipient nonce): {e}"
            ))
        })?;
    }

    // Generate a fresh sender nonce for the response.
    let response_nonce: Vec<u8> = {
        use rand::Rng;
        let mut n = vec![0u8; 16];
        rand::rng().fill_bytes(&mut n);
        n
    };
    resp_builder = resp_builder
        .sender_nonce(&response_nonce)
        .map_err(|e| KipukaError::Ca(format!("CMC response builder failed (sender nonce): {e}")))?;

    let pki_response_der = resp_builder
        .build()
        .map_err(|e| KipukaError::Ca(format!("CMC PKIResponse build failed: {e}")))?;

    let pki_response_der = crate::ca::protocol::cmc_transaction(&pki_response_der, transaction_id)?;
    let pki_response_der = crate::ca::protocol::signed_cmc(
        &pki_response_der,
        &issued_certs,
        &ca.cert_der,
        resolved_key.as_signing_key(),
        &ca.hash_algorithm,
    )?;

    // Step 6: Encode the response as base64.
    let body = encode_est_base64(&pki_response_der);

    // When every body part failed, the HTTP status follows the failures
    // themselves: a request kipuka could not act on is a 4xx, and only a
    // server-side fault is a 5xx.  A partial success stays 200 — the
    // PKIResponse carries the per-body-part detail.
    let status_code = if body_part_ids.is_empty() && !failures.is_empty() {
        let worst = failures
            .iter()
            .map(|(_, fail_info)| fail_info.http_status())
            .max()
            .unwrap_or(500);
        StatusCode::from_u16(worst).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    } else {
        StatusCode::OK
    };
    let mut resp = (status_code, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_types::CMC_RESPONSE),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("content-transfer-encoding"),
        HeaderValue::from_static(content_types::TRANSFER_ENCODING_BASE64),
    );

    let audit_event = if failures.is_empty() {
        "fullcmc_success"
    } else if body_part_ids.is_empty() {
        "fullcmc_failed"
    } else {
        "fullcmc_partial"
    };

    state
        .record_audit_event(
            audit_event,
            &format!(
                "ca_id={ca_id}, identity={identity}, transaction_id={:?}, requests={}, issued={}, failed={}",
                transaction_id,
                pki_data.req_sequence.len(),
                issued_certs.len(),
                failures.len()
            ),
        )
        .await;

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use synta_cmc::status::CMCFailInfo;

    /// Every `IssuanceError` must land on the same side of the
    /// client/server line in CMC as it does in HTTP.
    ///
    /// The two disagreed before: every failed body part was reported as
    /// `internalCAError`, so a client whose request kipuka refused was
    /// told the CA had broken and to retry the same bytes.
    #[test]
    fn cmc_fail_info_agrees_with_the_client_error_classification() {
        use crate::ca::issue::IssuanceError;

        let cases = [
            IssuanceError::InvalidCsr("bad self-signature".into()),
            IssuanceError::KeyTooSmall {
                algorithm: "RSA".into(),
                bits: 1024,
                min_bits: 2048,
            },
            IssuanceError::AlgorithmNotAllowed {
                algorithm: "RSA".into(),
                profile: "default".into(),
            },
            IssuanceError::ProhibitedDnAttribute {
                oid: "2.5.4.5".into(),
                name: "serialNumber".into(),
            },
            IssuanceError::SigningError("hsm offline".into()),
            IssuanceError::StorageError("disk full".into()),
            IssuanceError::MissingExtension("keyUsage".into()),
            IssuanceError::ValidityTooLong {
                requested_days: 1000,
                max_days: 398,
            },
            IssuanceError::UnknownProfile("nope".into()),
        ];

        for error in cases {
            let fail_info = cmc_fail_info_for(&error);
            let is_client_fail = fail_info.http_status() < 500;
            assert_eq!(
                is_client_fail,
                error.is_client_error(),
                "{error} maps to {fail_info:?} (HTTP {}), which disagrees with \
                 is_client_error() = {}",
                fail_info.http_status(),
                error.is_client_error(),
            );
        }
    }

    #[test]
    fn failures_are_grouped_by_reason() {
        let failures = [
            (1, CMCFailInfo::BadRequest),
            (2, CMCFailInfo::InternalCaError),
            (3, CMCFailInfo::BadRequest),
        ];

        // One add_failed call per reason, in first-seen order, so each
        // body part is reported under the reason it actually failed for.
        assert_eq!(
            distinct_fail_infos(&failures),
            vec![CMCFailInfo::BadRequest, CMCFailInfo::InternalCaError],
        );
    }

    #[test]
    fn cmc_fail_bad_request_maps_to_400() {
        let err = cmc_fail_to_error(CMCFailInfo::BadRequest, "test");
        assert!(
            matches!(err, KipukaError::BadRequest(_)),
            "BadRequest should map to KipukaError::BadRequest"
        );
    }

    #[test]
    fn cmc_fail_bad_alg_maps_to_400() {
        let err = cmc_fail_to_error(CMCFailInfo::BadAlg, "test");
        assert!(
            matches!(err, KipukaError::BadRequest(_)),
            "BadAlg should map to KipukaError::BadRequest"
        );
    }

    #[test]
    fn cmc_fail_bad_message_check_maps_to_400() {
        let err = cmc_fail_to_error(CMCFailInfo::BadMessageCheck, "test");
        assert!(
            matches!(err, KipukaError::BadRequest(_)),
            "BadMessageCheck should map to KipukaError::BadRequest"
        );
    }

    #[test]
    fn cmc_fail_bad_time_maps_to_400() {
        let err = cmc_fail_to_error(CMCFailInfo::BadTime, "test");
        assert!(
            matches!(err, KipukaError::BadRequest(_)),
            "BadTime should map to KipukaError::BadRequest"
        );
    }

    #[test]
    fn cmc_fail_bad_identity_maps_to_403() {
        let err = cmc_fail_to_error(CMCFailInfo::BadIdentity, "test");
        assert!(
            matches!(err, KipukaError::Auth(_)),
            "BadIdentity should map to KipukaError::Auth (403)"
        );
    }

    #[test]
    fn cmc_fail_pop_failed_maps_to_403() {
        let err = cmc_fail_to_error(CMCFailInfo::PopFailed, "test");
        assert!(
            matches!(err, KipukaError::Auth(_)),
            "PopFailed should map to KipukaError::Auth (403)"
        );
    }

    #[test]
    fn cmc_fail_pop_required_maps_to_403() {
        let err = cmc_fail_to_error(CMCFailInfo::PopRequired, "test");
        assert!(
            matches!(err, KipukaError::Auth(_)),
            "PopRequired should map to KipukaError::Auth (403)"
        );
    }

    #[test]
    fn cmc_fail_auth_data_fail_maps_to_403() {
        let err = cmc_fail_to_error(CMCFailInfo::AuthDataFail, "test");
        assert!(
            matches!(err, KipukaError::Auth(_)),
            "AuthDataFail should map to KipukaError::Auth (403)"
        );
    }

    #[test]
    fn cmc_fail_bad_cert_id_maps_to_404() {
        let err = cmc_fail_to_error(CMCFailInfo::BadCertId, "test");
        assert!(
            matches!(err, KipukaError::NotFound),
            "BadCertId should map to KipukaError::NotFound"
        );
    }

    #[test]
    fn cmc_fail_internal_ca_error_maps_to_500() {
        let err = cmc_fail_to_error(CMCFailInfo::InternalCaError, "test");
        assert!(
            matches!(err, KipukaError::Ca(_)),
            "InternalCaError should map to KipukaError::Ca (500)"
        );
    }

    #[test]
    fn cmc_fail_try_later_maps_to_503() {
        let err = cmc_fail_to_error(CMCFailInfo::TryLater, "test");
        assert!(
            matches!(err, KipukaError::ServiceUnavailable(_)),
            "TryLater should map to KipukaError::ServiceUnavailable (503)"
        );
    }
}
