//! `POST /.well-known/est/serverkeygen` — Server-Side Key Generation.
//!
//! RFC 7030 §4.4: The EST server generates a key pair on behalf of the
//! client, signs a certificate, and returns both the certificate and
//! the private key.
//!
//! The response is `multipart/mixed` containing two parts:
//! - Part 1: `application/pkcs7-mime; smime-type=certs-only` (certificate)
//! - Part 2: `application/pkcs8` (DER-encoded private key)
//!
//! RHELBU-3536 R27: Authentication (mTLS or OTP) is required.
//! Server-side key generation requires HSM or software key generation
//! capability per configuration.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use zeroize::Zeroizing;

use crate::audit::{AuditEvent, AuditEventType};
use crate::auth::EstAuth;
use crate::error::KipukaError;
use crate::routes::LabelExtractor;
use crate::routes::est::{content_types, decode_est_base64, encode_est_base64};
use crate::state::AppState;

/// MIME boundary for the multipart/mixed response.
///
/// RFC 7030 §4.4.2: The server returns the certificate and private key
/// as separate MIME parts in a multipart/mixed response.
const MULTIPART_BOUNDARY: &str = "estServerKeyGenBoundary";

/// `POST /.well-known/est/serverkeygen`
///
/// Accepts a PKCS#10 CSR (with placeholder key or desired attributes) and
/// returns a multipart response with the issued certificate and the
/// server-generated private key.
///
/// # Authentication
///
/// Requires mTLS or OTP authentication (RHELBU-3536 R27).
///
/// # Request
///
/// | Header         | Value                |
/// |----------------|----------------------|
/// | Content-Type   | `application/pkcs10` |
/// | Body           | Base64-encoded DER PKCS#10 CSR |
///
/// The CSR may contain a placeholder public key; the server replaces it
/// with the generated key pair.  The CSR's requested subject and extensions
/// are used as a template for the issued certificate.
///
/// # Response
///
/// | Header         | Value                         |
/// |----------------|-------------------------------|
/// | Status         | `200 OK`                      |
/// | Content-Type   | `multipart/mixed; boundary=...` |
///
/// Response body parts:
///
/// ```text
/// --estServerKeyGenBoundary
/// Content-Type: application/pkcs7-mime; smime-type=certs-only
/// Content-Transfer-Encoding: base64
///
/// <base64 PKCS#7 certificate>
/// --estServerKeyGenBoundary
/// Content-Type: application/pkcs8
/// Content-Transfer-Encoding: base64
///
/// <base64 PKCS#8 private key>
/// --estServerKeyGenBoundary--
/// ```
///
/// # Errors
///
/// - `400 Bad Request` — malformed CSR
/// - `401 Unauthorized` — authentication failed
/// - `403 Forbidden` — serverkeygen not enabled
/// - `500 Internal Server Error` — key generation or CA signing failure
/// - `503 Service Unavailable` — HSM offline
pub async fn post_serverkeygen(
    auth: EstAuth,
    label: LabelExtractor,
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, KipukaError> {
    let ca_id = label.ca_id();
    let identity = &auth.0.identity;
    state.admit_enrollment(identity, "serverkeygen").await?;

    // Check that serverkeygen is enabled.
    //
    // `est.serverkeygen` is opt-in and defaults to false: a deployment must
    // choose to hand out private keys.  A disabled endpoint is a policy
    // refusal, not a malformed request, so it answers 403 as this handler's
    // contract documents — not the 400 that `KipukaError::Est` maps to.
    if !state.config.est.serverkeygen {
        return Err(KipukaError::Forbidden(
            "server-side key generation is not enabled on this server".into(),
        ));
    }

    tracing::info!(
        ca_id = %ca_id,
        label = %label.label,
        identity = %identity,
        method = ?auth.0.method,
        "serverkeygen request"
    );

    // Decode the base64-encoded CSR template.
    let csr_der = decode_est_base64(&body)
        .map_err(|e| KipukaError::BadRequest(format!("CSR template decoding failed: {e}")))?;

    if csr_der.is_empty() {
        return Err(KipukaError::BadRequest("empty CSR template".into()));
    }

    // Enrollment authorization (NIAP CA PP FDP_ACF.1).
    //
    // The client supplies a CSR *template* naming the subject/SANs it wants the
    // server-generated key certified for.  Bind those names to the
    // authenticated requester and enforce the per-label allowlist — the same
    // control /simpleenroll and CMS-EST serverkeygen apply — so a client cannot
    // obtain a server-generated key for an identity it does not own.  A no-op
    // unless the label opts in.
    if let Err(reason) =
        crate::auth::enroll_authz::authorize_csr_der(&csr_der, identity, &label.enroll_policy())
    {
        tracing::warn!(
            ca_id = %ca_id,
            identity = %identity,
            %reason,
            "serverkeygen rejected: CSR template not authorized for requester"
        );
        state
            .record_audit_event_with_actor(
                "serverkeygen_denied",
                identity,
                &format!("ca_id={ca_id}, identity={identity}, reason={reason}"),
            )
            .await;
        return Err(KipukaError::Forbidden(format!(
            "enrollment not authorized: {reason}"
        )));
    }

    // Look up the CA backend.
    let _ca = state.get_ca(ca_id).ok_or(KipukaError::NotFound)?;

    // ── CA-driven SSKG via serverKeygenInputImpl profile ──────────────────────
    //
    // One authenticated enrollment to the SSKG profile. The CA↔KRA connector
    // handles keygen + archival server-side. PKCS#12 comes back in the
    // enrollment output. No KRA agent credentials in Kipuka.
    if let Some(ref dogtag_pool) = state.dogtag {
        let dogtag_cfg = state
            .config
            .dogtag
            .as_ref()
            .expect("dogtag config present when pool is set");

        let sskg_profile = dogtag_cfg
            .sskg_profile_id
            .as_deref()
            .unwrap_or("caServerKeygenEST");

        // Extract subject from the CSR template
        let template = openssl::x509::X509Req::from_der(&csr_der)
            .map_err(|e| KipukaError::BadRequest(format!("CSR template parse: {e}")))?;
        let subject_cn = {
            let sn = template.subject_name();
            sn.entries_by_nid(openssl::nid::Nid::COMMONNAME)
                .next()
                .and_then(|e| String::from_utf8(e.data().as_slice().to_vec()).ok())
                .unwrap_or_else(|| identity.to_string())
        };

        // Key type requested by the template CSR.  Unrecognised algorithms are
        // rejected here rather than being silently substituted.
        let key_type = negotiate_key_type(&csr_der)?;
        let (kt_str, ks_str) = match &key_type {
            crate::ca::keygen::KeyType::Rsa(bits) => ("RSA".to_string(), bits.to_string()),
            crate::ca::keygen::KeyType::Ecdsa(curve) => {
                let bits = match curve {
                    crate::ca::keygen::EcCurve::P256 => 256,
                    crate::ca::keygen::EcCurve::P384 => 384,
                };
                ("EC".to_string(), bits.to_string())
            }
            // Newer KRA builds can generate and archive ML-KEM subject keys,
            // but the parameter sets a given SSKG profile accepts vary, so the
            // deployment lists them explicitly in
            // `[dogtag].sskg_ml_kem_parameter_sets`.
            crate::ca::keygen::KeyType::MlKem(level) => {
                let (name, bits) = match level {
                    crate::ca::keygen::MlKemLevel::MlKem512 => ("ML-KEM-512", 512),
                    crate::ca::keygen::MlKemLevel::MlKem768 => ("ML-KEM-768", 768),
                    crate::ca::keygen::MlKemLevel::MlKem1024 => ("ML-KEM-1024", 1024),
                };
                if !dogtag_cfg
                    .sskg_ml_kem_parameter_sets
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(name))
                {
                    return Err(KipukaError::BadRequest(format!(
                        "{name} server-side key generation is not enabled for this CA; \
                         add it to [dogtag].sskg_ml_kem_parameter_sets once the SSKG \
                         profile is configured to generate it"
                    )));
                }
                ("ML-KEM".to_string(), bits.to_string())
            }
            // ML-DSA and composite subject keys are signing keys; the SSKG
            // profile archives key-establishment keys, so these stay on the
            // local software/HSM path.
            other => {
                return Err(KipukaError::BadRequest(format!(
                    "Dogtag server-side keygen supports RSA, EC and enabled ML-KEM \
                     parameter sets; requested key type {other:?} requires a local CA label"
                )));
            }
        };

        // One-time P12 passphrase — generated by Kipuka, never leaves it
        let mut rand = [0u8; 24];
        openssl::rand::rand_bytes(&mut rand).map_err(|e| KipukaError::Ca(format!("rand: {e}")))?;
        let p12_password = Zeroizing::new(hex::encode(rand));

        tracing::info!(
            ca_id = %ca_id,
            identity = %identity,
            sskg_profile = %sskg_profile,
            subject_cn = %subject_cn,
            key_type = %kt_str,
            key_size = %ks_str,
            "SSKG: submitting to CA SSKG profile"
        );

        let ca_client = dogtag_pool
            .get_client()
            .map_err(|e| KipukaError::ServiceUnavailable(format!("Dogtag CA unavailable: {e}")))?;

        let sskg_result = ca_client
            .server_keygen(
                sskg_profile,
                &subject_cn,
                &subject_cn,
                &p12_password,
                &kt_str,
                ks_str.parse().unwrap_or(2048),
            )
            .await
            .map_err(|e| KipukaError::Ca(format!("SSKG enrollment failed: {e}")))?;
        record_key_event(
            &state,
            AuditEventType::KeyGenerate,
            ca_id,
            identity,
            "dogtag",
            &key_type,
        )
        .await;

        // Get cert + private key. Two paths:
        // Path A: PKCS#12 in the enrollment output (single-step auto-approve)
        // Path B: Recover key from KRA (agent-approved flow — Dogtag REST API
        //         doesn't populate pkcs12OutputImpl through the approval path)
        let (cert_der, private_key_der) = if let Some(ref p12_b64) = sskg_result.pkcs12_b64 {
            // Path A: P12 available
            use base64::Engine;
            let p12_der = base64::engine::general_purpose::STANDARD
                .decode(p12_b64)
                .map_err(|e| KipukaError::Ca(format!("PKCS#12 base64 decode: {e}")))?;

            let parsed = openssl::pkcs12::Pkcs12::from_der(&p12_der)
                .map_err(|e| KipukaError::Ca(format!("PKCS#12 parse: {e}")))?
                .parse2(&p12_password)
                .map_err(|e| KipukaError::Ca(format!("PKCS#12 decrypt: {e}")))?;

            let pkey = parsed
                .pkey
                .ok_or_else(|| KipukaError::Ca("No private key in PKCS#12".into()))?;
            let key_der = Zeroizing::new(encode_pkcs8_private_key(&pkey)?);

            let cert = if let Some(cert) = &parsed.cert {
                cert.to_der()
                    .map_err(|e| KipukaError::Ca(format!("cert DER: {e}")))?
            } else {
                sskg_result
                    .certificate_der
                    .clone()
                    .ok_or_else(|| KipukaError::Ca("No certificate in SSKG response".into()))?
            };
            (cert, key_der)
        } else {
            // Path B: Recover key from KRA (agent-approved flow)
            tracing::info!("SSKG: no P12 in enrollment output — recovering key from KRA");

            let cert = sskg_result.certificate_der.clone().ok_or_else(|| {
                KipukaError::Ca("No certificate in SSKG response (needed for KRA recovery)".into())
            })?;

            // Build a KRA client from the dogtag config
            let kra_client = kipuka_dogtag::KraClient::with_tls(dogtag_cfg, dogtag_pool.tls())
                .map_err(|e| KipukaError::Ca(format!("KRA client init: {e}")))?;

            // Search KRA for the archived key using the cert subject CN as
            // the clientKeyID (Dogtag CA uses the subject DN as clientKeyID
            // when archiving through the connector).
            let keys = kra_client
                .search_keys(Some(&subject_cn), 3)
                .await
                .map_err(|e| KipukaError::Ca(format!("KRA key search: {e}")))?;

            // Fall back to unfiltered search if CN-based search returns nothing
            let keys = if keys.is_empty() {
                tracing::warn!("KRA key search by CN returned nothing, trying unfiltered");
                kra_client
                    .search_keys(None, 1)
                    .await
                    .map_err(|e| KipukaError::Ca(format!("KRA key search (unfiltered): {e}")))?
            } else {
                keys
            };

            let key_entry = keys.first().ok_or_else(|| {
                KipukaError::Ca("No keys found on KRA after SSKG enrollment".into())
            })?;

            tracing::info!(
                key_id = %key_entry.key_id,
                client_key_id = %key_entry.client_key_id,
                algorithm = %key_entry.algorithm,
                size = key_entry.size,
                "SSKG: found archived key on KRA, recovering"
            );

            state
                .record_audit_event(
                    "sskg_kra_recovery",
                    &format!(
                        "ca_id={ca_id}, identity={identity}, key_id={}, algorithm={}",
                        key_entry.key_id, key_entry.algorithm
                    ),
                )
                .await;

            // Recover the private key using session-key wrapping (not plain
            // recovery which requires kra.allowEncDecrypt.recovery=true)
            let key_der = Zeroizing::new(
                kra_client
                    .recover_key_no_cert(&key_entry.key_id)
                    .await
                    .map_err(|e| KipukaError::Ca(format!("KRA key recovery: {e}")))?,
            );

            (cert, key_der)
        };

        tracing::info!(
            cert_len = cert_der.len(),
            key_len = private_key_der.len(),
            request_id = %sskg_result.request_id,
            "SSKG complete via CA profile — cert + key ready"
        );

        // Build multipart response
        let cert_pkcs7_der =
            crate::routes::cacerts::build_certs_only_pkcs7(std::slice::from_ref(&cert_der))?;
        let (key_part, key_content_type) = prepare_key_part(&state, &auth.0, &private_key_der)?;
        let response_body =
            build_multipart_response_with_key_type(&cert_pkcs7_der, &key_part, key_content_type);

        let content_type = format!(
            "{}; boundary={}",
            content_types::MULTIPART_MIXED,
            MULTIPART_BOUNDARY
        );

        let mut resp = (
            StatusCode::OK,
            Body::from(response_body.as_bytes().to_vec()),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&content_type) {
            resp.headers_mut().insert(header::CONTENT_TYPE, hv);
        }

        // Inventory the generated key. The KRA archived it through the CA
        // connector, so record that authority's identifier; kipuka keeps no
        // copy of the key itself.
        crate::db::enrollment::record_server_generated_key_best_effort(
            &state,
            ca_id,
            Some(&label.label),
            &format!("{:?}", auth.0.method),
            identity,
            &csr_der,
            &key_type,
            &crate::db::enrollment::KeyArchival::External {
                archive_id: sskg_result.request_id.clone(),
            },
        )
        .await;

        state
            .record_audit_event(
                "serverkeygen_success",
                &format!(
                    "ca_id={ca_id}, identity={identity}, backend=sskg-profile, profile={sskg_profile}, request_id={}",
                    sskg_result.request_id
                ),
            )
            .await;

        return Ok(resp);
    }

    // ── Software/HSM key generation path (no Dogtag) ────────────────────────

    // Look up the CA backend (already checked above, but borrow it for signing).
    let ca = state.get_ca(ca_id).ok_or(KipukaError::NotFound)?;

    // Step 1: Determine the key type from the CSR template.
    //
    // The template's SubjectPublicKeyInfo algorithm is the client's request.
    // An algorithm or size this server will not generate is rejected with 400
    // rather than substituted.
    let key_type = negotiate_key_type(&csr_der)?;
    reject_local_kem_key_type(&key_type)?;

    tracing::info!(
        ca_id = %ca_id,
        identity = %identity,
        key_type = ?key_type,
        "generating software key pair for serverkeygen"
    );

    // Step 2: Generate the key pair.
    let keygen_result = generate_subscriber_key(&state, ca_id, identity, &key_type)
        .await
        .map_err(|e| KipukaError::Ca(format!("key generation failed: {e}")))?;

    // Step 3: Extract the subject from the template CSR and build a new CSR
    // with the generated public key, signed by the generated private key.
    //
    // NOTE: The CSR construction and signing is done in a non-async block
    // because `Box<dyn ErasedCertificateSigner>` is not Send, and we need
    // to cross await points below for file I/O.
    let new_csr_der = build_keygen_csr(
        &csr_der,
        &keygen_result.public_key_der,
        &keygen_result.private_key_der,
    )?;

    // Step 4: Look up the CA config and resolve the CA signing key.
    let ca_cfg = state
        .config
        .cas
        .iter()
        .find(|c| c.id == ca_id)
        .ok_or_else(|| KipukaError::Ca(format!("CA config not found for id={ca_id}")))?;

    let resolved_key = crate::ca::issue::resolve_signing_key(ca_cfg, state.hsm.as_ref()).await?;

    // Step 5: Issue the certificate (CA signs using its own key).
    let profile = crate::ca::issue::EnrollmentProfile {
        max_validity_days: ca
            .validity_days
            .min(crate::ca::issue::cab_forum_max_validity_days()),
        ..crate::ca::issue::EnrollmentProfile::default()
    };

    let issuance_result = crate::ca::issue::issue_certificate(
        &new_csr_der,
        &profile,
        &ca.cert_der,
        resolved_key.as_signing_key(),
        &ca.hash_algorithm,
        ca.ocsp_url.as_deref(),
        ca.crl_url.as_deref(),
    )
    .map_err(|e| KipukaError::Ca(format!("certificate issuance for keygen failed: {e}")))?;

    crate::ca::issue::persist_certificate(&state, ca_id, &profile.name, &issuance_result).await?;

    // Step 6: Wrap the certificate in PKCS#7 certs-only.
    let cert_pkcs7_der = crate::routes::cacerts::build_certs_only_pkcs7(std::slice::from_ref(
        &issuance_result.certificate_der,
    ))?;

    // Step 7: Build the multipart/mixed response with cert + private key.
    let (key_part, key_content_type) =
        prepare_key_part(&state, &auth.0, &keygen_result.private_key_der)?;
    let response_body =
        build_multipart_response_with_key_type(&cert_pkcs7_der, &key_part, key_content_type);

    let content_type = format!(
        "{}; boundary={}",
        content_types::MULTIPART_MIXED,
        MULTIPART_BOUNDARY
    );

    let mut resp = (
        StatusCode::OK,
        Body::from(response_body.as_bytes().to_vec()),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }

    // Inventory the generated key. Nothing escrows it on this path, so the
    // row records that no copy exists rather than implying recoverability.
    crate::db::enrollment::record_server_generated_key_best_effort(
        &state,
        ca_id,
        Some(&label.label),
        &format!("{:?}", auth.0.method),
        identity,
        &csr_der,
        &key_type,
        &crate::db::enrollment::KeyArchival::NotArchived,
    )
    .await;

    state
        .record_audit_event(
            "serverkeygen_success",
            &format!(
                "ca_id={ca_id}, identity={identity}, backend=software, key_type={key_type:?}, serial={}",
                issuance_result.serial_number
            ),
        )
        .await;

    Ok(resp)
}

/// Refuse a key-encapsulation key type on a locally signed label.
///
/// The local path certifies a generated key by rebuilding a self-signed PKCS#10
/// around it and feeding that to the shared issuance chokepoint, which enforces
/// proof-of-possession. A KEM key cannot sign, so that round-trip is impossible
/// and [`build_keygen_csr`] refuses it.
///
/// That refusal reads the *generated* SPKI, so it only fires after a full
/// ML-KEM key pair has been generated and thrown away — an authenticated client
/// could drive CA CPU by asking for ML-KEM repeatedly. This check is keyed off
/// the negotiated [`KeyType`] instead, so the request is refused before any key
/// generation. The SPKI check stays as the backstop for callers that build a
/// CSR without negotiating first.
pub(crate) fn reject_local_kem_key_type(
    key_type: &crate::ca::keygen::KeyType,
) -> Result<(), KipukaError> {
    if let crate::ca::keygen::KeyType::MlKem(level) = key_type {
        let name = match level {
            crate::ca::keygen::MlKemLevel::MlKem512 => "ML-KEM-512",
            crate::ca::keygen::MlKemLevel::MlKem768 => "ML-KEM-768",
            crate::ca::keygen::MlKemLevel::MlKem1024 => "ML-KEM-1024",
        };
        return Err(KipukaError::BadRequest(format!(
            "{name} server-side key generation is not available on a locally signed CA \
             label: a key-encapsulation key cannot self-sign the request this path \
             builds. Use a Dogtag/KRA-backed label with the parameter set enabled in \
             [dogtag].sskg_ml_kem_parameter_sets."
        )));
    }
    Ok(())
}

/// Build the key-generation configuration for this deployment.
///
/// `use_hsm` follows `[hsm].serverkeygen`. Previously every call site passed
/// `KeyGenConfig::default()`, which hardcoded `use_hsm: false` with no
/// configuration path to change it, so the HSM key-generation branch was
/// unreachable no matter how the token was set up.
fn keygen_config(state: &AppState) -> crate::ca::keygen::KeyGenConfig {
    crate::ca::keygen::KeyGenConfig {
        use_hsm: state
            .config
            .hsm
            .as_ref()
            .is_some_and(|hsm| hsm.serverkeygen),
        ..crate::ca::keygen::KeyGenConfig::default()
    }
}

/// Generate a subscriber key pair and audit it (NIAP CA PP FAU_GEN.1).
///
/// Every transport generates local keys through this function, so each one
/// records `key.generate`, and `key.destroy` once the token's copy is gone.
pub(crate) async fn generate_subscriber_key(
    state: &AppState,
    ca_id: &str,
    identity: &str,
    key_type: &crate::ca::keygen::KeyType,
) -> Result<crate::ca::keygen::KeyGenResult, crate::ca::keygen::KeyGenError> {
    let config = keygen_config(state);
    let backend = if config.use_hsm { "hsm" } else { "software" };
    let generated = crate::ca::keygen::generate_key_pair(key_type, &config, state.hsm.as_deref())?;
    record_key_event(
        state,
        AuditEventType::KeyGenerate,
        ca_id,
        identity,
        backend,
        key_type,
    )
    .await;
    if generated.token_key_destroyed {
        record_key_event(
            state,
            AuditEventType::KeyDestroy,
            ca_id,
            identity,
            backend,
            key_type,
        )
        .await;
    }
    Ok(generated)
}

/// Audit one step in the life of a subscriber key.
async fn record_key_event(
    state: &AppState,
    event_type: AuditEventType,
    ca_id: &str,
    identity: &str,
    backend: &str,
    key_type: &crate::ca::keygen::KeyType,
) {
    crate::audit::record(
        &state.db,
        &state.audit,
        AuditEvent::new(event_type)
            .with_ca_id(ca_id)
            .with_operator(identity)
            .with_detail(format!("backend={backend}, key_type={key_type:?}")),
    )
    .await;
}

/// Prepare the private-key part of a `/serverkeygen` response.
///
/// Returns the bytes to place in the part and the media type that describes
/// them: cleartext PKCS#8 by default, or a CMS EnvelopedData addressed to the
/// requester when `[est].serverkeygen_encrypt_key` is set.
///
/// Encryption needs a recipient key. If the policy requires it and the request
/// carries no client certificate — an OTP- or GSSAPI-authenticated request —
/// this refuses rather than quietly downgrading to cleartext, because silently
/// answering a confidentiality policy in the clear is the failure mode worth
/// avoiding here.
fn prepare_key_part(
    state: &AppState,
    auth: &crate::auth::AuthResult,
    private_key_pkcs8: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, &'static str), KipukaError> {
    if !state.config.est.serverkeygen_encrypt_key {
        return Ok((
            Zeroizing::new(private_key_pkcs8.to_vec()),
            content_types::PKCS8,
        ));
    }

    let recipient = auth.client_cert_der.as_deref().ok_or_else(|| {
        KipukaError::Forbidden(
            "this server returns server-generated private keys encrypted, which requires a \
             client certificate to encrypt to; authenticate with mTLS, or use \
             /cms/serverkeygen"
                .into(),
        )
    })?;

    let enveloped = crate::auth::cms_auth::build_cms_enveloped_data(
        private_key_pkcs8,
        recipient,
        &state.config.est.serverkeygen_encryption_algorithm,
    )?;

    Ok((
        Zeroizing::new(enveloped),
        content_types::PKCS7_SERVER_GENERATED_KEY,
    ))
}

/// Build a new CSR from the template subject and generated key pair.
///
/// Constructs a PKCS#10 CSR with the subject DN from the template CSR and the
/// SPKI from the generated public key, signed by the generated private key
/// (proof of possession). This CSR is then fed to `issue_certificate()`.
///
/// This is a synchronous function to avoid holding `Box<dyn ErasedCertificateSigner>`
/// (which is not `Send`) across async await points.
pub(crate) fn build_keygen_csr(
    template_csr_der: &[u8],
    public_key_der: &[u8],
    private_key_pkcs8_der: &[u8],
) -> Result<Vec<u8>, KipukaError> {
    // The local path certifies a generated key by rebuilding a self-signed
    // PKCS#10 around it and feeding that to the shared issuance chokepoint,
    // which enforces proof-of-possession. A key-encapsulation key cannot sign,
    // so that round-trip is impossible for ML-KEM: the CSR could not be signed
    // here, and `verify_csr_pop` fails closed on ML-KEM in any case.
    //
    // Reject it with an accurate message naming the route that does work,
    // rather than letting it surface as a confusing PoP failure. Local ML-KEM
    // server-side key generation needs an issuance path that certifies an SPKI
    // directly instead of round-tripping through a self-signed request.
    if let Ok(spki_alg) = synta_certificate::SubjectPublicKeyInfo::from_der(public_key_der)
        .map(|spki| spki.algorithm.algorithm)
        && let Some(name) = synta_certificate::identify_public_key_algorithm(&spki_alg)
        && matches!(
            name,
            synta_certificate::names::ML_KEM_512
                | synta_certificate::names::ML_KEM_768
                | synta_certificate::names::ML_KEM_1024
        )
    {
        return Err(KipukaError::BadRequest(format!(
            "{name} server-side key generation is not available on a locally signed CA \
             label: a key-encapsulation key cannot self-sign the request this path \
             builds. Use a Dogtag/KRA-backed label with the parameter set enabled in \
             [dogtag].sskg_ml_kem_parameter_sets."
        )));
    }

    let template_csr = synta_certificate::csr::CertificationRequest::from_der(template_csr_der)
        .map_err(|e| KipukaError::BadRequest(format!("CSR template parse failed: {e}")))?;

    let subject_der = template_csr
        .certification_request_info
        .subject
        .to_der()
        .map_err(|e| KipukaError::Ca(format!("CSR subject encode failed: {e}")))?;

    // Load the generated private key for CSR signing.
    let generated_key = synta_certificate::BackendPrivateKey::from_der(private_key_pkcs8_der)
        .map_err(|e| KipukaError::Ca(format!("failed to load generated key: {e}")))?;

    let signer = {
        use synta_certificate::PrivateKey as _;
        generated_key.as_signer("sha256")
    };

    let mut builder = synta_certificate::CsrBuilder::new()
        .subject_name(&subject_der)
        .public_key_der(public_key_der);
    for (oid, critical, value) in crate::ca::issue::requested_extensions(template_csr_der)
        .map_err(|e| KipukaError::BadRequest(e.to_string()))?
    {
        builder = builder.add_extension(oid, critical, &value);
    }
    builder
        .sign(&signer)
        .map_err(|e| KipukaError::Ca(format!("CSR construction failed: {e}")))
}

/// Negotiate the key type to generate from the CSR template's
/// `SubjectPublicKeyInfo`.
///
/// RFC 7030 §4.4: the client signals the key type it wants by the algorithm of
/// the placeholder key in the template CSR.  This function maps that algorithm
/// to a [`KeyType`] the server will generate.
///
/// # Explicit rejection, never silent substitution
///
/// An earlier implementation defaulted every unrecognised algorithm — and every
/// unparseable CSR — to RSA-2048.  That silently downgraded post-quantum
/// requests: a client asking for ML-KEM-1024 received an RSA-2048 key with a
/// `200 OK` and no indication the algorithm had changed.  It also clamped RSA
/// sizes, so a request outside {2048, 3072, 4096} was quietly rounded.
///
/// Both behaviours are gone.  Any algorithm or key size the server will not
/// generate is now an explicit `400 Bad Request` naming what was requested, so
/// the client can fail loudly instead of trusting a key it did not ask for.
pub(crate) fn negotiate_key_type(
    csr_der: &[u8],
) -> Result<crate::ca::keygen::KeyType, KipukaError> {
    use crate::ca::keygen::{ClassicalSigningAlg, EcCurve, KeyType, MlDsaLevel, MlKemLevel};

    let csr = synta_certificate::csr::CertificationRequest::from_der(csr_der).map_err(|e| {
        KipukaError::BadRequest(format!(
            "CSR template is not a parseable PKCS#10 request: {e}"
        ))
    })?;

    let spki = &csr.certification_request_info.subject_pkinfo;
    let key_bits = spki.subject_public_key.bit_len();

    let pk_info = synta_certificate::decode_public_key_info(
        &spki.algorithm.algorithm,
        spki.algorithm.parameters.as_ref(),
        spki.subject_public_key.as_bytes(),
        key_bits,
    );

    match &pk_info {
        synta_certificate::PublicKeyInfo::Rsa { bit_count, .. } => {
            // Honour the requested size exactly; do not round to a neighbour.
            match *bit_count {
                2048 => Ok(KeyType::Rsa(2048)),
                3072 => Ok(KeyType::Rsa(3072)),
                4096 => Ok(KeyType::Rsa(4096)),
                other => Err(KipukaError::BadRequest(format!(
                    "CSR template requests RSA {other}-bit; \
                     server-side key generation supports RSA 2048, 3072 or 4096 only"
                ))),
            }
        }
        synta_certificate::PublicKeyInfo::Ec {
            curve_nist_name,
            curve_oid_str,
            ..
        } => match curve_nist_name {
            Some("P-256") => Ok(KeyType::Ecdsa(EcCurve::P256)),
            Some("P-384") => Ok(KeyType::Ecdsa(EcCurve::P384)),
            Some(other) => Err(KipukaError::BadRequest(format!(
                "CSR template requests EC curve {other}; \
                 server-side key generation supports P-256 or P-384 only"
            ))),
            None => Err(KipukaError::BadRequest(format!(
                "CSR template requests EC curve OID {curve_oid_str}, which is not a \
                 recognised NIST named curve; server-side key generation supports \
                 P-256 or P-384 only"
            ))),
        },
        // synta reports PQC and composite algorithms through `Unknown` with a
        // resolved `alg_name` (e.g. "ML-KEM-1024"), so these are recognised
        // here rather than being lumped in with genuinely unknown OIDs.
        synta_certificate::PublicKeyInfo::Unknown { alg_name, .. } => match alg_name.as_str() {
            "ML-DSA-44" => Ok(KeyType::MlDsa(MlDsaLevel::MlDsa44)),
            "ML-DSA-65" => Ok(KeyType::MlDsa(MlDsaLevel::MlDsa65)),
            "ML-DSA-87" => Ok(KeyType::MlDsa(MlDsaLevel::MlDsa87)),
            "ML-KEM-512" => Ok(KeyType::MlKem(MlKemLevel::MlKem512)),
            "ML-KEM-768" => Ok(KeyType::MlKem(MlKemLevel::MlKem768)),
            "ML-KEM-1024" => Ok(KeyType::MlKem(MlKemLevel::MlKem1024)),
            "MLDSA44-ECDSA-P256-SHA256" => Ok(KeyType::CompositeMlDsa {
                ml_dsa: MlDsaLevel::MlDsa44,
                classical: ClassicalSigningAlg::EcP256,
            }),
            "MLDSA65-ECDSA-P384-SHA512" => Ok(KeyType::CompositeMlDsa {
                ml_dsa: MlDsaLevel::MlDsa65,
                classical: ClassicalSigningAlg::EcP384,
            }),
            "MLDSA87-ECDSA-P384-SHA512" => Ok(KeyType::CompositeMlDsa {
                ml_dsa: MlDsaLevel::MlDsa87,
                classical: ClassicalSigningAlg::EcP384,
            }),
            other => Err(KipukaError::BadRequest(format!(
                "CSR template requests key algorithm {other}, which this server will not \
                 generate; supported: RSA-2048/3072/4096, ECDSA P-256/P-384, \
                 ML-DSA-44/65/87, ML-KEM-512/768/1024, and composite ML-DSA with \
                 ECDSA P-256/P-384"
            ))),
        },
    }
}

/// Describe the public-key algorithm of a CSR for logging and record-keeping.
///
/// Unlike [`negotiate_key_type`] this never fails and never implies the server
/// will generate the algorithm: callers such as STAR order bookkeeping only
/// need a human-readable label for a CSR whose key the client already holds.
pub(crate) fn describe_csr_key_algorithm(csr_der: &[u8]) -> String {
    let Ok(csr) = synta_certificate::csr::CertificationRequest::from_der(csr_der) else {
        return "unparseable".to_string();
    };
    let spki = &csr.certification_request_info.subject_pkinfo;
    let key_bits = spki.subject_public_key.bit_len();
    match synta_certificate::decode_public_key_info(
        &spki.algorithm.algorithm,
        spki.algorithm.parameters.as_ref(),
        spki.subject_public_key.as_bytes(),
        key_bits,
    ) {
        synta_certificate::PublicKeyInfo::Rsa { bit_count, .. } => format!("RSA-{bit_count}"),
        synta_certificate::PublicKeyInfo::Ec {
            curve_nist_name,
            curve_oid_str,
            ..
        } => curve_nist_name
            .map(|n| format!("EC-{n}"))
            .unwrap_or_else(|| format!("EC-{curve_oid_str}")),
        synta_certificate::PublicKeyInfo::Unknown { alg_name, .. } => alg_name,
    }
}

/// Build a `multipart/mixed` response body with the certificate and private key.
///
/// RFC 7030 §4.4.2: the response contains two MIME parts:
/// 1. The certificate chain (PKCS#7 certs-only, base64-encoded)
/// 2. The private key (PKCS#8 DER, base64-encoded)
///
/// # Residual exposure, stated plainly
///
/// The base64 rendering of the private key and the assembled body are held in
/// [`Zeroizing`], so those two buffers are scrubbed on drop (NIAP CA PP
/// FCS_CKM.4). The buffer finally handed to the HTTP stack is **not**: the
/// response body is an owned `Vec<u8>` that hyper takes and frees itself, and
/// nothing here can scrub it afterwards. This shortens the window in which
/// plaintext key material sits on the heap; it does not remove it. Do not read
/// the `Zeroizing` here as a claim that no plaintext copy outlives the
/// response.
pub(crate) fn build_multipart_response(
    cert_pkcs7_der: &[u8],
    private_key_pkcs8: &[u8],
) -> Zeroizing<String> {
    build_multipart_response_with_key_type(cert_pkcs7_der, private_key_pkcs8, content_types::PKCS8)
}

/// As [`build_multipart_response`], naming the media type of the key part.
///
/// The key part is cleartext `application/pkcs8`, or
/// `application/pkcs7-mime; smime-type=server-generated-key` when the key has
/// been wrapped in CMS EnvelopedData for the requester.
pub(crate) fn build_multipart_response_with_key_type(
    cert_pkcs7_der: &[u8],
    private_key: &[u8],
    key_content_type: &str,
) -> Zeroizing<String> {
    let cert_b64 = encode_est_base64(cert_pkcs7_der);
    let key_b64 = Zeroizing::new(encode_est_base64(private_key));

    Zeroizing::new(format!(
        "\r\n--{boundary}\r\n\
         Content-Type: {cert_type}\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {cert_b64}\r\n\
         --{boundary}\r\n\
         Content-Type: {key_type}\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {key_b64}\r\n\
         --{boundary}--\r\n",
        boundary = MULTIPART_BOUNDARY,
        cert_type = content_types::PKCS7_CERTS,
        key_type = key_content_type,
        key_b64 = *key_b64,
    ))
}

/// Export PrivateKeyInfo, not the algorithm-specific RSAPrivateKey/ECPrivateKey.
fn encode_pkcs8_private_key(
    key: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
) -> Result<Vec<u8>, KipukaError> {
    key.private_key_to_pkcs8()
        .map_err(|e| KipukaError::Ca(format!("PKCS#8 DER: {e}")))
}

#[cfg(test)]
mod pkcs8_response_regression {
    #[test]
    fn recovered_rsa_and_ec_keys_use_strict_pkcs8_encoding() {
        use openssl::{
            ec::{EcGroup, EcKey},
            nid::Nid,
            pkey::PKey,
            rsa::Rsa,
        };
        let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        for key in [rsa, ec] {
            let der = super::encode_pkcs8_private_key(&key).unwrap();
            let parsed = PKey::private_key_from_pkcs8(&der)
                .expect("application/pkcs8 must contain PrivateKeyInfo");
            assert!(parsed.public_eq(&key));
            assert!(PKey::private_key_from_pkcs8(&key.private_key_to_der().unwrap()).is_err());
        }
    }
}

#[cfg(test)]
mod key_type_negotiation {
    use super::negotiate_key_type;
    use crate::ca::keygen::{EcCurve, KeyType, MlDsaLevel, MlKemLevel};

    /// Build a `SubjectPublicKeyInfo` for an algorithm OID with a stub key.
    ///
    /// Negotiation keys off the SPKI algorithm, not the key bytes, so a stub
    /// BIT STRING exercises the real decode path. This lets the PQC cases run
    /// without OpenSSL 3.5+, which the build container does not have.
    fn spki_for_oid(oid_der: &[u8]) -> Vec<u8> {
        let mut alg_id = vec![0x30, oid_der.len() as u8];
        alg_id.extend_from_slice(oid_der);

        // BIT STRING, zero unused bits, four bytes of stub key material.
        let bit_string: &[u8] = &[0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];

        let body_len = alg_id.len() + bit_string.len();
        let mut spki = vec![0x30, body_len as u8];
        spki.extend_from_slice(&alg_id);
        spki.extend_from_slice(bit_string);
        spki
    }

    /// Wrap an SPKI in a well-formed PKCS#10 template.
    ///
    /// RFC 7030 §4.4 templates carry a placeholder key the client cannot prove
    /// possession of, so the request signature is made with an unrelated RSA
    /// key — exactly the shape a real SSKG client sends.
    fn template_csr(spki_der: &[u8]) -> Vec<u8> {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
        let signing =
            synta_certificate::BackendPrivateKey::from_der(&pkey.private_key_to_pkcs8().unwrap())
                .unwrap();
        let signer = {
            use synta_certificate::PrivateKey as _;
            signing.as_signer("sha256")
        };

        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, "negotiation.test")
            .unwrap();
        let subject_der = name.build().to_der().unwrap();

        synta_certificate::CsrBuilder::new()
            .subject_name(&subject_der)
            .public_key_der(spki_der)
            .sign(&signer)
            .unwrap()
    }

    const ML_KEM_1024_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
    ];
    const ML_DSA_65_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];

    /// The regression this whole change exists for: a post-quantum request must
    /// never come back as RSA with a 200 OK.
    #[test]
    fn ml_kem_1024_template_is_never_downgraded_to_rsa() {
        let csr = template_csr(&spki_for_oid(ML_KEM_1024_OID));
        let negotiated = negotiate_key_type(&csr).expect("ML-KEM-1024 must be recognised");
        assert_eq!(negotiated, KeyType::MlKem(MlKemLevel::MlKem1024));
        assert!(
            !matches!(negotiated, KeyType::Rsa(_)),
            "a post-quantum request must never be silently answered with RSA"
        );
    }

    #[test]
    fn ml_dsa_65_template_negotiates_ml_dsa() {
        let csr = template_csr(&spki_for_oid(ML_DSA_65_OID));
        assert_eq!(
            negotiate_key_type(&csr).unwrap(),
            KeyType::MlDsa(MlDsaLevel::MlDsa65)
        );
    }

    #[test]
    fn rsa_and_ec_templates_negotiate_exactly_what_was_asked() {
        let rsa = openssl::rsa::Rsa::generate(3072).unwrap();
        let rsa_spki = openssl::pkey::PKey::from_rsa(rsa)
            .unwrap()
            .public_key_to_der()
            .unwrap();
        assert_eq!(
            negotiate_key_type(&template_csr(&rsa_spki)).unwrap(),
            KeyType::Rsa(3072),
            "an RSA-3072 request must not be answered with RSA-2048"
        );

        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
        let ec_spki =
            openssl::pkey::PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
                .unwrap()
                .public_key_to_der()
                .unwrap();
        assert_eq!(
            negotiate_key_type(&template_csr(&ec_spki)).unwrap(),
            KeyType::Ecdsa(EcCurve::P384)
        );
    }

    /// Sizes outside the supported set were previously rounded to a neighbour.
    #[test]
    fn undersized_rsa_template_is_rejected_not_rounded_up() {
        let rsa = openssl::rsa::Rsa::generate(1024).unwrap();
        let spki = openssl::pkey::PKey::from_rsa(rsa)
            .unwrap()
            .public_key_to_der()
            .unwrap();
        let err = negotiate_key_type(&template_csr(&spki))
            .expect_err("RSA-1024 must be refused, not promoted to RSA-2048");
        assert!(
            err.to_string().contains("1024"),
            "the refusal must name the size that was requested: {err}"
        );
    }

    /// An algorithm the server will not generate must fail loudly.
    #[test]
    fn unsupported_algorithm_is_rejected_not_substituted() {
        let spki = openssl::pkey::PKey::generate_ed25519()
            .unwrap()
            .public_key_to_der()
            .unwrap();
        assert!(
            negotiate_key_type(&template_csr(&spki)).is_err(),
            "Ed25519 is not a supported serverkeygen type and must not fall back to RSA"
        );
    }

    /// A template that cannot be parsed used to yield an RSA-2048 key anyway.
    #[test]
    fn unparseable_template_is_rejected_not_defaulted() {
        assert!(negotiate_key_type(b"not a CSR at all").is_err());
        assert!(negotiate_key_type(&[]).is_err());
    }
}
