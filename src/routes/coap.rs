//! EST-over-CoAP bridge (RFC 9483).
//!
//! This module implements the [`kipuka_coap::EstHandler`] trait, bridging
//! parsed CoAP EST requests to the shared EST enrollment logic.  It lives
//! in the main crate (not in `kipuka-coap`) so that it can access
//! [`AppState`], CA signing functions, and the database.
//!
//! The handler is synchronous (matching the `EstHandler` trait contract),
//! using [`crate::ca::issue::resolve_signing_key_sync`] for key material
//! and [`crate::ca::issue::issue_certificate`] for certificate issuance.

use std::sync::Arc;

use kipuka_coap::CoapError;
use kipuka_coap::dtls::ClientCertInfo;
use kipuka_coap::server::{AuditInfo, EstOperation, EstResponse};
use zeroize::Zeroizing;

use crate::error::KipukaError;
use crate::routes::LabelExtractor;
use crate::state::AppState;

/// EST handler implementation that bridges CoAP requests to shared
/// enrollment logic.
///
/// Constructed with a reference to the application state and passed
/// to [`CoapDtlsServer::run()`](kipuka_coap::CoapDtlsServer::run)
/// at startup.
pub struct CoapEstHandler {
    state: Arc<AppState>,
}

impl CoapEstHandler {
    /// Create a new CoAP EST handler wrapping the application state.
    pub fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }
}

impl kipuka_coap::EstHandler for CoapEstHandler {
    fn handle(
        &self,
        operation: EstOperation,
        label: Option<&str>,
        payload: &[u8],
        _content_format: Option<u16>,
        client_cert: Option<&ClientCertInfo>,
    ) -> Result<EstResponse, CoapError> {
        // NIAP FAU_GEN.1: every outcome passes through this one audit point,
        // including the refusals `dispatch` makes before it reaches an
        // operation. The transport has no `AppState`, so it cannot do this.
        let result = self.dispatch(operation, label, payload, client_cert);
        let event = match &result {
            Ok(response) => response
                .audit_event
                .as_ref()
                .map(|audit| (audit.event_type.clone(), audit.detail.clone())),
            Err(error) => coap_denial_audit(operation, error),
        };
        if let Some((event_type, detail)) = event {
            let actor = client_cert.map_or("", |cert| cert.subject_dn.as_str());
            self.record_audit(&event_type, actor, &detail);
        }
        result
    }
}

impl CoapEstHandler {
    /// Run one operation, including the checks that can refuse it.
    fn dispatch(
        &self,
        operation: EstOperation,
        label: Option<&str>,
        payload: &[u8],
        client_cert: Option<&ClientCertInfo>,
    ) -> Result<EstResponse, CoapError> {
        // Reject unknown names before authentication without selecting a CA twice.
        if let Some(name) = label.filter(|name| !name.is_empty())
            && !self
                .state
                .config
                .est
                .labels
                .iter()
                .any(|entry| entry.name == name)
        {
            return Err(CoapError::ResourceNotFound(format!(
                "unknown EST label: {name}"
            )));
        }
        if matches!(
            operation,
            EstOperation::SimpleEnroll | EstOperation::SimpleReenroll | EstOperation::ServerKeygen
        ) {
            let cert = client_cert.ok_or_else(|| {
                CoapError::Forbidden("authenticated DTLS client certificate required".into())
            })?;
            let label_config = self
                .state
                .config
                .est
                .labels
                .iter()
                .find(|c| Some(c.name.as_str()) == label);
            if label_config.is_some_and(|c| {
                !c.auth_methods.is_empty()
                    && !c.auth_methods.contains(&crate::config::EstAuthMethod::Mtls)
                    && !c
                        .auth_methods
                        .contains(&crate::config::EstAuthMethod::Certificate)
            }) {
                return Err(CoapError::Forbidden("mTLS not permitted for label".into()));
            }
            let runtime = tokio::runtime::Handle::try_current()
                .map_err(|_| CoapError::Internal("CoAP runtime unavailable".into()))?;
            runtime.block_on(async {
                crate::auth::mtls::check_revocation(&cert.der_bytes, &self.state)
                    .await
                    .map_err(CoapError::Forbidden)?;
                self.state
                    .admit_enrollment(&cert.subject_dn, "coap")
                    .await
                    .map_err(|e| CoapError::Internal(e.to_string()))
            })?;
        }
        // The `[est]` switches apply here as on HTTP. They are checked per
        // operation because re-enrollment shares `handle_simpleenroll`;
        // `handle_serverkeygen` checks its own.
        let est = &self.state.config.est;
        match operation {
            EstOperation::SimpleEnroll if !est.simpleenroll => {
                return Err(CoapError::Forbidden(
                    "simple enrollment is not enabled on this server".into(),
                ));
            }
            EstOperation::SimpleReenroll if !est.simplereenroll => {
                return Err(CoapError::Forbidden(
                    "re-enrollment is not enabled on this server".into(),
                ));
            }
            // 4.04, as on HTTP: no CSR attributes are available.
            EstOperation::CsrAttrs if !est.csrattrs => {
                return Err(CoapError::ResourceNotFound(
                    "CSR attributes are not enabled on this server".into(),
                ));
            }
            _ => {}
        }
        match operation {
            EstOperation::CaCerts => handle_cacerts(label, &self.state),
            EstOperation::SimpleEnroll => {
                handle_simpleenroll(payload, label, client_cert, &self.state)
            }
            EstOperation::SimpleReenroll => {
                handle_simplereenroll(payload, label, client_cert, &self.state)
            }
            EstOperation::CsrAttrs => handle_csrattrs(label, &self.state),
            EstOperation::ServerKeygen => {
                handle_serverkeygen(payload, label, client_cert, &self.state)
            }
        }
    }

    /// Persist an audit event (NIAP FAU_GEN.1) and wait for the write, so the
    /// response is not sent while its record is still in flight.
    ///
    /// A failed write is logged and, under the `halt` overflow policy, stops
    /// further admissions, as on the HTTP path. It does not replace the
    /// response: an issued certificate already has the audit record that
    /// `persist_certificate` requires, and a generated key would be lost.
    fn record_audit(&self, event_type: &str, actor: &str, detail: &str) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::error!(%event_type, "no Tokio runtime; CoAP audit event dropped");
            return;
        };
        runtime.block_on(async {
            if actor.is_empty() {
                self.state.record_audit_event(event_type, detail).await;
            } else {
                self.state
                    .record_audit_event_with_actor(event_type, actor, detail)
                    .await;
            }
        });
    }
}

/// Map a failed CoAP EST operation to its audit event, when the failure is a
/// security-relevant enrollment rejection (FDP_ACF.1 / RFC 7030 §4.2 →
/// FAU_GEN.1).
///
/// Two failure classes produce an `*_denied` audit event, matching the HTTP
/// taxonomy:
/// - `Forbidden` / `Unauthorized` — an authorization denial (the requester is not permitted to
///   enroll the requested identity).
/// - `InvalidMessage` — a rejected client CSR (empty payload, or a bad
///   proof-of-possession / undersized key / disallowed algorithm classified by
///   [`IssuanceError::is_client_error`](crate::ca::issue::IssuanceError::is_client_error)).
///
/// Purely operational faults (`Internal`, DTLS, block-transfer) are surfaced to
/// the client and logged but are not enrollment decisions, so they are not
/// audited here.
fn coap_denial_audit(operation: EstOperation, err: &CoapError) -> Option<(String, String)> {
    let event_type = match operation {
        EstOperation::SimpleEnroll => "coap_simpleenroll_denied",
        EstOperation::SimpleReenroll => "coap_simplereenroll_denied",
        EstOperation::ServerKeygen => "coap_serverkeygen_denied",
        EstOperation::CaCerts | EstOperation::CsrAttrs => return None,
    };
    match err {
        CoapError::Forbidden(msg)
        | CoapError::Unauthorized(msg)
        | CoapError::InvalidMessage(msg) => Some((event_type.to_string(), msg.clone())),
        _ => None,
    }
}

/// Resolve an EST label into its enrollment configuration for the CoAP
/// transport, mapping resolution failures onto CoAP error codes.
///
/// Shares [`LabelExtractor::resolve`] with the HTTP/CMS-EST extractor so that
/// the per-label CA selection and FDP_ACF.1 access-control policy are
/// identical across transports.
fn resolve_label(state: &Arc<AppState>, label: Option<&str>) -> Result<LabelExtractor, CoapError> {
    LabelExtractor::resolve(state, label).map_err(|e| match e {
        // An unknown label is a client addressing error → 4.04 Not Found.
        KipukaError::NotFound => {
            CoapError::ResourceNotFound(format!("unknown EST label: {label:?}"))
        }
        // A misconfigured label (dangling CA reference) is a server fault.
        other => CoapError::Internal(format!("label resolution failed: {other}")),
    })
}

/// Handle GET /cacerts — return the CA certificate chain as PKCS#7 certs-only.
///
/// RFC 9483 §5.1: The response Content-Format is 281
/// (`application/pkcs7-mime; smime-type=certs-only`).
///
/// Unlike the HTTP handler, the CoAP response is raw DER (not base64).
fn handle_cacerts(label: Option<&str>, state: &Arc<AppState>) -> Result<EstResponse, CoapError> {
    // Honour the label's CA selection so `/cacerts` returns the chain that
    // matches the CA a subsequent enrollment on the same label would use.
    let label_ex = resolve_label(state, label)?;
    let ca = state
        .get_ca(label_ex.ca_id())
        .ok_or_else(|| CoapError::Internal(format!("CA not found for id={}", label_ex.ca_id())))?;

    let pkcs7_der =
        crate::routes::cacerts::build_certs_only_pkcs7(std::slice::from_ref(&ca.cert_der))
            .map_err(|e| CoapError::Internal(format!("PKCS#7 build failed: {e}")))?;

    tracing::debug!(ca_id = %ca.id, "CoAP /cacerts served");

    Ok(EstResponse {
        payload: pkcs7_der,
        content_format: kipuka_coap::content_format::APPLICATION_PKCS7_MIME_CERTS_ONLY,
        audit_event: Some(AuditInfo {
            event_type: "coap_cacerts".into(),
            detail: format!("ca_id={}", ca.id),
        }),
    })
}

/// Handle POST /simpleenroll — issue a certificate from a PKCS#10 CSR.
///
/// RFC 9483 §5.3: The request Content-Format is 285 (`application/pkcs10`),
/// carrying the DER-encoded CSR directly (no base64 wrapping).
///
/// Uses the synchronous key resolution path
/// ([`crate::ca::issue::resolve_signing_key_sync`]) since the `EstHandler`
/// trait is synchronous.
fn handle_simpleenroll(
    csr_der: &[u8],
    label: Option<&str>,
    client_cert: Option<&ClientCertInfo>,
    state: &Arc<AppState>,
) -> Result<EstResponse, CoapError> {
    if csr_der.is_empty() {
        return Err(CoapError::InvalidMessage("empty CSR payload".into()));
    }

    // Resolve the label to its CA and per-label access-control policy.  Over
    // CoAP the label is the only carrier of an FDP_ACF.1 policy, so this is
    // where transport parity with HTTP is established.
    let label_ex = resolve_label(state, label)?;
    let ca_id = label_ex.ca_id().to_string();

    // Enrollment authorization (NIAP CA PP FDP_ACF.1).
    //
    // Enforce the same identity-binding and name-allowlist policy the HTTP
    // `/simpleenroll` path applies, keyed off the authenticated DTLS client
    // identity (its subject DN) when one was presented.  A no-op unless the
    // resolved label opts in, so unlabeled/default enrollment is unchanged.
    // Without this check the CoAP transport issued certificates for any names
    // the requester chose to put in the CSR — a silent bypass of the policy
    // enforced on every other transport.
    let identity = client_cert.map(|c| c.subject_dn.as_str()).unwrap_or("");
    if let Err(reason) =
        crate::auth::enroll_authz::authorize_csr_der(csr_der, identity, &label_ex.enroll_policy())
    {
        tracing::warn!(
            ca_id = %ca_id,
            identity = %identity,
            %reason,
            "coap simpleenroll rejected: CSR not authorized for requester"
        );
        return Err(CoapError::Forbidden(format!(
            "enrollment not authorized: {reason}"
        )));
    }

    let ca = state
        .get_ca(&ca_id)
        .ok_or_else(|| CoapError::Internal(format!("CA not found for id={ca_id}")))?;

    // Find the CA config entry.
    let ca_cfg = state
        .config
        .cas
        .iter()
        .find(|c| c.id == ca_id)
        .ok_or_else(|| CoapError::Internal(format!("CA config not found for id={ca_id}")))?;

    // Resolve the signing key synchronously (filesystem read or HSM lookup).
    let resolved_key = crate::ca::issue::resolve_signing_key_sync(ca_cfg, state.hsm.as_ref())
        .map_err(|e| CoapError::Internal(format!("signing key resolution failed: {e}")))?;

    let profile = label_ex.enrollment_profile(ca);

    // Issue the certificate using the shared issuance logic.
    let result = crate::ca::issue::issue_certificate(
        csr_der,
        &profile,
        &ca.cert_der,
        resolved_key.as_signing_key(),
        &ca.hash_algorithm,
        ca.ocsp_url.as_deref(),
        ca.crl_url.as_deref(),
    )
    .map_err(|e| {
        // A bad client CSR (e.g. failed proof-of-possession) maps to 4.00 Bad
        // Request — the dispatch renders CoapError::InvalidMessage as
        // CoapCode::BAD_REQUEST — while a server-side fault stays 5.00 Internal.
        // The dispatch's coap_denial_audit records the client-caused rejection.
        let msg = format!("certificate issuance failed: {e}");
        if e.is_client_error() {
            CoapError::InvalidMessage(msg)
        } else {
            CoapError::Internal(msg)
        }
    })?;

    tracing::info!(
        ca_id = %ca_id,
        serial = %result.serial_number,
        subject = %result.subject_dn,
        "CoAP simpleenroll: certificate issued"
    );

    tokio::runtime::Handle::try_current()
        .map_err(|_| CoapError::Internal("CoAP runtime unavailable".into()))?
        .block_on(crate::ca::issue::persist_certificate(
            state,
            &ca_id,
            &profile.name,
            &result,
        ))
        .map_err(|e| CoapError::Internal(e.to_string()))?;

    // Wrap the issued certificate in PKCS#7 certs-only (reuses cacerts builder).
    let pkcs7_der = crate::routes::cacerts::build_certs_only_pkcs7(std::slice::from_ref(
        &result.certificate_der,
    ))
    .map_err(|e| CoapError::Internal(format!("PKCS#7 wrap failed: {e}")))?;

    Ok(EstResponse {
        payload: pkcs7_der,
        content_format: kipuka_coap::content_format::APPLICATION_PKCS7_MIME_CERTS_ONLY,
        audit_event: Some(AuditInfo {
            event_type: "coap_simpleenroll".into(),
            detail: format!(
                "serial={} subject={}",
                result.serial_number, result.subject_dn
            ),
        }),
    })
}

/// Handle POST /skg — server-side key generation (RFC 9148 §5.5).
///
/// The server generates the key pair, certifies the resulting public key, and
/// returns both the private key and the certificate in one `multipart/core`
/// container (RFC 8710).
///
/// # Part ordering
///
/// The private key is sent first, then the certificate. The IETF hosts serving
/// RFC 9148 are not reachable from the build environment, so this ordering was
/// not re-checked against §5.5 at the time of writing; the integration test
/// pins it so a correction is a single change here plus the test.
///
/// # Backend
///
/// This serves the local software/HSM key generation path. A Dogtag/KRA-backed
/// CA label performs SSKG through the CA's own profile, which needs several
/// awaits (enrollment, key search, key recovery); that path stays on the HTTP
/// transport and is refused here rather than partially reimplemented.
fn handle_serverkeygen(
    csr_der: &[u8],
    label: Option<&str>,
    client_cert: Option<&ClientCertInfo>,
    state: &Arc<AppState>,
) -> Result<EstResponse, CoapError> {
    if csr_der.is_empty() {
        return Err(CoapError::InvalidMessage("empty CSR template".into()));
    }

    // Opt-in, exactly as on the HTTP transport.
    if !state.config.est.serverkeygen {
        return Err(CoapError::Forbidden(
            "server-side key generation is not enabled on this server".into(),
        ));
    }

    // An authenticated peer is required, and this is not optional policy.
    //
    // `CoapEstHandler::handle` already refuses this operation without a client
    // certificate, so in the current dispatch path `client_cert` is always
    // `Some` here. Repeating the requirement is deliberate: this function hands
    // back *private key material*, `authorize_csr_der` below is a no-op unless
    // the label opts in, and the alternative was an `unwrap_or("")` that would
    // quietly authorize against an empty identity if a future caller reached
    // this function by another route. Fail instead of guessing.
    let client_cert = client_cert.ok_or_else(|| {
        CoapError::Unauthorized(
            "server-side key generation requires an authenticated client certificate".into(),
        )
    })?;

    let label_ex = resolve_label(state, label)?;
    let ca_id = label_ex.ca_id().to_string();

    if state.dogtag.is_some() {
        return Err(CoapError::Forbidden(
            "server-side key generation for a Dogtag-backed CA is available over the \
             HTTP transport only"
                .into(),
        ));
    }

    // Enrollment authorization (NIAP CA PP FDP_ACF.1): bind the names in the
    // template to the authenticated DTLS identity, as the HTTP path does.
    let identity = client_cert.subject_dn.as_str();
    if let Err(reason) =
        crate::auth::enroll_authz::authorize_csr_der(csr_der, identity, &label_ex.enroll_policy())
    {
        tracing::warn!(
            ca_id = %ca_id,
            identity = %identity,
            %reason,
            "coap serverkeygen rejected: CSR template not authorized for requester"
        );
        return Err(CoapError::Forbidden(format!(
            "enrollment not authorized: {reason}"
        )));
    }

    // Key type comes from the template's SPKI; an algorithm this server will
    // not generate is a client error, never a silent substitution.
    let key_type = crate::routes::serverkeygen::negotiate_key_type(csr_der)
        .map_err(|e| CoapError::InvalidMessage(e.to_string()))?;
    crate::routes::serverkeygen::reject_local_kem_key_type(&key_type)
        .map_err(|e| CoapError::InvalidMessage(e.to_string()))?;

    let keygen_config = crate::routes::serverkeygen::keygen_config(state);
    let keygen_result =
        crate::ca::keygen::generate_key_pair(&key_type, &keygen_config, state.hsm.as_deref())
            .map_err(|e| CoapError::Internal(format!("key generation failed: {e}")))?;

    // A refusal from `build_keygen_csr` is caused by the client's template, so
    // it is a 4.00, not the 5.00 that `CoapError::Internal` renders.
    let new_csr_der = crate::routes::serverkeygen::build_keygen_csr(
        csr_der,
        &keygen_result.public_key_der,
        &keygen_result.private_key_der,
    )
    .map_err(|e| CoapError::InvalidMessage(format!("CSR construction failed: {e}")))?;

    let ca = state
        .get_ca(&ca_id)
        .ok_or_else(|| CoapError::Internal(format!("CA not found for id={ca_id}")))?;
    let ca_cfg = state
        .config
        .cas
        .iter()
        .find(|c| c.id == ca_id)
        .ok_or_else(|| CoapError::Internal(format!("CA config not found for id={ca_id}")))?;

    let resolved_key = crate::ca::issue::resolve_signing_key_sync(ca_cfg, state.hsm.as_ref())
        .map_err(|e| CoapError::Internal(format!("signing key resolution failed: {e}")))?;

    let profile = label_ex.enrollment_profile(ca);

    let result = crate::ca::issue::issue_certificate(
        &new_csr_der,
        &profile,
        &ca.cert_der,
        resolved_key.as_signing_key(),
        &ca.hash_algorithm,
        ca.ocsp_url.as_deref(),
        ca.crl_url.as_deref(),
    )
    .map_err(|e| {
        let msg = format!("certificate issuance failed: {e}");
        if e.is_client_error() {
            CoapError::InvalidMessage(msg)
        } else {
            CoapError::Internal(msg)
        }
    })?;

    tokio::runtime::Handle::try_current()
        .map_err(|_| CoapError::Internal("CoAP runtime unavailable".into()))?
        .block_on(crate::ca::issue::persist_certificate(
            state,
            &ca_id,
            &profile.name,
            &result,
        ))
        .map_err(|e| CoapError::Internal(e.to_string()))?;

    let pkcs7_der = crate::routes::cacerts::build_certs_only_pkcs7(std::slice::from_ref(
        &result.certificate_der,
    ))
    .map_err(|e| CoapError::Internal(format!("PKCS#7 wrap failed: {e}")))?;

    // Honour `[est].serverkeygen_encrypt_key` here too.
    //
    // The HTTP handler routes every key part through `prepare_key_part`, which
    // refuses rather than answer a confidentiality policy in the clear. This
    // transport used to emit cleartext PKCS#8 unconditionally, so an operator
    // who had set the policy was served exactly what they had forbidden — and
    // over plaintext CoAP, since DTLS is not wired (#9). The recipient is the
    // authenticated client certificate required above, so unlike HTTP there is
    // always a key to encrypt to.
    let (key_part, key_format) = if state.config.est.serverkeygen_encrypt_key {
        let enveloped = crate::auth::cms_auth::build_cms_enveloped_data(
            &keygen_result.private_key_der,
            &client_cert.der_bytes,
            &state.config.est.serverkeygen_encryption_algorithm,
        )
        .map_err(|e| CoapError::Internal(format!("private key encryption failed: {e}")))?;
        (
            Zeroizing::new(enveloped),
            kipuka_coap::content_format::APPLICATION_PKCS7_MIME_SERVER_GEN_TYPE,
        )
    } else {
        (
            Zeroizing::new(keygen_result.private_key_der.to_vec()),
            kipuka_coap::content_format::APPLICATION_PKCS8,
        )
    };

    let payload = kipuka_coap::multipart::encode_multipart_core(&[
        (key_format, key_part.as_slice()),
        (
            kipuka_coap::content_format::APPLICATION_PKCS7_MIME_CERTS_ONLY,
            &pkcs7_der,
        ),
    ]);

    tokio::runtime::Handle::try_current()
        .map_err(|_| CoapError::Internal("CoAP runtime unavailable".into()))?
        .block_on(
            crate::db::enrollment::record_server_generated_key_best_effort(
                state,
                &ca_id,
                label,
                "Dtls",
                identity,
                csr_der,
                &key_type,
                &crate::db::enrollment::KeyArchival::NotArchived,
            ),
        );

    tracing::info!(
        ca_id = %ca_id,
        serial = %result.serial_number,
        subject = %result.subject_dn,
        key_type = ?key_type,
        "CoAP serverkeygen: key generated and certificate issued"
    );

    Ok(EstResponse {
        payload,
        content_format: kipuka_coap::content_format::MULTIPART_CORE,
        audit_event: Some(AuditInfo {
            event_type: "coap_serverkeygen".into(),
            detail: format!(
                "serial={} subject={} key_type={:?}",
                result.serial_number, result.subject_dn, key_type
            ),
        }),
    })
}

/// Handle POST /simplereenroll — re-enroll using existing DTLS client certificate.
///
/// RFC 9483 §5.3: For re-enrollment, the client authenticates using its
/// existing certificate via DTLS client auth, and submits a new CSR.
fn handle_simplereenroll(
    csr_der: &[u8],
    label: Option<&str>,
    client_cert: Option<&ClientCertInfo>,
    state: &Arc<AppState>,
) -> Result<EstResponse, CoapError> {
    // Re-enrollment requires a client certificate from the DTLS handshake.
    let _cert = client_cert.ok_or_else(|| {
        CoapError::Unauthorized(
            "simplereenroll requires DTLS client certificate authentication".into(),
        )
    })?;

    // The issuance logic is shared with simpleenroll, including the FDP_ACF.1
    // authorization check — the client cert is passed through so the policy is
    // keyed off the authenticated re-enrolling identity.
    let mut resp = handle_simpleenroll(csr_der, label, client_cert, state)?;

    // Override the audit event type to distinguish re-enrollment.
    if let Some(ref mut audit) = resp.audit_event {
        audit.event_type = "coap_simplereenroll".into();
    }

    Ok(resp)
}

/// Handle GET /csrattrs — return CSR attributes the server expects.
///
/// RFC 9483 §5.1: The response Content-Format is 287
/// (`application/csrattrs`).
fn handle_csrattrs(label: Option<&str>, state: &Arc<AppState>) -> Result<EstResponse, CoapError> {
    // Resolve the label so per-label CSR attributes and the RFC 9908 template
    // are honoured, matching the HTTP `/csrattrs` handler (transport parity).
    // An unknown label is a client addressing error → 4.04 Not Found, exactly
    // as for `/cacerts`.  Previously this read the global attribute list
    // directly, silently ignoring per-label overrides.
    let label_ex = resolve_label(state, label)?;

    // Per-label attributes override the global list when non-empty.
    let attributes = if label_ex.csr_attributes.is_empty() {
        &state.config.est.csr_attributes
    } else {
        &label_ex.csr_attributes
    };

    // Per-label template overrides the global template.
    let template = label_ex
        .csr_template
        .as_ref()
        .or(state.config.est.csr_template.as_ref());

    let csrattrs_der =
        crate::routes::csrattrs::encode_csr_attrs_with_template(attributes, template)
            .map_err(|e| CoapError::Internal(format!("CSR attributes encoding failed: {e}")))?;

    let detail = if csrattrs_der.is_empty() {
        "empty attributes".to_string()
    } else {
        format!("{} attributes", attributes.len())
    };

    Ok(EstResponse {
        payload: csrattrs_der,
        content_format: kipuka_coap::content_format::APPLICATION_CSRATTRS,
        audit_event: Some(AuditInfo {
            event_type: "coap_csrattrs".into(),
            detail,
        }),
    })
}
