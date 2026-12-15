//! CRMF enrollment over `/fullcmc` (RFC 5272 `crm` + RFC 4211).
//!
//! Before this, `cmc_requests` rejected every `TaggedRequest` but `[0]`,
//! so a CRMF body part never reached issuance — `/fullcmc` was PKCS#10
//! only (#16).  These cases drive the real handler: a signed CMS
//! SignedData carrying a PKIData whose single body part is a `crm`.
//!
//! The handler is called directly rather than over HTTP because
//! `/fullcmc` requires mTLS, which this harness does not serve; the
//! transport-level auth boundary is covered by `tests/est_error_handling.rs`
//! and `tests/tls_client_auth.rs`.  Everything from the CMS signature
//! inward is the real path.

#[allow(dead_code)]
mod common;

use std::process::Command;
use std::sync::Arc;

use axum::extract::State;
use kipuka::auth::{AuthMethod, AuthResult, EstAuth};
use kipuka::routes::LabelExtractor;
use synta::Encode;

/// `id-cct-PKIData`, RFC 5272 Section 3.1.
const ID_CCT_PKIDATA: &str = "1.3.6.1.5.5.7.12.2";

/// Wrap `tagged_requests` in a PKIData SEQUENCE.
fn pki_data(tagged_requests: &[Vec<u8>]) -> Vec<u8> {
    use synta_certificate::cmc_types::PKIData;

    let data = PKIData {
        control_sequence: Vec::new(),
        req_sequence: tagged_requests
            .iter()
            .map(|r| synta::RawDer(r.as_slice()))
            .collect(),
        cms_sequence: Vec::new(),
        other_msg_sequence: Vec::new(),
    };

    let mut encoder = synta::Encoder::new(synta::Encoding::Der);
    data.encode(&mut encoder).expect("encode PKIData");
    encoder.finish().expect("finish")
}

/// Sign `payload` as a CMS SignedData with an RA certificate issued by
/// the test CA, so the handler's truststore check passes.
fn signed_cmc_request(server: &common::TestServer, payload: &[u8]) -> Vec<u8> {
    let (ra_cert_pem, ra_key_pem, _ra_der) =
        common::pki::generate_client_cert("cmc-ra", &server.ca.cert_pem, &server.ca.key_pem, 1);

    let dir = tempfile::tempdir().expect("temp dir");
    let cert_path = dir.path().join("ra.pem");
    let key_path = dir.path().join("ra.key");
    let payload_path = dir.path().join("pkidata.der");
    let out_path = dir.path().join("request.p7");
    std::fs::write(&cert_path, &ra_cert_pem).unwrap();
    std::fs::write(&key_path, &ra_key_pem).unwrap();
    std::fs::write(&payload_path, payload).unwrap();

    let output = Command::new("openssl")
        .args([
            "cms",
            "-sign",
            "-binary",
            "-nodetach",
            "-nosmimecap",
            "-md",
            "-sha256".trim_start_matches('-'),
            "-econtent_type",
            ID_CCT_PKIDATA,
            "-signer",
            cert_path.to_str().unwrap(),
            "-inkey",
            key_path.to_str().unwrap(),
            "-in",
            payload_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run openssl cms");
    assert!(
        output.status.success(),
        "openssl cms -sign failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    std::fs::read(&out_path).expect("read signed request")
}

/// An mTLS identity carrying the `id-kp-cmcRA` EKU `/fullcmc` requires.
fn ra_auth(identity: &str) -> EstAuth {
    EstAuth(AuthResult {
        identity: identity.to_string(),
        method: AuthMethod::Mtls,
        client_cert_der: None,
        subject_dn: Some(format!("CN={identity}")),
        subject_alt_names: Vec::new(),
        extended_key_usage: vec![kipuka::auth::CMC_RA_EKU_OID.to_string()],
    })
}

/// POST a prepared CMC request to the `/fullcmc` handler.
async fn post_fullcmc(
    server: &common::TestServer,
    identity: &str,
    request_der: &[u8],
) -> Result<axum::response::Response, kipuka::error::KipukaError> {
    let label = LabelExtractor::resolve(&server.state, None).expect("default label resolves");
    post_fullcmc_with_label(server, identity, request_der, label).await
}

async fn post_fullcmc_with_label(
    server: &common::TestServer,
    identity: &str,
    request_der: &[u8],
    label: LabelExtractor,
) -> Result<axum::response::Response, kipuka::error::KipukaError> {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(request_der);

    kipuka::routes::fullcmc::post_fullcmc(
        ra_auth(identity),
        label,
        State(Arc::clone(&server.state)),
        body.into(),
    )
    .await
}

/// Subjects of the certificates kipuka recorded as issued.
async fn issued_subjects(server: &common::TestServer) -> Vec<String> {
    sqlx::query_scalar::<_, String>("SELECT subject_dn FROM certificates ORDER BY id")
        .fetch_all(&server.state.db)
        .await
        .expect("query certificates")
}

#[tokio::test]
async fn a_crmf_body_part_is_issued() {
    let server = common::TestServer::start().await;
    let request = common::crmf::signed_cert_req_msg("crmf-subject.example.test", 11);
    let tagged = common::crmf::as_tagged_request(&request.der);
    let signed = signed_cmc_request(&server, &pki_data(&[tagged]));

    let response = post_fullcmc(&server, "cmc-ra", &signed)
        .await
        .expect("a signed CRMF body part must be accepted");
    assert_eq!(response.status(), 200);

    let subjects = issued_subjects(&server).await;
    assert!(
        subjects
            .iter()
            .any(|s| s.contains("crmf-subject.example.test")),
        "the CRMF subject must reach the certificate inventory, got: {subjects:?}"
    );
}

#[tokio::test]
async fn a_crmf_body_part_with_a_broken_proof_of_possession_issues_nothing() {
    let server = common::TestServer::start().await;
    let request = common::crmf::tampered_cert_req_msg("tampered.example.test", 12);
    let tagged = common::crmf::as_tagged_request(&request.der);
    let signed = signed_cmc_request(&server, &pki_data(&[tagged]));

    // Every body part failed for a reason the requester caused, so the
    // response is a 4xx: RFC 5272 §6.1.4 badRequest, not internalCAError.
    let response = post_fullcmc(&server, "cmc-ra", &signed)
        .await
        .expect("the request itself is well formed");
    assert_eq!(response.status(), 400);

    let subjects = issued_subjects(&server).await;
    assert!(
        !subjects.iter().any(|s| s.contains("tampered.example.test")),
        "RFC 4211 proof of possession must be checked before issuance, got: {subjects:?}"
    );
}

#[tokio::test]
async fn an_ra_verified_proof_of_possession_is_refused() {
    let server = common::TestServer::start().await;
    // raVerified says only that an RA vouched for the request. Accepting it
    // would make the RA signature the sole evidence that the requester holds
    // the private key, which is the boundary src/ca/issue.rs records.
    let request = common::crmf::ra_verified_cert_req_msg("ra-vouched.example.test", 13);
    let tagged = common::crmf::as_tagged_request(&request.der);
    let signed = signed_cmc_request(&server, &pki_data(&[tagged]));

    let response = post_fullcmc(&server, "cmc-ra", &signed)
        .await
        .expect("the request itself is well formed");
    assert_eq!(response.status(), 400);

    let subjects = issued_subjects(&server).await;
    assert!(
        !subjects
            .iter()
            .any(|s| s.contains("ra-vouched.example.test")),
        "raVerified must not stand in for proof of possession, got: {subjects:?}"
    );
}

#[tokio::test]
async fn a_crmf_body_part_is_held_to_the_label_authorization_policy() {
    let server = common::TestServer::start().await;
    let request = common::crmf::signed_cert_req_msg("not-the-requester.example.test", 14);
    let tagged = common::crmf::as_tagged_request(&request.der);
    let signed = signed_cmc_request(&server, &pki_data(&[tagged]));

    // A label that binds the subject to the authenticated identity. The
    // PKCS#10 path has always been held to this; a CRMF body part that
    // skipped it would be a way around the same policy.
    let mut label = LabelExtractor::resolve(&server.state, None).expect("default label resolves");
    label.require_cn_match = true;

    let err = post_fullcmc_with_label(&server, "cmc-ra", &signed, label)
        .await
        .expect_err("a CRMF subject that is not the requester must be refused");
    assert!(
        matches!(err, kipuka::error::KipukaError::Forbidden(_)),
        "expected a Forbidden, got: {err:?}"
    );

    assert!(
        !issued_subjects(&server)
            .await
            .iter()
            .any(|s| s.contains("not-the-requester.example.test")),
        "nothing may be issued once authorization refuses the request"
    );
}

#[tokio::test]
async fn a_pkcs10_body_part_still_enrolls_alongside_the_new_alternative() {
    let server = common::TestServer::start().await;
    let (csr_der, _key) = common::pki::generate_csr("pkcs10-subject.example.test", "rsa");

    // Built by synta-cmc, so this is the tcr encoding the PKCS#10 path has
    // always accepted, not one this test invented.
    let pki_data_der = synta_cmc::builder::PKIDataBuilder::new()
        .add_pkcs10_request(&csr_der)
        .expect("add pkcs10 request")
        .build()
        .expect("build PKIData");
    let signed = signed_cmc_request(&server, &pki_data_der);

    let response = post_fullcmc(&server, "cmc-ra", &signed)
        .await
        .expect("a PKCS#10 body part must still be accepted");
    assert_eq!(response.status(), 200);

    assert!(
        issued_subjects(&server)
            .await
            .iter()
            .any(|s| s.contains("pkcs10-subject.example.test")),
        "the PKCS#10 alternative must keep working after the demux change"
    );
}
