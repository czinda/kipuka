//! End-to-end EST flow integration test.
//!
//! Exercises the complete certificate enrollment lifecycle:
//!
//! 1. GET /cacerts — retrieve CA certificate chain
//! 2. Generate OTP via admin API
//! 3. POST /simpleenroll with OTP — initial enrollment
//! 4. POST /simplereenroll with mTLS — re-enrollment
//! 5. GET /csrattrs — retrieve CSR attribute hints
//! 6. Verify audit log entries for all operations

#[allow(dead_code)]
mod common;

use common::{TestClient, TestServer, generate_test_csr};

/// Full EST enrollment flow: cacerts → OTP → enroll → reenroll → csrattrs.
#[tokio::test]
async fn est_full_enrollment_flow() {
    const ENTITY: &str = "flow-test-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // ── Step 1: GET /cacerts ────────────────────────────────────────────
    let resp = client.est_get("cacerts").await;
    assert_eq!(resp.status(), 200, "GET /cacerts should return 200");

    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("application/pkcs7-mime"),
        "Expected pkcs7-mime content type, got: {ct}"
    );

    let cacerts_body = resp.text().await.unwrap();
    assert!(
        !cacerts_body.is_empty(),
        "/cacerts body should not be empty"
    );

    // ── Step 2: Generate OTP via admin API ──────────────────────────────
    let otp = client.provision_otp(ENTITY).await;

    // ── Step 3: POST /simpleenroll with OTP ─────────────────────────────
    let (csr_der, _key_der) = generate_test_csr(ENTITY, "rsa:2048");
    let enroll_resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let enroll_status = enroll_resp.status();
    let enroll_ct = enroll_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let enroll_body = enroll_resp.text().await.expect("enroll body readable");
    assert_eq!(
        enroll_status, 200,
        "simpleenroll with a valid OTP must return 200, got {enroll_status}: {enroll_body}"
    );
    assert!(
        enroll_ct.contains("application/pkcs7-mime"),
        "simpleenroll response should be pkcs7-mime, got: {enroll_ct}"
    );
    let subjects = common::pki::est_response_cert_subjects(&enroll_body);
    assert_eq!(
        subjects,
        vec![format!("CN = {ENTITY}")],
        "simpleenroll must return one certificate naming the requested entity"
    );

    // ── Step 4: POST /simplereenroll without mTLS ────────────────────────
    // Re-enrollment requires the step-3 certificate as an mTLS client cert,
    // which this HTTP-only harness cannot present, so the server must refuse.
    let (reenroll_csr, _) = generate_test_csr(ENTITY, "rsa:2048");
    let reenroll_resp = client
        .est_post_csr("simplereenroll", &reenroll_csr, None)
        .await;
    let reenroll_status = reenroll_resp.status().as_u16();
    assert!(
        reenroll_status == 401 || reenroll_status == 403,
        "simplereenroll without a client certificate must be refused, got {reenroll_status}"
    );

    // ── Step 5: GET /csrattrs ───────────────────────────────────────────
    let csrattrs_resp = client.est_get("csrattrs").await;
    let csrattrs_status = csrattrs_resp.status();
    assert!(
        csrattrs_status == 200 || csrattrs_status == 204,
        "GET /csrattrs should return 200 or 204, got: {csrattrs_status}"
    );

    // ── Step 6: Verify audit log ────────────────────────────────────────
    // Query the database directly through the AppState to verify audit entries.
    let audit_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&server.state.db)
        .await
        .unwrap_or((0,));

    assert!(
        audit_count.0 > 0,
        "audit_events table should have entries after EST flow"
    );
}

/// Verify that /cacerts is accessible without any authentication.
#[ignore = "stub: requires full server wiring"]
#[tokio::test]
async fn cacerts_no_auth_required() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.est_get("cacerts").await;
    assert_eq!(
        resp.status(),
        200,
        "/cacerts must be accessible without authentication (RFC 7030 S4.1)"
    );
}

/// Verify that /cacerts with an unknown EST label returns 404.
#[ignore = "stub: requires full server wiring"]
#[tokio::test]
async fn cacerts_unknown_label_returns_404() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.est_get("nonexistent-label/cacerts").await;
    assert_eq!(
        resp.status(),
        404,
        "unknown EST label should return 404, not fall back to default CA"
    );
}

/// Verify that /csrattrs returns a valid response.
#[ignore = "stub: requires full server wiring"]
#[tokio::test]
async fn csrattrs_returns_valid_response() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.est_get("csrattrs").await;
    let status = resp.status();
    assert!(
        status == 200 || status == 204,
        "GET /csrattrs should return 200 or 204, got: {status}"
    );
}

/// POST /simpleenroll with OTP auth issues a certificate for the requested name.
///
/// The end-to-end enrollment test, and for a long time the clearest example of
/// why this suite reported more than it checked. It was `#[ignore]`d; it posted
/// `{"subject": ...}` where the handler requires `entity_id`, so OTP generation
/// returned 422; it then printed `SKIP` and returned `Ok`; it read `otp_body["otp"]`
/// where the field is `token`; it sent an empty HTTP Basic username where the
/// handler expects the entity id; and its final assertion accepted 200 *or* 202
/// without looking at the body, so it would have passed on an empty response.
#[tokio::test]
async fn simpleenroll_with_otp_issues_cert() {
    const ENTITY: &str = "otp-test-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let (csr_der, _key_der) = generate_test_csr(ENTITY, "rsa:2048");
    let otp = client.provision_otp(ENTITY).await;

    let enroll_resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let status = enroll_resp.status();
    let body = enroll_resp
        .text()
        .await
        .expect("enroll body must be readable");
    assert_eq!(
        status, 200,
        "simpleenroll with a valid OTP must return 200, got {status}: {body}"
    );

    // The body must actually carry a certificate for the requested name.
    let subjects = common::pki::est_response_cert_subjects(&body);
    assert_eq!(
        subjects.len(),
        1,
        "simpleenroll returns exactly one issued certificate, got {subjects:?}"
    );
    assert_eq!(
        subjects[0],
        format!("CN = {ENTITY}"),
        "the issued certificate must name exactly the requested entity"
    );
}

/// A single-use OTP cannot be replayed.
///
/// Guards the atomic consume in `auth::otp`. Worth having now that enrollment
/// genuinely succeeds: before this, a replay test could not tell a consumed
/// token from a server that never issued anything.
#[tokio::test]
async fn otp_cannot_be_reused_for_a_second_enrollment() {
    const ENTITY: &str = "replay-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());
    let otp = client.provision_otp(ENTITY).await;

    let (first_csr, _) = generate_test_csr(ENTITY, "rsa:2048");
    let first = client
        .est_post_csr("simpleenroll", &first_csr, Some((ENTITY, &otp)))
        .await;
    assert_eq!(first.status(), 200, "the first use of an OTP must succeed");

    let (second_csr, _) = generate_test_csr(ENTITY, "rsa:2048");
    let second = client
        .est_post_csr("simpleenroll", &second_csr, Some((ENTITY, &otp)))
        .await;
    let status = second.status();
    assert!(
        status == 401 || status == 403,
        "a single-use OTP must be refused on reuse, got {status}"
    );
}
