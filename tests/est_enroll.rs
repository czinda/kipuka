//! Integration tests for POST /.well-known/est/simpleenroll (RFC 7030 §4.2).
//!
//! Verifies that the /simpleenroll endpoint:
//! - Accepts a valid CSR with OTP authentication and issues a certificate
//! - Returns the correct content type (application/pkcs7-mime)
//! - Rejects requests without authentication
//! - Rejects invalid CSRs
//! - Rejects expired or already-used OTP tokens
//! - Rejects a request body sent under the wrong content type
//!
//! Until this file was written these were six empty functions with the
//! intended bodies left in comments and the helpers `todo!()`. They were
//! `#[ignore]`d, so nothing noticed; run with `--ignored` they passed by
//! doing nothing at all.

#[allow(dead_code)]
mod common;

use base64::Engine as _;
use common::{TestClient, TestServer, generate_test_csr};

/// POST a CSR under a caller-chosen content type.
///
/// [`TestClient::est_post_csr`] always sends `application/pkcs10`, which is
/// what the content-type test needs to vary.
async fn post_csr_as(
    base_url: &str,
    content_type: &str,
    csr_der: &[u8],
    auth: Option<(&str, &str)>,
) -> reqwest::Response {
    let body = base64::engine::general_purpose::STANDARD.encode(csr_der);
    let mut req = reqwest::Client::new()
        .post(format!("{base_url}/.well-known/est/simpleenroll"))
        .header("content-type", content_type)
        .body(body);
    if let Some((user, pass)) = auth {
        req = req.basic_auth(user, Some(pass));
    }
    req.send().await.expect("request to /simpleenroll")
}

/// A valid CSR with a valid OTP is issued a certificate for that entity.
#[tokio::test]
async fn simpleenroll_with_valid_otp_issues_certificate() {
    const ENTITY: &str = "enroll-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let otp = client.provision_otp(ENTITY).await;
    let (csr_der, _key_der) = generate_test_csr(ENTITY, "rsa:2048");

    let resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = resp.text().await.expect("body readable");

    assert_eq!(
        status, 200,
        "enrollment must return 200, got {status}: {body}"
    );
    assert!(
        content_type.contains("application/pkcs7-mime"),
        "RFC 7030 §4.2.3 requires application/pkcs7-mime, got: {content_type}"
    );
    assert_eq!(
        common::pki::est_response_cert_subjects(&body),
        vec![format!("CN = {ENTITY}")],
        "the response must carry exactly one certificate, for the requested name"
    );
}

/// An unauthenticated enrollment is refused.
#[tokio::test]
async fn simpleenroll_without_auth_returns_401() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let (csr_der, _) = generate_test_csr("no-auth-device.kipuka.test", "rsa:2048");
    let resp = client.est_post_csr("simpleenroll", &csr_der, None).await;

    assert_eq!(
        resp.status(),
        401,
        "enrollment without credentials must return 401"
    );
}

/// A body that is not a PKCS#10 request is a 400, once authenticated.
#[tokio::test]
async fn simpleenroll_with_invalid_csr_returns_400() {
    const ENTITY: &str = "bad-csr-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // Authenticate for real, so a 401 cannot mask the CSR rejection.
    let otp = client.provision_otp(ENTITY).await;
    let resp = client
        .est_post_csr(
            "simpleenroll",
            b"not a certification request",
            Some((ENTITY, &otp)),
        )
        .await;

    assert_eq!(
        resp.status(),
        400,
        "a malformed CSR must return 400 once the request is authenticated"
    );
}

/// An OTP past its expiry is refused even on its first use.
#[tokio::test]
async fn simpleenroll_with_expired_otp_returns_401() {
    const ENTITY: &str = "expired-otp-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // ttl_seconds = 0 makes the token expire at the moment it is issued.
    let gen_resp = client
        .admin_post(
            "otp/generate",
            &serde_json::json!({"entity_id": ENTITY, "ttl_seconds": 0}),
        )
        .await;
    assert_eq!(
        gen_resp.status(),
        201,
        "provisioning an already-expired OTP must still succeed"
    );
    let gen_body: serde_json::Value = gen_resp.json().await.expect("generate response is JSON");
    let otp = gen_body
        .get("token")
        .and_then(|t| t.as_str())
        .expect("generate response carries a token")
        .to_string();

    let (csr_der, _) = generate_test_csr(ENTITY, "rsa:2048");
    let resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    assert_eq!(
        resp.status(),
        401,
        "an expired OTP must be refused on its first use"
    );
}

/// An OTP is single-use: the second enrollment with it is refused.
#[tokio::test]
async fn simpleenroll_otp_single_use_rejects_reuse() {
    const ENTITY: &str = "single-use-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());
    let otp = client.provision_otp(ENTITY).await;

    let (first_csr, _) = generate_test_csr(ENTITY, "rsa:2048");
    let first = client
        .est_post_csr("simpleenroll", &first_csr, Some((ENTITY, &otp)))
        .await;
    assert_eq!(first.status(), 200, "the first use of the OTP must succeed");

    let (second_csr, _) = generate_test_csr(ENTITY, "rsa:2048");
    let second = client
        .est_post_csr("simpleenroll", &second_csr, Some((ENTITY, &otp)))
        .await;
    assert_eq!(
        second.status(),
        401,
        "a consumed OTP must be refused on reuse"
    );
}

/// The right CSR under the wrong content type is a 415, not an issuance.
#[tokio::test]
async fn simpleenroll_wrong_content_type_returns_415() {
    const ENTITY: &str = "wrong-ct-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let otp = client.provision_otp(ENTITY).await;
    let (csr_der, _) = generate_test_csr(ENTITY, "rsa:2048");

    let resp = post_csr_as(
        &server.base_url(),
        "text/plain",
        &csr_der,
        Some((ENTITY, &otp)),
    )
    .await;

    assert_eq!(
        resp.status(),
        415,
        "RFC 7030 §4.2.1 requires application/pkcs10; anything else must be refused"
    );
}
