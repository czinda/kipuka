//! Integration tests for GET /.well-known/est/cacerts (RFC 7030 §4.1).
//!
//! Verifies that the /cacerts endpoint:
//! - Returns 200 with the correct content type
//! - Returns a valid PKCS#7 degenerate (certs-only) structure
//! - Contains the configured CA certificate
//! - Is accessible without authentication
//! - Supports EST labels
//!
//! Until this file was written these were six empty functions with the
//! intended bodies left in comments and the helpers `todo!()`. They were
//! `#[ignore]`d, so nothing noticed; run with `--ignored` they passed by
//! doing nothing at all.

#[allow(dead_code)]
mod common;

use common::{TestServer, test_config};

/// The subject of the CA the harness generates, as OpenSSL prints it.
const TEST_CA_SUBJECT: &str = "CN = Kipuka Test CA, O = Kipuka Integration Tests";

/// GET /cacerts returns 200 and the RFC 7030 §4.1 content type.
#[tokio::test]
async fn cacerts_returns_200_with_pkcs7_content_type() {
    let server = TestServer::start().await;

    let resp = reqwest::Client::new()
        .get(format!("{}/.well-known/est/cacerts", server.base_url()))
        .send()
        .await
        .expect("request to /cacerts");

    assert_eq!(resp.status(), 200, "GET /cacerts must return 200");

    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        content_type.contains("application/pkcs7-mime"),
        "expected application/pkcs7-mime, got: {content_type}"
    );
    assert!(
        content_type.contains("smime-type=certs-only"),
        "RFC 7030 §4.1.3 requires smime-type=certs-only, got: {content_type}"
    );
}

/// The /cacerts body is a PKCS#7 certs-only structure holding the CA.
#[tokio::test]
async fn cacerts_returns_valid_pkcs7_response() {
    let server = TestServer::start().await;

    let body = reqwest::Client::new()
        .get(format!("{}/.well-known/est/cacerts", server.base_url()))
        .send()
        .await
        .expect("request to /cacerts")
        .text()
        .await
        .expect("body readable");

    // Decoding and parsing is the assertion: a body that is not a well-formed
    // PKCS#7 certs-only structure fails here.
    let subjects = common::pki::est_response_cert_subjects(&body);
    assert_eq!(
        subjects,
        vec![TEST_CA_SUBJECT.to_string()],
        "/cacerts must return exactly the configured CA certificate"
    );
}

/// /cacerts is reachable without any credentials (RFC 7030 §4.1.1).
#[tokio::test]
async fn cacerts_accessible_without_authentication() {
    let server = TestServer::start().await;

    // No Authorization header, no client certificate.
    let resp = reqwest::Client::new()
        .get(format!("{}/.well-known/est/cacerts", server.base_url()))
        .send()
        .await
        .expect("request to /cacerts");

    assert_eq!(
        resp.status(),
        200,
        "/cacerts must not require authentication"
    );
    assert!(
        resp.headers().get("www-authenticate").is_none(),
        "an unauthenticated /cacerts must not challenge the client"
    );
}

/// A configured label serves that label's CA at /cacerts/{label}.
#[tokio::test]
async fn cacerts_with_label_returns_label_specific_ca() {
    // EST labels allow different CA certificates for different profiles. The
    // harness configures one CA, so the label resolves to the same material;
    // what is under test is that the labelled path is routed and served at
    // all, rather than falling through to the unknown-label 404.
    let mut config = test_config();
    config
        .est
        .labels
        .push(toml::from_str("name='testlabel'\nauth_methods=['otp']\n").expect("label config"));
    let server = TestServer::start_with_config(config).await;

    let resp = reqwest::Client::new()
        .get(format!(
            "{}/.well-known/est/testlabel/cacerts",
            server.base_url()
        ))
        .send()
        .await
        .expect("request to /testlabel/cacerts");

    assert_eq!(resp.status(), 200, "a configured label must serve /cacerts");
    let body = resp.text().await.expect("body readable");
    assert_eq!(
        common::pki::est_response_cert_subjects(&body),
        vec![TEST_CA_SUBJECT.to_string()],
        "the labelled endpoint must return the label's CA certificate"
    );
}

/// An unconfigured label is a 404, not a fallback to the default CA.
#[tokio::test]
async fn cacerts_unknown_label_returns_404() {
    let server = TestServer::start().await;

    let resp = reqwest::Client::new()
        .get(format!(
            "{}/.well-known/est/nosuchlabel/cacerts",
            server.base_url()
        ))
        .send()
        .await
        .expect("request to /nosuchlabel/cacerts");

    assert_eq!(
        resp.status(),
        404,
        "an unknown label must be refused, not served the default CA"
    );
}
