//! CoAP EST enrollment-authorization enforcement (NIAP CA PP FDP_ACF.1).
//!
//! Regression coverage for the transport-parity gap where EST-coaps issued
//! certificates without applying the per-label access-control policy that the
//! HTTP `/simpleenroll` path enforces.  The fix routes CoAP requests through
//! the same [`LabelExtractor`] resolution and `authorize_csr_der` check.
//!
//! The authorization decision runs *before* any signing key is resolved, so a
//! denied request never touches CA key material (which the in-memory test
//! server does not have) — these tests assert purely on the CoAP outcome code.
//!
//! [`LabelExtractor`]: kipuka::routes::LabelExtractor

#[allow(dead_code)]
mod common;

use common::TestServer;
use kipuka::config::Config;
use kipuka::routes::coap::CoapEstHandler;
use kipuka_coap::EstHandler;
use kipuka_coap::server::EstOperation;

/// Config with one label `secure` that binds the CSR CN to the authenticated
/// identity (FDP_ACF.1), plus the default (policy-free) endpoint.
fn config_with_secure_label() -> Config {
    let toml_str = r#"
[server]
listen_addr = "127.0.0.1:0"

[database]
url = "sqlite::memory:"
run_migrations = true

[ca]
key_file = "/dev/null"
cert_file = "/dev/null"
validity_days = 90

[est]
simpleenroll = true
simplereenroll = true

[[est.label]]
name = "secure"
require_cn_match = true

[otp]
enabled = true

[admin]
enabled = true
auth_method = "mtls"
admin_ca_file = "/dev/null"
bearer_token = "test-admin-token"

[audit]
enabled = true
"#;
    toml::from_str(toml_str).expect("failed to parse CoAP authz test config")
}

/// A labeled enroll whose CSR CN differs from the authenticated DTLS identity
/// is denied with 4.03 Forbidden by the label policy — the policy is enforced
/// over CoAP, not silently bypassed.
///
/// The client is authenticated, so the denial can only come from the policy:
/// an unauthenticated enroll is refused earlier, for any label, and would
/// pass a test that looked at the code alone. The default label, which has no
/// policy, is the control: the same request is not a policy denial there.
#[tokio::test]
async fn coap_simpleenroll_denied_by_label_policy() {
    let mut config = config_with_secure_label();
    config.ocsp.enabled = false;
    let server = TestServer::start_with_config(config).await;
    // Authenticated as the test CA's own subject, which is not the CSR's CN.
    let client_cert = kipuka_coap::dtls::ClientCertInfo::from_der(&server.ca.cert_der).unwrap();
    let (csr, _key) = common::generate_test_csr("CN=device-a.example.com", "rsa:2048");
    let handler = CoapEstHandler::new(server.state.clone());
    let enroll = move |label| {
        handler.handle(
            EstOperation::SimpleEnroll,
            label,
            &csr,
            Some(285),
            Some(&client_cert),
        )
    };
    let (secure, default) =
        tokio::task::spawn_blocking(move || (enroll(Some("secure")), enroll(None)))
            .await
            .unwrap();

    assert!(
        matches!(
            &secure,
            Err(kipuka_coap::CoapError::Forbidden(reason))
                if reason.contains("does not match authenticated identity")
        ),
        "expected 4.03 Forbidden from the FDP_ACF.1 identity binding, got {secure:?}"
    );
    assert!(
        !format!("{default:?}").contains("not authorized"),
        "the default label has no policy to deny with: {default:?}"
    );
}

/// One CoAP simple enroll of a CSR with no subjectAltName, as an
/// authenticated DTLS client, on the default label and on `secure`.
async fn enroll_without_a_san(
    require_san: Option<bool>,
) -> Vec<Result<kipuka_coap::server::EstResponse, kipuka_coap::CoapError>> {
    let mut config = config_with_secure_label();
    config.est.labels[0].require_cn_match = false;
    config.est.require_san = require_san;
    config.ocsp.enabled = false;
    let server = TestServer::start_with_config(config).await;
    let client_cert = kipuka_coap::dtls::ClientCertInfo::from_der(&server.ca.cert_der).unwrap();
    let (csr, _key) = common::generate_test_csr("CN=device-a.example.com", "rsa:2048");
    let handler = CoapEstHandler::new(server.state.clone());
    tokio::task::spawn_blocking(move || {
        [None, Some("secure")]
            .into_iter()
            .map(|label| {
                handler.handle(
                    EstOperation::SimpleEnroll,
                    label,
                    &csr,
                    Some(285),
                    Some(&client_cert),
                )
            })
            .collect()
    })
    .await
    .unwrap()
}

/// `[est] require_san = true` reaches every label, the default one included,
/// and every transport: a CSR with no subjectAltName is 4.03 Forbidden.
#[tokio::test]
async fn coap_simpleenroll_without_a_san_is_denied_when_require_san_is_set() {
    for result in enroll_without_a_san(Some(true)).await {
        assert!(
            matches!(
                &result,
                Err(kipuka_coap::CoapError::Forbidden(reason)) if reason.contains("subjectAltName")
            ),
            "expected 4.03 Forbidden naming the SAN, got {result:?}"
        );
    }
}

/// Unset or `false`, the same request is not refused for its missing SAN.
#[tokio::test]
async fn coap_simpleenroll_without_a_san_is_not_denied_otherwise() {
    for require_san in [None, Some(false)] {
        for result in enroll_without_a_san(require_san).await {
            assert!(
                !format!("{result:?}").contains("subjectAltName"),
                "require_san = {require_san:?}: {result:?}"
            );
        }
    }
}

/// An unknown label is a routing/addressing failure (4.04 Not Found), kept
/// distinct from an authorization denial (4.03 Forbidden).
#[tokio::test]
async fn coap_simpleenroll_unknown_label_is_not_found() {
    let server = TestServer::start_with_config(config_with_secure_label()).await;
    let handler = CoapEstHandler::new(server.state.clone());

    let (csr_der, _key) = common::generate_test_csr("CN=device-a.example.com", "rsa:2048");

    let err = handler
        .handle(
            EstOperation::SimpleEnroll,
            Some("does-not-exist"),
            &csr_der,
            None,
            None,
        )
        .expect_err("unknown label must not resolve to an issuer");

    assert!(
        matches!(err, kipuka_coap::CoapError::ResourceNotFound(_)),
        "expected 4.04 Not Found for an unknown label, got {err:?}"
    );
}

/// Real bridge callback work runs on the transport's blocking worker, allowing
/// asynchronous database admission/persistence without a nested-runtime panic.
#[tokio::test]
async fn coap_blocking_bridge_persists_issued_certificate_and_audit() {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("synthetic-ca-key.pem");
    let mut config = config_with_secure_label();
    config.cas[0].key_file = key_file.to_string_lossy().into_owned();
    config.ocsp.enabled = false;
    let server = TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    let client_cert = kipuka_coap::dtls::ClientCertInfo::from_der(&server.ca.cert_der).unwrap();
    let (csr, _) = common::generate_test_csr("CN=synthetic-device.example.test", "rsa:2048");
    let handler = CoapEstHandler::new(server.state.clone());
    let response = tokio::task::spawn_blocking(move || {
        handler.handle(
            EstOperation::SimpleEnroll,
            None,
            &csr,
            Some(285),
            Some(&client_cert),
        )
    })
    .await
    .expect("blocking callback must not panic")
    .expect("enrollment should succeed");
    let pkcs7 = openssl::pkcs7::Pkcs7::from_der(&response.payload).unwrap();
    let issued = pkcs7.signed().unwrap().certificates().unwrap()[0]
        .to_der()
        .unwrap();
    let persisted: Vec<u8> =
        sqlx::query_scalar("SELECT der_encoded FROM certificates WHERE ca_id = 'default'")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(persisted, issued);
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events WHERE detail_json LIKE '%ca_id=default%'",
    )
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert!(
        count >= 1,
        "issuance must persist an audit record before returning"
    );
}

/// Refusals made before the operation starts are audited too, and the record
/// is present as soon as `handle` returns (issue #23).
#[tokio::test]
async fn coap_early_refusals_are_audited() {
    let mut config = config_with_secure_label();
    config.est.labels[0].auth_methods = vec![kipuka::config::EstAuthMethod::Otp];
    config.ocsp.enabled = false;
    let server = TestServer::start_with_config(config).await;
    let client_cert = kipuka_coap::dtls::ClientCertInfo::from_der(&server.ca.cert_der).unwrap();
    let subject = client_cert.subject_dn.clone();
    let (csr, _key) = common::generate_test_csr("CN=device-a.example.com", "rsa:2048");
    let handler = std::sync::Arc::new(CoapEstHandler::new(server.state.clone()));

    // No client certificate, then one the label does not accept.
    for (cert, actor) in [(None, None), (Some(client_cert), Some(subject))] {
        let (handler, csr) = (handler.clone(), csr.clone());
        let result = tokio::task::spawn_blocking(move || {
            handler.handle(
                EstOperation::SimpleEnroll,
                Some("secure"),
                &csr,
                Some(285),
                cert.as_ref(),
            )
        })
        .await
        .unwrap();
        assert!(
            matches!(result, Err(kipuka_coap::CoapError::Forbidden(_))),
            "{result:?}"
        );
        let last: (String, Option<String>) =
            sqlx::query_as("SELECT event_type, actor FROM audit_events ORDER BY id DESC LIMIT 1")
                .fetch_one(&server.state.db)
                .await
                .unwrap();
        assert_eq!(last, ("enroll.reject".to_string(), actor));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&server.state.db)
        .await
        .unwrap();
    assert_eq!(count, 2, "one record per refusal");
}

/// `extended_key_usage` applies over CoAP too: the label's list on the label,
/// the CA's list elsewhere.
#[tokio::test]
async fn coap_simpleenroll_uses_the_configured_extended_key_usage() {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("ca.key");
    let mut config = config_with_secure_label();
    config.est.labels[0].require_cn_match = false;
    config.est.labels[0].extended_key_usage =
        Some(vec![kipuka::config::ExtendedKeyUsage::ClientAuth]);
    config.ocsp.enabled = false;
    config.cas[0].key_file = key_file.to_str().unwrap().into();
    let server = TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    let client_cert = kipuka_coap::dtls::ClientCertInfo::from_der(&server.ca.cert_der).unwrap();
    let (csr, _key) = common::generate_test_csr("CN=device-a.example.com", "ec:P-256");
    let handler = CoapEstHandler::new(server.state.clone());
    let responses = tokio::task::spawn_blocking(move || {
        [None, Some("secure")].map(|label| {
            handler
                .handle(
                    EstOperation::SimpleEnroll,
                    label,
                    &csr,
                    Some(285),
                    Some(&client_cert),
                )
                .unwrap()
        })
    })
    .await
    .unwrap();

    for (response, want) in responses.iter().zip([
        "TLS Web Server Authentication",
        "TLS Web Client Authentication",
    ]) {
        let pkcs7 = openssl::pkcs7::Pkcs7::from_der(&response.payload).unwrap();
        let cert = pkcs7.signed().unwrap().certificates().unwrap()[0].to_owned();
        let text = String::from_utf8(cert.to_text().unwrap()).unwrap();
        let usage = text
            .lines()
            .skip_while(|l| !l.contains("X509v3 Extended Key Usage"))
            .nth(1)
            .unwrap();
        assert_eq!(usage.trim(), want);
    }
}
