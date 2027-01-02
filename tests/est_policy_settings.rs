//! `[est]` endpoint switches and `[[est.label]] max_validity_days`, on every
//! transport that serves the operation.
//!
//! HTTP and CMS-EST requests go through the production router; CoAP requests
//! go through the production [`CoapEstHandler`].
#[allow(dead_code)]
mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use kipuka::auth::mtls::PeerCertificate;
use kipuka::ca::issue::cab_forum_max_validity_days;
use kipuka::config::{Config, StarConfig};
use kipuka::routes::LabelExtractor;
use kipuka::routes::coap::CoapEstHandler;
use kipuka::state::AppState;
use kipuka_coap::dtls::ClientCertInfo;
use kipuka_coap::server::{EstOperation, EstResponse};
use kipuka_coap::{CoapError, EstHandler};
use openssl::cms::{CMSOptions, CmsContentInfo};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use tower::ServiceExt;

const CLIENT: &str = "policy-client.example.test";

struct Fixture {
    server: common::TestServer,
    /// The server's state, with the CA limit under test.
    state: Arc<AppState>,
    /// A certificate issued by the server's CA, with the id-kp-cmcRA EKU.
    client: X509,
    client_key: PKey<Private>,
    csr: Vec<u8>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    /// A server whose CA allows `ca_days`, with the labels `short` (5 days),
    /// `long` (60 days) and `huge` (1000 days).
    async fn new(ca_days: u32, adjust: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("ca.pem");
        let mut config: Config = toml::from_str(
            r#"
            [database]
            url = "sqlite::memory:"
            [ca]
            key_file = "/dev/null"
            cert_file = "/dev/null"
            [est]
            fullcmc = true
            serverkeygen = true
            csr_attributes = ["2.5.29.17"]
            [[est.label]]
            name = "short"
            max_validity_days = 5
            [[est.label]]
            name = "long"
            max_validity_days = 60
            [[est.label]]
            name = "huge"
            max_validity_days = 1000
            [cms_est]
            enabled = true
            [ocsp]
            enabled = false
            "#,
        )
        .unwrap();
        config.cas[0].key_file = key_file.to_string_lossy().into_owned();
        config.cas[0].validity_days = ca_days;
        adjust(&mut config);
        let star = config.star.clone();
        let server = common::TestServer::start_with_config(config).await;
        std::fs::write(&key_file, &server.ca.key_pem).unwrap();

        let mut state = (*server.state).clone();
        let mut ca = server.ca.to_ca_state("default");
        ca.validity_days = ca_days;
        let mut cas = (*state.cas).clone();
        cas.insert("default".into(), Arc::new(ca));
        state.cas = Arc::new(cas);
        state.star_manager = star.map(|cfg| Arc::new(kipuka::star::StarManager::new(cfg)));

        let (client, client_key) = ra_certificate(&server.ca);
        let (csr, _) = common::generate_test_csr(CLIENT, "rsa:2048");
        Self {
            server,
            state: Arc::new(state),
            client,
            client_key,
            csr,
            _dir: dir,
        }
    }

    /// Send one request through the production router as the mTLS client.
    async fn http(&self, method: Method, path: &str, content_type: &str, body: Vec<u8>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/.well-known/est/{path}"))
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap();
        request
            .extensions_mut()
            .insert(PeerCertificate(self.client.to_der().unwrap()));
        let response = kipuka::routes::build_router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        Reply {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    async fn post_csr(&self, path: &str) -> Reply {
        let body = STANDARD.encode(&self.csr).into_bytes();
        self.http(Method::POST, path, "application/pkcs10", body)
            .await
    }

    async fn post_cms(&self, path: &str, payload: &[u8]) -> Reply {
        let body = self.sign(payload);
        self.http(Method::POST, path, "application/pkcs7-mime", body)
            .await
    }

    async fn coap(
        &self,
        operation: EstOperation,
        label: Option<&'static str>,
    ) -> Result<EstResponse, CoapError> {
        let handler = CoapEstHandler::new(self.state.clone());
        let client = ClientCertInfo::from_der(&self.client.to_der().unwrap()).unwrap();
        let csr = self.csr.clone();
        tokio::task::spawn_blocking(move || {
            handler.handle(operation, label, &csr, None, Some(&client))
        })
        .await
        .unwrap()
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        CmsContentInfo::sign(
            Some(&self.client),
            Some(&self.client_key),
            None,
            Some(payload),
            CMSOptions::BINARY,
        )
        .unwrap()
        .to_der()
        .unwrap()
    }

    /// A signed CMC request holding one PKCS#10 request.
    fn cmc(&self) -> Vec<u8> {
        self.sign(
            &synta_cmc::PKIDataBuilder::new()
                .add_pkcs10_request(&self.csr)
                .unwrap()
                .build()
                .unwrap(),
        )
    }

    async fn issued(&self) -> Vec<Vec<u8>> {
        sqlx::query_scalar("SELECT der_encoded FROM certificates ORDER BY id")
            .fetch_all(&self.server.state.db)
            .await
            .unwrap()
    }

    /// The last audit event, as (type, actor).
    async fn last_audit(&self) -> (String, Option<String>) {
        sqlx::query_as("SELECT event_type, actor FROM audit_events ORDER BY id DESC LIMIT 1")
            .fetch_one(&self.server.state.db)
            .await
            .unwrap()
    }

    /// Validity in days of the only certificate issued since the last call.
    async fn take_validity_days(&self, what: &str) -> u32 {
        let issued = self.issued().await;
        assert_eq!(issued.len(), 1, "{what} must issue one certificate");
        sqlx::query("DELETE FROM certificates")
            .execute(&self.server.state.db)
            .await
            .unwrap();
        let cert = X509::from_der(&issued[0]).unwrap();
        let validity = cert.not_before().diff(cert.not_after()).unwrap();
        assert_eq!(validity.secs, 0, "{what}: {validity:?}");
        validity.days as u32
    }
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    body: String,
}

/// A client certificate that may also sign CMC requests (id-kp-cmcRA).
fn ra_certificate(ca: &common::TestCa) -> (X509, PKey<Private>) {
    use openssl::asn1::Asn1Time;
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};

    let issuer = X509::from_der(&ca.cert_der).unwrap();
    let issuer_key = PKey::private_key_from_pem(&ca.key_pem).unwrap();
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", CLIENT).unwrap();
    let serial = openssl::bn::BigNum::from_u32(42).unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name.build()).unwrap();
    cert.set_issuer_name(issuer.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(1).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    cert.append_extension(
        ExtendedKeyUsage::new()
            .client_auth()
            .other(kipuka::auth::CMC_RA_EKU_OID)
            .build()
            .unwrap(),
    )
    .unwrap();
    cert.sign(&issuer_key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    (cert.build(), key)
}

/// Issue once through every enrollment path of `label` and check the validity.
async fn assert_validity_everywhere(
    fixture: &Fixture,
    label: Option<&'static str>,
    expected_days: u32,
) {
    let prefix = label.map(|name| format!("{name}/")).unwrap_or_default();
    let mut actual = Vec::new();

    for operation in ["simpleenroll", "simplereenroll", "serverkeygen"] {
        let path = format!("{prefix}{operation}");
        let reply = fixture.post_csr(&path).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {reply:?}");
        actual.push((fixture.take_validity_days(&path).await, path));

        let path = format!("{prefix}cms/{operation}");
        let reply = fixture.post_cms(&path, &fixture.csr).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {reply:?}");
        actual.push((fixture.take_validity_days(&path).await, path));
    }

    let path = format!("{prefix}fullcmc");
    let body = STANDARD.encode(fixture.cmc()).into_bytes();
    let reply = fixture
        .http(Method::POST, &path, "application/pkcs7-mime", body)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{path}: {reply:?}");
    actual.push((fixture.take_validity_days(&path).await, path));

    let path = format!("{prefix}cms/fullcmc");
    let reply = fixture.post_cms(&path, &fixture.cmc()).await;
    assert_eq!(reply.status, StatusCode::OK, "{path}: {reply:?}");
    actual.push((fixture.take_validity_days(&path).await, path));

    for operation in [
        EstOperation::SimpleEnroll,
        EstOperation::SimpleReenroll,
        EstOperation::ServerKeygen,
    ] {
        let what = format!("CoAP {operation:?} on {label:?}");
        fixture.coap(operation, label).await.expect(&what);
        actual.push((fixture.take_validity_days(&what).await, what));
    }

    let wrong: Vec<_> = actual
        .iter()
        .filter(|(days, _)| *days != expected_days)
        .collect();
    assert!(
        wrong.is_empty(),
        "expected {expected_days} days, got {wrong:?}"
    );
}

#[tokio::test]
async fn label_limit_applies_when_it_is_the_smallest() {
    let fixture = Fixture::new(30, |_| {}).await;
    assert_validity_everywhere(&fixture, Some("short"), 5).await;
}

/// A label cannot extend what its CA allows, and no label means the CA limit.
#[tokio::test]
async fn ca_limit_applies_when_it_is_the_smallest() {
    let fixture = Fixture::new(30, |_| {}).await;
    assert_validity_everywhere(&fixture, Some("long"), 30).await;
    assert_validity_everywhere(&fixture, None, 30).await;
}

#[tokio::test]
async fn cab_forum_cap_applies_when_it_is_the_smallest() {
    let fixture = Fixture::new(1000, |_| {}).await;
    assert_validity_everywhere(&fixture, Some("huge"), cab_forum_max_validity_days()).await;
}

/// STAR has no labeled address today, so this calls its handler directly: the
/// label limit must not replace a smaller CA limit there either.
#[tokio::test]
async fn star_handler_uses_the_same_limits() {
    for (ca_days, expected) in [(30, 5), (3, 3)] {
        let fixture = Fixture::new(ca_days, |config| {
            config.star = Some(StarConfig {
                enabled: true,
                default_renewal_interval_secs: 7 * 86_400,
                ..Default::default()
            });
        })
        .await;
        let mut owner = kipuka::auth::AuthResult::anonymous();
        owner.identity = "owner".into();
        kipuka::routes::star::post_star_order(
            kipuka::auth::EstAuth(owner),
            LabelExtractor::resolve(&fixture.state, Some("short")).unwrap(),
            axum::extract::State(fixture.state.clone()),
            Default::default(),
            STANDARD.encode(&fixture.csr).into(),
        )
        .await
        .unwrap();
        assert_eq!(fixture.take_validity_days("STAR").await, expected);
    }
}

/// Each switch turns off its own operation, on every transport and for labels
/// too, and leaves the other one on.
#[tokio::test]
async fn disabled_enrollment_is_refused_and_audited_on_every_transport() {
    for (disabled, enabled) in [
        ("simpleenroll", "simplereenroll"),
        ("simplereenroll", "simpleenroll"),
    ] {
        let fixture = Fixture::new(30, |config| match disabled {
            "simpleenroll" => config.est.simpleenroll = false,
            _ => config.est.simplereenroll = false,
        })
        .await;
        let coap_operation = |name| match name {
            "simpleenroll" => EstOperation::SimpleEnroll,
            _ => EstOperation::SimpleReenroll,
        };

        for prefix in ["", "short/"] {
            let path = format!("{prefix}{disabled}");
            let reply = fixture.post_csr(&path).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}: {reply:?}");
            assert!(reply.body.contains("not enabled"), "{path}: {reply:?}");
            let (event, actor) = fixture.last_audit().await;
            assert_eq!(event, "enroll.reject", "{path}");
            assert!(actor.unwrap().contains(CLIENT), "{path}");

            let path = format!("{prefix}cms/{disabled}");
            let reply = fixture.post_cms(&path, &fixture.csr).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}: {reply:?}");
            assert!(reply.body.contains("not enabled"), "{path}: {reply:?}");
            let (event, actor) = fixture.last_audit().await;
            assert_eq!(event, "enroll.reject", "{path}");
            assert!(actor.unwrap().contains(CLIENT), "{path}");
        }
        for label in [None, Some("short")] {
            let result = fixture.coap(coap_operation(disabled), label).await;
            assert!(
                matches!(&result, Err(CoapError::Forbidden(reason)) if reason.contains("not enabled")),
                "CoAP {disabled} on {label:?}: {result:?}"
            );
            let (event, actor) = fixture.last_audit().await;
            assert_eq!(event, "enroll.reject", "CoAP {disabled}");
            assert!(actor.unwrap().contains(CLIENT), "CoAP {disabled}");
        }
        assert!(fixture.issued().await.is_empty(), "{disabled} issued");

        let reply = fixture.post_csr(enabled).await;
        assert_eq!(reply.status, StatusCode::OK, "{enabled}: {reply:?}");
        let reply = fixture
            .post_cms(&format!("cms/{enabled}"), &fixture.csr)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "cms/{enabled}: {reply:?}");
        fixture.coap(coap_operation(enabled), None).await.unwrap();
        assert_eq!(fixture.issued().await.len(), 3);
    }
}

/// RFC 7030 §4.5.2: 404 tells the client that no CSR attributes are available,
/// so it goes on to enroll without them.
#[tokio::test]
async fn disabled_csrattrs_is_not_found() {
    for enabled in [true, false] {
        let fixture = Fixture::new(30, |config| config.est.csrattrs = enabled).await;
        for label in [None, Some("short")] {
            let path = label.map_or("csrattrs".into(), |name| format!("{name}/csrattrs"));
            let reply = fixture.http(Method::GET, &path, "", Vec::new()).await;
            let coap = fixture.coap(EstOperation::CsrAttrs, label).await;
            if enabled {
                assert_eq!(reply.status, StatusCode::OK, "{path}: {reply:?}");
                assert!(coap.is_ok(), "{coap:?}");
            } else {
                assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}: {reply:?}");
                assert!(
                    matches!(coap, Err(CoapError::ResourceNotFound(_))),
                    "{coap:?}"
                );
            }
        }
    }
}
