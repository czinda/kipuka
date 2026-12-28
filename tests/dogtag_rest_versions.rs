//! The Dogtag CA client against REST API v2 (PKI 11.6 and later; the only API
//! in 11.10) and against v1 (`/ca/rest`) on older servers.
//!
//! The fixtures mimic the JSON that Dogtag 11.10.1 produces. All data is
//! synthetic.

use std::sync::{Arc, Mutex};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::Request,
    http::{StatusCode, header},
    response::Response,
};
use kipuka_dogtag::{
    CertFilter, DogtagClient, DogtagConfig, DogtagError, EnrollStatus, RevocationReason,
};
use serde_json::{Value, json};

/// "synthetic certificate" in base64; the client only unwraps the PEM.
const PEM: &str =
    "-----BEGIN CERTIFICATE-----\nc3ludGhldGljIGNlcnRpZmljYXRl\n-----END CERTIFICATE-----\n";
const DER: &[u8] = b"synthetic certificate";

#[derive(Debug, Clone)]
struct Seen {
    line: String,
    cookie: String,
    body: String,
}

struct Mock {
    client: DogtagClient,
    seen: Arc<Mutex<Vec<Seen>>>,
    backend: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.backend.abort();
    }
}

impl Mock {
    fn lines(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|seen| seen.line.clone())
            .collect()
    }

    fn count(&self, line: &str) -> usize {
        self.lines().iter().filter(|l| *l == line).count()
    }

    fn request(&self, line: &str) -> Seen {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .find(|seen| seen.line == line)
            .unwrap_or_else(|| panic!("no request {line}"))
            .clone()
    }

    fn used_v1(&self) -> bool {
        self.lines().iter().any(|line| line.contains("/ca/rest/"))
    }
}

type Reply = (u16, Value);

/// A CA that answers `respond("METHOD /path?query")` and 404 for the rest.
async fn mock(respond: impl Fn(&str) -> Option<Reply> + Send + Sync + 'static) -> Mock {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let respond = Arc::new(respond);
    let router = Router::new().fallback(move |request: Request| {
        let log = log.clone();
        let respond = respond.clone();
        async move {
            let (parts, body) = request.into_parts();
            let line = format!("{} {}", parts.method, parts.uri);
            let cookie = parts
                .headers
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            let body = String::from_utf8(to_bytes(body, 100_000).await.unwrap().to_vec()).unwrap();
            log.lock().unwrap().push(Seen {
                line: line.clone(),
                cookie,
                body,
            });
            let (status, value) = respond(&line).unwrap_or((404, Value::Null));
            let mut response = Response::builder()
                .status(StatusCode::from_u16(status).unwrap())
                .header(header::CONTENT_TYPE, "application/json");
            if line.ends_with("/account/login") {
                response = response.header(header::SET_COOKIE, "JSESSIONID=synthetic; Path=/ca");
            }
            let body = if value.is_null() {
                Body::empty()
            } else {
                Body::from(value.to_string())
            };
            response.body(body).unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    std::fs::write(&ca, cert.build().to_pem().unwrap()).unwrap();
    let config: DogtagConfig = toml::from_str(&format!(
        "ca_url='http://{addr}'\nagent_cert_file=''\nagent_key_file=''\nca_cert_file='{}'\nprofile_id='testProfile'\nusername='fixture'\npassword='fixture'\nretry_max=0\ntimeout_secs=2\n",
        ca.display()
    ))
    .unwrap();
    Mock {
        client: DogtagClient::new(&config).unwrap(),
        seen,
        backend,
        _dir: dir,
    }
}

fn request_info(status: &str) -> Value {
    let mut info = json!({
        "requestID": "0x7",
        "requestId": "0x7",
        "requestType": "enrollment",
        "requestStatus": status,
        "operationResult": "success",
    });
    if status == "complete" {
        info["certId"] = json!("0x2a");
    }
    info
}

fn entries(status: &str) -> Reply {
    (200, json!({"total": 1, "entries": [request_info(status)]}))
}

fn cert_data() -> Value {
    json!({
        "id": "0x2a",
        "IssuerDN": "CN=Synthetic CA",
        "SubjectDN": "CN=device.example.test",
        "Encoded": PEM,
        "NotBefore": "2026-01-01 00:00:00 UTC",
        "NotAfter": "2027-01-01 00:00:00 UTC",
        "Status": "VALID",
        "Nonce": -81985529216486895_i64,
    })
}

/// The review document echoed back on approval; the nonce is session bound.
fn review() -> Value {
    json!({
        "ProfileID": "testProfile",
        "Renewal": false,
        "requestId": "0x7",
        "nonce": "-81985529216486895",
        "ProfilePolicySet": [{"policies": [{"id": "1"}]}],
    })
}

fn v2(line: &str) -> Option<Reply> {
    Some(match line {
        "GET /ca/v2/info" => (200, json!({"Version": "11.10.1"})),
        "GET /ca/v2/account/login" => (200, json!({"id": "fixture"})),
        "POST /ca/v2/certrequests" => entries("pending"),
        "GET /ca/v2/agent/certrequests/0x7" => (200, review()),
        "POST /ca/v2/agent/certrequests/0x7/approve" => (204, Value::Null),
        "GET /ca/v2/certrequests/0x7" => (200, request_info("complete")),
        "GET /ca/v2/certs/0x2a" => (200, cert_data()),
        _ => return None,
    })
}

/// A server with no v2 API: everything under `/ca/v2` is 404.
fn v1(line: &str) -> Option<Reply> {
    Some(match line {
        "POST /ca/rest/account/login" => (200, json!({"id": "fixture"})),
        "POST /ca/rest/certrequests" => entries("pending"),
        "GET /ca/rest/agent/certrequests/0x7" => (200, review()),
        "POST /ca/rest/agent/certrequests/0x7/approve" => (204, Value::Null),
        "GET /ca/rest/certrequests/0x7" => (200, request_info("complete")),
        "GET /ca/rest/certs/0x2a" => (200, cert_data()),
        "GET /ca/rest/agent/certs/0x2a" => (200, cert_data()),
        "POST /ca/rest/agent/certs/0x2a/revoke" => (200, request_info("complete")),
        _ => return None,
    })
}

fn api_status<T: std::fmt::Debug>(result: Result<T, DogtagError>) -> u16 {
    match result {
        Err(DogtagError::ApiError { status, .. }) => status,
        other => panic!("expected an API error, got {other:?}"),
    }
}

#[tokio::test]
async fn v2_enrolls_approves_with_the_session_nonce_and_fetches() {
    let ca = mock(v2).await;
    for _ in 0..2 {
        let result = ca
            .client
            .enroll_certificate("synthetic csr", "testProfile")
            .await
            .unwrap();
        assert_eq!(result.request_id, "0x7");
        assert_eq!(result.status, EnrollStatus::Complete);
        assert_eq!(result.certificate_der.as_deref(), Some(DER));
    }
    assert!(!ca.used_v1(), "{:?}", ca.lines());
    assert_eq!(ca.count("GET /ca/v2/info"), 1, "the version is remembered");

    let submitted: Value = serde_json::from_str(&ca.request("POST /ca/v2/certrequests").body)
        .expect("JSON enrollment request");
    assert_eq!(submitted["ProfileID"], "testProfile");
    assert_eq!(submitted["Input"][0]["ClassID"], "certReqInputImpl");
    assert_eq!(
        submitted["Input"][0]["Attribute"][1]["Value"],
        "synthetic csr"
    );

    let approve = ca.request("POST /ca/v2/agent/certrequests/0x7/approve");
    assert_eq!(
        serde_json::from_str::<Value>(&approve.body).unwrap(),
        review()
    );
    assert_eq!(approve.cookie, "JSESSIONID=synthetic");
}

#[tokio::test]
async fn v2_accepts_a_request_id_reported_only_as_request_id_upper() {
    let ca = mock(|line| match line {
        "POST /ca/v2/certrequests" => Some((
            200,
            json!({"entries": [{"requestID": "0x7", "requestStatus": "rejected"}]}),
        )),
        _ => v2(line),
    })
    .await;
    let result = ca
        .client
        .enroll_certificate("synthetic csr", "testProfile")
        .await
        .unwrap();
    assert_eq!(result.request_id, "0x7");
    assert_eq!(result.status, EnrollStatus::Rejected);
}

#[tokio::test]
async fn v2_leaves_the_request_pending_without_approval_rights() {
    let ca = mock(|line| match line {
        "GET /ca/v2/agent/certrequests/0x7" | "POST /ca/v2/agent/certrequests/0x7/approve" => {
            Some((403, Value::Null))
        }
        _ => v2(line),
    })
    .await;
    let result = ca
        .client
        .enroll_certificate("synthetic csr", "testProfile")
        .await
        .unwrap();
    assert_eq!(result.status, EnrollStatus::Pending);
    assert!(!ca.used_v1(), "{:?}", ca.lines());
}

#[tokio::test]
async fn falls_back_to_v1_when_v2_is_not_there_and_remembers() {
    let ca = mock(v1).await;
    for _ in 0..2 {
        let result = ca
            .client
            .enroll_certificate("synthetic csr", "testProfile")
            .await
            .unwrap();
        assert_eq!(result.status, EnrollStatus::Complete);
        assert_eq!(result.certificate_der.as_deref(), Some(DER));
    }
    assert_eq!(ca.count("GET /ca/v2/info"), 1);
    let v2_requests: Vec<_> = ca
        .lines()
        .into_iter()
        .filter(|line| line.contains("/ca/v2/"))
        .collect();
    assert_eq!(v2_requests, ["GET /ca/v2/info"]);
}

#[tokio::test]
async fn other_probe_errors_surface_without_v1_and_are_not_remembered() {
    for status in [401, 403, 500] {
        let ca = mock(move |line| match line {
            "GET /ca/v2/info" => Some((status, Value::Null)),
            _ => v1(line),
        })
        .await;
        for _ in 0..2 {
            let result = ca
                .client
                .enroll_certificate("synthetic csr", "testProfile")
                .await;
            assert_eq!(api_status(result), status);
        }
        assert_eq!(ca.lines(), ["GET /ca/v2/info", "GET /ca/v2/info"]);
    }
}

#[tokio::test]
async fn errors_from_a_v2_server_are_never_retried_on_v1() {
    for status in [401, 403, 404, 500] {
        let ca = mock(move |line| match line {
            "POST /ca/v2/certrequests" | "GET /ca/v2/certs/0x2a" => Some((status, Value::Null)),
            _ => v2(line),
        })
        .await;
        let result = ca
            .client
            .enroll_certificate("synthetic csr", "testProfile")
            .await;
        assert_eq!(api_status(result), status);
        assert_eq!(api_status(ca.client.get_certificate("0x2a").await), status);
        assert!(!ca.used_v1(), "{:?}", ca.lines());
        assert_eq!(ca.count("POST /ca/v2/certrequests"), 1);
    }
}

#[tokio::test]
async fn server_keygen_submits_to_the_detected_api() {
    let ca = mock(|line| match line {
        "POST /ca/v2/certrequests" => Some(entries("complete")),
        _ => v2(line),
    })
    .await;
    let result = ca
        .client
        .server_keygen(
            "testProfile",
            "device",
            "device.example.test",
            "synthetic-password",
            "RSA",
            2048,
        )
        .await
        .unwrap();
    assert_eq!(result.request_id, "0x7");
    assert_eq!(result.certificate_der.as_deref(), Some(DER));
    assert!(!ca.used_v1(), "{:?}", ca.lines());
}

#[tokio::test]
async fn retrieves_and_lists_certificates() {
    let ca = mock(|line| match line {
        "GET /ca/v2/certs?status=VALID&size=5" => Some((
            200,
            json!({"entries": [{
                "id": "0x2a",
                "SubjectDN": "CN=device.example.test",
                "Status": "VALID",
                "NotValidBefore": 1767225600000_i64,
                "NotValidAfter": 1798761600000_i64,
            }]}),
        )),
        _ => v2(line),
    })
    .await;
    let cert = ca.client.get_certificate("0x2a").await.unwrap();
    assert_eq!(cert.id, "0x2a");
    assert_eq!(cert.subject_d_n.as_deref(), Some("CN=device.example.test"));
    assert_eq!(
        cert.not_valid_after.as_deref(),
        Some("2027-01-01 00:00:00 UTC")
    );
    assert_eq!(cert.encoded.as_deref(), Some(PEM));

    let filter = CertFilter {
        status: Some("VALID".into()),
        size: Some(5),
        ..CertFilter::default()
    };
    let certs = ca.client.list_certificates(filter).await.unwrap();
    assert_eq!(certs.len(), 1);
    // List entries carry dates as milliseconds since the epoch.
    assert_eq!(certs[0].not_valid_before.as_deref(), Some("1767225600000"));
    assert!(!ca.used_v1(), "{:?}", ca.lines());
}

#[tokio::test]
async fn revokes_with_the_review_nonce_on_either_api() {
    let on_v2 = mock(|line| match line {
        "GET /ca/v2/agent/certs/0x2a" => Some((200, cert_data())),
        "POST /ca/v2/agent/certs/0x2a/revoke" => Some((200, request_info("complete"))),
        _ => v2(line),
    })
    .await;
    let on_v1 = mock(v1).await;
    for (ca, prefix) in [(on_v2, "/ca/v2"), (on_v1, "/ca/rest")] {
        ca.client
            .revoke_certificate("0x2a", RevocationReason::KeyCompromise)
            .await
            .unwrap();
        let revoke = ca.request(&format!("POST {prefix}/agent/certs/0x2a/revoke"));
        assert_eq!(
            serde_json::from_str::<Value>(&revoke.body).unwrap(),
            json!({"Reason": "Key_Compromise", "Nonce": -81985529216486895_i64})
        );
        assert_eq!(revoke.cookie, "JSESSIONID=synthetic");
    }
}

#[tokio::test]
async fn does_not_revoke_when_the_review_fails() {
    let ca = mock(|line| match line {
        "GET /ca/v2/agent/certs/0x2a" => Some((403, Value::Null)),
        _ => v2(line),
    })
    .await;
    let result = ca
        .client
        .revoke_certificate("0x2a", RevocationReason::Superseded)
        .await;
    assert_eq!(api_status(result), 403);
    assert_eq!(ca.count("POST /ca/v2/agent/certs/0x2a/revoke"), 0);
}

#[tokio::test]
async fn reads_profiles_and_their_constraints() {
    let ca = mock(|line| match line {
        "GET /ca/v2/profiles" => Some((
            200,
            json!({"total": 1, "entries": [{
                "profileId": "testProfile",
                "profileName": "Synthetic profile",
                "profileEnable": true,
                "profileVisible": true,
            }]}),
        )),
        "GET /ca/v2/profiles/testProfile" => Some((
            200,
            json!({
                "id": "testProfile",
                "name": "Synthetic profile",
                "enabled": true,
                "policySets": {"serverCertSet": [
                    {
                        "id": "1",
                        "def": {
                            "classId": "subjectNameDefaultImpl",
                            "params": [{"name": "name", "value": "CN=$request$,O=Example"}],
                        },
                        "constraint": {"classId": "noConstraintImpl", "constraints": []},
                    },
                    {
                        "id": "2",
                        "def": {"classId": "userKeyDefaultImpl", "params": []},
                        "constraint": {
                            "classId": "keyConstraintImpl",
                            "constraints": [
                                {"name": "keyType", "value": "RSA"},
                                {"name": "keyParameters", "value": "2048,4096"},
                            ],
                        },
                    },
                ]},
            }),
        )),
        _ => v2(line),
    })
    .await;
    let profiles = ca.client.list_profiles().await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].profile_id, "testProfile");
    assert_eq!(profiles[0].name.as_deref(), Some("Synthetic profile"));
    assert_eq!(profiles[0].enabled, Some(true));

    let constraints = ca
        .client
        .get_profile_constraints("testProfile")
        .await
        .unwrap();
    assert_eq!(constraints.key_types, ["RSA"]);
    assert_eq!(constraints.key_parameters, ["2048", "4096"]);
    assert_eq!(constraints.subject_dn_components, ["CN", "O"]);
    assert!(!ca.used_v1(), "{:?}", ca.lines());
}
