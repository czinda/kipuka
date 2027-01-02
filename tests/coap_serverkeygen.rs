//! Server-side key generation over the EST-coaps transport (RFC 9148 §5.5).
//!
//! `/skg` previously returned 5.00 Internal Server Error to every client even
//! though the CoAP router accepted the path and mapped it to 2.01 Created on
//! success. These tests drive the real `CoapEstHandler` dispatch.

#[allow(dead_code)]
mod common;

use kipuka_coap::EstHandler;
use kipuka_coap::content_format::{
    APPLICATION_PKCS7_MIME_CERTS_ONLY, APPLICATION_PKCS7_MIME_SERVER_GEN_TYPE, APPLICATION_PKCS8,
    MULTIPART_CORE,
};
use kipuka_coap::dtls::ClientCertInfo;
use kipuka_coap::server::EstOperation;
use openssl::pkey::PKey;
use std::sync::Arc;

/// Minimal CBOR reader for the fixed `[uint, bstr, uint, bstr]` shape that
/// RFC 8710 multipart/core uses here.
fn decode_multipart_core(payload: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut i = 0usize;
    let entries = match payload[i] {
        b @ 0x80..=0x97 => {
            i += 1;
            u64::from(b & 0x1F)
        }
        0x98 => {
            i += 2;
            u64::from(payload[1])
        }
        other => panic!("unexpected multipart/core array header: {other:#04x}"),
    };
    assert_eq!(entries % 2, 0, "entries must pair format with payload");

    let read_uint = |payload: &[u8], i: &mut usize| -> u64 {
        match payload[*i] {
            b @ 0x00..=0x17 => {
                *i += 1;
                u64::from(b)
            }
            0x18 => {
                let v = u64::from(payload[*i + 1]);
                *i += 2;
                v
            }
            0x19 => {
                let v = u64::from(u16::from_be_bytes([payload[*i + 1], payload[*i + 2]]));
                *i += 3;
                v
            }
            other => panic!("unexpected uint header: {other:#04x}"),
        }
    };
    let read_bstr = |payload: &[u8], i: &mut usize| -> Vec<u8> {
        let len = match payload[*i] {
            b @ 0x40..=0x57 => {
                *i += 1;
                usize::from(b & 0x1F)
            }
            0x58 => {
                let l = usize::from(payload[*i + 1]);
                *i += 2;
                l
            }
            0x59 => {
                let l = usize::from(u16::from_be_bytes([payload[*i + 1], payload[*i + 2]]));
                *i += 3;
                l
            }
            0x5A => {
                let l = u32::from_be_bytes([
                    payload[*i + 1],
                    payload[*i + 2],
                    payload[*i + 3],
                    payload[*i + 4],
                ]) as usize;
                *i += 5;
                l
            }
            other => panic!("unexpected bstr header: {other:#04x}"),
        };
        let out = payload[*i..*i + len].to_vec();
        *i += len;
        out
    };

    let mut parts = Vec::new();
    for _ in 0..entries / 2 {
        let format = read_uint(payload, &mut i) as u16;
        let body = read_bstr(payload, &mut i);
        parts.push((format, body));
    }
    assert_eq!(i, payload.len(), "trailing bytes after multipart/core");
    parts
}

struct Harness {
    handler: Arc<kipuka::routes::coap::CoapEstHandler>,
    client_cert: ClientCertInfo,
    client_key: PKey<openssl::pkey::Private>,
    client_x509: openssl::x509::X509,
    template_pub: PKey<openssl::pkey::Public>,
    csr_der: Vec<u8>,
    db: sqlx::Pool<sqlx::Any>,
}

async fn harness(serverkeygen_enabled: bool) -> Harness {
    harness_with_encryption(serverkeygen_enabled, false).await
}

async fn harness_with_encryption(serverkeygen_enabled: bool, encrypt_key: bool) -> Harness {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("coap-ca.pem");
    let mut config: kipuka::config::Config = toml::from_str(&format!(
        r#"
        [database]
        url="sqlite::memory:"
        run_migrations=true
        [ca]
        key_file="/dev/null"
        cert_file="/dev/null"
        [est]
        serverkeygen={serverkeygen_enabled}
        serverkeygen_encrypt_key={encrypt_key}
        [ocsp]
        enabled=false
    "#
    ))
    .unwrap();
    config.cas[0].key_file = key_file.to_string_lossy().into_owned();
    let server = common::TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    // Keep the temp dir alive for the duration of the test.
    std::mem::forget(directory);

    let (client_pem, client_key_pem, _) = common::pki::generate_client_cert(
        "coap-skg-client",
        &server.ca.cert_pem,
        &server.ca.key_pem,
        1,
    );
    let client_x509 = openssl::x509::X509::from_pem(&client_pem).unwrap();
    let client_der = client_x509.to_der().unwrap();
    let client_cert = ClientCertInfo::from_der(&client_der).expect("client cert must parse");
    let client_key = PKey::private_key_from_pem(&client_key_pem).unwrap();

    // RFC 7030 §4.4 template: a placeholder key the server replaces.
    let template_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut request = openssl::x509::X509Req::builder().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "coap-skg.example.test")
        .unwrap();
    request.set_subject_name(&name.build()).unwrap();
    request.set_pubkey(&template_key).unwrap();
    request
        .sign(&template_key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let csr_der = request.build().to_der().unwrap();
    let template_pub = openssl::x509::X509Req::from_der(&csr_der)
        .unwrap()
        .public_key()
        .unwrap();

    Harness {
        handler: Arc::new(kipuka::routes::coap::CoapEstHandler::new(
            server.state.clone(),
        )),
        client_cert,
        client_key,
        client_x509,
        template_pub,
        csr_der,
        db: server.state.db.clone(),
    }
}

/// The handler calls `block_on` internally, so it must run off the reactor —
/// the CoAP server invokes it through `spawn_blocking` for the same reason.
async fn dispatch(h: &Harness) -> Result<kipuka_coap::server::EstResponse, kipuka_coap::CoapError> {
    let handler = h.handler.clone();
    let csr = h.csr_der.clone();
    let cert = h.client_cert.clone();
    tokio::task::spawn_blocking(move || {
        handler.handle(EstOperation::ServerKeygen, None, &csr, None, Some(&cert))
    })
    .await
    .unwrap()
}

/// Dispatch with no client certificate. DTLS client authentication is not wired
/// (#9), so this is in fact the shape of every request the listener sees today
/// — and the shape the handler must refuse.
async fn dispatch_anonymous(
    h: &Harness,
) -> Result<kipuka_coap::server::EstResponse, kipuka_coap::CoapError> {
    let handler = h.handler.clone();
    let csr = h.csr_der.clone();
    tokio::task::spawn_blocking(move || {
        handler.handle(EstOperation::ServerKeygen, None, &csr, None, None)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn skg_returns_a_fresh_key_and_matching_certificate() {
    let h = harness(true).await;
    let response = dispatch(&h).await.expect("/skg must succeed");

    assert_eq!(
        response.content_format, MULTIPART_CORE,
        "RFC 9148 §5.5 returns a multipart/core container"
    );

    let parts = decode_multipart_core(&response.payload);
    assert_eq!(
        parts.len(),
        2,
        "one private key part and one certificate part"
    );

    // Ordering is pinned here: private key first, then certificate.
    assert_eq!(parts[0].0, APPLICATION_PKCS8);
    assert_eq!(parts[1].0, APPLICATION_PKCS7_MIME_CERTS_ONLY);

    let key = PKey::private_key_from_pkcs8(&parts[0].1)
        .expect("the key part must be a PKCS#8 PrivateKeyInfo");
    let pkcs7 = openssl::pkcs7::Pkcs7::from_der(&parts[1].1).unwrap();
    let certs = pkcs7.signed().unwrap().certificates().unwrap();
    let cert = certs[0].to_owned();

    assert!(
        key.public_eq(&cert.public_key().unwrap()),
        "the delivered key must match the certified public key"
    );
    assert!(
        !key.public_eq(&h.template_pub),
        "the server must generate a key, not certify the template placeholder"
    );
}

#[tokio::test]
async fn skg_is_refused_when_serverkeygen_is_disabled() {
    let h = harness(false).await;
    let err = dispatch(&h)
        .await
        .expect_err("/skg must be refused when est.serverkeygen is false");
    assert!(
        matches!(err, kipuka_coap::CoapError::Forbidden(_)),
        "a disabled endpoint is a policy refusal (4.03), not a server fault: {err:?}"
    );
}

/// The `enrollment_requests` and `server_generated_keys` tables existed in all
/// three backend migrations but nothing ever wrote to them, so a deployment's
/// record of the keys it had generated was always empty.
#[tokio::test]
async fn skg_records_the_generated_key_in_the_inventory() {
    let h = harness(true).await;
    dispatch(&h).await.expect("/skg must succeed");

    let (request_type, status, entity): (String, String, Option<String>) = sqlx::query_as(
        kipuka::db::pg_sql(
            "SELECT request_type, status, entity_id FROM enrollment_requests ORDER BY id DESC LIMIT 1",
        ),
    )
    .fetch_one(&h.db)
    .await
    .expect("serverkeygen must record an enrollment request");
    assert_eq!(request_type, "serverkeygen");
    assert_eq!(status, "issued");
    assert_eq!(entity.as_deref(), Some(h.client_cert.subject_dn.as_str()));

    // `archived` is INTEGER in the SQLite schema, so read it as an integer.
    let (key_type, key_size, archived, archive_id): (String, i64, i64, Option<String>) =
        sqlx::query_as(kipuka::db::pg_sql(
            "SELECT key_type, key_size, archived, archive_id FROM server_generated_keys \
             ORDER BY id DESC LIMIT 1",
        ))
        .fetch_one(&h.db)
        .await
        .expect("serverkeygen must record the generated key");
    assert_eq!(key_type, "RSA");
    assert_eq!(key_size, 2048);
    assert_eq!(
        archived, 0,
        "the local path escrows nothing, so the row must not claim the key is recoverable"
    );
    assert_eq!(archive_id, None);
}

/// An anonymous peer must not receive private key material.
///
/// `CoapEstHandler::handle` refuses `ServerKeygen` without a client
/// certificate alongside the two enrollment operations, and `handle_serverkeygen`
/// repeats the requirement so the guarantee survives a future caller that does
/// not go through that dispatch arm. This pins the refusal itself: whichever
/// gate fires, nothing is issued and nothing is handed back.
#[tokio::test]
async fn skg_is_refused_without_an_authenticated_client_certificate() {
    let h = harness(true).await;
    let error = dispatch_anonymous(&h)
        .await
        .expect_err("/skg must refuse an unauthenticated peer");

    assert!(
        matches!(
            error,
            kipuka_coap::CoapError::Forbidden(_) | kipuka_coap::CoapError::Unauthorized(_)
        ),
        "the refusal must be 4.01 or 4.03, got: {error:?}"
    );

    let issued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM certificates")
        .fetch_one(&h.db)
        .await
        .unwrap();
    assert_eq!(
        issued, 0,
        "no certificate may be issued to an anonymous peer"
    );
}

/// `[est].serverkeygen_encrypt_key` must be honoured on this transport too.
///
/// The HTTP path refuses rather than answer the policy in the clear; this one
/// used to emit cleartext PKCS#8 regardless, over plaintext CoAP.
#[tokio::test]
async fn skg_encrypts_the_key_to_the_requester_when_the_policy_requires_it() {
    let h = harness_with_encryption(true, true).await;
    let response = dispatch(&h).await.expect("/skg must succeed");

    let parts = decode_multipart_core(&response.payload);
    assert_eq!(parts.len(), 2);
    assert_eq!(
        parts[0].0, APPLICATION_PKCS7_MIME_SERVER_GEN_TYPE,
        "the key part must be CMS, not cleartext application/pkcs8"
    );
    assert!(
        PKey::private_key_from_pkcs8(&parts[0].1).is_err(),
        "the key part must not be a readable PKCS#8 private key"
    );

    // And the requester must be able to get its key back out.
    let decrypted = openssl::cms::CmsContentInfo::from_der(&parts[0].1)
        .expect("the key part must be a CMS ContentInfo")
        .decrypt(&h.client_key, &h.client_x509)
        .expect("the requester must be able to decrypt with its own certificate");
    let recovered = PKey::private_key_from_pkcs8(&decrypted).expect("the plaintext must be PKCS#8");

    // It must be the key that was certified, and not the template placeholder.
    let cert = openssl::x509::X509::from_der(
        &openssl::pkcs7::Pkcs7::from_der(&parts[1].1)
            .unwrap()
            .signed()
            .unwrap()
            .certificates()
            .unwrap()[0]
            .to_der()
            .unwrap(),
    )
    .unwrap();
    assert!(
        recovered.public_eq(&cert.public_key().unwrap()),
        "the encrypted key must match the certified public key"
    );
    assert!(
        !recovered.public_eq(&h.template_pub),
        "the template placeholder key must have been replaced"
    );
}

/// Every audit row that is not the admission record, as (type, actor).
async fn outcomes(h: &Harness) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT event_type, actor FROM audit_events \
         WHERE event_type IN ('enroll.reject', 'admin.action') \
            OR detail_json LIKE '%key_type=%' ORDER BY id",
    )
    .fetch_all(&h.db)
    .await
    .unwrap()
}

/// Issue #23: the outcome is in the audit trail once `handle` returns, and a
/// generated key is filed under issuance, not the `admin.action` default.
#[tokio::test]
async fn skg_success_is_audited_as_issuance() {
    let h = harness(true).await;
    dispatch(&h).await.expect("/skg must succeed");
    let actor = Some(h.client_cert.subject_dn.clone());
    assert_eq!(
        outcomes(&h).await,
        [
            ("key.generate".to_string(), actor.clone()),
            ("cert.issue".to_string(), actor)
        ]
    );
}

#[tokio::test]
async fn skg_refusals_are_audited() {
    let h = harness(false).await;
    dispatch(&h).await.expect_err("/skg is disabled");
    let actor = Some(h.client_cert.subject_dn.clone());
    assert_eq!(outcomes(&h).await, [("enroll.reject".to_string(), actor)]);

    let h = harness(true).await;
    dispatch_anonymous(&h).await.expect_err("no certificate");
    assert_eq!(outcomes(&h).await, [("enroll.reject".to_string(), None)]);
}
