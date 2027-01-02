//! CRL regeneration after certificates are revoked.
//!
//! The admin API stores the revocation time as RFC 3339 and a CRL needs a
//! `GeneralizedTime`. Copying one into the other made every regeneration fail
//! from the first revocation on.
#[allow(dead_code)]
mod common;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::x509::{CrlStatus, X509, X509Crl};

/// A server whose CA key is readable, as CRL signing needs.
async fn server() -> (common::TestServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("ca.pem");
    let mut config = common::test_config();
    config.cas[0].key_file = key_file.to_str().unwrap().into();
    let server = common::TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    (server, dir)
}

async fn insert_cert(server: &common::TestServer, serial: &str) {
    sqlx::query(
        "INSERT INTO certificates \
         (serial, subject_dn, issuer_dn, not_before, not_after, der_encoded, ca_id, profile, status) \
         VALUES (?, 'CN=synthetic', 'CN=Kipuka Test CA', '2020-01-01', '2040-01-01', ?, \
                 'default', 'default', 'active')",
    )
    .bind(serial)
    .bind(vec![0x30u8, 0])
    .execute(&server.state.db)
    .await
    .unwrap();
}

/// Regenerate the CRL and return it, checked against the CA key.
async fn regenerate(server: &common::TestServer) -> X509Crl {
    let ca = server.state.default_ca();
    kipuka::ca::crl::regenerate_crl(&server.state, ca)
        .await
        .expect("CRL regeneration must succeed");
    let der = ca.crl_cache.lock().as_ref().unwrap().0.clone();
    let crl = X509Crl::from_der(&der).unwrap();
    let issuer = X509::from_der(&ca.cert_der).unwrap();
    assert!(crl.verify(&issuer.public_key().unwrap()).unwrap());
    crl
}

/// The CRL entry's `(revocationDate, reason code)`.
fn entry(crl: &X509Crl, serial: &str) -> (String, Option<i64>) {
    let serial = BigNum::from_hex_str(serial)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    let CrlStatus::Revoked(revoked) = crl.get_by_serial(&serial) else {
        panic!("serial missing from the CRL");
    };
    let reason = revoked
        .extension::<openssl::x509::ReasonCode>()
        .unwrap()
        .map(|(_, code)| code.get_i64().unwrap());
    (revoked.revocation_date().to_string(), reason)
}

#[tokio::test]
async fn crl_lists_certificates_revoked_through_the_admin_api() {
    let (server, _dir) = server().await;
    let client = common::TestClient::new(&server.base_url());
    assert!(regenerate(&server).await.get_revoked().is_none());

    for (serial, reason) in [("0a11", 1), ("0a12", 0)] {
        insert_cert(&server, serial).await;
        let response = client
            .admin_post(
                &format!("certs/{serial}/revoke"),
                &serde_json::json!({ "reason": reason }),
            )
            .await;
        assert_eq!(response.status(), 204);
    }
    insert_cert(&server, "0a13").await;

    let crl = regenerate(&server).await;
    assert_eq!(crl.get_revoked().unwrap().len(), 2, "0a13 is not revoked");

    let stored: String =
        sqlx::query_scalar("SELECT revocation_time FROM certificates WHERE serial = '0a11'")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    let stored = kipuka::timestamp::parse(&stored).unwrap();
    let expected = Asn1Time::from_unix(stored.unix_timestamp()).unwrap();
    assert_eq!(
        entry(&crl, "0a11"),
        (expected.to_string(), Some(1)),
        "the entry must carry the stored time and keyCompromise"
    );
    // RFC 5280 §5.3.1: unspecified is expressed by omitting the reason.
    assert_eq!(entry(&crl, "0a12").1, None);

    let generated: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE event_type = 'crl.generate'")
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(generated, 2);
}

/// Offsets are normalised to UTC, and a row without a usable time must neither
/// block the CRL nor be left out of it.
#[tokio::test]
async fn crl_survives_unusual_stored_revocation_times() {
    let (server, _dir) = server().await;
    for (serial, time, reason) in [
        (
            "0b01",
            Some("2026-01-02T03:04:05+02:00"),
            Some("superseded"),
        ),
        ("0b02", None, None),
        ("0b03", Some("not a time"), Some("4")),
    ] {
        insert_cert(&server, serial).await;
        sqlx::query(
            "UPDATE certificates SET status = 'revoked', revocation_time = ?, \
             revocation_reason = ? WHERE serial = ?",
        )
        .bind(time)
        .bind(reason)
        .bind(serial)
        .execute(&server.state.db)
        .await
        .unwrap();
    }

    let crl = regenerate(&server).await;
    assert_eq!(
        entry(&crl, "0b01"),
        ("Jan  2 01:04:05 2026 GMT".into(), Some(4))
    );
    let this_update = crl.last_update().to_string();
    assert_eq!(entry(&crl, "0b02"), (this_update.clone(), None));
    assert_eq!(entry(&crl, "0b03"), (this_update, Some(4)));
}
