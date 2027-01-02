//! Security events that `AuditEventType` defines must reach the audit trail
//! (NIAP CA PP FAU_GEN.1), and a successful client authentication must reset
//! the count behind the security alarm (FAU_ARP.1).
//!
//! `ca.health-change` is covered by `multi_ca_ha.rs`, and `key.destroy` by
//! `hsm_serverkeygen.rs` because only a token key can be destroyed.
#[allow(dead_code)]
mod common;

use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

type Event = (Option<String>, String);

/// `(actor, detail)` of every event of one type, oldest first.
async fn events(server: &common::TestServer, event_type: &str) -> Vec<Event> {
    sqlx::query_as("SELECT actor, detail_json FROM audit_events WHERE event_type = ? ORDER BY id")
        .bind(event_type)
        .fetch_all(&server.state.db)
        .await
        .unwrap()
}

/// Store a token and return its id.
async fn provision(
    server: &common::TestServer,
    entity_id: &str,
    ttl: Duration,
    uses: i64,
    revoked: bool,
) -> i64 {
    sqlx::query(
        "INSERT INTO otp_tokens \
         (token_hash, entity_id, expires_at, max_uses, current_uses, revoked) \
         VALUES (?, ?, ?, 1, ?, ?)",
    )
    .bind(hex::encode(Sha256::digest(token(entity_id))))
    .bind(entity_id)
    .bind(kipuka::timestamp::millis(OffsetDateTime::now_utc() + ttl))
    .bind(uses)
    .bind(revoked)
    .execute(&server.state.db)
    .await
    .unwrap();
    sqlx::query_scalar("SELECT id FROM otp_tokens WHERE entity_id = ?")
        .bind(entity_id)
        .fetch_one(&server.state.db)
        .await
        .unwrap()
}

fn token(entity_id: &str) -> String {
    format!("token-of-{entity_id}")
}

/// A server whose CA key is readable, after `edit` has adjusted its config.
async fn server(
    edit: impl FnOnce(&mut kipuka::config::Config),
) -> (common::TestServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("ca.pem");
    let mut config = common::test_config();
    config.cas[0].key_file = key_file.to_str().unwrap().into();
    edit(&mut config);
    let server = common::TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    (server, dir)
}

async fn enroll(server: &common::TestServer, entity_id: &str, token: &str) -> u16 {
    let (csr, _) = common::generate_test_csr(&format!("CN={entity_id}"), "rsa:2048");
    common::TestClient::new(&server.base_url())
        .est_post_csr("simpleenroll", &csr, Some((entity_id, token)))
        .await
        .status()
        .as_u16()
}

#[tokio::test]
async fn otp_enrollment_records_token_use_and_authentication() {
    let (server, _dir) = server(|_| {}).await;
    let id = provision(&server, "device-1", Duration::HOUR, 0, false).await;

    assert_eq!(enroll(&server, "device-1", "wrong").await, 401);
    assert!(events(&server, "otp.use").await.is_empty());
    assert!(events(&server, "auth.success").await.is_empty());

    assert_eq!(enroll(&server, "device-1", &token("device-1")).await, 200);
    let used = events(&server, "otp.use").await;
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].0.as_deref(), Some("device-1"));
    assert!(used[0].1.contains(&format!("otp_id={id}")), "{used:?}");
    let success = events(&server, "auth.success").await;
    assert_eq!(success.len(), 1);
    assert_eq!(success[0].0.as_deref(), Some("device-1"));
    assert!(success[0].1.contains("method=Otp"), "{success:?}");

    // The trail must identify the token without containing it.
    let leaked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE detail_json LIKE ?")
            .bind(format!("%{}%", token("device-1")))
            .fetch_one(&server.state.db)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

/// Lock `entity_id` out. Only an identity holding a usable token is tracked.
async fn lock_out(server: &common::TestServer, entity_id: &str) {
    provision(server, entity_id, Duration::HOUR, 0, false).await;
    assert_eq!(enroll(server, entity_id, "wrong").await, 429);
}

/// Every wrong token is a lockout, and two in a row halt issuance.
fn halt_after_two_lockouts(config: &mut kipuka::config::Config) {
    config.auth_lockout = toml::from_str("max_failures = 1").unwrap();
    config.audit.alarm_threshold = 2;
    config.audit.alarm_action = "halt".into();
}

#[tokio::test]
async fn lockouts_separated_by_a_success_do_not_halt_issuance() {
    let (server, _dir) = server(halt_after_two_lockouts).await;
    for round in 0..4 {
        lock_out(&server, &format!("target-{round}")).await;
        let device = format!("device-{round}");
        provision(&server, &device, Duration::HOUR, 0, false).await;
        assert_eq!(enroll(&server, &device, &token(&device)).await, 200);
    }
    assert_eq!(events(&server, "security.violation").await.len(), 4);
    assert!(!server.state.audit.is_halted());
}

/// Consecutive lockouts still raise the alarm. Neither an operator using the
/// admin API nor a public GET is a client authenticating in between.
#[tokio::test]
async fn consecutive_lockouts_halt_issuance_despite_admin_and_public_requests() {
    let (server, _dir) = server(halt_after_two_lockouts).await;
    let client = common::TestClient::new(&server.base_url());

    lock_out(&server, "target-1").await;
    assert!(!server.state.audit.is_halted());
    assert_eq!(client.admin_get("certs").await.status(), 200);
    assert_eq!(client.est_get("cacerts").await.status(), 200);
    lock_out(&server, "target-2").await;

    assert!(server.state.audit.is_halted());
    provision(&server, "device-1", Duration::HOUR, 0, false).await;
    assert_ne!(enroll(&server, "device-1", &token("device-1")).await, 200);
}

#[tokio::test]
async fn accepted_admin_credentials_are_recorded() {
    let (server, _dir) = server(|_| {}).await;
    let client = common::TestClient::new(&server.base_url());
    assert_eq!(client.admin_get("certs").await.status(), 200);
    let refused = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("{}/certs", server.admin_url()))
        .bearer_auth("wrong")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 401);

    let logins = events(&server, "admin.login").await;
    assert_eq!(logins.len(), 1, "{logins:?}");
    assert_eq!(logins[0].0.as_deref(), Some("admin"));
    assert!(logins[0].1.contains("role=Operator"), "{logins:?}");
}

#[tokio::test]
async fn only_tokens_that_expire_unused_are_recorded_as_expired() {
    let (server, _dir) = server(|_| {}).await;
    let unused = provision(&server, "unused", -Duration::HOUR, 0, false).await;
    provision(&server, "used", -Duration::HOUR, 1, false).await;
    provision(&server, "revoked", -Duration::HOUR, 0, true).await;
    provision(&server, "live", Duration::HOUR, 0, false).await;

    let removed = kipuka::auth::otp::purge_expired(&server.state).await;
    assert_eq!(removed.unwrap(), 3);
    let removed = kipuka::auth::otp::purge_expired(&server.state).await;
    assert_eq!(removed.unwrap(), 0);

    let left: Vec<String> = sqlx::query_scalar("SELECT entity_id FROM otp_tokens")
        .fetch_all(&server.state.db)
        .await
        .unwrap();
    assert_eq!(left, ["live"]);
    let expired = events(&server, "otp.expire").await;
    assert_eq!(expired.len(), 1, "{expired:?}");
    assert!(expired[0].1.contains(&format!("otp_id={unused}")));
    assert!(expired[0].1.contains("entity_id=unused"));
}

#[tokio::test]
async fn server_generated_keys_are_recorded() {
    let (server, _dir) = server(|_| {}).await;
    provision(&server, "device-1", Duration::HOUR, 0, false).await;
    let (csr, _) = common::generate_test_csr("CN=device-1", "rsa:2048");
    let response = common::TestClient::new(&server.base_url())
        .est_post_csr("serverkeygen", &csr, Some(("device-1", &token("device-1"))))
        .await;
    assert_eq!(response.status(), 200);

    let generated = events(&server, "key.generate").await;
    assert_eq!(generated.len(), 1, "{generated:?}");
    assert_eq!(generated[0].0.as_deref(), Some("device-1"));
    assert!(generated[0].1.contains("backend=software"), "{generated:?}");
    assert!(generated[0].1.contains("key_type="), "{generated:?}");
    assert!(events(&server, "key.destroy").await.is_empty());
}

#[tokio::test]
async fn usable_ca_keys_are_recorded_at_startup() {
    let (server, dir) = server(|_| {}).await;
    kipuka::ca::record_key_loads(&server.state).await;
    let loaded = events(&server, "key.load").await;
    assert_eq!(loaded.len(), 1, "{loaded:?}");
    assert!(loaded[0].1.contains("source=file"), "{loaded:?}");

    // Neither another CA's key nor a missing one is a key load.
    let key_file = dir.path().join("ca.pem");
    std::fs::write(&key_file, common::TestCa::new().key_pem).unwrap();
    kipuka::ca::record_key_loads(&server.state).await;
    std::fs::remove_file(&key_file).unwrap();
    kipuka::ca::record_key_loads(&server.state).await;
    assert_eq!(events(&server, "key.load").await.len(), 1);
}
