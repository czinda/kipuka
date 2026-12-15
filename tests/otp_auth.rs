//! OTP enrollment authentication against the production code path.
//!
//! These tests drive `kipuka::auth::otp::try_extract_otp` — the function the
//! EST auth layer actually calls — against a real database, rather than
//! exercising a parallel reimplementation.
//!
//! Verifies, per RHELBU-3536 R7-R12 and NIAP CA PP FIA_AFL.1:
//! - A provisioned token authenticates and is consumed (R9)
//! - Single-use enforcement on reuse (R9)
//! - Expired tokens are refused (R10)
//! - Revoked tokens are refused
//! - Wrong tokens are refused, and tokens are stored only as hashes (R11)
//! - Repeated failures lock the identity out (FIA_AFL.1)
//!
//! History: this file previously contained twelve tests whose bodies were
//! entirely commented out. They reported `ok` while asserting nothing, so the
//! OTP path had no coverage at all despite a green suite.

#[allow(dead_code)]
mod common;

use axum::http::{Request, header::AUTHORIZATION};
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Build an `AppState` with OTP authentication enabled.
async fn otp_server() -> common::TestServer {
    let config: kipuka::config::Config = toml::from_str(
        r#"
        [database]
        url="sqlite::memory:"
        run_migrations=true
        [ca]
        key_file="/dev/null"
        cert_file="/dev/null"
        [otp]
        enabled=true
        [ocsp]
        enabled=false
    "#,
    )
    .unwrap();
    common::TestServer::start_with_config(config).await
}

/// Provision a token the way the admin API does: store only the SHA-256 hash.
async fn provision_otp(
    server: &common::TestServer,
    entity_id: &str,
    token: &str,
    expires_at: &str,
    max_uses: i64,
    revoked: bool,
) {
    let hash = hex::encode(Sha256::digest(token.as_bytes()));
    sqlx::query(kipuka::db::pg_sql(
        "INSERT INTO otp_tokens (token_hash, entity_id, expires_at, max_uses, current_uses, revoked) \
         VALUES (?, ?, ?, ?, 0, ?)",
    ))
    .bind(&hash)
    .bind(entity_id)
    .bind(expires_at)
    .bind(max_uses)
    .bind(revoked)
    .execute(&server.state.db)
    .await
    .unwrap();
}

fn far_future() -> String {
    (chrono::Utc::now() + chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn already_expired() -> String {
    (chrono::Utc::now() - chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Present `entity_id:token` as HTTP Basic credentials, as an EST client does.
async fn authenticate(
    server: &common::TestServer,
    entity_id: &str,
    token: &str,
) -> Option<Result<kipuka::auth::AuthResult, axum::response::Response>> {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{entity_id}:{token}"));
    let request = Request::builder()
        .uri("/.well-known/est/simpleenroll")
        .header(AUTHORIZATION, format!("Basic {credentials}"))
        .body(())
        .unwrap();
    let (parts, ()) = request.into_parts();
    kipuka::auth::otp::try_extract_otp(&parts, &server.state).await
}

async fn use_count(server: &common::TestServer, entity_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(kipuka::db::pg_sql(
        "SELECT current_uses FROM otp_tokens WHERE entity_id = ?",
    ))
    .bind(entity_id)
    .fetch_one(&server.state.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn valid_otp_authenticates_and_is_consumed() {
    let server = otp_server().await;
    provision_otp(
        &server,
        "device-1",
        "s3cret-token-value",
        &far_future(),
        1,
        false,
    )
    .await;

    let result = authenticate(&server, "device-1", "s3cret-token-value")
        .await
        .expect("Basic credentials must be handled by the OTP extractor");
    let auth = result.expect("a valid, unexpired, unconsumed OTP must authenticate");

    assert_eq!(auth.identity, "device-1");
    assert_eq!(auth.method, kipuka::auth::AuthMethod::Otp);
    assert_eq!(
        use_count(&server, "device-1").await,
        1,
        "a successful authentication must consume one use (R9)"
    );
}

#[tokio::test]
async fn single_use_otp_is_rejected_on_reuse() {
    let server = otp_server().await;
    provision_otp(
        &server,
        "device-2",
        "one-shot-token",
        &far_future(),
        1,
        false,
    )
    .await;

    assert!(
        authenticate(&server, "device-2", "one-shot-token")
            .await
            .unwrap()
            .is_ok(),
        "first use must succeed"
    );
    assert!(
        authenticate(&server, "device-2", "one-shot-token")
            .await
            .unwrap()
            .is_err(),
        "a single-use OTP must not authenticate twice (R9)"
    );
    assert_eq!(
        use_count(&server, "device-2").await,
        1,
        "the rejected replay must not consume a further use"
    );
}

#[tokio::test]
async fn expired_otp_is_rejected() {
    let server = otp_server().await;
    provision_otp(
        &server,
        "device-3",
        "stale-token",
        &already_expired(),
        1,
        false,
    )
    .await;

    assert!(
        authenticate(&server, "device-3", "stale-token")
            .await
            .unwrap()
            .is_err(),
        "an expired OTP must not authenticate (R10)"
    );
}

#[tokio::test]
async fn revoked_otp_is_rejected() {
    let server = otp_server().await;
    provision_otp(&server, "device-4", "revoked-token", &far_future(), 1, true).await;

    assert!(
        authenticate(&server, "device-4", "revoked-token")
            .await
            .unwrap()
            .is_err(),
        "a revoked OTP must not authenticate even before it expires"
    );
}

#[tokio::test]
async fn wrong_token_is_rejected_and_plaintext_is_never_stored() {
    let server = otp_server().await;
    provision_otp(
        &server,
        "device-5",
        "correct-token",
        &far_future(),
        1,
        false,
    )
    .await;

    assert!(
        authenticate(&server, "device-5", "wrong-token")
            .await
            .unwrap()
            .is_err(),
        "an incorrect OTP must not authenticate"
    );

    let stored: String = sqlx::query_scalar(kipuka::db::pg_sql(
        "SELECT token_hash FROM otp_tokens WHERE entity_id = ?",
    ))
    .bind("device-5")
    .fetch_one(&server.state.db)
    .await
    .unwrap();
    assert_ne!(
        stored, "correct-token",
        "the token must never be stored in plaintext (R11)"
    );
    assert_eq!(
        stored,
        hex::encode(Sha256::digest(b"correct-token")),
        "the token must be stored as its SHA-256 hash (R11)"
    );
}

#[tokio::test]
async fn no_basic_header_defers_to_other_auth_methods() {
    let server = otp_server().await;
    let request = Request::builder()
        .uri("/.well-known/est/simpleenroll")
        .body(())
        .unwrap();
    let (parts, ()) = request.into_parts();
    assert!(
        kipuka::auth::otp::try_extract_otp(&parts, &server.state)
            .await
            .is_none(),
        "a request without Basic credentials must fall through to mTLS/GSSAPI"
    );
}

#[tokio::test]
async fn repeated_failures_lock_out_a_provisioned_identity() {
    let server = otp_server().await;
    provision_otp(
        &server,
        "device-6",
        "correct-token",
        &far_future(),
        5,
        false,
    )
    .await;

    // Hammer with wrong tokens until the tracker trips, then confirm that even
    // the correct token is refused during the lockout window (FIA_AFL.1).
    let mut locked = false;
    for _ in 0..25 {
        let response = authenticate(&server, "device-6", "wrong-token")
            .await
            .unwrap()
            .expect_err("a wrong token must never authenticate");
        if response.status() == axum::http::StatusCode::TOO_MANY_REQUESTS {
            locked = true;
            break;
        }
    }
    assert!(
        locked,
        "repeated failures against a provisioned identity must trigger lockout (FIA_AFL.1)"
    );

    let response = authenticate(&server, "device-6", "correct-token")
        .await
        .unwrap()
        .expect_err("a locked-out identity must be refused even with the correct OTP");
    assert_eq!(response.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
}
