//! Admin API integration tests.
//!
//! Verifies all admin endpoints:
//! - OTP management (generate, list, revoke)
//! - CA listing and health
//! - System health checks
//! - Certificate listing and revocation

#[allow(dead_code)]
mod common;

use common::{TestClient, TestServer, generate_test_csr};

// ── OTP Management ──────────────────────────────────────────────────────────

/// POST /admin/otp/generate creates a new OTP and returns it.
#[tokio::test]
async fn otp_generate_returns_token() {
    const ENTITY: &str = "test-device.kipuka.test";

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client
        .admin_post("otp/generate", &serde_json::json!({"entity_id": ENTITY}))
        .await;

    let status = resp.status();
    let body = resp.text().await.expect("generate body readable");
    assert_eq!(
        status, 201,
        "POST /admin/otp/generate must return 201, got {status}: {body}"
    );

    let json: serde_json::Value =
        serde_json::from_str(&body).expect("generate response must be JSON");
    let token = json
        .get("token")
        .and_then(|t| t.as_str())
        .unwrap_or_else(|| panic!("generate response must carry a token: {body}"));
    assert!(!token.is_empty(), "the issued token must not be empty");
    assert_eq!(
        json.get("entity_id").and_then(|e| e.as_str()),
        Some(ENTITY),
        "the response must echo the entity the token was issued for"
    );
}

/// GET /admin/otp lists active OTP tokens.
#[tokio::test]
async fn otp_list_returns_array() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // A fresh server has issued no tokens.
    let resp = client.admin_get("otp").await;
    let status = resp.status();
    let body = resp.text().await.expect("list body readable");
    assert_eq!(status, 200, "GET /admin/otp must return 200, got {status}");
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&body).expect("OTP listing must be a JSON array");
    assert!(rows.is_empty(), "a fresh server lists no OTPs, got {body}");

    // After provisioning one, it is listed, exactly once.
    const ENTITY: &str = "otp-list-device.test";
    client.provision_otp(ENTITY).await;
    let rows: Vec<serde_json::Value> = serde_json::from_str(
        &client
            .admin_get("otp")
            .await
            .text()
            .await
            .expect("list body readable"),
    )
    .expect("OTP listing must be a JSON array");
    assert_eq!(
        rows.iter()
            .filter(|r| r.get("entity_id").and_then(|e| e.as_str()) == Some(ENTITY))
            .count(),
        1,
        "the provisioned token must be listed once, got {rows:?}"
    );
}

/// DELETE /admin/otp/{id} for an absent id returns 404.
#[tokio::test]
async fn otp_revoke_nonexistent_returns_404() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // A well-formed id that no row carries. The earlier version of this test
    // sent "nonexistent-id-12345", which the handler rejects as a malformed
    // id (400) before it ever looks the row up, so it never reached the
    // not-found path it claimed to cover.
    let resp = client.admin_delete("otp/999999").await;
    let status = resp.status().as_u16();
    assert_eq!(
        status, 404,
        "revoking an absent OTP id must return 404, got: {status}"
    );
}

/// DELETE /admin/otp/{id} with a non-numeric id returns 400.
#[tokio::test]
async fn otp_revoke_malformed_id_returns_400() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_delete("otp/nonexistent-id-12345").await;
    let status = resp.status().as_u16();
    assert_eq!(
        status, 400,
        "an OTP id that is not an integer must be a bad request, got: {status}"
    );
}

/// OTP generate → list → revoke lifecycle.
#[tokio::test]
async fn otp_full_lifecycle() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // Step 1: Generate. /generate returns the token but no row id, so the id
    // the revoke step needs has to come from the listing.
    const ENTITY: &str = "lifecycle-test.test";
    let token = client.provision_otp(ENTITY).await;

    // Step 2: List — the new token must appear, by entity, and unused.
    let list_resp = client.admin_get("otp").await;
    let list_status = list_resp.status();
    let list_body = list_resp.text().await.expect("list body readable");
    assert_eq!(
        list_status, 200,
        "GET /admin/otp must return 200, got {list_status}: {list_body}"
    );
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&list_body).expect("OTP listing must be a JSON array");
    let row = rows
        .iter()
        .find(|r| r.get("entity_id").and_then(|e| e.as_str()) == Some(ENTITY))
        .unwrap_or_else(|| panic!("the generated token must be listed: {list_body}"));
    assert_eq!(
        row.get("usage_count").and_then(serde_json::Value::as_i64),
        Some(0),
        "a freshly generated token must be unused"
    );
    // The listing must never leak the token itself (CLAUDE.md: never store or
    // return plaintext OTP tokens).
    assert!(
        !list_body.contains(&token),
        "the OTP listing must not disclose the plaintext token"
    );
    let otp_id = row
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("listed OTP must carry an id: {list_body}"));

    // Step 3: Revoke that id, and confirm it is gone.
    let revoke_resp = client.admin_delete(&format!("otp/{otp_id}")).await;
    let revoke_status = revoke_resp.status().as_u16();
    assert!(
        revoke_status == 200 || revoke_status == 204,
        "revoking a live OTP must succeed, got {revoke_status}"
    );

    let after = client.admin_get("otp").await;
    let after_body = after.text().await.expect("list body readable");
    let after_rows: Vec<serde_json::Value> =
        serde_json::from_str(&after_body).expect("OTP listing must be a JSON array");
    assert!(
        !after_rows
            .iter()
            .any(|r| r.get("id").and_then(|v| v.as_str()) == Some(otp_id)),
        "the revoked OTP must no longer be listed: {after_body}"
    );
}

// ── CA Management ───────────────────────────────────────────────────────────

/// GET /admin/cas lists all configured CAs.
#[tokio::test]
async fn cas_list_returns_configured_cas() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("cas").await;
    let status = resp.status();
    let body = resp.text().await.expect("cas body readable");
    assert_eq!(status, 200, "GET /admin/cas must return 200, got {status}");

    // The harness configures exactly one CA, so its listing is determinate.
    let cas: Vec<serde_json::Value> =
        serde_json::from_str(&body).expect("CA listing must be a JSON array");
    assert_eq!(cas.len(), 1, "the harness configures one CA, got {body}");
    assert_eq!(cas[0].get("id").and_then(|v| v.as_str()), Some("default"));
    assert_eq!(
        cas[0].get("is_default").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        cas[0].get("key_type").and_then(|v| v.as_str()),
        Some("ec:P-256"),
        "the listed key type must match the configured CA key"
    );
    assert_eq!(
        cas[0].get("hsm_backed").and_then(|v| v.as_bool()),
        Some(false),
        "the harness CA is a software key, not HSM-backed"
    );
}

/// GET /admin/cas/{id} returns details for a specific CA.
#[tokio::test]
async fn cas_get_default_ca() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("cas/default").await;
    let status = resp.status();
    let body = resp.text().await.expect("ca body readable");
    assert_eq!(
        status, 200,
        "the configured default CA must be retrievable, got {status}: {body}"
    );
    let ca: serde_json::Value = serde_json::from_str(&body).expect("CA detail must be JSON");
    assert_eq!(ca.get("id").and_then(|v| v.as_str()), Some("default"));
}

/// GET /admin/cas/{id} for unknown CA returns 404.
#[tokio::test]
async fn cas_get_unknown_returns_404() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("cas/does-not-exist").await;
    assert_eq!(
        resp.status(),
        404,
        "GET /admin/cas/<unknown> should return 404"
    );
}

// ── System Health ───────────────────────────────────────────────────────────

/// GET /admin/health returns system health status.
#[tokio::test]
async fn health_returns_status() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("health").await;
    let status = resp.status();
    let body = resp.text().await.expect("health body readable");
    assert_eq!(
        status, 200,
        "GET /admin/health must return 200, got {status}"
    );

    let health: serde_json::Value = serde_json::from_str(&body).expect("health must be JSON");
    assert_eq!(
        health.get("status").and_then(|v| v.as_str()),
        Some("healthy"),
        "a working server must report itself healthy, got {body}"
    );
    // The CA counts are what a monitor acts on, so pin them against the one
    // CA the harness configures.
    assert_eq!(
        health.get("ca_count").and_then(serde_json::Value::as_i64),
        Some(1),
        "ca_count must count the configured CAs, got {body}"
    );
    assert_eq!(
        health
            .get("healthy_ca_count")
            .and_then(serde_json::Value::as_i64),
        Some(1),
        "the single configured CA must be counted healthy, got {body}"
    );
}

/// GET /admin/health/db returns database connectivity status.
#[tokio::test]
async fn health_db_returns_status() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("health/db").await;
    let status = resp.status();
    let body = resp.text().await.expect("db health body readable");
    assert_eq!(
        status, 200,
        "GET /admin/health/db must return 200, got {status}"
    );

    let health: serde_json::Value = serde_json::from_str(&body).expect("db health must be JSON");
    assert_eq!(
        health.get("status").and_then(|v| v.as_str()),
        Some("healthy"),
        "the harness database is reachable, so it must report healthy, got {body}"
    );
}

/// GET /admin/health/ca returns CA backend health.
#[tokio::test]
async fn health_ca_returns_status() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("health/ca").await;
    let status = resp.status();
    let body = resp.text().await.expect("ca health body readable");
    assert_eq!(
        status, 200,
        "GET /admin/health/ca must return 200, got {status}"
    );

    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&body).expect("CA health must be a JSON array");
    assert_eq!(rows.len(), 1, "the harness configures one CA, got {body}");
    assert_eq!(
        rows[0].get("ca_id").and_then(|v| v.as_str()),
        Some("default")
    );
    assert_eq!(
        rows[0].get("health").and_then(|v| v.as_str()),
        Some("Healthy"),
        "the configured CA must report healthy, got {body}"
    );
}

/// GET /admin/health/hsm returns HSM connectivity status.
#[tokio::test]
async fn health_hsm_returns_status() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    let resp = client.admin_get("health/hsm").await;
    let status = resp.status();
    let body = resp.text().await.expect("hsm body readable");
    assert_eq!(
        status, 200,
        "GET /admin/health/hsm must return 200, got {status}"
    );

    // The harness configures no HSM, so the endpoint must say exactly that
    // rather than report a degraded or unavailable token.
    let health: serde_json::Value = serde_json::from_str(&body).expect("HSM health must be JSON");
    assert_eq!(
        health.get("status").and_then(|v| v.as_str()),
        Some("not_configured"),
        "with no HSM configured the status must be not_configured, got {body}"
    );
}

// ── Certificate Management ──────────────────────────────────────────────────

/// GET /admin/certs lists issued certificates.
#[tokio::test]
async fn certs_list_returns_array() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // A fresh server has issued nothing.
    let resp = client.admin_get("certs").await;
    let status = resp.status();
    let body = resp.text().await.expect("certs body readable");
    assert_eq!(
        status, 200,
        "GET /admin/certs must return 200, got {status}"
    );
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(&body).expect("cert listing must be a JSON array");
    assert!(
        rows.is_empty(),
        "a fresh server has issued no certificates, got {body}"
    );

    // An enrollment must land in the inventory the listing reads.
    const ENTITY: &str = "cert-list-device.test";
    let otp = client.provision_otp(ENTITY).await;
    let (csr_der, _) = generate_test_csr(ENTITY, "rsa:2048");
    let enroll = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;
    assert_eq!(enroll.status(), 200, "enrollment must succeed");

    let rows: Vec<serde_json::Value> = serde_json::from_str(
        &client
            .admin_get("certs")
            .await
            .text()
            .await
            .expect("certs body readable"),
    )
    .expect("cert listing must be a JSON array");
    assert_eq!(
        rows.len(),
        1,
        "the issued certificate must be inventoried, got {rows:?}"
    );
    assert_eq!(
        rows[0].get("subject").and_then(|v| v.as_str()),
        Some(format!("CN={ENTITY}").as_str()),
        "the inventoried certificate must name the enrolled entity, got {:?}",
        rows[0]
    );
    assert_eq!(
        rows[0].get("status").and_then(|v| v.as_str()),
        Some("active"),
        "a freshly issued certificate must be inventoried as active"
    );
    assert!(
        rows[0]
            .get("serial")
            .and_then(|v| v.as_str())
            .is_some_and(|sn| !sn.is_empty()),
        "the inventory row must carry the issued serial"
    );
}

/// POST /admin/certs/{serial}/revoke for unknown serial returns 404.
#[tokio::test]
async fn certs_revoke_unknown_serial_returns_404() {
    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // `reason` is an RFC 5280 §5.3.1 numeric code, not a name; the earlier
    // version of this test sent "keyCompromise" and got the 422 that a
    // body which will not deserialize earns, never reaching the handler.
    let resp = client
        .admin_post(
            "certs/DEADBEEF01234567/revoke",
            &serde_json::json!({"reason": 1}),
        )
        .await;

    let status = resp.status().as_u16();
    assert_eq!(
        status, 404,
        "revoking an unknown serial must return 404, got: {status}"
    );
}

// ── Admin Authentication ────────────────────────────────────────────────────

/// Admin endpoints without auth return 401.
#[tokio::test]
async fn admin_no_auth_returns_401() {
    let server = TestServer::start().await;

    // Build a client that does NOT send Bearer token
    let raw_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();

    let resp = raw_client
        .get(format!("{}/admin/health", server.base_url()))
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        401,
        "admin endpoint without auth must return 401"
    );
}

/// Admin endpoints with invalid Bearer token return 401.
#[tokio::test]
async fn admin_invalid_token_returns_401() {
    let server = TestServer::start().await;

    let raw_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .build()
        .unwrap();

    let resp = raw_client
        .get(format!("{}/admin/health", server.base_url()))
        .header("Authorization", "Bearer ")  // empty token
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        401,
        "admin endpoint with empty Bearer token must return 401"
    );
}
