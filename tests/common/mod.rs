//! Shared test utilities for kipuka integration tests.
//!
//! Provides:
//! - [`TestServer`] — start kipuka with in-memory SQLite, ephemeral TLS, random port
//! - [`TestCa`] — self-signed CA for test cert issuance
//! - [`TestClient`] — reqwest client with mTLS and base64 encoding for EST
//! - Helper functions for CSR generation, OTP provisioning, server readiness

pub mod crmf;
pub mod pki;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use parking_lot::Mutex;

use kipuka::audit::AuditState;
use kipuka::config::Config;
use kipuka::state::{AppState, AppStateBuilder, CaState};

// ── TestCa ──────────────────────────────────────────────────────────────────

/// Minimal self-signed CA for test certificate issuance.
///
/// Holds a CA certificate (DER) and private key generated at construction.
/// Used to populate [`CaState`] during test server startup.
pub struct TestCa {
    /// DER-encoded CA certificate.
    pub cert_der: Vec<u8>,
    /// DER-encoded CA private key.
    pub key_der: Vec<u8>,
    /// PEM-encoded CA certificate (for client trust config).
    pub cert_pem: Vec<u8>,
    /// PEM-encoded CA private key.
    pub key_pem: Vec<u8>,
}

impl TestCa {
    /// Generate a new self-signed RSA 2048 test CA.
    ///
    /// The CA certificate has:
    /// - Subject: `CN=Kipuka Test CA, O=Kipuka Integration Tests`
    /// - Basic Constraints: CA:TRUE
    /// - Key Usage: keyCertSign, cRLSign
    /// - Validity: 1 year from now
    pub fn new() -> Self {
        let (cert_pem, key_pem, cert_der) =
            pki::generate_self_signed_ca("CN=Kipuka Test CA,O=Kipuka Integration Tests", 365);
        let key_der = pki::pem_to_der(&key_pem);
        Self {
            cert_der,
            key_der,
            cert_pem,
            key_pem,
        }
    }

    /// Build a [`CaState`] from this test CA for insertion into [`AppState`].
    /// Build the `CaState` for a CA with the harness's own defaults.
    ///
    /// Prefer [`TestCa::to_ca_state_from`] when a `[[ca]]` config is at
    /// hand: this one cannot honour settings the test put there.
    pub fn to_ca_state(&self, id: &str) -> CaState {
        CaState {
            id: id.to_string(),
            key_type: "rsa:2048".to_string(),
            cert_der: self.cert_der.clone(),
            cert_chain: vec![self.cert_der.clone()],
            hash_algorithm: "sha256".to_string(),
            validity_days: 365,
            crl_url: None,
            ocsp_url: None,
            crl_cache: Mutex::new(None),
            cab_forum_compliant: false,
        }
    }

    /// Build the `CaState` the server would build from `ca_config`.
    ///
    /// Mirrors `main.rs`, including its ML-DSA hash override. The
    /// harness previously hardcoded `hash_algorithm` and
    /// `validity_days`, so a test that set either in its `[[ca]]` section
    /// was served a CA that ignored it — which is how the CNSA checks
    /// first looked broken.
    pub fn to_ca_state_from(&self, ca_config: &kipuka::config::CaConfig) -> CaState {
        CaState {
            id: ca_config.id.clone(),
            key_type: ca_config.key_type.clone(),
            cert_der: self.cert_der.clone(),
            cert_chain: vec![self.cert_der.clone()],
            hash_algorithm: if ca_config.key_type.starts_with("ml-dsa") {
                "none".to_string()
            } else {
                ca_config.hash_algorithm.clone()
            },
            validity_days: ca_config.validity_days,
            crl_url: ca_config.crl_url.clone(),
            ocsp_url: ca_config.ocsp_url.clone(),
            crl_cache: Mutex::new(None),
            cab_forum_compliant: ca_config.cab_forum_compliant,
        }
    }
}

// ── TestServer ──────────────────────────────────────────────────────────────

/// A kipuka test server running on an ephemeral port with in-memory SQLite.
///
/// # Usage
///
/// ```rust,ignore
/// let server = TestServer::start().await;
/// let url = server.base_url();
/// // ... make HTTP requests against url ...
/// // Server shuts down when `server` is dropped.
/// ```
pub struct TestServer {
    /// The bound address (127.0.0.1:random_port).
    pub addr: SocketAddr,
    /// The test CA used by this server.
    pub ca: TestCa,
    /// Application state (for direct OTP provisioning, etc.).
    pub state: Arc<AppState>,
    /// Holds the on-disk CA certificate and key for the server's lifetime.
    ///
    /// Every signing path resolves the CA key from `[[ca]].key_file` on disk
    /// (`ca::issue::resolve_signing_key_sync`), not from the in-memory
    /// [`CaState`]. While this harness pointed `key_file` at `/dev/null` the
    /// server could not sign anything, so no test ever issued a certificate
    /// over HTTP and `GET /admin/health` reported 503. Dropping the directory
    /// removes the files, so it must outlive the server task.
    _ca_dir: tempfile::TempDir,
    /// Handle to the background server task (cancelled on drop).
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    /// Start a test server with default configuration.
    ///
    /// Uses:
    /// - In-memory SQLite database
    /// - Plain HTTP (no TLS) for simplicity
    /// - OTP authentication enabled
    /// - All EST endpoints enabled
    pub async fn start() -> Self {
        Self::start_with_config(test_config()).await
    }

    /// Start a test server with custom TOML configuration string.
    pub async fn start_with_config(config: Config) -> Self {
        let ca = TestCa::new();
        let (config, ca_dir) = write_ca_material(config, &ca);

        // Initialize in-memory database
        let resolver = kipuka::config::SecretResolver::new();
        let secrets = resolver
            .resolve_config(&config)
            .expect("failed to resolve test secrets");
        let secrets = std::sync::Arc::new(secrets);

        let (db, db_kind) = kipuka::db::init_pool(&config.database, &secrets.db_url)
            .await
            .expect("failed to init test DB pool");

        kipuka::db::run_migrations(&db, db_kind)
            .await
            .expect("failed to run test DB migrations");

        let db_ro = db.clone();

        // Build CA state from the config, as main.rs does, so a test that
        // sets `hash_algorithm` or `validity_days` is served a CA that
        // honours it.
        let mut cas = IndexMap::new();
        for ca_config in &config.cas {
            cas.insert(
                ca_config.id.clone(),
                Arc::new(ca.to_ca_state_from(ca_config)),
            );
        }

        // Build OTP store

        let audit = Arc::new(AuditState::new());

        let builder = AppStateBuilder::new()
            .config(Arc::new(config))
            .secrets(secrets)
            .db(db)
            .db_ro(db_ro)
            .db_kind(db_kind)
            .cas(cas)
            .default_ca_id("default".to_string())
            .audit(audit);

        let app_state = builder.build();
        let state = Arc::new(app_state);

        // Bind to an ephemeral port
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("failed to bind test listener");
        let addr = listener.local_addr().unwrap();

        // Build the router
        let router = kipuka::routes::build_router(state.clone());

        // Start serving in a background task
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .expect("test server error");
        });

        // Wait for the server to be ready
        wait_for_server(&format!("http://{addr}"), Duration::from_secs(5)).await;

        Self {
            addr,
            ca,
            state,
            _ca_dir: ca_dir,
            _shutdown_tx: shutdown_tx,
        }
    }

    /// Base URL for EST endpoints: `http://127.0.0.1:{port}`
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// EST base URL: `http://127.0.0.1:{port}/.well-known/est`
    pub fn est_url(&self) -> String {
        format!("http://{}/.well-known/est", self.addr)
    }

    /// Admin API base URL: `http://127.0.0.1:{port}/admin`
    pub fn admin_url(&self) -> String {
        format!("http://{}/admin", self.addr)
    }
}

// ── TestClient ──────────────────────────────────────────────────────────────

/// HTTP client configured for EST protocol interactions.
///
/// Handles:
/// - Base64 encoding/decoding of DER payloads
/// - Correct Content-Type headers for EST operations
/// - Optional mTLS client certificate
/// - HTTP Basic auth for OTP enrollment
pub struct TestClient {
    inner: reqwest::Client,
    base_url: String,
}

impl TestClient {
    /// Create a test client without mTLS (for /cacerts, unauthenticated tests).
    pub fn new(base_url: &str) -> Self {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("failed to build test HTTP client");
        Self {
            inner: client,
            base_url: base_url.to_string(),
        }
    }

    /// GET an EST endpoint and return the response.
    pub async fn est_get(&self, path: &str) -> reqwest::Response {
        self.inner
            .get(format!("{}/.well-known/est/{}", self.base_url, path))
            .send()
            .await
            .expect("EST GET request failed")
    }

    /// POST to an EST endpoint with PKCS#10 content type and base64 body.
    pub async fn est_post_csr(
        &self,
        path: &str,
        csr_der: &[u8],
        auth: Option<(&str, &str)>,
    ) -> reqwest::Response {
        let csr_b64 = base64::engine::general_purpose::STANDARD.encode(csr_der);

        let mut req = self
            .inner
            .post(format!("{}/.well-known/est/{}", self.base_url, path))
            .header("Content-Type", "application/pkcs10")
            .header("Content-Transfer-Encoding", "base64")
            .body(csr_b64);

        if let Some((user, pass)) = auth {
            req = req.basic_auth(user, Some(pass));
        }

        req.send().await.expect("EST POST request failed")
    }

    /// POST to an EST endpoint with a raw body and custom content type.
    pub async fn est_post_raw(
        &self,
        path: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> reqwest::Response {
        self.inner
            .post(format!("{}/.well-known/est/{}", self.base_url, path))
            .header("Content-Type", content_type)
            .body(body)
            .send()
            .await
            .expect("EST POST raw request failed")
    }

    /// GET an admin endpoint with Bearer token auth.
    pub async fn admin_get(&self, path: &str) -> reqwest::Response {
        self.inner
            .get(format!("{}/admin/{}", self.base_url, path))
            .header("Authorization", "Bearer test-admin-token")
            .send()
            .await
            .expect("admin GET request failed")
    }

    /// POST to an admin endpoint with Bearer token auth and JSON body.
    pub async fn admin_post(&self, path: &str, json: &serde_json::Value) -> reqwest::Response {
        self.inner
            .post(format!("{}/admin/{}", self.base_url, path))
            .header("Authorization", "Bearer test-admin-token")
            .header("Content-Type", "application/json")
            .json(json)
            .send()
            .await
            .expect("admin POST request failed")
    }

    /// Provision a single-use OTP for `entity_id` and return the token value.
    ///
    /// Posts the request shape the handler actually accepts. Several tests sent
    /// `{"subject": "..."}`, but [`GenerateOtpRequest`] requires `entity_id`
    /// (`src/routes/admin/otp.rs`), so those requests were rejected 422 every
    /// time — and because each call site wrapped the result in an
    /// `if status.is_success()` guard, the suite reported success while never
    /// provisioning an OTP. No test issued a certificate over HTTP as a result.
    ///
    /// Panics on any non-201 response rather than returning a `Result`: a test
    /// that cannot provision an OTP has nothing left to assert, and silently
    /// continuing is the failure mode this helper exists to remove.
    ///
    /// [`GenerateOtpRequest`]: kipuka::routes::admin::otp::GenerateOtpRequest
    pub async fn provision_otp(&self, entity_id: &str) -> String {
        let resp = self
            .admin_post(
                "otp/generate",
                &serde_json::json!({ "entity_id": entity_id }),
            )
            .await;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .expect("OTP generate body must be readable");
        assert_eq!(
            status, 201,
            "POST /admin/otp/generate must return 201 Created for \
             entity_id={entity_id:?}, got {status}: {body}"
        );

        let json: serde_json::Value =
            serde_json::from_str(&body).expect("OTP generate response must be JSON");
        let token = json
            .get("token")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("OTP generate response has no `token` field: {json}"))
            .to_string();
        assert!(
            !token.is_empty(),
            "OTP generate returned an empty token for entity_id={entity_id:?}"
        );
        token
    }

    /// DELETE an admin endpoint with Bearer token auth.
    pub async fn admin_delete(&self, path: &str) -> reqwest::Response {
        self.inner
            .delete(format!("{}/admin/{}", self.base_url, path))
            .header("Authorization", "Bearer test-admin-token")
            .send()
            .await
            .expect("admin DELETE request failed")
    }
}

// ── Helper functions ────────────────────────────────────────────────────────

/// Generate a test PKCS#10 CSR with the given subject CN.
///
/// Returns `(csr_der, private_key_der)`.
///
/// The CSR is signed with an ephemeral RSA 2048 key by default.
/// Pass `"ec:P-256"` for ECDSA or `"rsa:2048"` for RSA.
pub fn generate_test_csr(subject: &str, key_type: &str) -> (Vec<u8>, Vec<u8>) {
    pki::generate_csr(subject, key_type)
}

/// Generate a random test OTP string.
///
/// Returns a 24-character alphanumeric token suitable for HTTP Basic auth.
pub fn generate_test_otp() -> String {
    use rand::RngExt;
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..24)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Wait for a server to become reachable at the given URL.
///
/// Polls the URL with exponential backoff until a successful TCP connection
/// or the timeout elapses.
pub async fn wait_for_server(url: &str, timeout: Duration) {
    let start = std::time::Instant::now();
    let mut delay = Duration::from_millis(10);

    loop {
        if start.elapsed() > timeout {
            panic!("test server at {url} did not become ready within {timeout:?}");
        }

        // Try a simple TCP connect to see if the port is open
        let addr = url
            .trim_start_matches("http://")
            .trim_start_matches("https://");
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }

        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_millis(500));
    }
}

/// Write the test CA's certificate and key to a temporary directory and point
/// every `[[ca]]` entry in `config` at them.
///
/// Returns the rewritten config and the directory, which the caller must keep
/// alive: dropping it deletes the files out from under the running server.
///
/// This exists because the in-memory [`CaState`] is not the whole story. A
/// `CaState` carries the CA *certificate*, but signing resolves the private key
/// from `[[ca]].key_file` on disk every time
/// (`ca::issue::resolve_signing_key_sync`). With `key_file = "/dev/null"` the
/// read succeeded and returned zero bytes, so every issuance failed at key
/// parsing and `GET /admin/health` reported 503 — while the tests that would
/// have caught it were themselves marked `#[ignore]`.
fn write_ca_material(mut config: Config, ca: &TestCa) -> (Config, tempfile::TempDir) {
    /// Sentinel for a `[[ca]]` path the harness should fill in.
    ///
    /// A test that sets its own path keeps it, so the two mechanisms coexist.
    const CA_FILE_PLACEHOLDER: &str = "placeholder-overwritten-by-write_ca_material";

    let dir = tempfile::tempdir().expect("failed to create temp dir for test CA material");
    let cert_path = dir.path().join("ca-cert.pem");
    let key_path = dir.path().join("ca-key.pem");

    std::fs::write(&cert_path, &ca.cert_pem).expect("failed to write test CA certificate");
    std::fs::write(&key_path, &ca.key_pem).expect("failed to write test CA key");

    assert!(
        !ca.key_pem.is_empty() && !ca.cert_pem.is_empty(),
        "TestCa produced empty PEM material; the harness would silently fail to sign"
    );

    let cert_file = cert_path
        .to_str()
        .expect("temp path is not UTF-8")
        .to_string();
    let key_file = key_path
        .to_str()
        .expect("temp path is not UTF-8")
        .to_string();

    // Only replace paths still holding the placeholder. Several tests
    // (`coap_serverkeygen`, `est_coap_authz`, `serverkeygen_protocol_response`,
    // `serverkeygen_encrypted_key`, `star_flow`, `multi_ca_ha`) worked around
    // the broken default by pointing `key_file` at their own temp directory and
    // writing `server.ca.key_pem` there after startup. Clobbering those would
    // break tests that already pass, so an explicit path wins.
    for ca_cfg in &mut config.cas {
        if ca_cfg.cert_file == CA_FILE_PLACEHOLDER {
            ca_cfg.cert_file = cert_file.clone();
        }
        if ca_cfg.key_file == CA_FILE_PLACEHOLDER {
            ca_cfg.key_file = key_file.clone();
        }
    }

    (config, dir)
}

/// Build a minimal test configuration for kipuka.
///
/// Uses in-memory SQLite, TLS disabled, OTP enabled, all EST endpoints on.
pub fn test_config() -> Config {
    let toml_str = r#"
[server]
listen_addr = "127.0.0.1:0"

[database]
url = "sqlite::memory:"
run_migrations = true

# key_file/cert_file are rewritten by `write_ca_material` to point at the
# generated TestCa on disk; these placeholders are never read.
[ca]
key_file = "placeholder-overwritten-by-write_ca_material"
cert_file = "placeholder-overwritten-by-write_ca_material"
validity_days = 90

[est]
simpleenroll = true
simplereenroll = true
fullcmc = true
serverkeygen = true
csrattrs = true

[otp]
enabled = true
entropy_bits = 128
ttl_seconds = 3600
max_usage = 1

[admin]
enabled = true
auth_method = "bearer"
admin_ca_file = "/dev/null"
bearer_token = "test-admin-token"

[audit]
enabled = true
"#;
    toml::from_str(toml_str).expect("failed to parse test config TOML")
}

// ── Assertion helpers ───────────────────────────────────────────────────────

/// Assert that a response has the EST PKCS#7 certs-only content type.
#[macro_export]
macro_rules! assert_est_pkcs7_content_type {
    ($resp:expr) => {{
        let ct = $resp
            .headers()
            .get("content-type")
            .expect("missing Content-Type header")
            .to_str()
            .unwrap();
        assert!(
            ct.contains("application/pkcs7-mime"),
            "Expected application/pkcs7-mime, got: {ct}"
        );
        assert!(
            ct.contains("smime-type=certs-only"),
            "Expected smime-type=certs-only, got: {ct}"
        );
    }};
}

/// Assert that a response body is valid base64-encoded DER.
#[macro_export]
macro_rules! assert_est_base64_der {
    ($body:expr) => {{
        use base64::Engine as _;
        // RFC 7030 bodies are MIME base64, wrapped at 76 columns with CRLF.
        // `trim()` alone leaves the embedded line breaks and the decoder
        // rejects the first `\r`; this went unnoticed while no endpoint ever
        // returned a body long enough to wrap.
        let compact: String = $body
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .expect("response body is not valid base64");
        assert!(!decoded.is_empty(), "decoded DER body is empty");
        assert_eq!(
            decoded[0], 0x30,
            "DER should start with SEQUENCE tag (0x30), got: {:#04x}",
            decoded[0]
        );
        decoded
    }};
}

/// Assert that a response has the CSR attributes content type.
#[macro_export]
macro_rules! assert_est_csrattrs_content_type {
    ($resp:expr) => {{
        let ct = $resp
            .headers()
            .get("content-type")
            .expect("missing Content-Type header")
            .to_str()
            .unwrap();
        assert!(
            ct.contains("application/csrattrs"),
            "Expected application/csrattrs, got: {ct}"
        );
    }};
}

use base64::Engine as _;
