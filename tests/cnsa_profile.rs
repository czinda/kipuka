//! CNSA Suite certificate profile enforcement (RFC 8603, issue #20).
//!
//! CNSA 1.0 admits ECDSA on P-384 and RSA with a modulus of at least 3072
//! bits, signed with SHA-384.  Nothing checked any of that before: the
//! profile OID was defined in `synta-cmc` and never consulted, and
//! `[est].cnsa_1_0` had nowhere to reach — every enrollment route built
//! its `EnrollmentProfile` from `Default::default()`, so a field added to
//! the struct would not have arrived.
//!
//! `audit` mode matters as much as `enforce`: switching a fleet of
//! P-256 and RSA-2048 subscribers to CNSA in one step rejects all of
//! them, so an operator needs to see what their fleet sends first.
//!
//! CNSA 2.0 — the post-quantum suite, ML-DSA-87 and ML-KEM-1024 — has
//! its own setting, because the two suites admit disjoint algorithms and
//! a fleet migrates from one to the other.  Its *acceptance* path cannot
//! be exercised end to end from here: this build cannot sign with
//! ML-DSA at all (#13), so there is no conforming request to enroll.
//! What the suite admits is covered by the unit tests in
//! `src/ca/issue.rs`; what it refuses is covered below, end to end.

#[allow(dead_code)]
mod common;

use std::process::Command;

use kipuka::config::{CnsaMode, Config};

/// Build a CSR with a chosen key and signature digest.
///
/// `common::generate_test_csr` always signs with OpenSSL's default digest
/// (SHA-256), which is exactly what the CNSA signature check rejects, so
/// these cases need their own.
fn csr(subject: &str, key_args: &[&str], digest: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("temp dir");
    let key_path = dir.path().join("req.key");
    let csr_path = dir.path().join("req.der");

    let mut genpkey = vec!["genpkey"];
    genpkey.extend_from_slice(key_args);
    genpkey.extend_from_slice(&["-out", key_path.to_str().unwrap()]);
    run("openssl", &genpkey);

    run(
        "openssl",
        &[
            "req",
            "-new",
            "-key",
            key_path.to_str().unwrap(),
            "-subj",
            &format!("/CN={subject}"),
            digest,
            "-outform",
            "DER",
            "-out",
            csr_path.to_str().unwrap(),
        ],
    );

    std::fs::read(&csr_path).expect("read CSR")
}

fn rsa(bits: u32) -> Vec<String> {
    vec![
        "-algorithm".into(),
        "RSA".into(),
        "-pkeyopt".into(),
        format!("rsa_keygen_bits:{bits}"),
    ]
}

fn ec(curve: &str) -> Vec<String> {
    vec![
        "-algorithm".into(),
        "EC".into(),
        "-pkeyopt".into(),
        format!("ec_paramgen_curve:{curve}"),
    ]
}

fn as_args(owned: &[String]) -> Vec<&str> {
    owned.iter().map(String::as_str).collect()
}

fn run(program: &str, args: &[&str]) {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {program}: {e}"));
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A test config whose CA signs with SHA-384 and whose CNSA 1.0 mode is
/// `mode`.
///
/// The CA's own hash matters: a CNSA subscriber key signed with SHA-256
/// does not yield a CNSA certificate, so the check covers it too.
fn config_with(mode: CnsaMode) -> Config {
    let mut config = common::test_config();
    config.est.cnsa_1_0 = mode;
    for ca in &mut config.cas {
        ca.hash_algorithm = "sha384".into();
    }
    config
}

/// A test config whose CNSA 2.0 mode is `mode`.
///
/// The CA still signs with SHA-384, which CNSA 2.0 admits, so the only
/// thing left for these requests to fail on is their algorithms.
fn config_with_cnsa2(mode: CnsaMode) -> Config {
    let mut config = common::test_config();
    config.est.cnsa_2_0 = mode;
    for ca in &mut config.cas {
        ca.hash_algorithm = "sha384".into();
    }
    config
}

/// Enroll `csr_der` and return the HTTP status.
async fn enroll(server: &common::TestServer, entity: &str, csr_der: &[u8]) -> u16 {
    let client = common::TestClient::new(&server.base_url());
    let otp = client.provision_otp(entity).await;
    client
        .est_post_csr("simpleenroll", csr_der, Some((entity, &otp)))
        .await
        .status()
        .as_u16()
}

#[tokio::test]
async fn enforce_accepts_a_conforming_ecdsa_p384_request() {
    const ENTITY: &str = "cnsa-p384.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Enforce)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-384")), "-sha384");

    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        200,
        "P-384 with SHA-384 is what the CNSA Suite admits"
    );
}

#[tokio::test]
async fn enforce_accepts_a_conforming_rsa_3072_request() {
    const ENTITY: &str = "cnsa-rsa3072.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Enforce)).await;
    let csr_der = csr(ENTITY, &as_args(&rsa(3072)), "-sha384");

    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 200);
}

#[tokio::test]
async fn enforce_rejects_p256() {
    const ENTITY: &str = "cnsa-p256.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Enforce)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-256")), "-sha384");

    // A client-content fault: the requester can send a P-384 key instead.
    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        400,
        "the CNSA Suite admits only P-384"
    );
}

#[tokio::test]
async fn enforce_rejects_rsa_2048() {
    const ENTITY: &str = "cnsa-rsa2048.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Enforce)).await;
    let csr_der = csr(ENTITY, &as_args(&rsa(2048)), "-sha384");

    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 400);
}

#[tokio::test]
async fn enforce_rejects_a_request_signed_with_sha256() {
    const ENTITY: &str = "cnsa-sha256.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Enforce)).await;
    // The key conforms; only the request's own signature does not.
    let csr_der = csr(ENTITY, &as_args(&ec("P-384")), "-sha256");

    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        400,
        "the CNSA Suite admits only SHA-384 signatures"
    );
}

#[tokio::test]
async fn enforce_rejects_a_conforming_request_when_the_ca_signs_with_sha256() {
    const ENTITY: &str = "cnsa-ca-sha256.example.test";
    let mut config = config_with(CnsaMode::Enforce);
    for ca in &mut config.cas {
        ca.hash_algorithm = "sha256".into();
    }
    let server = common::TestServer::start_with_config(config).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-384")), "-sha384");

    // The request conforms; the server does not. Issuing here would stamp a
    // SHA-256 signature on a certificate presented as CNSA.
    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 400);
}

#[tokio::test]
async fn audit_issues_a_non_conforming_request() {
    const ENTITY: &str = "cnsa-audit.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Audit)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-256")), "-sha256");

    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        200,
        "audit mode reports what enforcement would refuse, and issues"
    );
}

#[tokio::test]
async fn off_does_not_check_at_all() {
    const ENTITY: &str = "cnsa-off.example.test";
    let server = common::TestServer::start_with_config(config_with(CnsaMode::Off)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-256")), "-sha256");

    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 200);
}

#[tokio::test]
async fn off_is_the_default() {
    // A deployment that says nothing about CNSA must keep issuing what it
    // issued before.
    let config = common::test_config();
    assert_eq!(config.est.cnsa_1_0, CnsaMode::Off);
    assert_eq!(config.est.cnsa_2_0, CnsaMode::Off);
}

// ── CNSA 2.0 ────────────────────────────────────────────────────────────

#[tokio::test]
async fn cnsa2_enforce_rejects_a_cnsa_1_0_conforming_request() {
    const ENTITY: &str = "cnsa2-p384.example.test";
    let server = common::TestServer::start_with_config(config_with_cnsa2(CnsaMode::Enforce)).await;
    // P-384 with SHA-384: exactly what CNSA 1.0 admits, and nothing
    // CNSA 2.0 does.
    let csr_der = csr(ENTITY, &as_args(&ec("P-384")), "-sha384");

    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        400,
        "CNSA 2.0 admits only ML-DSA-87 and ML-KEM-1024"
    );
}

#[tokio::test]
async fn cnsa2_enforce_rejects_rsa() {
    const ENTITY: &str = "cnsa2-rsa.example.test";
    let server = common::TestServer::start_with_config(config_with_cnsa2(CnsaMode::Enforce)).await;
    let csr_der = csr(ENTITY, &as_args(&rsa(3072)), "-sha384");

    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 400);
}

#[tokio::test]
async fn cnsa2_audit_issues_a_classical_request() {
    const ENTITY: &str = "cnsa2-audit.example.test";
    let server = common::TestServer::start_with_config(config_with_cnsa2(CnsaMode::Audit)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-384")), "-sha384");

    assert_eq!(
        enroll(&server, ENTITY, &csr_der).await,
        200,
        "audit is how an operator measures a fleet's distance from CNSA 2.0 \
         without refusing it"
    );
}

#[tokio::test]
async fn cnsa2_off_does_not_check_at_all() {
    const ENTITY: &str = "cnsa2-off.example.test";
    let server = common::TestServer::start_with_config(config_with_cnsa2(CnsaMode::Off)).await;
    let csr_der = csr(ENTITY, &as_args(&ec("P-256")), "-sha256");

    assert_eq!(enroll(&server, ENTITY, &csr_der).await, 200);
}

#[test]
fn enforcing_both_suites_is_refused_at_startup() {
    // No key satisfies both suites, so this config rejects every
    // enrollment it will ever see.  Caught at startup rather than
    // discovered one 400 at a time.
    let mut config = common::test_config();
    config.est.cnsa_1_0 = CnsaMode::Enforce;
    config.est.cnsa_2_0 = CnsaMode::Enforce;

    let error = config
        .validate()
        .expect_err("both enforced must be refused");
    assert!(
        error.contains("cnsa_1_0") && error.contains("cnsa_2_0"),
        "the message must name both settings: {error}"
    );
}

#[test]
fn enforcing_one_suite_while_auditing_the_other_is_allowed() {
    // The migration path: hold the fleet to CNSA 1.0 today, measure how
    // much of it could already satisfy CNSA 2.0.
    let mut config = common::test_config();
    config.est.cnsa_1_0 = CnsaMode::Enforce;
    config.est.cnsa_2_0 = CnsaMode::Audit;
    config.validate().expect("enforce 1.0 while auditing 2.0");

    let mut config = common::test_config();
    config.est.cnsa_1_0 = CnsaMode::Audit;
    config.est.cnsa_2_0 = CnsaMode::Enforce;
    config.validate().expect("enforce 2.0 while auditing 1.0");
}
