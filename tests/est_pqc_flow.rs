//! Post-Quantum Cryptography (PQC) EST flow tests.
//!
//! These tests validate ML-DSA and ML-KEM enrollment through kipuka.
//! They are conditionally compiled and run only when OpenSSL 3.5+ is
//! available (which includes FIPS 204/203 support).
//!
//! PQC algorithms tested:
//! - ML-DSA-44 (NIST Security Level 2)
//! - ML-DSA-65 (NIST Security Level 3)
//! - ML-DSA-87 (NIST Security Level 5)
//! - ML-KEM-512/768/1024 via /serverkeygen
//! - Composite ML-DSA-44+P-256

#[allow(dead_code)]
mod common;

use common::pki;
use common::{TestClient, TestServer};

/// Skip helper: returns true if OpenSSL 3.5+ with ML-DSA support is available.
fn pqc_available() -> bool {
    pki::openssl_supports_mldsa()
}

// ── ML-DSA Enrollment Tests ─────────────────────────────────────────────────

/// Enroll with an ML-DSA-44 CSR (NIST Security Level 2).
#[tokio::test]
#[ignore = "requires OpenSSL 3.5+ and fully wired CA signing"]
async fn enroll_mldsa44() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-DSA-44 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    const ENTITY: &str = "mldsa44-device.test";
    let (csr_der, _key_pem) =
        pki::generate_mldsa_csr(ENTITY, "ml-dsa-44").expect("failed to generate ML-DSA-44 CSR");

    // Authenticate for real: with a provisioned OTP a 401 means the test is
    // broken, not that the CA declined the algorithm.
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let status = resp.status().as_u16();
    // 200 (issued) or 400 (the CA backend declines ML-DSA — see issue #13).
    assert!(
        status == 200 || status == 400,
        "ML-DSA-44 enrollment should return 200 or 400, got: {status}"
    );
}

/// Enroll with an ML-DSA-65 CSR (NIST Security Level 3).
#[tokio::test]
#[ignore = "requires OpenSSL 3.5+ and fully wired CA signing"]
async fn enroll_mldsa65() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-DSA-65 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    const ENTITY: &str = "mldsa65-device.test";
    let (csr_der, _key_pem) =
        pki::generate_mldsa_csr(ENTITY, "ml-dsa-65").expect("failed to generate ML-DSA-65 CSR");

    // Authenticate for real: with a provisioned OTP a 401 means the test is
    // broken, not that the CA declined the algorithm.
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let status = resp.status().as_u16();
    // 200 (issued) or 400 (the CA backend declines ML-DSA — see issue #13).
    assert!(
        status == 200 || status == 400,
        "ML-DSA-65 enrollment should return 200 or 400, got: {status}"
    );
}

/// Enroll with an ML-DSA-87 CSR (NIST Security Level 5).
#[tokio::test]
#[ignore = "requires OpenSSL 3.5+ and fully wired CA signing"]
async fn enroll_mldsa87() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-DSA-87 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    const ENTITY: &str = "mldsa87-device.test";
    let (csr_der, _key_pem) =
        pki::generate_mldsa_csr(ENTITY, "ml-dsa-87").expect("failed to generate ML-DSA-87 CSR");

    // Authenticate for real: with a provisioned OTP a 401 means the test is
    // broken, not that the CA declined the algorithm.
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("simpleenroll", &csr_der, Some((ENTITY, &otp)))
        .await;

    let status = resp.status().as_u16();
    // 200 (issued) or 400 (the CA backend declines ML-DSA — see issue #13).
    assert!(
        status == 200 || status == 400,
        "ML-DSA-87 enrollment should return 200 or 400, got: {status}"
    );
}

// ── Server-Side Key Generation (ML-KEM) ─────────────────────────────────────

/// Server-side keygen with ML-KEM-512.
#[tokio::test]
#[ignore = "placeholder: sends an RSA CSR, so exercises no ML-KEM; needs the KRA-backed SSKG path (#13)"]
async fn serverkeygen_mlkem512() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-KEM-512 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // For serverkeygen, the client sends a CSR requesting server-generated keys.
    // The key type request is typically embedded in CSR attributes or negotiated
    // via the EST label configuration.
    // NOTE: this requests an RSA key, not ML-KEM-512. Nothing below is
    // evidence that ML-KEM server-side keygen works; see issue #13.
    const ENTITY: &str = "mlkem512-device.test";
    let (csr_der, _) = common::generate_test_csr(ENTITY, "rsa:2048");
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("serverkeygen", &csr_der, Some((ENTITY, &otp)))
        .await;

    // With serverkeygen enabled and a valid OTP this is determinate.
    assert_eq!(
        resp.status().as_u16(),
        200,
        "serverkeygen with a classical CSR must succeed"
    );
}

/// Server-side keygen with ML-KEM-768.
#[tokio::test]
#[ignore = "placeholder: sends an RSA CSR, so exercises no ML-KEM; needs the KRA-backed SSKG path (#13)"]
async fn serverkeygen_mlkem768() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-KEM-768 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // NOTE: this requests an RSA key, not ML-KEM-768. Nothing below is
    // evidence that ML-KEM server-side keygen works; see issue #13.
    const ENTITY: &str = "mlkem768-device.test";
    let (csr_der, _) = common::generate_test_csr(ENTITY, "rsa:2048");
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("serverkeygen", &csr_der, Some((ENTITY, &otp)))
        .await;

    // With serverkeygen enabled and a valid OTP this is determinate.
    assert_eq!(
        resp.status().as_u16(),
        200,
        "serverkeygen with a classical CSR must succeed"
    );
}

/// Server-side keygen with ML-KEM-1024.
#[tokio::test]
#[ignore = "placeholder: sends an RSA CSR, so exercises no ML-KEM; needs the KRA-backed SSKG path (#13)"]
async fn serverkeygen_mlkem1024() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for ML-KEM-1024 test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // NOTE: this requests an RSA key, not ML-KEM-1024. Nothing below is
    // evidence that ML-KEM server-side keygen works; see issue #13.
    const ENTITY: &str = "mlkem1024-device.test";
    let (csr_der, _) = common::generate_test_csr(ENTITY, "rsa:2048");
    let otp = client.provision_otp(ENTITY).await;

    let resp = client
        .est_post_csr("serverkeygen", &csr_der, Some((ENTITY, &otp)))
        .await;

    // With serverkeygen enabled and a valid OTP this is determinate.
    assert_eq!(
        resp.status().as_u16(),
        200,
        "serverkeygen with a classical CSR must succeed"
    );
}

// ── Composite Algorithms ────────────────────────────────────────────────────

/// Enroll with composite ML-DSA-44 + ECDSA P-256 CSR.
///
/// Composite algorithms (draft-ietf-lamps-pq-composite-sigs) combine a
/// classical and a PQC signature algorithm for hybrid security.
#[tokio::test]
#[ignore = "requires OpenSSL 3.5+ with composite key support"]
async fn enroll_composite_mldsa44_p256() {
    if !pqc_available() {
        eprintln!("SKIP: OpenSSL 3.5+ not available for composite test");
        return;
    }

    let server = TestServer::start().await;
    let client = TestClient::new(&server.base_url());

    // Composite key generation requires OpenSSL 3.5+ with composite provider.
    // This test is best-effort: if the key generation fails, the test is skipped.
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("composite.key");
    let csr_path = dir.path().join("composite.csr");
    let csr_der_path = dir.path().join("composite.csr.der");

    // Attempt to generate composite key
    let status = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "mldsa44_p256",
            "-out",
            key_path.to_str().unwrap(),
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            // Generate CSR
            let s = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-new",
                    "-key",
                    key_path.to_str().unwrap(),
                    "-out",
                    csr_path.to_str().unwrap(),
                    "-subj",
                    "/CN=composite-device.test",
                ])
                .status()
                .unwrap();
            assert!(s.success(), "composite CSR generation failed");

            let s = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-in",
                    csr_path.to_str().unwrap(),
                    "-outform",
                    "DER",
                    "-out",
                    csr_der_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(s.success());

            let csr_der = std::fs::read(&csr_der_path).unwrap();

            let otp = client.provision_otp("composite-device.test").await;
            let resp = client
                .est_post_csr(
                    "simpleenroll",
                    &csr_der,
                    Some(("composite-device.test", &otp)),
                )
                .await;

            let resp_status = resp.status().as_u16();
            // 200 (issued) or 400 (the CA backend declines composite ML-DSA —
            // see issue #13). A 401 would mean the test, not the server, is
            // broken, and a 5xx is never acceptable.
            assert!(
                resp_status == 200 || resp_status == 400,
                "composite enrollment should return 200 or 400, got: {resp_status}"
            );
        }
        _ => {
            eprintln!("SKIP: composite key algorithm mldsa44_p256 not supported by this OpenSSL");
        }
    }
}

// ── CSR Attributes with PQC OIDs ────────────────────────────────────────────

/// /csrattrs returns the PQC algorithm OIDs it is configured with.
///
/// This test needs no PQC support from OpenSSL: it configures the attribute
/// and reads back what the server publishes. The earlier version accepted
/// "200 or 204" on a server configured with no attributes at all, so it held
/// no evidence about PQC OIDs despite its name.
#[tokio::test]
async fn csrattrs_pqc_oids() {
    // ML-DSA-65, FIPS 204 / RFC 9881: 2.16.840.1.101.3.4.3.18.
    const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";
    const ML_DSA_65_DER: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];

    let mut config = common::test_config();
    config.est.csr_attributes = vec![ML_DSA_65_OID.to_string()];
    let server = TestServer::start_with_config(config).await;
    let client = TestClient::new(&server.base_url());

    let resp = client.est_get("csrattrs").await;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = resp.text().await.expect("csrattrs body readable");

    assert_eq!(
        status, 200,
        "with an attribute configured /csrattrs must return 200, got {status}"
    );
    assert!(
        content_type.contains("application/csrattrs"),
        "RFC 7030 §4.5.2 requires application/csrattrs, got: {content_type}"
    );

    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            body.chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>(),
        )
        .expect("csrattrs body must be base64");
    assert!(
        der.windows(ML_DSA_65_DER.len()).any(|w| w == ML_DSA_65_DER),
        "the published attributes must encode {ML_DSA_65_OID}, got {der:02x?}"
    );
}
