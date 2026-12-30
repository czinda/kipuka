//! `[est].require_san`: whether a CSR, and a TLS client certificate, must carry
//! a subjectAltName. Unset keeps the behavior from before the setting existed.
//! The TLS cases need OpenSSL 3.5 or later.

#[path = "common/pqc.rs"]
mod pqc;

use std::time::Duration;

use kipuka::auth::enroll_authz::{EnrollAuthzPolicy, authorize_csr_der};
use kipuka::config::{ClientAuthMode, EstConfig, TlsConfig};
use openssl::pkey::PKey;
use openssl::ssl::{SslConnector, SslFiletype, SslMethod};
use pqc::Pki;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn require_san_is_unset_by_default() {
    let parsed: EstConfig = toml::from_str("").unwrap();
    assert_eq!(parsed.require_san, None);
    assert_eq!(EstConfig::default().require_san, None);
    let parsed: EstConfig = toml::from_str("require_san = true").unwrap();
    assert_eq!(parsed.require_san, Some(true));
    let parsed: EstConfig = toml::from_str("require_san = false").unwrap();
    assert_eq!(parsed.require_san, Some(false));
}

/// A P-256 CSR for `CN=device.example.test`, with a dNSName SAN if given.
fn csr(san: Option<&str>) -> Vec<u8> {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut request = openssl::x509::X509Req::builder().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "device.example.test")
        .unwrap();
    request.set_subject_name(&name.build()).unwrap();
    request.set_pubkey(&key).unwrap();
    if let Some(san) = san {
        let san = openssl::x509::extension::SubjectAlternativeName::new()
            .dns(san)
            .build(&request.x509v3_context(None))
            .unwrap();
        let mut extensions = openssl::stack::Stack::new().unwrap();
        extensions.push(san).unwrap();
        request.add_extensions(&extensions).unwrap();
    }
    request
        .sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    request.build().to_der().unwrap()
}

fn policy(require_san: bool) -> EnrollAuthzPolicy<'static> {
    EnrollAuthzPolicy {
        require_san,
        require_cn_match: false,
        require_san_match: false,
        permitted_dns_names: &[],
        permitted_ip_addresses: &[],
        permitted_emails: &[],
    }
}

#[test]
fn require_san_rejects_a_csr_without_a_san() {
    let reason = authorize_csr_der(&csr(None), "anyone", &policy(true)).unwrap_err();
    assert!(reason.contains("subjectAltName"), "{reason}");
    // No identity is needed: this is about the CSR, not about who sent it.
    authorize_csr_der(&csr(None), "", &policy(true)).unwrap_err();

    authorize_csr_der(&csr(Some("device.example.test")), "anyone", &policy(true)).unwrap();
    authorize_csr_der(&csr(Some("device.example.test")), "", &policy(true)).unwrap();
}

#[test]
fn without_require_san_a_csr_needs_no_san() {
    authorize_csr_der(&csr(None), "anyone", &policy(false)).unwrap();
}

/// Turning `require_san` off does not loosen `require_san_match`, which needs
/// the identity in a SAN and so needs a SAN.
#[test]
fn require_san_match_still_needs_a_san_when_require_san_is_off() {
    let policy = EnrollAuthzPolicy {
        require_san_match: true,
        ..policy(false)
    };
    authorize_csr_der(&csr(None), "device.example.test", &policy).unwrap_err();
    authorize_csr_der(
        &csr(Some("device.example.test")),
        "device.example.test",
        &policy,
    )
    .unwrap();
}

// ── TLS client certificates ──────────────────────────────────────────────────

/// A listener with a classical server key that trusts an ML-DSA root and a
/// classical root, and four client identities: `pq-san`, `pq-bare`, `ec-san`
/// and `ec-bare`. The `bare` ones have no subjectAltName.
fn tls_fixture() -> (Pki, TlsConfig) {
    let pki = Pki::new();
    pki.classical_ca();
    pki.leaf("ec-ca", "server", "serverAuth", "EC", true);
    pki.leaf("ca", "pq-san", "clientAuth", "ML-DSA-65", true);
    pki.leaf("ca", "pq-bare", "clientAuth", "ML-DSA-65", false);
    pki.leaf("ec-ca", "ec-san", "clientAuth", "EC", true);
    pki.leaf("ec-ca", "ec-bare", "clientAuth", "EC", false);
    let config = TlsConfig {
        enabled: true,
        cert_file: pki.file("server.pem"),
        key_file: pki.file("server.key"),
        ca_file: pki.file("both-cas.pem"),
        client_auth: ClientAuthMode::Required,
        ..Default::default()
    };
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    (pki, config)
}

/// One handshake and one echoed byte as `identity`.
async fn connect(
    pki: &Pki,
    config: &TlsConfig,
    require_san: Option<bool>,
    identity: &str,
) -> Result<(), String> {
    let acceptor = kipuka::tls::build_tls_acceptor_with(config, None, require_san).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut tls = acceptor.accept(socket).await.map_err(|e| e.to_string())?;
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
        tls.write_all(&byte).await.map_err(|e| e.to_string())?;
        tls.flush().await.map_err(|e| e.to_string())
    });

    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_ca_file(pki.path("ec-ca.pem")).unwrap();
    connector
        .set_certificate_chain_file(pki.path(&format!("{identity}.pem")))
        .unwrap();
    connector
        .set_private_key_file(pki.path(&format!("{identity}.key")), SslFiletype::PEM)
        .unwrap();
    let connector = connector.build();
    let client = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let socket = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = connector
            .connect("server.example.test", socket)
            .map_err(|e| e.to_string())?;
        tls.write_all(b"x").map_err(|e| e.to_string())?;
        let mut echo = [0u8; 1];
        tls.read_exact(&mut echo).map_err(|e| e.to_string())
    })
    .await
    .unwrap();
    let server = server.await.unwrap();
    client?;
    server
}

/// Unset: an ML-DSA client certificate needs a SAN and a classical one does
/// not, exactly as before the setting existed.
#[tokio::test]
async fn unset_keeps_the_san_rule_for_ml_dsa_client_certificates_only() {
    if !pqc::available() {
        return;
    }
    let (pki, config) = tls_fixture();
    for identity in ["pq-san", "ec-san", "ec-bare"] {
        connect(&pki, &config, None, identity)
            .await
            .unwrap_or_else(|e| panic!("{identity}: {e}"));
    }
    connect(&pki, &config, None, "pq-bare").await.unwrap_err();
}

#[tokio::test]
async fn require_san_false_accepts_an_ml_dsa_client_certificate_without_a_san() {
    if !pqc::available() {
        return;
    }
    let (pki, config) = tls_fixture();
    for identity in ["pq-bare", "pq-san", "ec-bare", "ec-san"] {
        connect(&pki, &config, Some(false), identity)
            .await
            .unwrap_or_else(|e| panic!("{identity}: {e}"));
    }
}

#[tokio::test]
async fn require_san_true_rejects_any_client_certificate_without_a_san() {
    if !pqc::available() {
        return;
    }
    let (pki, config) = tls_fixture();
    for identity in ["pq-san", "ec-san"] {
        connect(&pki, &config, Some(true), identity)
            .await
            .unwrap_or_else(|e| panic!("{identity}: {e}"));
    }
    for identity in ["pq-bare", "ec-bare"] {
        connect(&pki, &config, Some(true), identity)
            .await
            .unwrap_err();
    }
}
