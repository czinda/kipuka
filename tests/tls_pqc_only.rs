//! `[tls].pqc_only` through the production acceptor, with independent OpenSSL
//! and rustls clients. Needs OpenSSL 3.5 or later.

#[path = "common/pqc.rs"]
mod pqc;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kipuka::config::{ClientAuthMode, TlsConfig};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVersion};
use pqc::Pki;
use rustls::NamedGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn config(pki: &Pki, pqc_only: bool) -> TlsConfig {
    TlsConfig {
        enabled: true,
        cert_file: pki.file("server.pem"),
        key_file: pki.file("server.key"),
        ca_file: pki.file("ca.pem"),
        client_auth: ClientAuthMode::Required,
        pqc_only,
        ..Default::default()
    }
}

/// Accept one connection and echo one byte.
async fn serve(config: &TlsConfig) -> (SocketAddr, tokio::task::JoinHandle<Result<(), String>>) {
    let acceptor = kipuka::tls::build_tls_acceptor(config, None).unwrap();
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
    (addr, server)
}

/// An OpenSSL client restricted to `groups` and, optionally, a protocol ceiling.
async fn openssl_client(
    pki: &Pki,
    config: &TlsConfig,
    groups: &str,
    max: Option<SslVersion>,
) -> Result<SslVersion, String> {
    let (addr, server) = serve(config).await;
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_ca_file(pki.path("ca.pem")).unwrap();
    connector
        .set_certificate_chain_file(pki.path("client.pem"))
        .unwrap();
    connector
        .set_private_key_file(pki.path("client.key"), SslFiletype::PEM)
        .unwrap();
    connector.set_groups_list(groups).unwrap();
    connector.set_max_proto_version(max).unwrap();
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
        tls.read_exact(&mut echo).map_err(|e| e.to_string())?;
        Ok::<_, String>(tls.ssl().version2().unwrap())
    })
    .await
    .unwrap();
    let server = server.await.unwrap();
    let version = client?;
    server?;
    Ok(version)
}

#[tokio::test]
async fn pqc_only_negotiates_the_hybrid_group_with_ml_dsa_on_both_sides() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let (addr, server) = serve(&config(&pki, true)).await;

    let pem = |name| {
        CertificateDer::pem_file_iter(pki.path(name))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    // A client offering every group the provider has: the server must pick
    // the hybrid one.
    let provider = rustls_native_ossl::default_provider();
    assert!(provider.kx_groups.len() > 1);
    let verifier = rustls_native_ossl::OsslServerCertVerifier::builder(&pem("ca.pem"))
        .unwrap()
        .build();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(
            pem("client.pem"),
            PrivateKeyDer::from_pem_file(pki.path("client.key")).unwrap(),
        )
        .unwrap();
    let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
        .connect(ServerName::try_from("server.example.test").unwrap(), socket)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    tls.write_all(b"x").await.unwrap();
    tls.flush().await.unwrap();
    let mut echo = [0u8; 1];
    tls.read_exact(&mut echo).await.unwrap();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn pqc_only_refuses_classical_key_exchange_and_tls_1_2() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let config = config(&pki, true);

    assert_eq!(
        openssl_client(&pki, &config, "X25519MLKEM768", None)
            .await
            .unwrap(),
        SslVersion::TLS1_3
    );
    openssl_client(&pki, &config, "X25519", None)
        .await
        .unwrap_err();
    openssl_client(&pki, &config, "P-256:P-384:MLKEM768", None)
        .await
        .unwrap_err();
    openssl_client(
        &pki,
        &config,
        "X25519MLKEM768:X25519",
        Some(SslVersion::TLS1_2),
    )
    .await
    .unwrap_err();
}

/// The switch is opt-in: without it the listener offers what it always did.
#[tokio::test]
async fn the_default_listener_has_no_post_quantum_group_and_keeps_tls_1_2() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    // A classical server key, which the default provider can load.
    pqc::openssl(
        pki.dir.path(),
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-noenc",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            "/CN=server.example.test",
        ],
    );
    pki.issue("server", "serverAuth", &["-req", "-in", "server.csr"]);
    let config = TlsConfig {
        client_auth: ClientAuthMode::None,
        ..config(&pki, false)
    };
    // Ignore an earlier installation by another test in this process.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    assert_eq!(
        // P-256 is listed so that the client accepts the server's EC key.
        openssl_client(&pki, &config, "X25519:P-256", Some(SslVersion::TLS1_2))
            .await
            .unwrap(),
        SslVersion::TLS1_2
    );
    openssl_client(&pki, &config, "X25519MLKEM768", None)
        .await
        .unwrap_err();
}

#[test]
fn pqc_only_is_off_by_default_and_validated() {
    let parsed: TlsConfig = toml::from_str("").unwrap();
    assert!(!parsed.pqc_only);
    let parsed: TlsConfig = toml::from_str("pqc_only = true").unwrap();
    assert!(parsed.pqc_only);

    let valid = TlsConfig {
        enabled: true,
        cert_file: "cert".into(),
        key_file: "key".into(),
        ca_file: "ca".into(),
        pqc_only: true,
        ..Default::default()
    };
    // The default minimum of 1.2 is raised to 1.3.
    valid.validate().unwrap();
    for bad in [
        TlsConfig {
            max_protocol: "1.2".into(),
            ..valid.clone()
        },
        TlsConfig {
            enabled: false,
            ..valid.clone()
        },
    ] {
        assert!(bad.validate().unwrap_err().contains("pqc_only"));
    }
}
