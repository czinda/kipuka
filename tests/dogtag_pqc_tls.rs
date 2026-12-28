//! The Dogtag client's mutual TLS against an OpenSSL server that presents an
//! ML-DSA-65 certificate, requires one from the client, and accepts only
//! `X25519MLKEM768`. Needs OpenSSL 3.5 or later.

#[path = "common/pqc.rs"]
mod pqc;

use std::net::SocketAddr;

use kipuka_dogtag::{DogtagClient, DogtagConfig, DogtagTls, KraClient};
use pqc::{Pki, serve};
use rustls::pki_types::{PrivateKeyDer, pem::PemObject};

fn config(pki: &Pki, addr: SocketAddr, agent_key: &str) -> DogtagConfig {
    let mut config: DogtagConfig = toml::from_str(&format!(
        r#"
        ca_url = "https://{addr}"
        kra_url = "https://{addr}"
        agent_cert_file = "{cert}"
        agent_key_file = "{agent_key}"
        ca_cert_file = "{ca}"
        profile_id = "caServerCert"
        "#,
        cert = pki.file("client.pem"),
        ca = pki.file("ca.pem"),
    ))
    .unwrap();
    config.retry_max = 0;
    config
}

const PQC: DogtagTls = DogtagTls {
    pqc_only: true,
    agent_key: None,
};

#[tokio::test]
async fn pqc_only_client_authenticates_with_an_ml_dsa_agent_key_file() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let addr = serve(&pki, "X25519MLKEM768");
    let config = config(&pki, addr, &pki.file("client.key"));

    let client = DogtagClient::with_tls(&config, &PQC).unwrap();
    assert!(client.health_check().await.unwrap());
    KraClient::with_tls(&config, &PQC).unwrap();
}

/// The path a PKCS#11 agent key takes: a signer instead of a key file. A
/// software signer stands in for the token.
#[tokio::test]
async fn an_agent_signer_replaces_the_key_file() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let addr = serve(&pki, "X25519MLKEM768");
    let config = config(&pki, addr, "pkcs11:object=dogtag-agent;type=private");
    let key = PrivateKeyDer::from_pem_file(pki.path("client.key")).unwrap();
    let tls = DogtagTls {
        pqc_only: true,
        agent_key: Some(rustls_native_ossl::sign::any_supported_type(&key).unwrap()),
    };

    let client = DogtagClient::with_tls(&config, &tls).unwrap();
    assert!(client.health_check().await.unwrap());
}

#[tokio::test]
async fn pqc_only_client_refuses_a_classical_only_server() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let addr = serve(&pki, "X25519");
    let config = config(&pki, addr, &pki.file("client.key"));

    let client = DogtagClient::with_tls(&config, &PQC).unwrap();
    assert!(!client.health_check().await.unwrap());
}

#[test]
fn unsafe_or_unusable_settings_are_refused_instead_of_falling_back() {
    if !pqc::available() {
        return;
    }
    let pki = Pki::new();
    let addr = "127.0.0.1:1".parse().unwrap();
    let base = config(&pki, addr, &pki.file("client.key"));

    let mut insecure = base.clone();
    insecure.accept_invalid_certs = true;
    let mut plaintext = base.clone();
    plaintext.ca_url = "http://127.0.0.1:1".parse().unwrap();
    plaintext.username = Some("synthetic".into());
    plaintext.password = Some("synthetic".into());
    for config in [insecure, plaintext] {
        assert!(DogtagClient::with_tls(&config, &PQC).is_err());
    }

    // A pkcs11: URI without a token signer is never read as a file name.
    let token = config(&pki, addr, "pkcs11:object=dogtag-agent");
    for tls in [PQC, DogtagTls::default()] {
        let error = DogtagClient::with_tls(&token, &tls).err().unwrap();
        assert!(error.to_string().contains("PKCS#11"), "{error}");
    }
}
