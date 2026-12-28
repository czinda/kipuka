//! `tls.pqc_only` with both TLS keys on a real PKCS#11 token: the ML-DSA-65
//! server key and the ML-DSA-65 Dogtag agent key, from one module login.
//!
//! Ignored by default for the reason given in `hsm_serverkeygen.rs`: CI has no
//! token. Run it on a host with Kryoptic (or another PKCS#11 3.2 token with
//! ML-DSA) and OpenSSL 3.5 or later:
//!
//! ```sh
//! export KRYOPTIC_CONF=/tmp/kryoptic/token.conf
//! export KIPUKA_HSM_LIBRARY=/usr/lib64/pkcs11/libkryoptic_pkcs11.so
//! export KIPUKA_HSM_PIN=1234               # defaults to 1234
//! export KIPUKA_HSM_TOKEN_LABEL=kipuka     # required
//! cargo test --test hsm_tls -- --ignored --nocapture
//! ```
//!
//! It adds two key pairs to the token and destroys them if it passes.

#[path = "common/pqc.rs"]
mod pqc;

use std::sync::Arc;
use std::time::Duration;

use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, MlDsaParameterSetType, ObjectClass};
use kipuka::config::{ClientAuthMode, Config, TlsConfig};
use kipuka_dogtag::DogtagClient;
use kipuka_hsm::{HsmContext, HsmSlot, Pkcs11Context};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod};
use pqc::{Pki, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// DER SubjectPublicKeyInfo up to the 1952-byte ML-DSA-65 key.
const ML_DSA_65_SPKI: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// Generate a key on the token and certify it as `<name>.pem`.
fn token_key(slot: &HsmSlot, pki: &Pki, label: &str, name: &str, usage: &str) {
    // Generated here because no `HsmProvider` table advertises ML-DSA yet.
    // Only the attributes a TLS signing key needs, as a deployment would ask.
    let attributes = [
        Attribute::Token(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::ParameterSet(MlDsaParameterSetType::ML_DSA_65.into()),
    ];
    let public_template = [&attributes[..], &[Attribute::Verify(true)]].concat();
    let private_template = [
        &attributes[..],
        &[
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Sign(true),
        ],
    ]
    .concat();
    let session = slot.open_rw_session().unwrap();
    session
        .generate_key_pair(
            &Mechanism::MlDsaKeyPairGen,
            &public_template,
            &private_template,
        )
        .unwrap();

    let public = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .unwrap();
    let Some(Attribute::Value(value)) = session
        .get_attributes(public[0], &[AttributeType::Value])
        .unwrap()
        .pop()
    else {
        panic!("the token did not return the public key");
    };
    let spki = [ML_DSA_65_SPKI, &value].concat();
    let pem = openssl::pkey::PKey::public_key_from_der(&spki)
        .unwrap()
        .public_key_to_pem()
        .unwrap();
    std::fs::write(pki.path(&format!("{name}.pub")), pem).unwrap();
    pki.issue(
        name,
        usage,
        &[
            "-new",
            "-subj",
            &format!("/CN={name}.example.test"),
            "-force_pubkey",
            &format!("{name}.pub"),
        ],
    );
}

fn destroy(slot: &HsmSlot, labels: &[&str]) {
    let session = slot.open_rw_session().unwrap();
    for label in labels {
        for object in session
            .find_objects(&[Attribute::Label(label.as_bytes().to_vec())])
            .unwrap()
        {
            session.destroy_object(object).unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "requires a PKCS#11 token; set KIPUKA_HSM_LIBRARY (see module docs)"]
async fn server_and_agent_ml_dsa_keys_sign_from_the_token() {
    let Ok(library) = std::env::var("KIPUKA_HSM_LIBRARY") else {
        eprintln!("SKIP: KIPUKA_HSM_LIBRARY is not set");
        return;
    };
    let pin = std::env::var("KIPUKA_HSM_PIN").unwrap_or_else(|_| "1234".to_string());
    let token = std::env::var("KIPUKA_HSM_TOKEN_LABEL").expect("KIPUKA_HSM_TOKEN_LABEL");

    // One module initialization and one login, as in the server.
    let context = Pkcs11Context::new(&library).unwrap();
    let slot = HsmSlot::find_by_label(&context, &token).unwrap();
    let session = slot.open_rw_session().unwrap();
    slot.login(&session, &pin).unwrap();

    let pki = Pki::new();
    let server_label = format!("tls-server-{}", std::process::id());
    let agent_label = format!("dogtag-agent-{}", std::process::id());
    // `server.pem` is the OpenSSL mock Dogtag's certificate, so the token
    // server certificate is `est.pem`.
    token_key(&slot, &pki, &server_label, "est", "serverAuth");
    token_key(&slot, &pki, &agent_label, "agent", "clientAuth");
    let hsm = Arc::new(HsmContext::new(
        context,
        kipuka_hsm::providers::HsmProvider::Kryoptic,
        slot,
        session,
    ));
    let uri = |label: &str| format!("pkcs11:token={token};object={label};type=private");

    // ── Inbound: an OpenSSL client against the production acceptor ────────
    let acceptor = kipuka::tls::build_tls_acceptor(
        &TlsConfig {
            enabled: true,
            cert_file: pki.file("est.pem"),
            key_file: uri(&server_label),
            ca_file: pki.file("ca.pem"),
            client_auth: ClientAuthMode::Required,
            pqc_only: true,
            ..Default::default()
        },
        Some(&hsm),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(socket).await.unwrap();
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).await.unwrap();
        tls.write_all(&byte).await.unwrap();
        tls.flush().await.unwrap();
    });
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_ca_file(pki.path("ca.pem")).unwrap();
    connector
        .set_certificate_chain_file(pki.path("client.pem"))
        .unwrap();
    connector
        .set_private_key_file(pki.path("client.key"), SslFiletype::PEM)
        .unwrap();
    connector.set_groups_list("X25519MLKEM768").unwrap();
    let connector = connector.build();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let socket = std::net::TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut tls = connector.connect("est.example.test", socket).unwrap();
        tls.write_all(b"x").unwrap();
        let mut echo = [0u8; 1];
        tls.read_exact(&mut echo).unwrap();
    })
    .await
    .unwrap();
    server.await.unwrap();

    // ── Outbound: the configured Dogtag client against OpenSSL ────────────
    let addr = serve(&pki, "X25519MLKEM768");
    let config: Config = toml::from_str(&format!(
        r#"
        [tls]
        pqc_only = true

        [[ca]]
        id = "main"
        cert_file = "{ca}"
        key_file = "unused"

        [dogtag]
        ca_url = "https://{addr}"
        agent_cert_file = "{agent}"
        agent_key_file = "{key}"
        ca_cert_file = "{ca}"
        profile_id = "caServerCert"
        "#,
        ca = pki.file("ca.pem"),
        agent = pki.file("agent.pem"),
        key = uri(&agent_label),
    ))
    .unwrap();
    let tls = kipuka::ca::dogtag_tls(&config, Some(&hsm)).unwrap();
    assert!(tls.agent_key.is_some());
    let client = DogtagClient::with_tls(config.dogtag.as_ref().unwrap(), &tls).unwrap();
    assert!(client.health_check().await.unwrap());

    // ── A certificate for a different key must fail at startup ────────────
    let mut wrong = config.clone();
    wrong.dogtag.as_mut().unwrap().agent_cert_file = pki.file("est.pem");
    assert!(kipuka::ca::dogtag_tls(&wrong, Some(&hsm)).is_err());

    let slot = HsmSlot::find_by_label(&hsm.context, &token).unwrap();
    destroy(&slot, &[&server_label, &agent_label]);
}
