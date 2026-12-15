//! Encrypted private-key delivery on the plain EST transport.
//!
//! RFC 7030 §4.4.2 allows the server-generated private key to be returned
//! either as cleartext `application/pkcs8` inside the TLS tunnel or wrapped
//! for the requester. Only the CMS-EST layer could do the latter; plain
//! `/serverkeygen` always emitted cleartext, and the string
//! "server-generated-key" did not appear anywhere in the tree.

#[allow(dead_code)]
mod common;

use base64::Engine as _;
use openssl::pkey::PKey;
use openssl::x509::X509;

struct Case {
    response: axum::response::Response,
    client_key: PKey<openssl::pkey::Private>,
    client_cert: X509,
}

async fn run(encrypt: bool, with_client_cert: bool) -> Result<Case, kipuka::error::KipukaError> {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("enc-ca.pem");
    let mut config: kipuka::config::Config = toml::from_str(&format!(
        r#"
        [database]
        url="sqlite::memory:"
        run_migrations=true
        [ca]
        key_file="/dev/null"
        cert_file="/dev/null"
        [est]
        serverkeygen=true
        serverkeygen_encrypt_key={encrypt}
        [ocsp]
        enabled=false
    "#
    ))
    .unwrap();
    config.cas[0].key_file = key_file.to_string_lossy().into_owned();
    let server = common::TestServer::start_with_config(config).await;
    std::fs::write(&key_file, &server.ca.key_pem).unwrap();
    std::mem::forget(directory);

    let (client_pem, client_key_pem, _) = common::pki::generate_client_cert(
        "enc-skg-client",
        &server.ca.cert_pem,
        &server.ca.key_pem,
        1,
    );
    let client_cert = X509::from_pem(&client_pem).unwrap();
    let client_key = PKey::private_key_from_pem(&client_key_pem).unwrap();

    let template_key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut request = openssl::x509::X509Req::builder().unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "enc-skg.example.test")
        .unwrap();
    request.set_subject_name(&name.build()).unwrap();
    request.set_pubkey(&template_key).unwrap();
    request
        .sign(&template_key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let csr = request.build().to_der().unwrap();

    let mut identity = kipuka::auth::AuthResult::anonymous();
    identity.identity = "enc-skg-client".into();
    identity.method = kipuka::auth::AuthMethod::Mtls;
    if with_client_cert {
        identity.client_cert_der = Some(client_cert.to_der().unwrap());
    }

    let response = kipuka::routes::serverkeygen::post_serverkeygen(
        kipuka::auth::EstAuth(identity),
        kipuka::routes::LabelExtractor::resolve(&server.state, None).unwrap(),
        axum::extract::State(server.state.clone()),
        base64::engine::general_purpose::STANDARD
            .encode(&csr)
            .into(),
    )
    .await?;

    Ok(Case {
        response,
        client_key,
        client_cert,
    })
}

/// Split the multipart body into (headers, decoded body) pairs.
async fn parts(response: axum::response::Response) -> Vec<(String, Vec<u8>)> {
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let mime = String::from_utf8(body.to_vec()).unwrap();
    let boundary = mime.lines().find(|l| l.starts_with("--")).unwrap().trim();
    mime.split(boundary)
        .filter_map(|part| {
            let (headers, body) = part.split_once("\r\n\r\n")?;
            let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(cleaned)
                .ok()?;
            Some((headers.to_string(), der))
        })
        .collect()
}

#[tokio::test]
async fn default_delivery_is_cleartext_pkcs8() {
    let case = run(false, true).await.unwrap();
    let parts = parts(case.response).await;
    let key_part = parts
        .iter()
        .find(|(h, _)| h.contains("application/pkcs8"))
        .expect("default delivery must use application/pkcs8");
    PKey::private_key_from_pkcs8(&key_part.1).expect("must be a PKCS#8 PrivateKeyInfo");
    assert!(
        !parts
            .iter()
            .any(|(h, _)| h.contains("server-generated-key")),
        "the encrypted media type must not appear when encryption is off"
    );
}

#[tokio::test]
async fn enabling_encryption_wraps_the_key_for_the_requester() {
    let case = run(true, true).await.unwrap();
    let client_key = case.client_key;
    let client_cert = case.client_cert;
    let parts = parts(case.response).await;

    let key_part = parts
        .iter()
        .find(|(h, _)| h.contains("server-generated-key"))
        .expect("the key part must be declared as server-generated-key (RFC 7030 §4.4.2)");
    assert!(
        !parts.iter().any(|(h, _)| h.contains("application/pkcs8")),
        "no cleartext PKCS#8 part may remain alongside the encrypted one"
    );

    // The part must be a real EnvelopedData the requester can open.
    let cms = openssl::cms::CmsContentInfo::from_der(&key_part.1)
        .expect("the key part must be a CMS ContentInfo");
    let decrypted = cms
        .decrypt(&client_key, &client_cert)
        .expect("the requester must be able to decrypt the key with its own certificate");

    let recovered = PKey::private_key_from_pkcs8(&decrypted).expect("the plaintext must be PKCS#8");

    // And it must be the key that was actually certified.
    let cert_part = parts
        .iter()
        .find(|(h, _)| h.contains("pkcs7-mime") && h.contains("certs-only"))
        .expect("certificate part");
    let pkcs7 = openssl::pkcs7::Pkcs7::from_der(&cert_part.1).unwrap();
    let certs = pkcs7.signed().unwrap().certificates().unwrap();
    assert!(
        recovered.public_eq(&certs[0].public_key().unwrap()),
        "the encrypted key must match the issued certificate"
    );
}

/// The policy must fail closed: no recipient certificate means no cleartext
/// fallback.
#[tokio::test]
async fn encryption_without_a_client_certificate_is_refused() {
    let err = match run(true, false).await {
        Err(e) => e,
        Ok(_) => panic!("a key-encryption policy with no recipient key must be refused"),
    };
    assert!(
        matches!(err, kipuka::error::KipukaError::Forbidden(_)),
        "expected a policy refusal, got {err:?}"
    );
}
