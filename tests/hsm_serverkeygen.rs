//! HSM-backed server-side key generation against a real PKCS#11 token.
//!
//! # Why this is ignored by default
//!
//! The PKCS#11 calls in `kipuka_hsm::subscriber` cannot be exercised in CI:
//! Kryoptic requires OpenSSL 3.2 or later to build and the build container
//! ships 3.0.13, so no soft token is available there. The RFC 5649 unwrap these
//! tests depend on *is* covered in CI, against the NIST CAVS KWP-AD vectors in
//! `kipuka-hsm`'s `kwp` module.
//!
//! # Running it
//!
//! On a host with a current Kryoptic (or any PKCS#11 token supporting
//! `CKM_AES_KEY_GEN`, `CKM_AES_KEY_WRAP_PAD` and RSA/EC key-pair generation):
//!
//! ```sh
//! export KRYOPTIC_CONF=/tmp/kryoptic/token.sql
//! export KIPUKA_HSM_LIBRARY=/usr/local/lib/libkryoptic_pkcs11.so
//! export KIPUKA_HSM_PIN=1234               # defaults to 1234
//! export KIPUKA_HSM_TOKEN_LABEL=kipuka     # optional; first slot otherwise
//! cargo test --test hsm_serverkeygen -- --ignored --nocapture
//! ```
//!
//! Until this passes against a token, treat HSM-backed `/serverkeygen` as
//! implemented but unverified.

use kipuka_hsm::key::{EcdsaCurve, KeyAlgorithm};

struct TokenUnderTest {
    context: kipuka_hsm::HsmContext,
}

fn token() -> Option<TokenUnderTest> {
    let library = std::env::var("KIPUKA_HSM_LIBRARY").ok()?;
    let pin = std::env::var("KIPUKA_HSM_PIN").unwrap_or_else(|_| "1234".to_string());

    let pkcs11 = kipuka_hsm::Pkcs11Context::new(&library)
        .unwrap_or_else(|e| panic!("could not load PKCS#11 library {library}: {e}"));

    let slot = match std::env::var("KIPUKA_HSM_TOKEN_LABEL") {
        Ok(label) => kipuka_hsm::HsmSlot::find_by_label(&pkcs11, &label)
            .unwrap_or_else(|e| panic!("token label {label} not found: {e}")),
        Err(_) => kipuka_hsm::HsmSlot::find_first_slot(&pkcs11)
            .unwrap_or_else(|e| panic!("no slot with a token present: {e}")),
    };

    let session = slot
        .open_rw_session()
        .unwrap_or_else(|e| panic!("could not open a session: {e}"));
    slot.login(&session, &pin)
        .unwrap_or_else(|e| panic!("login failed: {e}"));

    let provider = kipuka_hsm::providers::HsmProvider::Kryoptic;
    Some(TokenUnderTest {
        context: kipuka_hsm::HsmContext::new(pkcs11, provider, slot, session),
    })
}

/// The key must come back usable, and its public half must match the SPKI the
/// certificate will be issued over.
fn assert_key_is_coherent(generated: &kipuka_hsm::subscriber::SubscriberKey) {
    let key = openssl::pkey::PKey::private_key_from_pkcs8(&generated.private_key_pkcs8_der)
        .expect("the wrapped-out key must be a valid PKCS#8 PrivateKeyInfo");
    let spki = openssl::pkey::PKey::public_key_from_der(&generated.public_key_spki_der)
        .expect("the reported SPKI must parse");
    assert!(
        key.public_eq(&spki),
        "the exported private key and the reported SPKI must be the same key pair"
    );
    assert!(
        generated.token_key_destroyed,
        "the token must destroy its copy of the key"
    );
}

#[test]
#[ignore = "requires a PKCS#11 token; set KIPUKA_HSM_LIBRARY (see module docs)"]
fn rsa_subscriber_key_is_generated_in_the_token_and_wrapped_out() {
    let Some(token) = token() else {
        eprintln!("SKIP: KIPUKA_HSM_LIBRARY is not set");
        return;
    };

    let generated = token
        .context
        .generate_subscriber_key(KeyAlgorithm::Rsa(2048))
        .expect("RSA-2048 subscriber key generation must succeed");

    assert_key_is_coherent(&generated);
    assert_eq!(
        openssl::pkey::PKey::private_key_from_pkcs8(&generated.private_key_pkcs8_der)
            .unwrap()
            .bits(),
        2048
    );
}

#[test]
#[ignore = "requires a PKCS#11 token; set KIPUKA_HSM_LIBRARY (see module docs)"]
fn ec_subscriber_key_is_generated_in_the_token_and_wrapped_out() {
    let Some(token) = token() else {
        eprintln!("SKIP: KIPUKA_HSM_LIBRARY is not set");
        return;
    };

    for curve in [EcdsaCurve::P256, EcdsaCurve::P384] {
        let generated = token
            .context
            .generate_subscriber_key(KeyAlgorithm::Ecdsa(curve))
            .unwrap_or_else(|e| panic!("{curve:?} subscriber key generation failed: {e}"));
        assert_key_is_coherent(&generated);
    }
}

/// Two enrollments must not receive the same key.
#[test]
#[ignore = "requires a PKCS#11 token; set KIPUKA_HSM_LIBRARY (see module docs)"]
fn each_generation_produces_a_distinct_key() {
    let Some(token) = token() else {
        eprintln!("SKIP: KIPUKA_HSM_LIBRARY is not set");
        return;
    };

    let first = token
        .context
        .generate_subscriber_key(KeyAlgorithm::Ecdsa(EcdsaCurve::P256))
        .unwrap();
    let second = token
        .context
        .generate_subscriber_key(KeyAlgorithm::Ecdsa(EcdsaCurve::P256))
        .unwrap();

    assert_ne!(
        first.public_key_spki_der, second.public_key_spki_der,
        "consecutive subscriber keys must differ"
    );
}

/// Post-quantum subscriber keys are explicitly refused on this path rather
/// than silently falling back to software.
#[test]
#[ignore = "requires a PKCS#11 token; set KIPUKA_HSM_LIBRARY (see module docs)"]
fn post_quantum_subscriber_keys_are_refused_with_a_clear_error() {
    let Some(token) = token() else {
        eprintln!("SKIP: KIPUKA_HSM_LIBRARY is not set");
        return;
    };

    let message = match token
        .context
        .generate_subscriber_key(KeyAlgorithm::MlKem(kipuka_hsm::key::MlKemLevel::L5))
    {
        Err(e) => e.to_string(),
        Ok(_) => panic!("ML-KEM must be refused on the HSM subscriber path"),
    };
    assert!(
        message.contains("ML") || message.contains("post-quantum"),
        "the refusal should name the algorithm: {message}"
    );
}
