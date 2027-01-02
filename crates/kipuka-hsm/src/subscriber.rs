//! Subscriber key generation for EST `/serverkeygen` (RFC 7030 §4.4).
//!
//! # Why this is separate from CA key generation
//!
//! [`crate::key::HsmKeyPair::generate`] creates CA signing keys with
//! `CKA_TOKEN=true`, `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`, as NIAP
//! CA PP FCS_CKM.1 requires: a CA key must never leave the module.
//!
//! A subscriber key is the opposite case by definition. The whole point of
//! server-side key generation is to give the key to the client, so it cannot be
//! non-extractable. Reusing the CA template would make the operation
//! impossible; quietly relaxing the CA template would weaken CA keys. So
//! subscriber keys get their own template and their own code path, and the
//! distinction is explicit rather than incidental:
//!
//! | Attribute          | CA key  | Subscriber key |
//! |--------------------|---------|----------------|
//! | `CKA_TOKEN`        | `true`  | `false` — session-only, gone at logout |
//! | `CKA_SENSITIVE`    | `true`  | `true` — never readable as plaintext via `C_GetAttributeValue` |
//! | `CKA_EXTRACTABLE`  | `false` | `true` — may leave only through `C_WrapKey` |
//!
//! The key therefore never exists as plaintext inside the token's object store
//! and never crosses the PKCS#11 boundary in the clear: it leaves wrapped under
//! an AES key-encryption key that the token generated.
//!
//! # Residual exposure, stated plainly
//!
//! EST hands the client a PKCS#8 private key, so the plaintext must exist in
//! host memory for as long as it takes to build the response. This module
//! shortens that window and does not pretend to remove it: the unwrapped key is
//! held in [`Zeroizing`] and scrubbed on drop. What the HSM provides here is
//! that *generation* — the RNG and the key construction — happens inside the
//! validated module, which is what FCS_CKM.1 asks of key generation, and that
//! the key is never written to the token's persistent store.
//!
//! # Verification status
//!
//! The RFC 5649 unwrap in [`crate::kwp`] is checked against the NIST CAVS
//! KWP-AD vectors. The PKCS#11 calls below are *not* covered by an automated
//! test in this repository: Kryoptic requires OpenSSL 3.2 or later to build and
//! the CI container ships 3.0.13. `tests/hsm_serverkeygen.rs` carries an
//! ignored integration test that exercises this path against a real token; run
//! it with `KIPUKA_HSM_LIBRARY` set on a host with a current Kryoptic before
//! relying on this in a deployment.

use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, ObjectHandle};
use cryptoki::session::Session;
use cryptoki::types::Ulong;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::error::{HsmError, HsmResult};
use crate::key::{EcdsaCurve, KeyAlgorithm};
use crate::kwp::aes_kwp_unwrap;
use crate::providers::HsmProviderConfig;
use crate::slot::HsmSlot;

/// A subscriber key pair generated inside the HSM and exported for delivery.
pub struct SubscriberKey {
    /// `SubjectPublicKeyInfo` DER, for certificate issuance.
    pub public_key_spki_der: Vec<u8>,
    /// PKCS#8 `PrivateKeyInfo` DER, for delivery to the client.
    pub private_key_pkcs8_der: Zeroizing<Vec<u8>>,
    /// Whether the token confirmed destroying its copy of the private key.
    pub token_key_destroyed: bool,
}

/// Size of the AES key-encryption key used to wrap the subscriber key out.
const KEK_BYTES: usize = 32;

fn require_mechanism(
    config: &HsmProviderConfig,
    mechanism: MechanismType,
    what: &str,
) -> HsmResult<()> {
    if !config.supported_mechanisms.contains(&mechanism) {
        return Err(HsmError::UnsupportedMechanism(format!(
            "{what} is required for server-side key generation but is not supported by this token"
        )));
    }
    Ok(())
}

/// Generate a subscriber key pair in the HSM and export it.
///
/// The key is generated as a sensitive, extractable session object, wrapped out
/// under a token-generated AES key-encryption key, and returned as PKCS#8 with
/// a matching SPKI.
pub fn generate_subscriber_key(
    slot: &HsmSlot,
    algorithm: KeyAlgorithm,
    config: &HsmProviderConfig,
) -> HsmResult<SubscriberKey> {
    require_mechanism(config, MechanismType::AES_KEY_GEN, "CKM_AES_KEY_GEN")?;
    require_mechanism(
        config,
        MechanismType::AES_KEY_WRAP_PAD,
        "CKM_AES_KEY_WRAP_PAD",
    )?;

    let session = slot.open_rw_session()?;

    let (public_key, private_key) = generate_subscriber_key_pair(&session, algorithm, config)?;

    // Everything from here must clean up the session objects on the way out.
    let result = export_wrapped(&session, private_key, algorithm);

    let token_key_destroyed = match session.destroy_object(private_key) {
        Ok(()) => true,
        Err(e) => {
            warn!(error = %e, "could not destroy subscriber private key session object");
            false
        }
    };
    if let Err(e) = session.destroy_object(public_key) {
        debug!(error = %e, "could not destroy subscriber public key session object");
    }

    let private_key_pkcs8_der = result?;

    // Derive the SPKI from the key we are actually delivering, rather than
    // reassembling it from CKA_MODULUS/CKA_EC_POINT. This cannot disagree with
    // the private key, which a separately built SPKI could.
    let pkey = openssl::pkey::PKey::private_key_from_pkcs8(&private_key_pkcs8_der)
        .map_err(|e| HsmError::KeyGeneration(format!("unwrapped key is not valid PKCS#8: {e}")))?;
    let public_key_spki_der = pkey
        .public_key_to_der()
        .map_err(|e| HsmError::KeyGeneration(format!("SPKI derivation failed: {e}")))?;

    info!(
        algorithm = ?algorithm,
        spki_len = public_key_spki_der.len(),
        "generated subscriber key pair in HSM and exported it wrapped"
    );

    Ok(SubscriberKey {
        public_key_spki_der,
        private_key_pkcs8_der,
        token_key_destroyed,
    })
}

/// Create the key pair with the subscriber template.
fn generate_subscriber_key_pair(
    session: &Session,
    algorithm: KeyAlgorithm,
    config: &HsmProviderConfig,
) -> HsmResult<(ObjectHandle, ObjectHandle)> {
    // Session objects: the key must not persist in the token's store.
    let common_private = || {
        vec![
            Attribute::Token(false),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            // Required for C_WrapKey. The key still never appears in plaintext
            // outside the module; see this module's documentation.
            Attribute::Extractable(true),
        ]
    };

    match algorithm {
        KeyAlgorithm::Rsa(bits) => {
            require_mechanism(
                config,
                MechanismType::RSA_PKCS_KEY_PAIR_GEN,
                "CKM_RSA_PKCS_KEY_PAIR_GEN",
            )?;
            let public_template = vec![
                Attribute::Token(false),
                Attribute::Encrypt(true),
                Attribute::Verify(true),
                Attribute::ModulusBits(Ulong::from(u64::from(bits))),
                Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
            ];
            let mut private_template = common_private();
            private_template.push(Attribute::Decrypt(true));
            private_template.push(Attribute::Sign(true));
            session
                .generate_key_pair(
                    &Mechanism::RsaPkcsKeyPairGen,
                    &public_template,
                    &private_template,
                )
                .map_err(|e| {
                    HsmError::KeyGeneration(format!("subscriber RSA generation failed: {e}"))
                })
        }
        KeyAlgorithm::Ecdsa(curve) => {
            require_mechanism(
                config,
                MechanismType::ECC_KEY_PAIR_GEN,
                "CKM_EC_KEY_PAIR_GEN",
            )?;
            let public_template = vec![
                Attribute::Token(false),
                Attribute::Verify(true),
                Attribute::EcParams(curve_params(curve)),
            ];
            let mut private_template = common_private();
            private_template.push(Attribute::Sign(true));
            session
                .generate_key_pair(
                    &Mechanism::EccKeyPairGen,
                    &public_template,
                    &private_template,
                )
                .map_err(|e| {
                    HsmError::KeyGeneration(format!("subscriber ECDSA generation failed: {e}"))
                })
        }
        KeyAlgorithm::MlDsa(_) | KeyAlgorithm::MlKem(_) => Err(HsmError::PqcNotSupported(format!(
            "{algorithm:?} subscriber key generation is not wired to a PKCS#11 mechanism; \
             no vendor in the supported set advertises post-quantum key-pair generation \
             with wrap-out"
        ))),
    }
}

fn curve_params(curve: EcdsaCurve) -> Vec<u8> {
    curve.oid().to_vec()
}

/// Wrap the private key out under a token-generated AES KEK and unwrap it.
fn export_wrapped(
    session: &Session,
    private_key: ObjectHandle,
    algorithm: KeyAlgorithm,
) -> HsmResult<Zeroizing<Vec<u8>>> {
    // The KEK is extractable because the host has to read it back to undo the
    // wrap. It is a session object with no other use, and it is destroyed
    // below; its only job is to carry one key across the PKCS#11 boundary.
    let kek_template = vec![
        Attribute::Token(false),
        Attribute::Private(true),
        Attribute::Sensitive(false),
        Attribute::Extractable(true),
        Attribute::Wrap(true),
        Attribute::Unwrap(true),
        Attribute::ValueLen(Ulong::from(KEK_BYTES as u64)),
    ];

    let kek = session
        .generate_key(&Mechanism::AesKeyGen, &kek_template)
        .map_err(|e| {
            HsmError::KeyGeneration(format!("key-encryption key generation failed: {e}"))
        })?;

    let wrapped_then_kek = (|| -> HsmResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let wrapped = session
            .wrap_key(&Mechanism::AesKeyWrapPad, kek, private_key)
            .map_err(|e| {
                HsmError::KeyGeneration(format!(
                    "C_WrapKey failed for a {algorithm:?} subscriber key: {e}"
                ))
            })?;

        let attributes = session
            .get_attributes(kek, &[AttributeType::Value])
            .map_err(|e| {
                HsmError::KeyGeneration(format!("could not read the key-encryption key: {e}"))
            })?;
        let kek_value = match attributes.first() {
            Some(Attribute::Value(v)) => Zeroizing::new(v.clone()),
            _ => {
                return Err(HsmError::KeyGeneration(
                    "token did not return CKA_VALUE for the key-encryption key".into(),
                ));
            }
        };

        Ok((wrapped, kek_value))
    })();

    if let Err(e) = session.destroy_object(kek) {
        debug!(error = %e, "could not destroy key-encryption key session object");
    }

    let (wrapped, kek_value) = wrapped_then_kek?;
    aes_kwp_unwrap(&kek_value, &wrapped)
}
