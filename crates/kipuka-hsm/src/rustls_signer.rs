//! PKCS#11-backed signing key for rustls TLS handshakes.
//!
//! Implements [`rustls::sign::SigningKey`] and [`rustls::sign::Signer`] by
//! delegating all signing operations to [`HsmContext::sign_data`].  The
//! private key never leaves the HSM — only the signature bytes are returned.

use std::sync::Arc;

use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use tracing::{debug, error};

use crate::HsmContext;
use crate::key::{KeyAlgorithm, MlDsaLevel};

/// A rustls [`SigningKey`] backed by a PKCS#11 token in Kryoptic.
#[derive(Debug)]
pub struct Pkcs11SigningKey {
    hsm: Arc<HsmContext>,
    key_label: String,
    algorithm: KeyAlgorithm,
}

impl Pkcs11SigningKey {
    pub fn new(
        hsm: Arc<HsmContext>,
        key_label: impl Into<String>,
        algorithm: KeyAlgorithm,
    ) -> Self {
        Self {
            hsm,
            key_label: key_label.into(),
            algorithm,
        }
    }

    /// The token key named by a `pkcs11:` URI, to be used with `cert_der`.
    ///
    /// The algorithm comes from the certificate, and the key must produce a
    /// signature the certificate verifies.
    pub fn from_uri(hsm: Arc<HsmContext>, uri: &str, cert_der: &[u8]) -> crate::HsmResult<Self> {
        let key_label = hsm.tls_key_label(uri)?;
        let algorithm = certificate_algorithm(cert_der)?;
        verify_tls_key(&hsm, &key_label, cert_der)?;
        Ok(Self::new(hsm, key_label, algorithm))
    }
}

impl SigningKey for Pkcs11SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        // Each advertised scheme maps to its exact PKCS#11 mechanism.
        let supported = match &self.algorithm {
            KeyAlgorithm::Rsa(_) => &[
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA256,
            ][..],
            KeyAlgorithm::MlDsa(level) => match level {
                MlDsaLevel::L2 => &[SignatureScheme::ML_DSA_44][..],
                MlDsaLevel::L3 => &[SignatureScheme::ML_DSA_65][..],
                MlDsaLevel::L5 => &[SignatureScheme::ML_DSA_87][..],
            },
            KeyAlgorithm::Ecdsa(curve) => match curve {
                crate::key::EcdsaCurve::P256 => &[SignatureScheme::ECDSA_NISTP256_SHA256][..],
                crate::key::EcdsaCurve::P384 => &[SignatureScheme::ECDSA_NISTP384_SHA384][..],
                _ => &[SignatureScheme::ECDSA_NISTP521_SHA512][..],
            },
            _ => {
                error!(algorithm = ?self.algorithm, "unsupported key algorithm for PKCS#11 TLS");
                return None;
            }
        };

        for scheme in offered {
            if supported.contains(scheme) {
                debug!(
                    key_label = %self.key_label,
                    scheme = ?scheme,
                    "PKCS#11 signing key: chose scheme"
                );
                return Some(Box::new(Pkcs11Signer {
                    hsm: Arc::clone(&self.hsm),
                    key_label: self.key_label.clone(),
                    scheme: *scheme,
                }));
            }
        }

        None
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match &self.algorithm {
            KeyAlgorithm::Rsa(_) => SignatureAlgorithm::RSA,
            KeyAlgorithm::Ecdsa(_) => SignatureAlgorithm::ECDSA,
            // rustls has no ML-DSA value; only TLS 1.2 suite selection reads
            // this, and ML-DSA is TLS 1.3 only.
            KeyAlgorithm::MlDsa(_) => SignatureAlgorithm::Unknown(0),
            other => {
                error!(algorithm = ?other, "unsupported algorithm for PKCS#11 TLS SigningKey");
                SignatureAlgorithm::RSA
            }
        }
    }
}

/// Performs a single TLS signature via PKCS#11.
#[derive(Debug)]
struct Pkcs11Signer {
    hsm: Arc<HsmContext>,
    key_label: String,
    scheme: SignatureScheme,
}

impl Signer for Pkcs11Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.hsm
            .sign_tls(&self.key_label, message, self.scheme)
            .map_err(|e| {
                error!(
                    key_label = %self.key_label,
                    error = %e,
                    "PKCS#11 TLS signing failed"
                );
                Error::General(format!("PKCS#11 sign failed: {e}"))
            })
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

/// Derive TLS algorithms from certified public-key material, never URI spelling.
pub fn certificate_algorithm(der: &[u8]) -> crate::HsmResult<KeyAlgorithm> {
    let cert = openssl::x509::X509::from_der(der)
        .map_err(|e| crate::HsmError::KeyNotFound(e.to_string()))?;
    let key = cert
        .public_key()
        .map_err(|e| crate::HsmError::KeyNotFound(e.to_string()))?;
    if key.id() == openssl::pkey::Id::RSA {
        return Ok(KeyAlgorithm::Rsa(key.bits()));
    }
    let spki = key
        .public_key_to_der()
        .map_err(|e| crate::HsmError::KeyNotFound(e.to_string()))?;
    if let Some(level) = ml_dsa_level(&spki) {
        return Ok(KeyAlgorithm::MlDsa(level));
    }
    let ec = key.ec_key().map_err(|_| {
        crate::HsmError::UnsupportedMechanism("TLS HSM key must be RSA, ECDSA or ML-DSA".into())
    })?;
    let curve = match ec.group().curve_name() {
        Some(openssl::nid::Nid::X9_62_PRIME256V1) => crate::key::EcdsaCurve::P256,
        Some(openssl::nid::Nid::SECP384R1) => crate::key::EcdsaCurve::P384,
        Some(openssl::nid::Nid::SECP521R1) => crate::key::EcdsaCurve::P521,
        _ => {
            return Err(crate::HsmError::UnsupportedMechanism(
                "unsupported TLS EC curve".into(),
            ));
        }
    };
    Ok(KeyAlgorithm::Ecdsa(curve))
}

/// Read the ML-DSA parameter set from a DER SubjectPublicKeyInfo.
///
/// OpenSSL has no legacy key id for provider-only algorithms, so this matches
/// the `AlgorithmIdentifier`: OID 2.16.840.1.101.3.4.3.{17,18,19} (FIPS 204),
/// which has no parameters.
fn ml_dsa_level(spki: &[u8]) -> Option<MlDsaLevel> {
    // AlgorithmIdentifier SEQUENCE up to the last OID arc.
    const PREFIX: &[u8] = &[
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    ];
    // Every ML-DSA SPKI is long enough for a four-byte outer header.
    let algorithm = spki.strip_prefix(&[0x30, 0x82])?.get(2..)?;
    match algorithm.strip_prefix(PREFIX)?.first()? {
        0x11 => Some(MlDsaLevel::L2),
        0x12 => Some(MlDsaLevel::L3),
        0x13 => Some(MlDsaLevel::L5),
        _ => None,
    }
}

/// Validate key possession and signature-mechanism support before serving TLS.
pub fn verify_tls_key(hsm: &HsmContext, label: &str, cert_der: &[u8]) -> crate::HsmResult<()> {
    use openssl::{
        hash::MessageDigest,
        rsa::Padding,
        sign::{RsaPssSaltlen, Verifier},
    };
    let algorithm = certificate_algorithm(cert_der)?;
    // ML-DSA hashes internally, so it has no verification digest.
    let (scheme, digest) = match algorithm {
        KeyAlgorithm::MlDsa(MlDsaLevel::L2) => (SignatureScheme::ML_DSA_44, None),
        KeyAlgorithm::MlDsa(MlDsaLevel::L3) => (SignatureScheme::ML_DSA_65, None),
        KeyAlgorithm::MlDsa(MlDsaLevel::L5) => (SignatureScheme::ML_DSA_87, None),
        KeyAlgorithm::Rsa(_) => (
            SignatureScheme::RSA_PSS_SHA256,
            Some(MessageDigest::sha256()),
        ),
        KeyAlgorithm::Ecdsa(crate::key::EcdsaCurve::P256) => (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            Some(MessageDigest::sha256()),
        ),
        KeyAlgorithm::Ecdsa(crate::key::EcdsaCurve::P384) => (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            Some(MessageDigest::sha384()),
        ),
        KeyAlgorithm::Ecdsa(crate::key::EcdsaCurve::P521) => (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            Some(MessageDigest::sha512()),
        ),
        _ => {
            return Err(crate::HsmError::UnsupportedMechanism(
                "unsupported TLS key".into(),
            ));
        }
    };
    let map = |e: openssl::error::ErrorStack| crate::HsmError::SigningFailure(e.to_string());
    let mut challenge = [0u8; 32];
    openssl::rand::rand_bytes(&mut challenge).map_err(map)?;
    let signature = hsm.sign_tls(label, &challenge, scheme)?;
    let public = openssl::x509::X509::from_der(cert_der)
        .map_err(map)?
        .public_key()
        .map_err(map)?;
    let mut verifier = match digest {
        Some(digest) => Verifier::new(digest, &public),
        None => Verifier::new_without_digest(&public),
    }
    .map_err(map)?;
    if let (KeyAlgorithm::Rsa(_), Some(digest)) = (algorithm, digest) {
        verifier.set_rsa_padding(Padding::PKCS1_PSS).map_err(map)?;
        verifier.set_rsa_mgf1_md(digest).map_err(map)?;
        verifier
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .map_err(map)?;
    }
    if !verifier
        .verify_oneshot(&signature, &challenge)
        .map_err(map)?
    {
        return Err(crate::HsmError::SigningFailure(
            "HSM key does not match TLS certificate".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    #[test]
    fn tls13_rsa_pss_and_exact_ec_curve_schemes() {
        let hsm = Arc::new(HsmContext::placeholder());
        let rsa = Pkcs11SigningKey::new(hsm.clone(), "synthetic", KeyAlgorithm::Rsa(2048));
        assert!(
            rsa.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_some()
        );
        for (curve, scheme) in [
            (
                crate::key::EcdsaCurve::P256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ),
            (
                crate::key::EcdsaCurve::P384,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ),
            (
                crate::key::EcdsaCurve::P521,
                SignatureScheme::ECDSA_NISTP521_SHA512,
            ),
        ] {
            let ec = Pkcs11SigningKey::new(hsm.clone(), "synthetic", KeyAlgorithm::Ecdsa(curve));
            assert_eq!(ec.choose_scheme(&[scheme]).unwrap().scheme(), scheme);
            assert!(
                ec.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                    .is_none()
            );
        }
    }

    const ML_DSA: [(crate::key::MlDsaLevel, SignatureScheme, &str); 3] = [
        (
            crate::key::MlDsaLevel::L2,
            SignatureScheme::ML_DSA_44,
            "ML-DSA-44",
        ),
        (
            crate::key::MlDsaLevel::L3,
            SignatureScheme::ML_DSA_65,
            "ML-DSA-65",
        ),
        (
            crate::key::MlDsaLevel::L5,
            SignatureScheme::ML_DSA_87,
            "ML-DSA-87",
        ),
    ];

    #[test]
    fn ml_dsa_keys_offer_exactly_their_own_scheme() {
        let hsm = Arc::new(HsmContext::placeholder());
        let offered = [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ];
        for (level, scheme, _) in ML_DSA {
            let key = Pkcs11SigningKey::new(hsm.clone(), "synthetic", KeyAlgorithm::MlDsa(level));
            assert_eq!(key.choose_scheme(&offered).unwrap().scheme(), scheme);
            let others: Vec<_> = offered.iter().copied().filter(|s| *s != scheme).collect();
            assert!(key.choose_scheme(&others).is_none());
        }
    }

    /// Needs the `openssl` command from OpenSSL 3.5 or later.
    #[test]
    fn ml_dsa_certificates_select_the_matching_key_algorithm() {
        let algorithms = std::process::Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output()
            .unwrap();
        if !String::from_utf8_lossy(&algorithms.stdout).contains("ML-DSA-65") {
            eprintln!("SKIP: ML-DSA requires OpenSSL 3.5+");
            return;
        }
        for (level, _, name) in ML_DSA {
            let output = std::process::Command::new("openssl")
                .args(["req", "-x509", "-newkey", name, "-noenc", "-days", "1"])
                .args([
                    "-keyout",
                    "/dev/null",
                    "-subj",
                    "/CN=synthetic",
                    "-outform",
                    "DER",
                ])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                certificate_algorithm(&output.stdout).unwrap(),
                KeyAlgorithm::MlDsa(level)
            );
        }
    }
}
