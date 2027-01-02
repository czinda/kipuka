//! Server-side key generation for EST `/serverkeygen` (RFC 7030 §4.4).
//!
//! Generates key pairs in software or via PKCS#11 HSM per NIAP CA PP
//! FCS_CKM.1 (approved key generation methods). Supports RSA and ECDSA
//! key types with configurable sizes.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, info};
use zeroize::Zeroizing;

/// Errors during key generation.
#[derive(Debug, Error)]
pub enum KeyGenError {
    /// The requested key type or size is not supported.
    #[error("unsupported key type: {0}")]
    UnsupportedKeyType(String),

    /// The key size is below the minimum allowed.
    #[error("{algorithm} key size {bits}-bit is below minimum {min_bits}-bit")]
    KeyTooSmall {
        algorithm: String,
        bits: u32,
        min_bits: u32,
    },

    /// Software key generation failed.
    #[error("software key generation failed: {0}")]
    SoftwareError(String),

    /// HSM key generation failed.
    #[error("HSM key generation failed: {0}")]
    HsmError(String),
}

/// Supported key types for server-side generation.
///
/// Covers classical (RSA, ECDSA), post-quantum (ML-DSA FIPS 204, ML-KEM
/// FIPS 203), and composite hybrid algorithms per
/// draft-ietf-lamps-pq-composite-sigs-19.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    /// RSA with specified bit length (2048, 3072, 4096).
    Rsa(u32),
    /// ECDSA with specified named curve.
    Ecdsa(EcCurve),
    /// ML-DSA standalone (FIPS 204) — signing only.
    /// Used for CA signing keys and client identity certificates.
    MlDsa(MlDsaLevel),
    /// ML-KEM standalone (FIPS 203) — key encapsulation.
    /// Used for server-side key generation (/serverkeygen) where the
    /// client needs a KEM key pair for key establishment.
    MlKem(MlKemLevel),
    /// Composite ML-DSA + classical signing (hybrid).
    /// Provides dual-algorithm protection during PQC migration.
    CompositeMlDsa {
        ml_dsa: MlDsaLevel,
        classical: ClassicalSigningAlg,
    },
}

/// ML-DSA security levels per FIPS 204.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// ML-DSA-44: NIST Level 2, ~1,312 byte public key, ~2,420 byte signature.
    #[serde(rename = "44")]
    MlDsa44,
    /// ML-DSA-65: NIST Level 3, ~1,952 byte public key, ~3,309 byte signature.
    #[serde(rename = "65")]
    MlDsa65,
    /// ML-DSA-87: NIST Level 5, ~2,592 byte public key, ~4,627 byte signature.
    #[serde(rename = "87")]
    MlDsa87,
}

/// ML-KEM security levels per FIPS 203.
///
/// Used by `/serverkeygen` to generate KEM key pairs on behalf of clients,
/// with optional archival in the KRA subsystem.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MlKemLevel {
    /// ML-KEM-512: NIST Level 1, ~800 byte public key, ~768 byte ciphertext.
    #[serde(rename = "512")]
    MlKem512,
    /// ML-KEM-768: NIST Level 3, ~1,184 byte public key, ~1,088 byte ciphertext.
    #[serde(rename = "768")]
    MlKem768,
    /// ML-KEM-1024: NIST Level 5, ~1,568 byte public key, ~1,568 byte ciphertext.
    #[serde(rename = "1024")]
    MlKem1024,
}

/// Classical signing algorithms paired with ML-DSA in composite mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ClassicalSigningAlg {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcP256,
    EcP384,
    Ed25519,
    Ed448,
}

/// Supported elliptic curves for ECDSA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EcCurve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
}

impl std::fmt::Display for MlDsaLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MlDsaLevel::MlDsa44 => write!(f, "ML-DSA-44"),
            MlDsaLevel::MlDsa65 => write!(f, "ML-DSA-65"),
            MlDsaLevel::MlDsa87 => write!(f, "ML-DSA-87"),
        }
    }
}

impl std::fmt::Display for MlKemLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MlKemLevel::MlKem512 => write!(f, "ML-KEM-512"),
            MlKemLevel::MlKem768 => write!(f, "ML-KEM-768"),
            MlKemLevel::MlKem1024 => write!(f, "ML-KEM-1024"),
        }
    }
}

impl std::fmt::Display for EcCurve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EcCurve::P256 => write!(f, "P-256"),
            EcCurve::P384 => write!(f, "P-384"),
        }
    }
}

impl std::fmt::Display for ClassicalSigningAlg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClassicalSigningAlg::Rsa2048 => write!(f, "RSA-2048"),
            ClassicalSigningAlg::Rsa3072 => write!(f, "RSA-3072"),
            ClassicalSigningAlg::Rsa4096 => write!(f, "RSA-4096"),
            ClassicalSigningAlg::EcP256 => write!(f, "EC-P-256"),
            ClassicalSigningAlg::EcP384 => write!(f, "EC-P-384"),
            ClassicalSigningAlg::Ed25519 => write!(f, "Ed25519"),
            ClassicalSigningAlg::Ed448 => write!(f, "Ed448"),
        }
    }
}

/// Result of a key generation operation.
pub struct KeyGenResult {
    /// DER-encoded public key (SubjectPublicKeyInfo) for certificate issuance.
    pub public_key_der: Vec<u8>,
    /// DER-encoded private key (PKCS#8) for delivery to the client.
    ///
    /// This is the unencrypted form; the caller is responsible for
    /// wrapping it in CMS EnvelopedData for secure delivery per RFC 7030 §4.4.
    ///
    /// Held in [`Zeroizing`] so the subscriber's private key is scrubbed from
    /// the heap on drop rather than lingering after the response is written
    /// (NIAP CA PP FCS_CKM.4, destruction of plaintext key material).
    pub private_key_der: Zeroizing<Vec<u8>>,
    /// Key type that was generated.
    pub key_type: KeyType,
    /// Whether the key was generated in an HSM and the token's copy has since
    /// been destroyed. Always `false` for a software key.
    pub token_key_destroyed: bool,
}

/// Configuration for key generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyGenConfig {
    /// Whether to generate keys in an HSM via PKCS#11.
    pub use_hsm: bool,
    // Note: there is deliberately no "archive the key in the database" option.
    // kipuka does not escrow subscriber private keys; where escrow is required
    // it is performed by an external Dogtag KRA, and only that authority's
    // archive identifier is recorded (see `db::enrollment`). A previous
    // `archive_key` flag here was never read by any code path.
    /// Allowed key types and sizes.
    pub allowed_types: Vec<KeyType>,
}

impl Default for KeyGenConfig {
    fn default() -> Self {
        Self {
            use_hsm: false,
            allowed_types: vec![
                // Classical
                KeyType::Rsa(2048),
                KeyType::Rsa(3072),
                KeyType::Rsa(4096),
                KeyType::Ecdsa(EcCurve::P256),
                KeyType::Ecdsa(EcCurve::P384),
                // Post-Quantum — ML-DSA (FIPS 204) all levels
                KeyType::MlDsa(MlDsaLevel::MlDsa44),
                KeyType::MlDsa(MlDsaLevel::MlDsa65),
                KeyType::MlDsa(MlDsaLevel::MlDsa87),
                // Post-Quantum — ML-KEM (FIPS 203) all levels for SSKG
                KeyType::MlKem(MlKemLevel::MlKem512),
                KeyType::MlKem(MlKemLevel::MlKem768),
                KeyType::MlKem(MlKemLevel::MlKem1024),
                // Composite hybrid (ML-DSA + classical)
                KeyType::CompositeMlDsa {
                    ml_dsa: MlDsaLevel::MlDsa44,
                    classical: ClassicalSigningAlg::EcP256,
                },
                KeyType::CompositeMlDsa {
                    ml_dsa: MlDsaLevel::MlDsa65,
                    classical: ClassicalSigningAlg::EcP384,
                },
                KeyType::CompositeMlDsa {
                    ml_dsa: MlDsaLevel::MlDsa87,
                    classical: ClassicalSigningAlg::EcP384,
                },
            ],
        }
    }
}

/// Generate a key pair for the EST `/serverkeygen` endpoint.
///
/// Per NIAP CA PP FCS_CKM.1, uses approved key generation methods.
/// The private key is returned in PKCS#8 DER format for wrapping in
/// CMS EnvelopedData before delivery to the client.
///
/// # Arguments
///
/// * `key_type` - Requested key type and size
/// * `config` - Key generation configuration
///
/// # Returns
///
/// [`KeyGenResult`] containing the public key (for cert issuance) and
/// private key (for client delivery).
pub fn generate_key_pair(
    key_type: &KeyType,
    config: &KeyGenConfig,
    hsm: Option<&kipuka_hsm::HsmContext>,
) -> Result<KeyGenResult, KeyGenError> {
    validate_key_type(key_type)?;

    // Only generate key types `allowed_types` lists.  Previously the field was
    // populated but never consulted, so it could not constrain anything.
    //
    // This is not yet an operator-facing control, and must not be described as
    // one: every caller builds its config from [`KeyGenConfig::default`] (see
    // `routes::serverkeygen::keygen_config`, which sets only `use_hsm`), and the
    // default list contains every type `negotiate_key_type` can return — so the
    // check cannot currently reject a request that reached it.  It constrains
    // in-tree callers that construct a narrower config, and gives a single
    // chokepoint for a future `[est]` allowlist to feed.  Claiming FCS_CKM.1
    // key-generation policy enforcement needs that configuration path first.
    if !config.allowed_types.contains(key_type) {
        return Err(KeyGenError::UnsupportedKeyType(format!(
            "{key_type:?} is not in the configured allowed_types for this deployment"
        )));
    }

    if config.use_hsm {
        let hsm = hsm.ok_or_else(|| {
            KeyGenError::HsmError(
                "HSM-backed server-side key generation is enabled but no HSM is configured".into(),
            )
        })?;
        generate_hsm_key(key_type, hsm)
    } else {
        generate_software_key(key_type)
    }
}

/// Validate that the requested key type meets minimum requirements.
fn validate_key_type(key_type: &KeyType) -> Result<(), KeyGenError> {
    match key_type {
        KeyType::Rsa(bits) => {
            const MIN_RSA_BITS: u32 = 2048;
            if *bits < MIN_RSA_BITS {
                return Err(KeyGenError::KeyTooSmall {
                    algorithm: "RSA".into(),
                    bits: *bits,
                    min_bits: MIN_RSA_BITS,
                });
            }
            if !matches!(*bits, 2048 | 3072 | 4096) {
                return Err(KeyGenError::UnsupportedKeyType(format!(
                    "RSA {bits}-bit (use 2048, 3072, or 4096)"
                )));
            }
        }
        KeyType::Ecdsa(curve) => {
            debug!(curve = %curve, "ECDSA key type validated");
        }
        KeyType::MlDsa(level) => {
            debug!(level = %level, "ML-DSA key type validated (FIPS 204)");
        }
        KeyType::MlKem(level) => {
            debug!(level = %level, "ML-KEM key type validated (FIPS 203)");
        }
        KeyType::CompositeMlDsa { ml_dsa, classical } => {
            debug!(
                ml_dsa = %ml_dsa,
                classical = %classical,
                "composite ML-DSA key type validated (draft-ietf-lamps-pq-composite-sigs-19)"
            );
        }
    }
    Ok(())
}

/// Generate a key pair in software.
///
/// Uses synta-certificate's `PrivateKeyBuilder` for classical and PQC keys.
/// ML-DSA: uses `PrivateKeyBuilder::ml_dsa(level)` (FIPS 204).
/// ML-KEM: uses `PrivateKeyBuilder::ml_kem(level)` (FIPS 203).
/// Composite: uses `PrivateKeyBuilder::composite_ml_dsa(sub_arc)`.
///
/// Requires OpenSSL 3.5+ with `pqc` provider for ML-DSA/ML-KEM operations.
fn generate_software_key(key_type: &KeyType) -> Result<KeyGenResult, KeyGenError> {
    info!(key_type = ?key_type, "generating software key pair");

    // For classical key types (RSA, ECDSA), generate via native-ossl directly
    // so we can extract both the SPKI DER (public key) and PKCS#8 DER (private key).
    //
    // For PQC and composite key types, use synta-certificate's BackendPrivateKey
    // which has public to_der() for PKCS#8 extraction.
    match key_type {
        KeyType::Rsa(bits) => generate_classical_key(key_type, c"RSA", |pb| {
            pb.push_uint(c"bits", *bits)?.push_uint(c"e", 65537u32)
        }),
        KeyType::Ecdsa(curve) => {
            let curve_cstr: &std::ffi::CStr = match curve {
                EcCurve::P256 => c"P-256",
                EcCurve::P384 => c"P-384",
            };
            generate_classical_key(key_type, c"EC", |pb| {
                pb.push_utf8_string(c"group", curve_cstr)
            })
        }
        KeyType::MlDsa(level) => {
            let param = match level {
                MlDsaLevel::MlDsa44 => "ML-DSA-44",
                MlDsaLevel::MlDsa65 => "ML-DSA-65",
                MlDsaLevel::MlDsa87 => "ML-DSA-87",
            };
            generate_pqc_key(key_type, || {
                synta_certificate::BackendPrivateKey::generate_ml_dsa(param)
            })
        }
        KeyType::MlKem(level) => {
            let param = match level {
                MlKemLevel::MlKem512 => "ML-KEM-512",
                MlKemLevel::MlKem768 => "ML-KEM-768",
                MlKemLevel::MlKem1024 => "ML-KEM-1024",
            };
            generate_pqc_key(key_type, || {
                synta_certificate::BackendPrivateKey::generate_ml_kem(param)
            })
        }
        KeyType::CompositeMlDsa { ml_dsa, classical } => {
            let sub_arc = composite_sub_arc(ml_dsa, classical).ok_or_else(|| {
                KeyGenError::UnsupportedKeyType(format!(
                    "unsupported composite ML-DSA combination: {ml_dsa}+{classical}"
                ))
            })?;
            generate_pqc_key(key_type, || {
                synta_certificate::BackendPrivateKey::generate_composite_ml_dsa(sub_arc)
            })
        }
    }
}

/// Generate a classical key (RSA or ECDSA) via native-ossl `KeygenCtx`.
///
/// Returns both the SubjectPublicKeyInfo DER (for certificate issuance) and
/// the PKCS#8 DER (for client delivery).
fn generate_classical_key<F>(
    key_type: &KeyType,
    algorithm: &std::ffi::CStr,
    configure: F,
) -> Result<KeyGenResult, KeyGenError>
where
    F: FnOnce(
        native_ossl::params::ParamBuilder,
    ) -> Result<native_ossl::params::ParamBuilder, native_ossl::error::ErrorStack>,
{
    use native_ossl::params::ParamBuilder;
    use native_ossl::pkey::KeygenCtx;

    let pb = ParamBuilder::new()
        .map_err(|e| KeyGenError::SoftwareError(format!("param builder init: {e}")))?;

    let pb =
        configure(pb).map_err(|e| KeyGenError::SoftwareError(format!("param configure: {e}")))?;

    let params = pb
        .build()
        .map_err(|e| KeyGenError::SoftwareError(format!("param build: {e}")))?;

    let mut kgen = KeygenCtx::new(algorithm)
        .map_err(|e| KeyGenError::SoftwareError(format!("keygen ctx init: {e}")))?;

    kgen.set_params(&params)
        .map_err(|e| KeyGenError::SoftwareError(format!("keygen set params: {e}")))?;

    let pkey = kgen
        .generate()
        .map_err(|e| KeyGenError::SoftwareError(format!("key generation: {e}")))?;

    // SPKI DER = SubjectPublicKeyInfo (public key for certificate).
    let public_key_der = pkey
        .public_key_to_der()
        .map_err(|e| KeyGenError::SoftwareError(format!("SPKI extraction: {e}")))?;

    // PKCS#8 DER = unencrypted private key for client delivery.
    let private_key_der = Zeroizing::new(
        pkey.to_pkcs8_der()
            .map_err(|e| KeyGenError::SoftwareError(format!("PKCS#8 extraction: {e}")))?,
    );

    info!(
        key_type = ?key_type,
        public_key_len = public_key_der.len(),
        private_key_len = private_key_der.len(),
        "classical software key pair generated"
    );

    Ok(KeyGenResult {
        public_key_der,
        private_key_der,
        key_type: key_type.clone(),
        token_key_destroyed: false,
    })
}

/// Generate a PQC key (ML-DSA, ML-KEM, or composite) via synta-certificate's
/// `BackendPrivateKey`, which provides `to_der()` for PKCS#8 extraction and
/// implements the `PrivateKey` trait for SPKI extraction.
fn generate_pqc_key<F>(key_type: &KeyType, generator: F) -> Result<KeyGenResult, KeyGenError>
where
    F: FnOnce() -> Result<synta_certificate::BackendPrivateKey, synta_certificate::PrivateKeyError>,
{
    use synta_certificate::PrivateKey as _;

    let backend_key =
        generator().map_err(|e| KeyGenError::SoftwareError(format!("PQC key generation: {e}")))?;

    // SPKI DER via the PrivateKey trait.
    let public_key_der = backend_key
        .public_key_spki_der()
        .map_err(|e| KeyGenError::SoftwareError(format!("PQC SPKI extraction: {e}")))?;

    // PKCS#8 DER via BackendPrivateKey::to_der().
    let private_key_der = Zeroizing::new(
        backend_key
            .to_der()
            .map_err(|e| KeyGenError::SoftwareError(format!("PQC PKCS#8 extraction: {e}")))?,
    );

    info!(
        key_type = ?key_type,
        public_key_len = public_key_der.len(),
        private_key_len = private_key_der.len(),
        "PQC software key pair generated"
    );

    Ok(KeyGenResult {
        public_key_der,
        private_key_der,
        key_type: key_type.clone(),
        token_key_destroyed: false,
    })
}

/// Generate a key pair inside an HSM via PKCS#11 and export it for delivery.
///
/// The key is generated as a sensitive, extractable session object and leaves
/// the token only wrapped under an AES key-encryption key the token itself
/// generated; see [`kipuka_hsm::subscriber`] for the attribute template, the
/// contrast with CA keys, and the residual exposure while the response is
/// built.
///
/// Post-quantum subscriber keys are not available on this path: no provider in
/// the supported set advertises ML-DSA or ML-KEM key-pair generation together
/// with wrap-out, so they stay on the software path.
fn generate_hsm_key(
    key_type: &KeyType,
    hsm: &kipuka_hsm::HsmContext,
) -> Result<KeyGenResult, KeyGenError> {
    use kipuka_hsm::key::{EcdsaCurve as HsmCurve, KeyAlgorithm};

    let algorithm = match key_type {
        KeyType::Rsa(bits) => KeyAlgorithm::Rsa(*bits),
        KeyType::Ecdsa(EcCurve::P256) => KeyAlgorithm::Ecdsa(HsmCurve::P256),
        KeyType::Ecdsa(EcCurve::P384) => KeyAlgorithm::Ecdsa(HsmCurve::P384),
        other => {
            return Err(KeyGenError::UnsupportedKeyType(format!(
                "{other:?} is not available for HSM-backed server-side key generation; \
                 configure a software-backed label for post-quantum subscriber keys"
            )));
        }
    };

    info!(key_type = ?key_type, "generating subscriber key pair in HSM");

    let generated = hsm
        .generate_subscriber_key(algorithm)
        .map_err(|e| KeyGenError::HsmError(e.to_string()))?;

    Ok(KeyGenResult {
        public_key_der: generated.public_key_spki_der,
        private_key_der: generated.private_key_pkcs8_der,
        key_type: key_type.clone(),
        token_key_destroyed: generated.token_key_destroyed,
    })
}

/// Map a composite ML-DSA key type to its OID sub-arc under the Composite
/// ML-DSA arc `1.3.6.1.5.5.7.6` (draft-ietf-lamps-pq-composite-sigs,
/// sub-arcs `.37`–`.54`).
///
/// The returned number is passed straight into
/// [`synta_certificate::BackendPrivateKey::generate_composite_ml_dsa`], so it
/// selects the algorithm pair that is actually generated — it is not a label.
/// Every arm below is pinned to the authoritative table in the pinned synta
/// checkout's `synta-certificate/src/oids.rs` (the `COMPOSITE_MLDSA_ARC` rows),
/// and to the unit tests at the bottom of this module. Do not change an arm
/// without re-checking both.
///
/// # RSA padding
///
/// The draft defines separate sub-arcs for the RSASSA-PSS and
/// RSASSA-PKCS1-v1_5 variants of each ML-DSA-44/65 RSA composite (`.37`/`.38`,
/// `.41`/`.42`, `.43`/`.44`), but [`ClassicalSigningAlg`] carries no padding
/// mode. kipuka settles this deliberately: **an RSA composite always means
/// RSASSA-PSS**, and the PKCS#1 v1.5 sub-arcs (`.38`, `.42`, `.44`) are left
/// unmapped and therefore unreachable. PSS is the only padding available
/// uniformly across levels — the draft defines no PKCS#1 v1.5 variant for the
/// ML-DSA-87 RSA composites (`.52`, `.53`) at all — and it is what CNSA and
/// NIAP profiles expect for new issuance. Reaching the PKCS#1 v1.5 arcs would
/// require a padding variant or field on [`ClassicalSigningAlg`]; that is
/// intentionally not offered.
///
/// # Unmapped combinations
///
/// `None` is returned for every pair the draft does not define, so an operator
/// mis-configuration fails loudly at key generation instead of silently
/// generating a different algorithm and stamping its OID on everything the CA
/// signs. The undefined pairs are:
///
/// - ML-DSA-44 with RSA-3072, RSA-4096, P-384 or Ed448.
/// - ML-DSA-65 with RSA-2048 or Ed448.
/// - ML-DSA-87 with RSA-2048, P-256 or Ed25519.
///
/// Three composites in the draft have no [`ClassicalSigningAlg`] variant in
/// kipuka at all, so they are unreachable by construction rather than by
/// returning `None`: `MLDSA65-ECDSA-brainpoolP256r1-SHA512` (`.47`),
/// `MLDSA87-ECDSA-brainpoolP384r1-SHA512` (`.50`) and
/// `MLDSA87-ECDSA-P521-SHA512` (`.54`).
pub fn composite_sub_arc(ml_dsa: &MlDsaLevel, classical: &ClassicalSigningAlg) -> Option<u32> {
    use ClassicalSigningAlg as C;
    use MlDsaLevel as L;

    // Matched exhaustively, with no `_` arm, so that adding a variant to
    // either enum is a compile error here rather than a silent `None`.
    match (ml_dsa, classical) {
        // ── ML-DSA-44 (sub-arcs .37-.40) ─────────────────────────────────
        (L::MlDsa44, C::Rsa2048) => Some(37), // MLDSA44-RSA2048-PSS-SHA256
        (L::MlDsa44, C::Ed25519) => Some(39), // MLDSA44-Ed25519-SHA512
        (L::MlDsa44, C::EcP256) => Some(40),  // MLDSA44-ECDSA-P256-SHA256
        (L::MlDsa44, C::Rsa3072 | C::Rsa4096 | C::EcP384 | C::Ed448) => None,

        // ── ML-DSA-65 (sub-arcs .41-.48) ─────────────────────────────────
        (L::MlDsa65, C::Rsa3072) => Some(41), // MLDSA65-RSA3072-PSS-SHA512
        (L::MlDsa65, C::Rsa4096) => Some(43), // MLDSA65-RSA4096-PSS-SHA512
        (L::MlDsa65, C::EcP256) => Some(45),  // MLDSA65-ECDSA-P256-SHA512
        (L::MlDsa65, C::EcP384) => Some(46),  // MLDSA65-ECDSA-P384-SHA512
        (L::MlDsa65, C::Ed25519) => Some(48), // MLDSA65-Ed25519-SHA512
        (L::MlDsa65, C::Rsa2048 | C::Ed448) => None,

        // ── ML-DSA-87 (sub-arcs .49-.54) ─────────────────────────────────
        (L::MlDsa87, C::EcP384) => Some(49), // MLDSA87-ECDSA-P384-SHA512
        (L::MlDsa87, C::Ed448) => Some(51),  // MLDSA87-Ed448-SHAKE256
        (L::MlDsa87, C::Rsa3072) => Some(52), // MLDSA87-RSA3072-PSS-SHA512
        (L::MlDsa87, C::Rsa4096) => Some(53), // MLDSA87-RSA4096-PSS-SHA512
        (L::MlDsa87, C::Rsa2048 | C::EcP256 | C::Ed25519) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ClassicalSigningAlg as C, MlDsaLevel as L, composite_sub_arc};

    /// Every `(MlDsaLevel, ClassicalSigningAlg)` pair, with the sub-arc the
    /// Composite ML-DSA registry assigns it, or `None` where the draft
    /// defines no such composite.
    ///
    /// Pinned against the `COMPOSITE_MLDSA_ARC` table in the pinned synta
    /// checkout's `synta-certificate/src/oids.rs`. RSA entries name the
    /// RSASSA-PSS sub-arc: see `composite_sub_arc`'s "RSA padding" note for
    /// why the PKCS#1 v1.5 arcs (.38, .42, .44) are deliberately unmapped.
    const EXPECTED: &[(L, C, Option<u32>, &str)] = &[
        // ML-DSA-44
        (
            L::MlDsa44,
            C::Rsa2048,
            Some(37),
            "MLDSA44-RSA2048-PSS-SHA256",
        ),
        (L::MlDsa44, C::Rsa3072, None, "no such composite"),
        (L::MlDsa44, C::Rsa4096, None, "no such composite"),
        (L::MlDsa44, C::EcP256, Some(40), "MLDSA44-ECDSA-P256-SHA256"),
        (L::MlDsa44, C::EcP384, None, "no such composite"),
        (L::MlDsa44, C::Ed25519, Some(39), "MLDSA44-Ed25519-SHA512"),
        (L::MlDsa44, C::Ed448, None, "no such composite"),
        // ML-DSA-65
        (L::MlDsa65, C::Rsa2048, None, "no such composite"),
        (
            L::MlDsa65,
            C::Rsa3072,
            Some(41),
            "MLDSA65-RSA3072-PSS-SHA512",
        ),
        (
            L::MlDsa65,
            C::Rsa4096,
            Some(43),
            "MLDSA65-RSA4096-PSS-SHA512",
        ),
        (L::MlDsa65, C::EcP256, Some(45), "MLDSA65-ECDSA-P256-SHA512"),
        (L::MlDsa65, C::EcP384, Some(46), "MLDSA65-ECDSA-P384-SHA512"),
        (L::MlDsa65, C::Ed25519, Some(48), "MLDSA65-Ed25519-SHA512"),
        (L::MlDsa65, C::Ed448, None, "no such composite"),
        // ML-DSA-87
        (L::MlDsa87, C::Rsa2048, None, "no such composite"),
        (
            L::MlDsa87,
            C::Rsa3072,
            Some(52),
            "MLDSA87-RSA3072-PSS-SHA512",
        ),
        (
            L::MlDsa87,
            C::Rsa4096,
            Some(53),
            "MLDSA87-RSA4096-PSS-SHA512",
        ),
        (L::MlDsa87, C::EcP256, None, "no such composite"),
        (L::MlDsa87, C::EcP384, Some(49), "MLDSA87-ECDSA-P384-SHA512"),
        (L::MlDsa87, C::Ed25519, None, "no such composite"),
        (L::MlDsa87, C::Ed448, Some(51), "MLDSA87-Ed448-SHAKE256"),
    ];

    /// The whole 3x7 matrix, pinned pair-by-pair.
    ///
    /// The sub-arc is fed directly to
    /// `BackendPrivateKey::generate_composite_ml_dsa`, so a wrong number here
    /// means the CA generates and advertises a different algorithm than the
    /// operator configured, with no error anywhere.
    #[test]
    fn sub_arc_matches_registry_for_every_pair() {
        for (ml_dsa, classical, expected, note) in EXPECTED {
            assert_eq!(
                composite_sub_arc(ml_dsa, classical),
                *expected,
                "{ml_dsa}+{classical} should map to {expected:?} ({note})"
            );
        }
    }

    /// Guards the exhaustive match: the table above must cover every
    /// combination of the two enums, so a new variant fails the test suite as
    /// well as the compile.
    #[test]
    fn expected_table_covers_the_whole_matrix() {
        const LEVELS: usize = 3; // ML-DSA-44 / -65 / -87
        const CLASSICAL: usize = 7; // RSA 2048/3072/4096, P-256, P-384, Ed25519, Ed448
        assert_eq!(EXPECTED.len(), LEVELS * CLASSICAL);
    }

    /// ML-DSA-44 + RSA-3072 has no composite OID in the draft. It previously
    /// returned `Some(39)`, which is `MLDSA44-Ed25519-SHA512` — a CA
    /// configured for RSA-3072 would have generated an Ed25519 composite.
    #[test]
    fn ml_dsa_44_rsa_3072_is_undefined() {
        assert_eq!(composite_sub_arc(&L::MlDsa44, &C::Rsa3072), None);
    }

    /// The PKCS#1 v1.5 sub-arcs are deliberately unreachable: no
    /// `ClassicalSigningAlg` pair resolves to .38, .42 or .44.
    #[test]
    fn pkcs1_v15_sub_arcs_are_unmapped() {
        for (ml_dsa, classical, expected, _) in EXPECTED {
            assert!(
                !matches!(expected, Some(38 | 42 | 44)),
                "{ml_dsa}+{classical} maps to a PKCS#1 v1.5 sub-arc; \
                 composite_sub_arc documents RSA composites as PSS-only"
            );
        }
    }

    /// Every mapped sub-arc lies inside the Composite ML-DSA range and no two
    /// configured pairs collide on the same arc.
    #[test]
    fn mapped_sub_arcs_are_in_range_and_unique() {
        let mut seen: Vec<u32> = Vec::new();
        for (ml_dsa, classical, expected, _) in EXPECTED {
            if let Some(arc) = expected {
                assert!(
                    (37..=54).contains(arc),
                    "{ml_dsa}+{classical} maps to .{arc}, outside the .37-.54 range"
                );
                assert!(
                    !seen.contains(arc),
                    "{ml_dsa}+{classical} reuses sub-arc .{arc}"
                );
                seen.push(*arc);
            }
        }
    }

    /// The composites kipuka ships in `KeyGenConfig::default()` must all
    /// resolve, or the default configuration is unusable once PQC issuance is
    /// wired up.
    #[test]
    fn default_config_composites_resolve() {
        assert_eq!(composite_sub_arc(&L::MlDsa44, &C::EcP256), Some(40));
        assert_eq!(composite_sub_arc(&L::MlDsa65, &C::EcP384), Some(46));
        assert_eq!(composite_sub_arc(&L::MlDsa87, &C::EcP384), Some(49));
    }
}
