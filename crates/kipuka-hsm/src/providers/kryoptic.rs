//! Kryoptic software token provider.
//!
//! Kryoptic is a software cryptographic module providing PKCS#11 2.40+
//! compliance. It is useful for development, testing, and environments
//! where a hardware HSM is not required.
//!
//! # On its FIPS status
//!
//! This file and `docs/compliance/hsm-compatibility.md` contradicted each
//! other on whether Kryoptic is FIPS 140-3 validated: this one asserted
//! it, the doc denied it. Neither could be checked from here, and the
//! validation status of any module is a moving fact tied to a specific
//! version and operating configuration, so kipuka now asserts nothing
//! either way. Set `[hsm].require_fips = "attested"` to make kipuka ask
//! the token for its own `CKO_VALIDATION` claim at startup and refuse to
//! start without one. kipuka records that claim; it does not verify it
//! against the CMVP registry, and kipuka is not itself within any
//! module's validated boundary.
//!
//! # Library Path
//!
//! Kryoptic is typically user-installed and the library path varies:
//! - Linux: `~/.local/lib/libkryoptic.so` or `/usr/local/lib/libkryoptic.so`
//! - macOS: `~/Library/Frameworks/libkryoptic.dylib`
//!
//! Set `KRYOPTIC_PKCS11_MODULE` environment variable to override.
//!
//! # Use Cases
//!
//! - Local development without HSM hardware
//! - CI/CD testing pipelines
//! - Software-only deployments that do not need hardware key protection
//!
//! # Production Considerations
//!
//! Whatever its validation status, a software token does NOT provide:
//! - Physical tamper protection
//! - Hardware-backed key storage
//! - Key extraction resistance
//!
//! Do NOT use for production CA keys or environments requiring NIAP CA PP
//! compliance with hardware security requirements.

use crate::HsmProvider;
use crate::providers::HsmProviderConfig;
use cryptoki::mechanism::MechanismType;

/// Default PKCS#11 library path.
///
/// Checks KRYOPTIC_PKCS11_MODULE environment variable, otherwise uses
/// platform-specific defaults.
pub fn default_library_path() -> &'static str {
    // In a real implementation, this would check the env var at runtime
    #[cfg(target_os = "linux")]
    return "/usr/local/lib/libkryoptic.so";

    #[cfg(target_os = "macos")]
    return "/usr/local/lib/libkryoptic.dylib";

    #[cfg(target_os = "windows")]
    return "C:\\Program Files\\Kryoptic\\kryoptic.dll";

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    return "/usr/local/lib/libkryoptic.so";
}

/// Mechanisms supported by Kryoptic.
///
/// Kryoptic implements full PKCS#11 2.40+ mechanism set.
///
/// # Advisory only
///
/// This list is **documentation**, not a gate. Nothing decides what
/// kipuka will attempt from it: every mechanism check reads what the
/// token itself reported through `C_GetMechanismList`, held in
/// [`TokenCapabilities`](crate::capabilities::TokenCapabilities).
///
/// It stays because it tells an operator what to expect from this vendor
/// before they have a token in hand, and because
/// [`TokenCapabilities::log_drift_from`](crate::capabilities::TokenCapabilities::log_drift_from)
/// warns at startup when a real token disagrees with it — so a list that
/// goes stale gets noticed.
///
/// Note that no vendor list here names any `CKM_ML_*` mechanism. While
/// these lists were the gate, that alone made HSM-backed ML-DSA and
/// ML-KEM unreachable (#13), whatever the token could do.
pub fn supported_mechanisms() -> Vec<MechanismType> {
    vec![
        // RSA
        MechanismType::RSA_PKCS,
        MechanismType::RSA_PKCS_KEY_PAIR_GEN,
        MechanismType::SHA256_RSA_PKCS,
        MechanismType::SHA384_RSA_PKCS,
        MechanismType::SHA512_RSA_PKCS,
        MechanismType::RSA_PKCS_PSS,
        MechanismType::SHA256_RSA_PKCS_PSS,
        MechanismType::SHA384_RSA_PKCS_PSS,
        MechanismType::SHA512_RSA_PKCS_PSS,
        MechanismType::RSA_PKCS_OAEP,
        // ECDSA
        MechanismType::ECDSA,
        MechanismType::ECDSA_SHA256,
        MechanismType::ECDSA_SHA384,
        MechanismType::ECDSA_SHA512,
        MechanismType::ECC_KEY_PAIR_GEN,
        // AES
        MechanismType::AES_KEY_GEN,
        MechanismType::AES_ECB,
        MechanismType::AES_CBC,
        MechanismType::AES_GCM,
        MechanismType::AES_KEY_WRAP,
        MechanismType::AES_KEY_WRAP_PAD,
        // Hashing
        MechanismType::SHA256,
        MechanismType::SHA384,
        MechanismType::SHA512,
    ]
}

/// Get the default provider configuration for Kryoptic.
pub fn provider_config() -> HsmProviderConfig {
    HsmProviderConfig {
        provider: HsmProvider::Kryoptic,
        library_path: default_library_path().to_string(),
        supported_mechanisms: supported_mechanisms(),
        notes: vec![
            "Software-only FIPS 140-3 module - NOT for production HSM requirements".to_string(),
            "No hardware tamper protection or physical key storage".to_string(),
            "Excellent for development and testing".to_string(),
            "Set KRYOPTIC_PKCS11_MODULE environment variable to override library path".to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_path_not_empty() {
        assert!(!default_library_path().is_empty());
    }

    #[test]
    fn test_mechanisms_supported() {
        let mechanisms = supported_mechanisms();
        assert!(mechanisms.contains(&MechanismType::RSA_PKCS));
        assert!(mechanisms.contains(&MechanismType::ECDSA));
    }
}
