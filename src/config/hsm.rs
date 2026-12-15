//! HSM / PKCS#11 configuration.
//!
//! The `[hsm]` section configures hardware security module access via
//! the PKCS#11 API.  When present, CA private keys referenced by
//! `pkcs11_uri` in `[[ca]]` entries are accessed through this HSM.
//!
//! Supported HSM providers:
//!
//! | Provider | Description |
//! |----------|-------------|
//! | `entrust` | Entrust nShield (nCipher) |
//! | `utimaco` | Utimaco SecurityServer |
//! | `kryoptic` | Kryoptic software PKCS#11 (dev/test) |
//! | `thales_csp` | Thales CipherTrust Platform (Luna CSP) |
//! | `thales_tct` | Thales Luna Network HSM (TCT) |

use serde::Deserialize;

/// HSM provider identifier.
///
/// Each provider corresponds to a specific PKCS#11 middleware library
/// and may require provider-specific initialization parameters.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HsmProvider {
    Entrust,
    Utimaco,
    Kryoptic,
    #[serde(rename = "thales_csp")]
    ThalesCsp,
    #[serde(rename = "thales_tct")]
    ThalesTct,
}

/// What kipuka requires of the token's own FIPS claim.
///
/// # No setting here makes kipuka FIPS 140-3 validated
///
/// kipuka is not a cryptographic module, and its own cryptography sits
/// outside any token's validated boundary: TLS through `ring`, OpenSSL
/// through `native-ossl`, the RFC 5649 key unwrap used to export
/// server-generated keys, and serial-number generation. A validated
/// token protects the CA private key and performs its signatures; it
/// does not place kipuka inside its validation. These settings check,
/// and record, whether the *token* claims one.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RequireFips {
    /// Ask the token nothing. The default.
    #[default]
    Off,
    /// Require the token to expose at least one `CKO_VALIDATION` object
    /// at startup; refuse to start otherwise. The claim is recorded, not
    /// verified against the CMVP registry.
    Attested,
    /// Reserved for checking the validation flag per operation.
    /// **Not implemented** — refused at startup rather than silently
    /// behaving as `attested`.
    PerOperation,
}

/// `[hsm]` section — PKCS#11 HSM configuration.
///
/// ```toml
/// [hsm]
/// provider = "entrust"
/// library_path = "/opt/nfast/toolkits/pkcs11/libcknfast.so"
/// pin = "env:KIPUKA_HSM_PIN"
/// slot_id = 0
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HsmConfig {
    /// HSM middleware provider.
    pub provider: HsmProvider,

    /// Absolute path to the PKCS#11 shared library (`.so` / `.dylib` / `.dll`).
    pub library_path: String,

    /// Generate EST `/serverkeygen` subscriber keys inside the HSM.
    ///
    /// When unset (the default) subscriber keys are generated in software even
    /// though a token is configured, because the token protects the CA key and
    /// need not be on the enrollment path. When set, each subscriber key is
    /// generated as a sensitive, extractable session object and leaves the
    /// token only wrapped under an AES key-encryption key the token generated.
    ///
    /// This costs a key-pair generation and a wrap per enrollment, which on a
    /// network HSM is considerably slower than generating in software, so it is
    /// a deliberate choice rather than an implied consequence of `[hsm]` being
    /// present.
    #[serde(default)]
    pub serverkeygen: bool,

    /// PKCS#11 user PIN for session login.
    ///
    /// Supports secret prefixes: `env:VAR`, `file:/path`, `prompt:Label`,
    /// `keyring:name`, `systemd-creds:name`. Plaintext values are accepted
    /// for backward compatibility but log a warning.
    #[serde(default)]
    pub pin: super::SecretRef,

    /// PKCS#11 slot ID to use.
    ///
    /// When absent, the first available slot is used.
    pub slot_id: Option<u64>,

    /// PKCS#11 token label (alternative to `slot_id`).
    ///
    /// When both `slot_id` and `token_label` are set, `slot_id` takes
    /// precedence.
    pub token_label: Option<String>,

    /// PKCS#11 URI for advanced key identification.
    ///
    /// Example: `"pkcs11:token=kipuka;object=ca-key;type=private"`
    ///
    /// This is a template for CA keys; per-CA `pkcs11_uri` in `[[ca]]`
    /// overrides this when present.
    pub pkcs11_uri: Option<String>,

    /// What to require of the token's own FIPS validation claim.
    ///
    /// `"off"` (default), `"attested"`, or `"per-operation"` (accepted
    /// and refused at startup — not implemented). See [`RequireFips`]
    /// for what none of these can do.
    #[serde(default)]
    pub require_fips: RequireFips,

    /// Maximum concurrent PKCS#11 sessions.
    ///
    /// Limits the number of simultaneous signing operations to avoid
    /// exhausting HSM session resources.  Default: 8.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
}

fn default_max_sessions() -> usize {
    8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hsm(extra: &str) -> HsmConfig {
        let toml = format!(
            "provider = \"kryoptic\"\nlibrary_path = \"/usr/lib/libkryoptic.so\"\n\
             pin = \"env:KIPUKA_HSM_PIN\"\n{extra}"
        );
        toml::from_str(&toml).unwrap_or_else(|e| panic!("parse {toml:?}: {e}"))
    }

    #[test]
    fn require_fips_defaults_to_off() {
        // A deployment that says nothing about FIPS must start exactly
        // as it did before this setting existed.
        assert_eq!(hsm("").require_fips, RequireFips::Off);
    }

    #[test]
    fn each_posture_has_the_spelling_an_operator_writes() {
        assert_eq!(hsm("require_fips = \"off\"").require_fips, RequireFips::Off);
        assert_eq!(
            hsm("require_fips = \"attested\"").require_fips,
            RequireFips::Attested
        );
        // Kebab-case, not snake_case: the error below is what an
        // operator sees if they guess wrong, so it must stay checkable.
        assert_eq!(
            hsm("require_fips = \"per-operation\"").require_fips,
            RequireFips::PerOperation
        );
    }

    #[test]
    fn an_unknown_posture_is_refused_rather_than_defaulted() {
        // Silently defaulting to `off` would turn a typo into a
        // deployment that asks the token nothing while its operator
        // believes otherwise.
        let error = toml::from_str::<HsmConfig>(
            "provider = \"kryoptic\"\nlibrary_path = \"/l.so\"\npin = \"env:P\"\n\
             require_fips = \"required\"\n",
        )
        .expect_err("unknown posture");
        assert!(
            error.to_string().contains("require_fips"),
            "the message must name the setting: {error}"
        );
    }
}
