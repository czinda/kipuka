//! CMP v3 configuration (RFC 9810).
//!
//! The `[cmp]` section enables the Certificate Management Protocol
//! endpoint at `/.well-known/cmp`.  CMP provides a comprehensive
//! certificate lifecycle protocol with its own ASN.1 message format.

use serde::Deserialize;

/// `[cmp]` section — CMP v3 certificate management endpoint.
///
/// ```toml
/// [cmp]
/// enabled = true
/// allow_ir = true
/// allow_cr = true
/// allow_kur = true
/// allow_rr = false
/// allow_mac_protection = true
/// mac_algorithm = "hmac-sha256"
/// permitted_dns_names = ["*.devices.example.com"]
///
/// [[cmp.mac_secrets]]
/// reference = "client-ref-01"
/// secret_hex = "deadbeef01020304"
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmpConfig {
    /// Enable the CMP endpoint.
    #[serde(default)]
    pub enabled: bool,

    /// Allow initialization requests (new enrollment).
    #[serde(default = "default_true")]
    pub allow_ir: bool,

    /// Allow certification requests.
    #[serde(default = "default_true")]
    pub allow_cr: bool,

    /// Allow key update requests.
    #[serde(default = "default_true")]
    pub allow_kur: bool,

    /// Allow revocation requests via CMP.
    #[serde(default)]
    pub allow_rr: bool,

    /// Allow MAC-based protection for initial enrollment.
    #[serde(default = "default_true")]
    pub allow_mac_protection: bool,

    /// MAC algorithm for shared-secret protection.
    #[serde(default = "default_mac_algorithm")]
    pub mac_algorithm: String,

    /// Certificate profile for cross-certification requests.
    #[serde(default)]
    pub reference_cert_profile: Option<String>,

    /// Shared secrets for CMP MAC-based protection (RFC 4210 §5.1.3.1).
    /// Each entry maps a reference number to a shared secret.
    #[serde(default)]
    pub mac_secrets: Vec<CmpMacSecret>,

    // ── Enrollment authorization (NIAP CA PP FDP_ACF.1) ──────────────────
    //
    // CMP has no label in its path, so the `[[est.labels]]` controls cannot
    // apply to it. These are their CMP counterparts, for ir, cr and kur.
    /// Require the requested Common Name to equal the authenticated identity.
    ///
    /// The identity of a signed request is its signer certificate's first SAN,
    /// or its subject DN when it has none. For a MAC-protected request it is
    /// the shared secret's `reference`. The unauthenticated CMP `sender` field
    /// is never used for a signed request.
    #[serde(default)]
    pub require_cn_match: bool,

    /// Require the authenticated identity to appear in the requested SAN.
    #[serde(default)]
    pub require_san_match: bool,

    /// Permitted dNSName patterns.  When non-empty, every requested dNSName
    /// SAN must match one entry.
    #[serde(default)]
    pub permitted_dns_names: Vec<String>,

    /// Permitted iPAddress SANs (textual form).  When non-empty, every
    /// requested iPAddress SAN must equal one entry.
    #[serde(default)]
    pub permitted_ip_addresses: Vec<String>,

    /// Permitted rfc822Name patterns.  When non-empty, every requested
    /// rfc822Name SAN must match one entry.
    #[serde(default)]
    pub permitted_emails: Vec<String>,
}

impl CmpConfig {
    /// The enrollment-authorization policy for CMP requests.  `require_san` is
    /// the server-wide `[est].require_san`, which covers every transport.
    pub fn enroll_policy(
        &self,
        require_san: bool,
    ) -> crate::auth::enroll_authz::EnrollAuthzPolicy<'_> {
        crate::auth::enroll_authz::EnrollAuthzPolicy {
            require_san,
            require_cn_match: self.require_cn_match,
            require_san_match: self.require_san_match,
            permitted_dns_names: &self.permitted_dns_names,
            permitted_ip_addresses: &self.permitted_ip_addresses,
            permitted_emails: &self.permitted_emails,
        }
    }
}

/// A shared secret entry for CMP MAC-based protection.
///
/// The reference number identifies the secret and is matched against the
/// CMP sender field.  The secret is hex-encoded for safe storage in TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct CmpMacSecret {
    /// Reference number identifying this secret (matched against CMP sender field).
    pub reference: String,
    /// Hex-encoded shared secret bytes. Supports secret prefixes:
    /// `env:VAR`, `file:/path`, `prompt:Label`, `keyring:name`, `systemd-creds:name`.
    pub secret_hex: super::SecretRef,
}

fn default_true() -> bool {
    true
}

fn default_mac_algorithm() -> String {
    "hmac-sha256".to_string()
}

impl Default for CmpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_ir: true,
            allow_cr: true,
            allow_kur: true,
            allow_rr: false,
            allow_mac_protection: true,
            mac_algorithm: default_mac_algorithm(),
            reference_cert_profile: None,
            mac_secrets: Vec::new(),
            require_cn_match: false,
            require_san_match: false,
            permitted_dns_names: Vec::new(),
            permitted_ip_addresses: Vec::new(),
            permitted_emails: Vec::new(),
        }
    }
}
