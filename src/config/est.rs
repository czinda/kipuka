//! EST protocol configuration.
//!
//! The `[est]` section controls which EST operations are enabled globally,
//! and `[[est.label]]` entries define per-label enrollment profiles with
//! CA routing and authentication policies.
//!
//! # EST labels (RFC 7030 §3.2.2)
//!
//! EST labels provide a namespace mechanism for multiple enrollment profiles
//! under the same server.  Each label maps to a URL path segment:
//!
//! ```text
//! https://est.example.com/.well-known/est/{label}/simpleenroll
//! ```
//!
//! When no label is specified in the URL, the default label configuration
//! applies.

use serde::{Deserialize, Serialize};

/// CSR template mode configuration (draft-ietf-lamps-rfc7030-csrattrs / RFC 9908).
///
/// When configured, the `/csrattrs` response includes a
/// `CertificationRequestInfoTemplate` attribute alongside the OID list,
/// guiding clients on expected subject DN, key algorithm, and extensions.
///
/// The template is backward-compatible: clients that do not understand
/// the template attribute will ignore it and process only the OID list.
///
/// ```toml
/// [est.csr_template]
/// key_algorithm = "ec:P-256"
/// required_extensions = ["2.5.29.17"]
///
/// [[est.csr_template.subject]]
/// oid = "2.5.4.10"
/// value = "Example Corp"
///
/// [[est.csr_template.subject]]
/// oid = "2.5.4.3"
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrTemplate {
    /// Required subject DN components.
    ///
    /// Each entry specifies an OID and an optional value. When `value` is
    /// `None`, the client must supply its own value for that RDN component.
    #[serde(default)]
    pub subject: Vec<CsrTemplateRdn>,

    /// Required key algorithm constraint.
    ///
    /// Format: `"ec:P-256"`, `"ec:P-384"`, `"rsa:2048"`, `"rsa:4096"`.
    /// When set, encodes a `SubjectPublicKeyInfoTemplate` in the template.
    #[serde(default)]
    pub key_algorithm: Option<String>,

    /// Required X.509 extension OIDs (client fills values).
    ///
    /// Each entry is a dotted-decimal OID string (e.g., `"2.5.29.17"`
    /// for subjectAltName).
    #[serde(default)]
    pub required_extensions: Vec<String>,
}

impl CsrTemplate {
    /// Returns `true` when at least one template field carries content.
    pub fn has_content(&self) -> bool {
        !self.subject.is_empty()
            || self.key_algorithm.is_some()
            || !self.required_extensions.is_empty()
    }
}

/// A single RDN component in the CSR template subject.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CsrTemplateRdn {
    /// OID of the attribute type (dotted-decimal, e.g., `"2.5.4.3"` for CN).
    pub oid: String,
    /// Pre-filled value. When `None`, the client must provide this field.
    pub value: Option<String>,
}

/// Authentication method for EST enrollment requests.
///
/// RFC 7030 §3.2.3 defines several client authentication mechanisms.
/// Each EST label can require a specific method or accept multiple.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EstAuthMethod {
    /// CMS message authentication for the custom CMS endpoints.
    Cms,
    /// GSSAPI over TLS with channel binding.
    Gssapi,
    /// mTLS client certificate authentication (RFC 7030 §3.3.2).
    Mtls,
    /// HTTP Basic authentication with OTP (RHELBU-3536 R7).
    Otp,
    /// HTTP Basic authentication with static credentials.
    Basic,
    /// Certificate-based re-enrollment (existing certificate proves identity).
    Certificate,
}

/// How strictly the CNSA Suite certificate profile (RFC 8603) applies.
///
/// CNSA 1.0 admits only ECDSA on P-384 and RSA with a modulus of at least
/// 3072 bits, signed with SHA-384.  Turning that on in one step rejects
/// every P-256 and RSA-2048 subscriber a fleet already has, which is why
/// `audit` exists: it reports what would be rejected without rejecting
/// it, so an operator can see what their fleet actually sends before
/// enforcing.
///
/// Enforcement does not make a deployment CNSA-approved.  It constrains
/// what kipuka will issue; the CA key, the HSM and the operating
/// procedures are outside what this setting can speak for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum CnsaMode {
    /// No CNSA checks.  The profile's own key-size minimums still apply.
    #[default]
    Off,
    /// Check every enrollment and reject what does not conform.
    Enforce,
    /// Check every enrollment, log and audit what does not conform, and
    /// issue anyway.
    Audit,
}

impl CnsaMode {
    /// Whether a non-conforming request is refused.
    pub fn enforces(&self) -> bool {
        matches!(self, Self::Enforce)
    }

    /// Whether requests are checked at all.
    pub fn checks(&self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// `[est]` section — global EST protocol settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstConfig {
    /// Enable the `/simpleenroll` endpoint (RFC 7030 §4.2).
    #[serde(default = "bool_true")]
    pub simpleenroll: bool,

    /// Enforce the CNSA Suite certificate profile (RFC 8603) on every
    /// enrollment.
    ///
    /// Default: `off`.  See [`CnsaMode`] for what each setting does and
    /// why `audit` exists.
    #[serde(default)]
    pub cnsa_mode: CnsaMode,

    /// Enable the `/simplereenroll` endpoint (RFC 7030 §4.2.2).
    #[serde(default = "bool_true")]
    pub simplereenroll: bool,

    /// Enable the `/fullcmc` endpoint (RFC 7030 §4.3).
    ///
    /// Full CMC is rarely needed; disabled by default.
    #[serde(default)]
    pub fullcmc: bool,

    /// PEM file containing trust anchors for CMC RA signer verification.
    ///
    /// When set, `/fullcmc` verifies the CMS SignedData signature against
    /// these certificates instead of only the target CA cert. This allows
    /// RA certificates issued by a different CA or intermediate to be
    /// accepted. When absent, the target CA certificate is used as the
    /// sole trust anchor.
    #[serde(default)]
    pub cmc_truststore_file: Option<String>,

    /// Enable the `/serverkeygen` endpoint (RFC 7030 §4.4).
    ///
    /// Server-side key generation requires HSM integration.
    /// Disabled by default.
    #[serde(default)]
    pub serverkeygen: bool,

    /// Return the server-generated private key encrypted, rather than as
    /// cleartext `application/pkcs8` inside the TLS tunnel.
    ///
    /// When set, the private-key part of the `/serverkeygen` response is a CMS
    /// EnvelopedData addressed to the requester's certificate, carried as
    /// `application/pkcs7-mime; smime-type=server-generated-key`
    /// (RFC 7030 §4.4.2). This gives the key confidentiality independent of
    /// the transport, so it is not exposed to a TLS-terminating proxy or to
    /// anything that logs response bodies.
    ///
    /// It requires a recipient key, so the request must carry a client
    /// certificate — mTLS, or the CMS signer certificate on `/cms/serverkeygen`.
    /// An OTP- or GSSAPI-authenticated request has no certificate to encrypt
    /// to and is refused rather than silently answered in cleartext.
    ///
    /// Disabled by default, which preserves the cleartext-inside-TLS behaviour
    /// RFC 7030 also permits.
    #[serde(default)]
    pub serverkeygen_encrypt_key: bool,

    /// Content-encryption algorithm for `serverkeygen_encrypt_key`.
    ///
    /// Defaults to AES-256-GCM. Accepts the same algorithm names as the
    /// CMS-EST layer.
    #[serde(default = "default_serverkeygen_encryption")]
    pub serverkeygen_encryption_algorithm: String,

    /// Enable the `/csrattrs` endpoint (RFC 7030 §4.5).
    #[serde(default = "bool_true")]
    pub csrattrs: bool,

    /// Default enrollment profile applied when no label is specified.
    ///
    /// When absent, enrollment requests without a label use the default
    /// CA and authentication policy.
    #[serde(default)]
    pub default_profile: Option<String>,

    /// CSR attribute hints returned by `/csrattrs`.
    ///
    /// Each entry is an OID string (e.g., `"1.2.840.113549.1.9.14"` for
    /// the Certificate Extensions Request attribute).
    #[serde(default)]
    pub csr_attributes: Vec<String>,

    /// CSR template mode (draft-ietf-lamps-rfc7030-csrattrs / RFC 9908).
    ///
    /// When set, the `/csrattrs` response includes a
    /// `CertificationRequestInfoTemplate` attribute that tells the client
    /// which subject DN fields, key algorithm, and extensions are required.
    /// This coexists with the OID-list mode.
    #[serde(default)]
    pub csr_template: Option<CsrTemplate>,

    /// Per-label enrollment configurations.
    #[serde(default, rename = "label")]
    pub labels: Vec<EstLabelConfig>,

    /// Disconnected mode: accept enrollment requests without upstream
    /// CA connectivity (RHELBU-3536 R7-Disconnected).
    ///
    /// When `true`, the server queues CSRs for deferred signing and
    /// returns `202 Accepted` with a `Retry-After` header instead of
    /// the signed certificate.
    #[serde(default)]
    pub disconnected: bool,

    /// Retry-After value (seconds) returned in disconnected mode.
    /// Default: 300 (5 minutes).
    #[serde(default = "default_retry_after_secs")]
    pub disconnected_retry_after_secs: u64,

    /// Number of days before certificate expiry to start the suggested
    /// renewal window (draft-ietf-lamps-est-renewal-info).
    ///
    /// The renewal window starts at `not_after - renewal_window_days` and
    /// ends one day before `not_after`.
    #[serde(default = "default_renewal_window_days")]
    pub renewal_window_days: u32,

    /// `Retry-After` value (seconds) returned in renewal-info responses
    /// to control client polling frequency.
    ///
    /// Default: 86400 (1 day).
    #[serde(default = "default_renewal_retry_after")]
    pub renewal_retry_after_secs: u64,
}

/// `[[est.label]]` — per-label enrollment profile.
///
/// Each label provides an independent enrollment namespace with its own
/// CA routing, authentication requirements, and CSR attribute set.
///
/// ```toml
/// [[est.label]]
/// name = "devices"
/// ca_id = "device-ca"
/// auth_methods = ["mtls", "otp"]
/// require_cn_match = true
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstLabelConfig {
    /// Label name used in the URL path.
    ///
    /// Must be a non-empty string matching `^[a-z0-9][a-z0-9_-]*$`.
    pub name: String,

    /// CA identifier to use for enrollments under this label.
    ///
    /// Must reference a `[[ca]]` entry by its `id` field.
    /// When absent, the default CA is used.
    pub ca_id: Option<String>,

    /// Explicit authorization for alternate issuers under this label.
    #[serde(default)]
    pub ca_pool: Vec<String>,

    /// Allowed authentication methods for this label.
    ///
    /// When empty, all globally-enabled auth methods are accepted.
    #[serde(default)]
    pub auth_methods: Vec<EstAuthMethod>,

    /// Per-label CSR attribute hints (overrides global `csr_attributes`
    /// for this label).
    #[serde(default)]
    pub csr_attributes: Vec<String>,

    /// Per-label CSR template (overrides global `csr_template` for this label).
    #[serde(default)]
    pub csr_template: Option<CsrTemplate>,

    /// Require that the CSR Common Name matches the authenticated identity.
    ///
    /// When `true`, the server rejects CSRs where the CN does not match
    /// the client's authenticated principal name.  NIAP CA PP FDP_ACF.1
    /// identity binding — enforced in `crate::auth::enroll_authz`.
    #[serde(default)]
    pub require_cn_match: bool,

    /// Require the authenticated identity to appear as a Subject Alternative
    /// Name entry (dNSName, rfc822Name, or iPAddress, matched by type).
    ///
    /// NIAP CA PP FDP_ACF.1 identity binding.  Complements
    /// `require_cn_match`; both may be set.  Default: `false`.
    #[serde(default)]
    pub require_san_match: bool,

    /// Name-authorization allowlist of permitted dNSName patterns (RFC 6125,
    /// wildcards allowed).  When non-empty, every dNSName SAN in the CSR must
    /// match one entry, bounding this label to a fixed namespace.
    #[serde(default)]
    pub permitted_dns_names: Vec<String>,

    /// Name-authorization allowlist of permitted iPAddress SANs (textual
    /// form, e.g. `"10.0.0.1"` or `"2001:db8::1"`).  When non-empty, every
    /// iPAddress SAN in the CSR must equal one entry.
    #[serde(default)]
    pub permitted_ip_addresses: Vec<String>,

    /// Name-authorization allowlist of permitted rfc822Name patterns (full
    /// address or bare domain).  When non-empty, every rfc822Name SAN in the
    /// CSR must match one entry.
    #[serde(default)]
    pub permitted_emails: Vec<String>,

    /// Maximum validity period (days) for certificates issued under this label.
    ///
    /// Overrides the CA's default `validity_days` for this label.
    pub max_validity_days: Option<u32>,

    /// Enable disconnected mode for this specific label.
    /// Overrides the global `[est].disconnected` setting.
    pub disconnected: Option<bool>,
}

fn bool_true() -> bool {
    true
}

fn default_serverkeygen_encryption() -> String {
    "AES-256-GCM".to_string()
}

fn default_retry_after_secs() -> u64 {
    300
}

fn default_renewal_window_days() -> u32 {
    30
}

fn default_renewal_retry_after() -> u64 {
    86400
}

impl Default for EstConfig {
    fn default() -> Self {
        Self {
            cnsa_mode: CnsaMode::default(),
            simpleenroll: true,
            simplereenroll: true,
            fullcmc: false,
            cmc_truststore_file: None,
            serverkeygen: false,
            serverkeygen_encrypt_key: false,
            serverkeygen_encryption_algorithm: default_serverkeygen_encryption(),
            csrattrs: true,
            default_profile: None,
            csr_attributes: Vec::new(),
            csr_template: None,
            labels: Vec::new(),
            disconnected: false,
            disconnected_retry_after_secs: default_retry_after_secs(),
            renewal_window_days: default_renewal_window_days(),
            renewal_retry_after_secs: default_renewal_retry_after(),
        }
    }
}
