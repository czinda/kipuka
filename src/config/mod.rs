//! Configuration loading and validation.
//!
//! The Kipuka EST server is configured via a single TOML file.  The
//! top-level [`Config`] struct owns all sub-configurations and provides
//! [`Config::from_file`] for loading with semantic validation.
//!
//! # Example configuration
//!
//! ```toml
//! [server]
//! listen_addr = "0.0.0.0:8443"
//!
//! [tls]
//! enabled = true
//! cert_file = "/etc/kipuka/server.crt"
//! key_file  = "/etc/kipuka/server.key"
//! ca_file   = "/etc/kipuka/est-ca.pem"
//!
//! [database]
//! url = "sqlite:///var/lib/kipuka/kipuka.db"
//!
//! [[ca]]
//! id = "default"
//! is_default = true
//! key_file  = "/etc/kipuka/ca.key"
//! cert_file = "/etc/kipuka/ca.crt"
//!
//! [est]
//! simpleenroll = true
//! simplereenroll = true
//!
//! [audit]
//! enabled = true
//! ```

mod admin;
pub mod audit;
mod ca;
mod cmp;
mod cms_est;
mod coap;
mod db;
mod est;
mod ha;
mod hsm;
mod lockout;
mod otp;
pub mod secret;
mod server;
mod star;
mod tls;

pub use self::admin::*;
pub use self::audit::*;
pub use self::ca::*;
pub use self::cmp::*;
pub use self::cms_est::*;
pub use self::coap::*;
pub use self::db::*;
pub use self::est::*;
pub use self::ha::*;
pub use self::hsm::*;
pub use self::lockout::*;
pub use self::otp::*;
pub use self::secret::{ResolvedSecrets, SecretRef, SecretResolver};
pub use self::server::*;
pub use self::star::*;
pub use self::tls::*;

// Re-export OcspConfig from the ocsp module for config-level access.
pub use crate::ocsp::OcspConfig;

use serde::Deserialize;

/// Root configuration for the Kipuka EST server.
///
/// Loaded from a TOML file via [`Config::from_file`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Server listener configuration.
    #[serde(default)]
    pub server: ServerConfig,

    /// TLS configuration for the EST listener.
    #[serde(default)]
    pub tls: TlsConfig,

    /// Database connection configuration.
    #[serde(default)]
    pub database: DbConfig,

    /// Certificate Authority configurations.
    ///
    /// Supports `[ca]` (single-CA backward compat) or `[[ca]]` (multi-CA).
    #[serde(rename = "ca", deserialize_with = "deserialize_ca_array")]
    pub cas: Vec<CaConfig>,

    /// EST protocol configuration.
    #[serde(default)]
    pub est: EstConfig,

    /// HSM / PKCS#11 configuration.  Absent → software-only key storage.
    #[serde(default)]
    pub hsm: Option<HsmConfig>,

    /// OTP enrollment authentication.
    #[serde(default)]
    pub otp: OtpConfig,

    /// Admin API configuration.  Absent → admin endpoints disabled.
    #[serde(default)]
    pub admin: Option<AdminConfig>,

    /// Audit trail configuration.
    #[serde(default)]
    pub audit: AuditConfig,

    /// Authentication failure-lockout configuration (FIA_AFL.1).
    #[serde(default)]
    pub auth_lockout: LockoutConfig,

    /// CoAP transport configuration (RFC 9483).  Absent → CoAP disabled.
    #[serde(default)]
    pub coap: Option<CoapConfig>,

    /// CMS-wrapped EST configuration (RFC 8295).  Absent → CMS-EST disabled.
    #[serde(default)]
    pub cms_est: Option<CmsEstConfig>,

    /// CMP v3 configuration (RFC 9810).  Absent → CMP disabled.
    #[serde(default)]
    pub cmp: Option<CmpConfig>,

    /// Dogtag PKI backend configuration (CA + KRA).
    ///
    /// When present, enrollment and CMC requests are forwarded to a
    /// Dogtag PKI CA via its REST API instead of using direct signing.
    /// Absent → direct signing only (no Dogtag integration).
    #[serde(default)]
    pub dogtag: Option<kipuka_dogtag::DogtagConfig>,

    /// STAR certificate configuration (RFC 8739).  Absent → STAR disabled.
    #[serde(default)]
    pub star: Option<StarConfig>,

    #[serde(default)]
    pub ha: Option<HaConfig>,

    /// OCSP configuration for certificate revocation checking (RFC 6960).
    /// Absent → OCSP checking disabled (RHELBU-3536 R21).
    #[serde(default)]
    pub ocsp: OcspConfig,

    /// Interval in seconds between CRL regeneration cycles.
    ///
    /// Default: 3600 (1 hour).
    #[serde(default = "default_crl_refresh_interval_secs")]
    pub crl_refresh_interval_secs: u64,
}

fn default_crl_refresh_interval_secs() -> u64 {
    3600
}

impl Config {
    /// Load and validate configuration from a TOML file.
    ///
    /// Returns the parsed config or a human-readable error string
    /// suitable for startup diagnostics.
    pub fn from_file(path: &str) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config file '{path}': {e}"))?;
        let config: Self =
            toml::from_str(&content).map_err(|e| format!("config parse error: {e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate semantic constraints that cannot be expressed in serde alone.
    ///
    /// Called automatically by [`Self::from_file`].
    pub fn validate(&self) -> Result<(), String> {
        // ── CAs ──────────────────────────────────────────────────────────────
        if self.cas.is_empty() {
            return Err("at least one [ca] or [[ca]] entry is required".into());
        }

        // Validate each CA entry
        for ca in &self.cas {
            if ca.id.is_empty() {
                return Err("each [[ca]] entry must have a non-empty `id` field".into());
            }
            if !is_valid_ca_id(&ca.id) {
                return Err(format!(
                    "CA id {:?} must match ^[a-z0-9][a-z0-9_-]*$ (max 64 chars)",
                    ca.id
                ));
            }
        }

        // Check for duplicate CA IDs
        let mut seen_ids = std::collections::HashSet::new();
        for ca in &self.cas {
            if !seen_ids.insert(ca.id.as_str()) {
                return Err(format!("duplicate CA id {:?}", ca.id));
            }
        }

        // Multi-CA: exactly one default
        if self.cas.len() > 1 {
            let default_count = self.cas.iter().filter(|c| c.is_default).count();
            if default_count == 0 {
                return Err(
                    "with multiple [[ca]] entries, exactly one must have `is_default = true`"
                        .into(),
                );
            }
            if default_count > 1 {
                return Err("at most one [[ca]] entry may have `is_default = true`".into());
            }
        }

        if let Some(ha) = &self.ha {
            ha.validate(&self.cas)?;
        }
        for label in &self.est.labels {
            if !label.ca_pool.is_empty() {
                if !self.ha.as_ref().is_some_and(|ha| ha.enabled) {
                    return Err("label ca_pool requires enabled HA".into());
                }
                if label.ca_id.is_some() {
                    return Err("label ca_id and ca_pool are mutually exclusive".into());
                }
                for id in &label.ca_pool {
                    if !self.cas.iter().any(|ca| &ca.id == id) {
                        return Err(format!("unknown CA {id} in label ca_pool"));
                    }
                }
            }
        }

        // ── TLS ──────────────────────────────────────────────────────────────
        self.tls.validate()?;

        // TLS + Unix socket conflict
        if self.tls.enabled && self.server.is_unix_socket() {
            return Err("TLS cannot be used with a Unix domain socket listener".into());
        }

        // ── EST labels reference valid CAs ───────────────────────────────────
        let known_ca_ids: std::collections::HashSet<&str> =
            self.cas.iter().map(|c| c.id.as_str()).collect();

        for label in &self.est.labels {
            if let Some(ref ca_id) = label.ca_id
                && !known_ca_ids.contains(ca_id.as_str())
            {
                return Err(format!(
                    "EST label {:?} references unknown CA id {ca_id:?}",
                    label.name
                ));
            }
        }

        // ── Extended Key Usage ───────────────────────────────────────────────
        self.validate_extended_key_usage()?;

        // ── OTP ──────────────────────────────────────────────────────────────
        self.otp.validate()?;

        // ── Admin ────────────────────────────────────────────────────────────
        if let Some(ref admin) = self.admin {
            admin.validate()?;
        }

        // ── Audit ────────────────────────────────────────────────────────────
        self.audit.validate()?;

        // ── Auth lockout (FIA_AFL.1) ─────────────────────────────────────────
        self.auth_lockout.validate()?;

        // ── CoAP ────────────────────────────────────────────────────────────
        if let Some(ref coap) = self.coap {
            coap.validate()?;
        }

        // ── CMS-EST ─────────────────────────────────────────────────────────
        if let Some(ref cms_est) = self.cms_est {
            cms_est.validate()?;
        }

        // ── CMP ─────────────────────────────────────────────────────────────
        if let Some(ref cmp) = self.cmp
            && cmp.enabled
            && cmp.enroll_policy(false).is_noop()
        {
            tracing::warn!(
                "[cmp] is enabled with no name restrictions: any trusted signer or MAC \
                 secret holder can request a certificate for any name. Set \
                 require_cn_match, require_san_match or a permitted_* list"
            );
        }

        // ── Dogtag ───────────────────────────────────────────────────────
        if let Some(ref dogtag) = self.dogtag {
            if dogtag.ca_url.scheme() != "https" && dogtag.ca_url.scheme() != "http" {
                return Err("dogtag.ca_url must use HTTPS or HTTP".into());
            }
            if dogtag.ca_url.scheme() == "http" {
                tracing::warn!(
                    url = %dogtag.ca_url,
                    "dogtag.ca_url uses HTTP — agent credentials sent in cleartext"
                );
            }
            if self.tls.pqc_only {
                let urls = std::iter::once(&dogtag.ca_url).chain(dogtag.kra_url.as_ref());
                if urls.into_iter().any(|url| url.scheme() != "https") {
                    return Err("tls.pqc_only requires https Dogtag URLs".into());
                }
                if dogtag.accept_invalid_certs {
                    return Err("tls.pqc_only cannot be used with accept_invalid_certs".into());
                }
            }
            if dogtag.agent_cert_file.is_empty() {
                return Err("dogtag.agent_cert_file must not be empty".into());
            }
            if dogtag.agent_key_file.is_empty() {
                return Err("dogtag.agent_key_file must not be empty".into());
            }
            if dogtag.ca_cert_file.is_empty() {
                return Err("dogtag.ca_cert_file must not be empty".into());
            }
            if dogtag.profile_id.is_empty() {
                return Err("dogtag.profile_id must not be empty".into());
            }
        }

        // ── STAR ────────────────────────────────────────────────────────────
        if let Some(ref star) = self.star {
            star.validate()?;
        }

        // ── CRL refresh interval ─────────────────────────────────────────────
        if self.crl_refresh_interval_secs == 0 {
            return Err("crl_refresh_interval_secs must be at least 1".into());
        }

        // ── File path existence checks ───────────────────────────────────────
        // These are warnings rather than hard failures to allow config
        // validation before all files are deployed (--check-config).
        // At startup, missing files will produce clear errors anyway.
        if self.tls.enabled {
            check_file_exists("[tls].cert_file", &self.tls.cert_file)?;
            check_file_exists("[tls].key_file", &self.tls.key_file)?;
            if !self.tls.ca_file.is_empty() {
                check_file_exists("[tls].ca_file", &self.tls.ca_file)?;
            }
        }

        Ok(())
    }

    /// Validate every `extended_key_usage` list and the CA each applies to.
    ///
    /// Requires the CA list and label CA references to be validated already.
    fn validate_extended_key_usage(&self) -> Result<(), String> {
        let check = |scope: &str, ca: &CaConfig, label: Option<&[ExtendedKeyUsage]>| {
            let usages = ca.effective_extended_key_usage(label);
            ExtendedKeyUsage::validate_list(usages).map_err(|e| format!("{scope}: {e}"))?;
            if ca.cab_forum_compliant && usages != ExtendedKeyUsage::DEFAULT {
                return Err(format!(
                    "{scope}: CA {:?} sets cab_forum_compliant, which allows only \
                     extended_key_usage = [\"serverAuth\"]",
                    ca.id
                ));
            }
            Ok(usages.contains(&ExtendedKeyUsage::ClientAuth))
        };

        let mut issues_client_auth = false;
        for ca in &self.cas {
            issues_client_auth |= check(&format!("CA {:?}", ca.id), ca, None)?;
        }
        for label in &self.est.labels {
            let Some(usages) = label.extended_key_usage.as_deref() else {
                continue;
            };
            let scope = format!("EST label {:?}", label.name);
            let default_id = &self.default_ca().id;
            let ca_ids = if label.ca_pool.is_empty() {
                std::slice::from_ref(label.ca_id.as_ref().unwrap_or(default_id))
            } else {
                &label.ca_pool
            };
            for ca in self.cas.iter().filter(|ca| ca_ids.contains(&ca.id)) {
                issues_client_auth |= check(&scope, ca, Some(usages))?;
            }
        }

        // The admin API maps a client certificate's subject to a role, and an
        // enrolling client chooses its own subject unless a label restricts it.
        if issues_client_auth
            && self
                .admin
                .as_ref()
                .is_some_and(|a| a.enabled && a.auth_method == AdminAuthMethod::Mtls)
        {
            tracing::warn!(
                "extended_key_usage issues clientAuth certificates and [admin] uses mtls: \
                 [admin].admin_ca_file must not trust a CA that issues them, or an \
                 enrolled client could request an operator's subject name"
            );
        }
        if self.dogtag.is_some()
            && (self.cas.iter().any(|c| c.extended_key_usage.is_some())
                || self
                    .est
                    .labels
                    .iter()
                    .any(|l| l.extended_key_usage.is_some()))
        {
            tracing::warn!(
                "extended_key_usage does not apply to certificates issued by [dogtag]; \
                 the Dogtag profile sets their usage"
            );
        }
        if self.est.default_profile.is_some() {
            tracing::warn!(
                "[est].default_profile has no effect; use extended_key_usage on a [[ca]] \
                 or [[est.label]] to choose the key usage of issued certificates"
            );
        }
        Ok(())
    }

    /// Returns the default CA config: the one with `is_default = true`, or the
    /// only CA when there is exactly one `[[ca]]` entry.
    ///
    /// # Panics
    ///
    /// Panics if `cas` is empty or no CA is marked default in a multi-CA
    /// config.  [`Self::validate`] prevents both situations.
    pub fn default_ca(&self) -> &CaConfig {
        if self.cas.len() == 1 {
            return &self.cas[0];
        }
        self.cas
            .iter()
            .find(|c| c.is_default)
            .expect("validate() ensures exactly one default CA")
    }
}

/// Validate that a CA identifier conforms to naming rules.
///
/// CA IDs must:
/// - Be 1–64 characters
/// - Start with a lowercase ASCII letter or digit
/// - Contain only lowercase ASCII letters, digits, `_`, and `-`
fn is_valid_ca_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    let mut chars = id.chars();
    match chars.next() {
        None => return false,
        Some(c) if !c.is_ascii_lowercase() && !c.is_ascii_digit() => return false,
        _ => {}
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Check that a file path exists (for config validation).
fn check_file_exists(field: &str, path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with("pkcs11:") {
        return Ok(());
    }
    if !std::path::Path::new(path).exists() {
        return Err(format!("{field} path {path:?} does not exist"));
    }
    Ok(())
}

/// Deserialize either a `[ca]` single-table or a `[[ca]]` array-of-tables
/// into `Vec<CaConfig>`.
///
/// When the TOML source uses the old `[ca]` form the resulting single entry
/// gets `id = "default"` and `is_default = true` injected automatically.
fn deserialize_ca_array<'de, D>(deserializer: D) -> Result<Vec<CaConfig>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct CaArrayVisitor;

    impl<'de> Visitor<'de> for CaArrayVisitor {
        type Value = Vec<CaConfig>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a [ca] table or [[ca]] array of tables")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<CaConfig>, A::Error> {
            let mut cas = Vec::new();
            while let Some(ca) = seq.next_element::<CaConfig>()? {
                cas.push(ca);
            }
            Ok(cas)
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Vec<CaConfig>, M::Error> {
            let mut ca = CaConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            if ca.id.is_empty() {
                ca.id = "default".to_owned();
            }
            ca.is_default = true;
            Ok(vec![ca])
        }
    }

    deserializer.deserialize_any(CaArrayVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_toml() -> &'static str {
        r#"
[database]
url = "sqlite::memory:"

[ca]
key_file = "/tmp/ca.key"
cert_file = "/tmp/ca.crt"
"#
    }

    #[test]
    fn parse_minimal_config() {
        let cfg: Config = toml::from_str(minimal_toml()).unwrap();
        assert_eq!(cfg.database.url, "sqlite::memory:");
        assert_eq!(cfg.cas.len(), 1);
        assert_eq!(cfg.cas[0].id, "default");
        assert!(cfg.cas[0].is_default);
    }

    #[test]
    fn default_ca_returns_single_entry() {
        let cfg: Config = toml::from_str(minimal_toml()).unwrap();
        assert_eq!(cfg.default_ca().id, "default");
    }

    #[test]
    fn multi_ca_requires_default() {
        let toml = r#"
[database]
url = "sqlite::memory:"
[[ca]]
id = "a"
key_file = "/tmp/a.key"
cert_file = "/tmp/a.crt"
[[ca]]
id = "b"
key_file = "/tmp/b.key"
cert_file = "/tmp/b.crt"
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("is_default"), "err: {err}");
    }

    #[test]
    fn multi_ca_rejects_duplicate_id() {
        let toml = r#"
[database]
url = "sqlite::memory:"
[[ca]]
id = "a"
is_default = true
key_file = "/tmp/a.key"
cert_file = "/tmp/a.crt"
[[ca]]
id = "a"
key_file = "/tmp/a2.key"
cert_file = "/tmp/a2.crt"
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("duplicate"), "err: {err}");
    }

    #[test]
    fn est_label_rejects_unknown_ca_id() {
        let toml = r#"
[database]
url = "sqlite::memory:"
[ca]
key_file = "/tmp/ca.key"
cert_file = "/tmp/ca.crt"
[[est.label]]
name = "devices"
ca_id = "nonexistent"
"#;
        let cfg: Config = toml::from_str(toml).unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("nonexistent"), "err: {err}");
    }

    /// Two CAs, `a` the default, with `a_extra` in `[[ca]] a` and `tail`
    /// appended after both.
    fn eku_config(a_extra: &str, tail: &str) -> Result<Config, String> {
        let toml = format!(
            r#"
[database]
url = "sqlite::memory:"
[[ca]]
id = "a"
is_default = true
key_file = "/tmp/a.key"
cert_file = "/tmp/a.crt"
{a_extra}
[[ca]]
id = "b"
key_file = "/tmp/b.key"
cert_file = "/tmp/b.crt"
{tail}
"#
        );
        let cfg: Config = toml::from_str(&toml).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn extended_key_usage_resolves_label_then_ca_then_server_auth() {
        use ExtendedKeyUsage::{ClientAuth, ServerAuth};
        let cfg = eku_config(
            r#"extended_key_usage = ["serverAuth", "clientAuth"]"#,
            r#"
[[est.label]]
name = "devices"
extended_key_usage = ["clientAuth"]
"#,
        )
        .unwrap();
        let label = cfg.est.labels[0].extended_key_usage.as_deref();
        let (a, b) = (&cfg.cas[0], &cfg.cas[1]);
        assert_eq!(a.effective_extended_key_usage(label), [ClientAuth]);
        assert_eq!(
            a.effective_extended_key_usage(None),
            [ServerAuth, ClientAuth]
        );
        assert_eq!(b.effective_extended_key_usage(None), [ServerAuth]);
    }

    #[test]
    fn extended_key_usage_rejects_bad_lists() {
        for (list, want) in [
            (r#"["OCSPSigning"]"#, "unknown variant"),
            (r#"["cmcRA"]"#, "unknown variant"),
            (r#"["anyExtendedKeyUsage"]"#, "unknown variant"),
            (r#"["clientauth"]"#, "unknown variant"),
            (r#"["1.3.6.1.5.5.7.3.2"]"#, "unknown variant"),
            ("[]", "must not be empty"),
            (r#"["clientAuth", "clientAuth"]"#, "twice"),
        ] {
            let setting = format!("extended_key_usage = {list}");
            let on_ca = eku_config(&setting, "").unwrap_err();
            assert!(on_ca.contains(want), "{list} on CA: {on_ca}");
            let label = format!("[[est.label]]\nname = \"devices\"\n{setting}");
            let on_label = eku_config("", &label).unwrap_err();
            assert!(on_label.contains(want), "{list} on label: {on_label}");
        }
    }

    #[test]
    fn cab_forum_ca_allows_only_server_auth() {
        let compliant = "cab_forum_compliant = true";
        let label = |ca: &str, usage: &str| {
            format!(
                "[[est.label]]\nname = \"devices\"\nca_id = \"{ca}\"\n\
                 extended_key_usage = [\"{usage}\"]"
            )
        };
        eku_config(compliant, "").unwrap();
        eku_config(compliant, &label("a", "serverAuth")).unwrap();
        // Another CA's label is unaffected.
        eku_config(compliant, &label("b", "clientAuth")).unwrap();

        let on_ca = format!("{compliant}\nextended_key_usage = [\"serverAuth\", \"clientAuth\"]");
        let unlabelled_ca =
            "[[est.label]]\nname = \"devices\"\nextended_key_usage = [\"clientAuth\"]";
        let pool = "[ha]\nenabled = true\n[[est.label]]\nname = \"devices\"\n\
                    ca_pool = [\"b\", \"a\"]\nextended_key_usage = [\"clientAuth\"]";
        for (extra, tail) in [
            (on_ca.as_str(), String::new()),
            (compliant, label("a", "clientAuth")),
            (compliant, unlabelled_ca.to_string()),
            (compliant, pool.to_string()),
        ] {
            let err = eku_config(extra, &tail).unwrap_err();
            assert!(err.contains("cab_forum_compliant"), "{tail}: {err}");
        }
    }

    #[test]
    fn invalid_ca_id_rejected() {
        assert!(!is_valid_ca_id(""));
        assert!(!is_valid_ca_id("Bad Id!"));
        assert!(!is_valid_ca_id("_starts_with_underscore"));
        assert!(is_valid_ca_id("good-id"));
        assert!(is_valid_ca_id("a123_test-ca"));
    }

    #[test]
    fn server_defaults_applied() {
        let cfg: Config = toml::from_str(minimal_toml()).unwrap();
        assert_eq!(cfg.server.listen_addr, "0.0.0.0:8443");
        assert_eq!(cfg.server.max_body_size, 65536);
    }

    #[test]
    fn est_defaults_applied() {
        let cfg: Config = toml::from_str(minimal_toml()).unwrap();
        assert!(cfg.est.simpleenroll);
        assert!(cfg.est.simplereenroll);
        assert!(!cfg.est.fullcmc);
        assert!(!cfg.est.serverkeygen);
        assert!(cfg.est.csrattrs);
    }

    /// Every shipped configuration under `contrib/` must parse and pass
    /// `[audit]` validation.
    ///
    /// Added after removing the `[audit]` file-rotation keys: two shipped
    /// configs (`contrib/beaker/kipuka-test.toml` and the config written by
    /// `contrib/beaker/setup.sh`) set `log_path` and `rotation_policy`, and
    /// nothing in the test suite would have caught that they no longer start.
    /// The existing guards covered only `kipuka.toml.example`, the README
    /// snippet and `kipuka-ha.toml`.
    #[test]
    fn every_shipped_contrib_config_parses_and_validates_audit() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "toml") {
                    out.push(path);
                }
            }
        }

        // Known-broken, tracked separately: this file was written against a
        // schema kipuka never had. It sets `[server].listen`, `[tls].cert`,
        // `[db].url`, `[[ca]].cert`, `[audit].file`, `[audit].events`,
        // `[admin].auth` and `[admin].bearer_token_env`, none of which exist,
        // plus `[otp].hash_algorithm = "argon2id"` for a hash kipuka does not
        // implement. It has never been able to start. Remove this exception
        // when the file is rewritten against the real schema.
        const KNOWN_BROKEN: &[&str] = &["kipuka-freeipa.toml"];

        let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/contrib"));
        let mut configs = Vec::new();
        walk(root, &mut configs);
        configs.sort();
        configs.retain(|p| {
            !p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| KNOWN_BROKEN.contains(&n))
        });
        assert!(
            configs.len() >= 10,
            "expected the shipped contrib configs to be found, got {}",
            configs.len()
        );

        for path in &configs {
            let content = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let cfg: Config = toml::from_str(&content)
                .unwrap_or_else(|e| panic!("{} must parse as Config: {e}", path.display()));
            cfg.audit.validate().unwrap_or_else(|e| {
                panic!(
                    "{} sets an unsupported [audit] option, so it would not start: {e}",
                    path.display()
                )
            });
        }
    }

    /// The shipped Multi-CA HA example (issue #12) must stay parseable and
    /// semantically valid so operators can copy it verbatim. Every config
    /// table uses `deny_unknown_fields`, so a renamed or misspelled key here
    /// fails this test. We parse and drive the HA semantic validator directly
    /// rather than `Config::from_file`, because the realistic example enables
    /// TLS with deployment paths that do not exist in the test sandbox (the
    /// full validator hard-fails on missing TLS files by design).
    #[test]
    fn ha_example_config_is_valid() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/contrib/local-dev/kipuka-ha.toml"
        );
        let content = std::fs::read_to_string(path).expect("read kipuka-ha.toml");
        let cfg: Config = toml::from_str(&content).expect("kipuka-ha.toml must parse");

        // Two CAs, exactly one default (the multi-CA invariant).
        assert_eq!(cfg.cas.len(), 2, "example should configure two CAs");
        assert_eq!(
            cfg.cas.iter().filter(|c| c.is_default).count(),
            1,
            "exactly one CA must be is_default"
        );

        // HA is enabled and its semantic validation passes against the CAs.
        let ha = cfg.ha.as_ref().expect("[ha] table present");
        assert!(ha.enabled, "example must enable HA to be illustrative");
        ha.validate(&cfg.cas)
            .expect("[ha] example must pass semantic validation");

        // The secondary is probed remotely (endpoint mapping); the primary is
        // omitted and therefore probed locally (`local:ca-primary`).
        assert!(ha.endpoints.contains_key("ca-secondary"));
        assert!(!ha.endpoints.contains_key("ca-primary"));

        // The label pool authorizes exactly the two configured CAs. `ca_pool`
        // is only legal with HA enabled, which the parse above confirms.
        assert_eq!(
            cfg.est.labels[0].ca_pool,
            vec!["ca-primary".to_string(), "ca-secondary".to_string()],
        );
    }
}
