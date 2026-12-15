//! Audit configuration.
//!
//! The `[audit]` section controls the audit trail that satisfies NIAP CA PP
//! FAU family requirements:
//!
//! - **FAU_GEN.1** — the server generates audit records for all security-relevant
//!   events (enrollment, authentication, key operations, admin actions).
//! - **FAU_STG.1** — the audit trail is append-only at the application level.
//! - **FAU_STG.4** — when `overflow_policy = "halt"`, EST operations are rejected
//!   if the audit trail storage is exhausted.
//! - **FAU_ARP.1** — when the alarm threshold is reached, the configured alarm
//!   action is triggered.

use serde::Deserialize;

use super::SecretRef;

/// What to do when audit storage is exhausted (FAU_STG.4).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum OverflowPolicy {
    /// Drop the oldest audit records to make room.
    #[default]
    DropOldest,
    /// Halt EST operations until audit storage is cleared.
    ///
    /// NIAP CA PP FAU_STG.4: "The TSF shall prevent audited events,
    /// except those taken by the authorised administrator, if the
    /// audit trail is full."
    Halt,
}

/// `[audit]` section — audit trail configuration.
///
/// ```toml
/// [audit]
/// enabled = true
/// signed = true
/// overflow_policy = "halt"
/// max_rows = 1000000
/// ```
///
/// kipuka has no file audit sink: records go to the database and the process
/// log. Forward the process log with the system logging sink and rotate it
/// there.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Enable audit logging.  Default: `true`.
    #[serde(default = "bool_true")]
    pub enabled: bool,


    /// Enable keyed (HMAC) integrity protection of the audit hash chain.
    ///
    /// Every audit row stores `record_hash = H(prev_hash || record_bytes)`,
    /// forming a tamper-evident chain (NIAP CA PP FAU_STG.1).  When `signed`
    /// is `false` (the default), `H` is plain SHA-256 — this detects in-place
    /// edits, deletions, and reordering as long as the chain head is anchored
    /// out-of-band.  When `signed` is `true`, `H` is HMAC-SHA256 keyed by
    /// [`integrity_key`](Self::integrity_key), which additionally prevents an
    /// attacker who can write to the database from forging a valid chain.
    #[serde(default)]
    pub signed: bool,

    /// Secret reference for the HMAC integrity key (required when
    /// `signed = true`).
    ///
    /// Resolved at startup via the standard [`SecretRef`] backends
    /// (`env:`, `file:`, `keyring:`, `systemd-creds:`).  Never store the raw
    /// key inline in the config file.
    #[serde(default)]
    pub integrity_key: Option<SecretRef>,

    /// Store audit events in the database in addition to the log file.
    #[serde(default = "bool_true")]
    pub log_to_db: bool,

    /// Overflow policy when audit storage is full (FAU_STG.4).
    #[serde(default)]
    pub overflow_policy: OverflowPolicy,

    /// Maximum number of audit rows in the database.
    ///
    /// When this limit is reached, the `overflow_policy` determines
    /// whether old rows are dropped or EST operations are halted.
    /// `None` means no limit (rely on disk space monitoring).
    pub max_rows: Option<u64>,

    /// Number of consecutive security violations before the alarm
    /// action fires (FAU_ARP.1).
    ///
    /// Default: 10.
    #[serde(default = "default_alarm_threshold")]
    pub alarm_threshold: u32,

    /// Action taken when the alarm threshold is reached.
    ///
    /// - `"syslog"` — emit a syslog alert.
    /// - `"halt"` — halt EST operations.
    ///
    /// Default: `"syslog"`.
    #[serde(default = "default_alarm_action")]
    pub alarm_action: String,

    /// NIAP CA PP FAU_GEN.1: list of auditable event types.
    ///
    /// When non-empty, only these event types are recorded.
    /// When empty (default), all events are audited.
    #[serde(default)]
    pub auditable_events: Vec<String>,

    /// Removed keys, accepted only so that [`validate`](Self::validate) can
    /// explain their removal instead of `serde` reporting an unknown field.
    ///
    /// kipuka never had a file audit sink. The rotation task these keys drove
    /// renamed and deleted files under the log directory that the server does
    /// not write, and could not be switched off without disabling auditing
    /// outright; it was removed in favour of the external logging sink the
    /// support boundaries already direct operators to. Drop these fields once
    /// one release has passed.
    #[serde(default)]
    pub log_path: Option<String>,
    /// Removed; see [`log_path`](Self::log_path).
    #[serde(default)]
    pub rotation_policy: Option<String>,
    /// Removed; see [`log_path`](Self::log_path).
    #[serde(default)]
    pub max_file_size: Option<u64>,
    /// Removed; see [`log_path`](Self::log_path).
    #[serde(default)]
    pub retention_count: Option<u32>,
    /// Removed; see [`log_path`](Self::log_path).
    #[serde(default)]
    pub rotation_check_interval_secs: Option<u64>,
}

fn bool_true() -> bool {
    true
}

fn default_alarm_threshold() -> u32 {
    10
}

fn default_alarm_action() -> String {
    "syslog".to_string()
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            signed: false,
            integrity_key: None,
            log_to_db: true,
            overflow_policy: OverflowPolicy::default(),
            max_rows: None,
            alarm_threshold: default_alarm_threshold(),
            alarm_action: default_alarm_action(),
            auditable_events: Vec::new(),
            log_path: None,
            rotation_policy: None,
            max_file_size: None,
            retention_count: None,
            rotation_check_interval_secs: None,
        }
    }
}

impl AuditConfig {
    /// Validate audit configuration constraints.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.enabled {
            return Ok(());
        }

        // Removed keys. Named individually so an operator upgrading from a
        // config that set one gets told which key went and why, rather than
        // serde's generic unknown-field error.
        let removed: &[(&str, bool)] = &[
            ("log_path", self.log_path.is_some()),
            ("rotation_policy", self.rotation_policy.is_some()),
            ("max_file_size", self.max_file_size.is_some()),
            ("retention_count", self.retention_count.is_some()),
            (
                "rotation_check_interval_secs",
                self.rotation_check_interval_secs.is_some(),
            ),
        ];
        let set: Vec<&str> = removed
            .iter()
            .filter(|(_, present)| *present)
            .map(|(name, _)| *name)
            .collect();
        if !set.is_empty() {
            return Err(format!(
                "[audit].{} no longer exist{}: kipuka has no file audit sink, so there is \
                 nothing to rotate. Audit records go to the database and the process log; \
                 forward and rotate the process log with the system logging sink. Remove \
                 {} from the config.",
                set.join(", [audit]."),
                if set.len() == 1 { "s" } else { "" },
                if set.len() == 1 { "it" } else { "them" },
            ));
        }
        if !self.auditable_events.is_empty() {
            return Err(
                "audit event filtering is unsupported; all security events must be recorded".into(),
            );
        }
        if self.max_rows.is_some_and(|n| n > i64::MAX as u64) {
            return Err("[audit].max_rows exceeds the database integer range".into());
        }
        // Keyed integrity (HMAC) requires a resolvable, non-empty key.  The
        // unkeyed SHA-256 chain is always active and needs no configuration;
        // `signed = true` upgrades it to HMAC-SHA256 keyed by `integrity_key`.
        let integrity_key_missing = match &self.integrity_key {
            None => true,
            Some(k) => k.is_empty(),
        };
        if self.signed && integrity_key_missing {
            return Err(
                "[audit].integrity_key is required (and must be non-empty) when signed = true"
                    .into(),
            );
        }
        if self.max_rows == Some(0) {
            return Err("[audit].max_rows must be positive".into());
        }
        if !self.log_to_db {
            return Err("[audit].log_to_db must be true: file-only audit is unsupported".into());
        }
        match self.alarm_action.as_str() {
            "syslog" | "halt" => {}
            other => {
                return Err(format!(
                    "[audit].alarm_action must be \"syslog\" or \"halt\", got {other:?}"
                ));
            }
        }

        if self.alarm_threshold == 0 {
            return Err("[audit].alarm_threshold must be at least 1".into());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_str: &str) -> Result<AuditConfig, String> {
        let cfg: AuditConfig = toml::from_str(toml_str).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The default configuration is valid and sets no removed key.
    #[test]
    fn default_config_is_valid() {
        let cfg = parse("enabled = true").expect("default audit config must validate");
        assert!(cfg.log_path.is_none());
        assert!(cfg.rotation_policy.is_none());
        assert!(cfg.max_file_size.is_none());
        assert!(cfg.retention_count.is_none());
        assert!(cfg.rotation_check_interval_secs.is_none());
    }

    /// Each removed key is still accepted by serde, then rejected by name.
    ///
    /// `AuditConfig` is `deny_unknown_fields`, so deleting these outright would
    /// give an operator serde's generic unknown-field error. They are kept as
    /// ignored sinks for one release so `validate` can say what went and why.
    #[test]
    fn each_removed_key_is_rejected_by_name() {
        for (key, value) in [
            ("log_path", "\"/var/log/kipuka/audit.log\""),
            ("rotation_policy", "\"daily\""),
            ("max_file_size", "104857600"),
            ("retention_count", "10"),
            ("rotation_check_interval_secs", "86400"),
        ] {
            let err = parse(&format!("enabled = true\n{key} = {value}\n"))
                .expect_err("{key} must be rejected");
            assert!(
                err.contains(key),
                "the error for {key} must name it, got: {err}"
            );
            assert!(
                err.contains("no file audit sink"),
                "the error for {key} must say why, got: {err}"
            );
            assert!(
                !err.contains("unknown field"),
                "{key} must not fall through to serde's unknown-field error, got: {err}"
            );
        }
    }

    /// A removed key set to its own former default is still rejected.
    ///
    /// The previous validator compared against the defaults and accepted them,
    /// which is what left the rotation task running on every deployment that
    /// enabled auditing at all.
    #[test]
    fn former_defaults_are_not_accepted() {
        let err = parse("enabled = true\nlog_path = \"/var/log/kipuka/audit.log\"\n")
            .expect_err("the former default log_path must be rejected, not accepted");
        assert!(err.contains("log_path"), "got: {err}");
    }

    /// Several removed keys at once are reported together.
    #[test]
    fn multiple_removed_keys_are_listed_together() {
        let err = parse("enabled = true\nlog_path = \"/tmp/a.log\"\nretention_count = 3\n")
            .expect_err("must be rejected");
        assert!(err.contains("log_path"), "got: {err}");
        assert!(err.contains("retention_count"), "got: {err}");
    }

    /// Disabled auditing short-circuits validation, removed keys included.
    #[test]
    fn disabled_audit_skips_validation() {
        parse("enabled = false\nlog_path = \"/tmp/a.log\"\n")
            .expect("validation is skipped entirely when audit is disabled");
    }

    /// The controls that do work are untouched by this removal.
    #[test]
    fn surviving_controls_still_validate() {
        parse("enabled = true\nsigned = true\n")
            .expect_err("signed = true without an integrity_key must still be rejected");
        parse("enabled = true\nlog_to_db = false\n")
            .expect_err("file-only audit must still be rejected");
        parse("enabled = true\nauditable_events = [\"enroll\"]\n")
            .expect_err("event filtering must still be rejected");
        parse("enabled = true\nalarm_action = \"nope\"\n")
            .expect_err("an unknown alarm_action must still be rejected");
        parse("enabled = true\nmax_rows = 0\n").expect_err("max_rows = 0 must still be rejected");
        parse("enabled = true\noverflow_policy = \"halt\"\nmax_rows = 1000\n")
            .expect("a halt policy with a row cap is a supported configuration");
    }
}
