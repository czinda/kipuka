use kipuka::{
    audit::{self, AuditEvent, AuditEventType, AuditState},
    config::{AuditConfig, DbConfig, OverflowPolicy},
    db,
};

async fn database() -> (db::Db, db::DbKind) {
    let (pool, kind) = db::init_pool(&DbConfig::default(), "sqlite::memory:")
        .await
        .unwrap();
    db::run_migrations(&pool, kind).await.unwrap();
    (pool, kind)
}

#[tokio::test]
async fn production_read_pool_shares_in_memory_schema_and_transaction_rollback() {
    let (pool, kind) = database().await;
    let ro = db::init_ro_pool(&pool, &DbConfig::default(), kind, "sqlite::memory:")
        .await
        .unwrap();
    let mut tx = db::begin_write(&pool, kind).await.unwrap();
    sqlx::query("INSERT INTO audit_events (event_type) VALUES ('test')")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&ro)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let mut tx = db::begin_write(&pool, kind).await.unwrap();
    sqlx::query("INSERT INTO audit_events (event_type) VALUES ('committed')")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&ro)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn audit_halt_and_drop_policies_bound_actual_storage() {
    let (pool, _) = database().await;
    let state = AuditState::with_config(AuditConfig {
        max_rows: Some(1),
        overflow_policy: OverflowPolicy::Halt,
        ..Default::default()
    });
    audit::record_checked(
        &pool,
        &state,
        AuditEvent::new(AuditEventType::EnrollRequest),
    )
    .await
    .unwrap();
    assert!(
        audit::record_checked(
            &pool,
            &state,
            AuditEvent::new(AuditEventType::EnrollRequest)
        )
        .await
        .is_err()
    );
    assert!(state.is_halted());
    let state = AuditState::with_config(AuditConfig {
        max_rows: Some(1),
        ..Default::default()
    });
    audit::record_checked(&pool, &state, AuditEvent::new(AuditEventType::CertIssue))
        .await
        .unwrap();
    let events: Vec<String> = sqlx::query_scalar("SELECT event_type FROM audit_events")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(events, ["cert.issue"]);
}

#[tokio::test]
async fn audit_storage_failure_and_security_alarm_halt_admission() {
    let (pool, _) = database().await;
    let state = AuditState::with_config(AuditConfig {
        alarm_threshold: 1,
        alarm_action: "halt".into(),
        ..Default::default()
    });
    audit::record_checked(
        &pool,
        &state,
        AuditEvent::new(AuditEventType::SecurityViolation),
    )
    .await
    .unwrap();
    assert!(state.is_halted());
    let state = AuditState::with_config(AuditConfig {
        overflow_policy: OverflowPolicy::Halt,
        ..Default::default()
    });
    sqlx::query("DROP TABLE audit_events")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        audit::record_checked(
            &pool,
            &state,
            AuditEvent::new(AuditEventType::EnrollRequest)
        )
        .await
        .is_err()
    );
    assert!(state.is_halted());
}

#[tokio::test]
async fn star_restores_only_committed_progress_and_certificate() {
    let (pool, _) = database().await;
    let end = (chrono::Utc::now() + chrono::Duration::days(1)).to_rfc3339();
    sqlx::query("INSERT INTO star_orders (id, subject_dn, key_type, profile, renewal_interval_secs, lifetime_end, max_renewals, current_renewals, ca_id, csr_der) VALUES ('order-1', 'CN=example.test', 'ec:P-256', '{}', 3600, ?, 24, 1, 'ca-1', ?)")
        .bind(&end).bind(vec![1u8]).execute(&pool).await.unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("INSERT INTO star_certificates (star_order_id, serial_number, certificate_der, not_before, not_after, renewal_number) VALUES ('order-1', '1234', ?, ?, ?, 1)")
        .bind(vec![2u8]).bind(&now).bind(&end).execute(&pool).await.unwrap();
    let manager = kipuka::star::StarManager::new(kipuka::config::StarConfig::default());
    manager.restore(&pool).await.unwrap();
    let order = manager.get_order("order-1").unwrap();
    assert_eq!(order.current_renewals, 1);
    assert_eq!(order.renewal_interval.as_secs(), 3600);
    assert_eq!(
        manager
            .get_current_certificate("order-1")
            .unwrap()
            .certificate_der,
        vec![2]
    );
    sqlx::query("UPDATE star_orders SET status = 'cancelled' WHERE id = 'order-1'")
        .execute(&pool)
        .await
        .unwrap();
    manager.restore(&pool).await.unwrap();
    assert!(manager.orders_needing_renewal().is_empty());
    assert!(manager.get_current_certificate("order-1").is_err());
    // Upgrade an order prematurely completed by the old overlap budget.
    sqlx::query("UPDATE star_orders SET status = 'completed' WHERE id = 'order-1'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE star_certificates SET not_after = ? WHERE star_order_id = 'order-1'")
        .bind((chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();
    manager.restore(&pool).await.unwrap();
    assert_eq!(
        manager.get_order("order-1").unwrap().status,
        kipuka::star::StarOrderStatus::Active
    );
    let status: String = sqlx::query_scalar("SELECT status FROM star_orders WHERE id = 'order-1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "active");
}

#[test]
fn readme_minimal_configuration_deserializes() {
    let readme = include_str!("../README.md");
    let section = readme.split("Minimal configuration").nth(1).unwrap();
    let snippet = section
        .split("```toml\n")
        .nth(1)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    let _: kipuka::config::Config = toml::from_str(snippet).unwrap();
}

#[test]
fn distributed_example_configuration_deserializes() {
    let _: kipuka::config::Config = toml::from_str(include_str!("../kipuka.toml.example")).unwrap();
}

/// Every enrollment route must call an enrollment-authorization routine.
///
/// CMP reached `issue_crmf_certificate` with no authorization call at all while
/// every EST route called `authorize_csr`, so a CMP client could request any CN
/// and any dNSName SAN (issue #50). Issuance copies the requested
/// `subjectAltName` into the certificate on the stated precondition that the
/// route already authorized it, so a route that forgets this is not a missing
/// nicety — it is the control.
///
/// Source-level because the alternative is a live CMP exchange per route; this
/// catches the regression that actually happened, which was an absent call.
#[test]
fn every_enrollment_route_calls_enroll_authz() {
    // Each route and the symbol by which it reaches enrollment authorization.
    // `simplereenroll` delegates: it calls `simpleenroll::validate_csr`, which
    // calls `authorize_csr` internally, and additionally enforces RFC 7030 §3.5
    // POP linking (the CSR subject must equal the TLS client-certificate
    // subject). Recorded as a delegation rather than loosening the assertion,
    // so moving that call still fails this test.
    const ROUTES: &[(&str, &str)] = &[
        ("src/routes/simpleenroll.rs", "authorize_csr"),
        ("src/routes/simplereenroll.rs", "simpleenroll::validate_csr"),
        ("src/routes/serverkeygen.rs", "authorize_csr"),
        ("src/routes/fullcmc.rs", "authorize_csr"),
        ("src/routes/cms_est.rs", "authorize_csr"),
        ("src/routes/coap.rs", "authorize_csr"),
        ("src/routes/cmp.rs", "authorize_cert_template"),
    ];

    for (path, expected) in ROUTES {
        let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let src = std::fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
        assert!(
            src.contains(expected),
            "{path} performs enrollment but never reaches authorization via \
             {expected}: a requester could obtain a certificate for names it \
             does not own"
        );
    }

    // The delegation target must itself still authorize.
    let validate = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes/simpleenroll.rs"),
    )
    .expect("read simpleenroll.rs");
    assert!(
        validate.contains("enroll_authz::authorize_csr"),
        "simpleenroll::validate_csr is the authorization path for two routes and \
         must call enroll_authz::authorize_csr"
    );
}

/// Every `#[ignore]` in the integration suite must say something true.
///
/// Phase 1 of the remediation found 45 tests carrying
/// `"stub: requires full server wiring"` on a fully wired server. Most were
/// empty functions with their intended bodies left in comments, so running
/// them with `--ignored` reported them as passing while they asserted
/// nothing. The reason string is retired; this guard stops it coming back,
/// and requires any new ignore to state a condition a reader can check.
#[test]
fn ignored_tests_state_a_checkable_reason() {
    /// Reasons an ignore may give. A new entry here is a deliberate decision
    /// to exclude a test from the default run, and needs to name the
    /// environmental requirement or the gap that blocks it.
    const APPROVED_PREFIXES: &[&str] = &[
        // Hardware and library prerequisites the runner may not have.
        "requires a PKCS#11 token",
        "requires OpenSSL 3.5+",
        // Written-down gaps, each pointing at the work that would close it.
        "unwritten stub (todo!)",
        "placeholder:",
    ];
    /// Retired: it was false for every test that carried it.
    const RETIRED: &str = "stub: requires full server wiring";

    let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut checked = 0usize;
    let mut offences = Vec::new();

    for entry in std::fs::read_dir(&tests_dir).expect("tests/ is readable") {
        let path = entry.expect("directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("test file is readable");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();

        for (lineno, line) in source.lines().enumerate() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with("#[ignore") {
                continue;
            }
            checked += 1;
            let reason = trimmed
                .split_once('"')
                .and_then(|(_, rest)| rest.rsplit_once('"').map(|(r, _)| r))
                .unwrap_or("");
            if reason.is_empty() {
                offences.push(format!("{name}:{} — #[ignore] with no reason", lineno + 1));
            } else if reason.starts_with(RETIRED) {
                offences.push(format!(
                    "{name}:{} — uses the retired reason {RETIRED:?}",
                    lineno + 1
                ));
            } else if !APPROVED_PREFIXES.iter().any(|p| reason.starts_with(p)) {
                offences.push(format!(
                    "{name}:{} — reason {reason:?} matches no approved prefix; \
                     add it to APPROVED_PREFIXES if excluding the test is intended",
                    lineno + 1
                ));
            }
        }
    }

    assert!(
        checked > 0,
        "the scan found no #[ignore] attributes at all, so it is not checking anything"
    );
    assert!(
        offences.is_empty(),
        "ignored tests must state a checkable reason:\n  {}",
        offences.join("\n  ")
    );
}

/// `todo!()` in the integration suite is confined to tests known to be unwritten.
///
/// A `todo!()` test panics rather than passing vacuously, which is the right
/// failure mode, but it must be declared: an undeclared one is a test someone
/// meant to finish.
#[test]
fn unwritten_tests_are_declared() {
    /// Files whose tests are knowingly unwritten, with the reason their
    /// `#[ignore]` carries. Shrink this list; do not grow it.
    const DECLARED: &[&str] = &["est_coap_flow.rs"];

    let tests_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut undeclared = Vec::new();

    for entry in std::fs::read_dir(&tests_dir).expect("tests/ is readable") {
        let path = entry.expect("directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("?")
            .to_string();
        if DECLARED.contains(&name.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("test file is readable");
        for (lineno, line) in source.lines().enumerate() {
            // Skip the comment that documents this rule in the test files.
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            // Built at compile time so this guard does not match its own
            // source and exempt the file it lives in.
            if trimmed.contains(concat!("todo", "!("))
                || trimmed.contains(concat!("unimplemented", "!("))
            {
                undeclared.push(format!("{name}:{}", lineno + 1));
            }
        }
    }

    assert!(
        undeclared.is_empty(),
        "these tests are unwritten but not declared in DECLARED:\n  {}",
        undeclared.join("\n  ")
    );
}

/// Every enrollment route must build its `EnrollmentProfile` through
/// `for_enrollment`.
///
/// Each of these sites used to build one from `Default::default()` and
/// override `max_validity_days` alone, so a field added to the struct
/// reached no request. `[est].cnsa_1_0` would have been dead on arrival
/// (#20), and the next policy field would be too.
#[test]
fn every_enrollment_route_builds_its_profile_from_config() {
    const ROUTES: &[&str] = &[
        "src/routes/simpleenroll.rs",
        "src/routes/simplereenroll.rs",
        "src/routes/serverkeygen.rs",
        "src/routes/fullcmc.rs",
        "src/routes/cms_est.rs",
        "src/routes/coap.rs",
        "src/routes/cmp.rs",
        "src/routes/star.rs",
    ];

    for path in ROUTES {
        let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let src = std::fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
        assert!(
            src.contains("EnrollmentProfile::for_enrollment"),
            "{path} issues certificates but builds its EnrollmentProfile without \
             EnrollmentProfile::for_enrollment, so the server's policy settings \
             do not reach the request"
        );
        assert!(
            !src.contains("EnrollmentProfile::default()"),
            "{path} still builds an EnrollmentProfile from ::default(), which \
             ignores every configured policy"
        );
    }
}

/// No mechanism gate may read a provider's static table again.
///
/// Those tables decided for years whether kipuka would attempt a key
/// generation, and none of them named a `CKM_ML_*` mechanism, so
/// HSM-backed ML-DSA and ML-KEM were unreachable whatever the token
/// offered (#13). They are documentation now; the gate is
/// `TokenCapabilities`, probed from the token.
///
/// The failure this guards against is silent: a reader of the crate sees
/// `config.supported_mechanisms` in scope and uses it, and the gate goes
/// back to consulting a hand-written list.
#[test]
fn no_mechanism_gate_reads_the_provider_tables() {
    const GATES: &[&str] = &[
        "crates/kipuka-hsm/src/key.rs",
        "crates/kipuka-hsm/src/subscriber.rs",
        "crates/kipuka-hsm/src/sign.rs",
        "crates/kipuka-hsm/src/lib.rs",
    ];

    for path in GATES {
        let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let src = std::fs::read_to_string(&full)
            .unwrap_or_else(|e| panic!("read {}: {e}", full.display()));
        assert!(
            !src.contains("supported_mechanisms"),
            "{path} reads a provider's static mechanism table. Ask the token \
             instead: TokenCapabilities::supports / ::require"
        );
    }
}
