//! `docs/capabilities.toml` is normative; this is what makes it so.
//!
//! Five documents each carried their own copy of kipuka's capability
//! status and drifted independently, in both directions. `README.md`
//! claimed CNSA Suite validation that did not exist. The shipped
//! dashboard told live operators that `/serverkeygen`, `/fullcmc` and
//! `/cms/*` were "Not implemented" while all three were registered and
//! serving. Three issues (#10, #11, #17) were filed against working code
//! because a stale comment said it was disabled.
//!
//! Rewriting those documents fixes today's drift and nothing else. These
//! tests fix the mechanism: a claim has to be backed by something a test
//! can check — an open issue, a running test, a line of code that
//! exists — or CI fails.
//!
//! Issue state is read from the committed `docs/issues.json` snapshot
//! rather than from GitHub, so CI stays hermetic and offline.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Register {
    #[allow(dead_code)]
    schema_version: u32,
    capability: Vec<Capability>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    id: String,
    name: String,
    status: String,
    default: String,
    #[serde(default)]
    rfcs: Vec<u32>,
    #[serde(default)]
    code: Vec<String>,
    #[serde(default)]
    tests: Vec<String>,
    #[serde(default)]
    issues: Vec<u32>,
    /// A document that carries this capability's own gap breakdown, for
    /// the compliance frameworks whose gaps are tracked per requirement
    /// rather than per issue.
    #[serde(default)]
    tracked_by: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Issue {
    number: u32,
    state: String,
    #[allow(dead_code)]
    title: String,
}

const STATUSES: &[&str] = &["working", "partial", "not-wired", "out-of-scope"];

/// Words that mark a mention of a KDF as a denial rather than a claim.
const DENIALS: &[&str] = &[
    "not ", "no ", "never", "wrongly", "falsely", "neither", "does not", "without",
];
const DEFAULTS: &[&str] = &["on", "off", "n-a"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn register() -> Register {
    let path = repo_root().join("docs/capabilities.toml");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("parse docs/capabilities.toml: {e}"))
}

fn issues() -> Vec<Issue> {
    let path = repo_root().join("docs/issues.json");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse docs/issues.json: {e}"))
}

fn read(relative: &str) -> String {
    let path = repo_root().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn the_register_parses_and_its_fields_are_in_range() {
    let register = register();
    assert!(
        register.capability.len() >= 20,
        "the register has shrunk to {} entries; it is meant to cover every \
         capability any document claims",
        register.capability.len()
    );

    let mut seen = BTreeSet::new();
    for capability in &register.capability {
        let id = &capability.id;
        assert!(seen.insert(id.clone()), "duplicate capability id {id:?}");
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "capability id {id:?} is referenced from prose, so keep it \
             lowercase-and-hyphens"
        );
        assert!(!capability.name.trim().is_empty(), "{id} has no name");
        assert!(
            STATUSES.contains(&capability.status.as_str()),
            "{id} has status {:?}, which is not one of {STATUSES:?}",
            capability.status
        );
        assert!(
            DEFAULTS.contains(&capability.default.as_str()),
            "{id} has default {:?}, which is not one of {DEFAULTS:?}",
            capability.default
        );
    }
}

/// Anything not plainly `working` must say what the status leaves out.
///
/// A bare "partial" tells a reader nothing about which part, and that is
/// the form every one of these claims took before.
#[test]
fn a_qualified_status_carries_a_note() {
    for capability in register().capability {
        if capability.status == "working" {
            continue;
        }
        let note = capability.notes.unwrap_or_default();
        assert!(
            note.trim().len() > 40,
            "{} is {:?} but carries no note saying what that means",
            capability.id,
            capability.status
        );
    }
}

/// A capability that is not `working` must cite an open issue.
///
/// Read from the committed snapshot, so the check is hermetic. A gap
/// nobody is tracking is a gap nobody will close, and a gap tracked by a
/// *closed* issue reads as resolved to anyone who follows the link.
#[test]
fn every_gap_cites_an_open_issue() {
    let issues = issues();

    for capability in register().capability {
        // `out-of-scope` is a boundary, not a gap: there is nothing to
        // track, which is the whole point of the category.
        if capability.status == "working" || capability.status == "out-of-scope" {
            continue;
        }

        if let Some(document) = &capability.tracked_by {
            // Tracked per requirement in its own document instead.
            let path = repo_root().join(document);
            assert!(
                path.exists(),
                "{} is tracked_by {document:?}, which does not exist",
                capability.id
            );
            continue;
        }

        assert!(
            !capability.issues.is_empty(),
            "{} is {:?} and cites neither a tracking issue nor a tracked_by \
             document",
            capability.id,
            capability.status
        );

        let has_open = capability.issues.iter().any(|number| {
            issues
                .iter()
                .any(|issue| issue.number == *number && issue.state == "open")
        });
        assert!(
            has_open,
            "{} is {:?} but none of its issues {:?} is open in docs/issues.json",
            capability.id, capability.status, capability.issues
        );
    }
}

/// Every cited issue must exist, whatever the capability's status.
///
/// `CLAUDE.md` cited #3, #4, #25 and #26 as issues when all four are
/// pull requests, so a reader following a citation about enrollment
/// authorization landed on a dependency bump.
#[test]
fn every_cited_issue_exists() {
    let issues = issues();
    for capability in register().capability {
        for number in capability.issues {
            assert!(
                issues.iter().any(|issue| issue.number == number),
                "{} cites #{number}, which is not an issue in docs/issues.json \
                 (GitHub numbers issues and pull requests from one sequence, so \
                 a pull request number looks like an issue number and is not one)",
                capability.id
            );
        }
    }
}

/// A `working` capability must cite a test that actually runs.
///
/// Citing a file whose every test is `#[ignore]`d is how "187 tests
/// including 69 CoAP/DTLS-specific tests" came to describe a suite with
/// no DTLS handshake test in it.
#[test]
fn every_working_capability_cites_a_running_test() {
    for capability in register().capability {
        if capability.status != "working" {
            continue;
        }
        assert!(
            !capability.tests.is_empty(),
            "{} is working but cites no test",
            capability.id
        );

        let mut runs_something = false;
        for relative in &capability.tests {
            let source = read(relative);
            let mut lines = source.lines().peekable();
            while let Some(line) = lines.next() {
                if line.trim_start() != "#[test]" && !line.trim_start().starts_with("#[tokio::test")
                {
                    continue;
                }
                // An #[ignore] sits between the test attribute and `fn`.
                let mut ignored = false;
                for following in lines.clone() {
                    let trimmed = following.trim_start();
                    if trimmed.starts_with("#[ignore") {
                        ignored = true;
                        break;
                    }
                    if trimmed.starts_with("fn ") || trimmed.starts_with("async fn ") {
                        break;
                    }
                }
                if !ignored {
                    runs_something = true;
                    break;
                }
            }
            if runs_something {
                break;
            }
        }
        assert!(
            runs_something,
            "{} is working, but every test in {:?} is #[ignore]d, so nothing \
             checks the claim",
            capability.id, capability.tests
        );
    }
}

/// Every `path:line` the register cites must exist.
#[test]
fn every_cited_code_location_exists() {
    for capability in register().capability {
        for location in &capability.code {
            let (relative, line) = location
                .rsplit_once(':')
                .unwrap_or_else(|| panic!("{} cites {location:?} without a line", capability.id));
            let line: usize = line.parse().unwrap_or_else(|e| {
                panic!(
                    "{} cites {location:?} with an unparseable line: {e}",
                    capability.id
                )
            });

            let path = repo_root().join(relative);
            assert!(
                path.exists(),
                "{} cites {location:?} but {relative} does not exist",
                capability.id
            );
            let count = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {relative}: {e}"))
                .lines()
                .count();
            assert!(
                line >= 1 && line <= count,
                "{} cites {location:?} but {relative} has {count} lines",
                capability.id
            );
        }
    }
}

/// RFC 9483 is the Lightweight CMP Profile and RFC 8739 is ACME STAR.
///
/// Both were cited across the tree as things kipuka implements — 9483
/// for EST-coaps (which is 9148), 8739 for the renewal routes. Each is
/// now a row in the register with status `out-of-scope`, and the point
/// of the row is that it stays that way.
#[test]
fn the_two_misattributed_rfcs_stay_out_of_scope() {
    let register = register();
    for (rfc, id) in [(9483u32, "lightweight-cmp-profile"), (8739, "acme-star")] {
        let capability = register
            .capability
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("the register must keep a row for {id}"));
        assert_eq!(
            capability.status, "out-of-scope",
            "RFC {rfc} was cited across the tree as implemented and is not; \
             {id} must stay out-of-scope"
        );
        assert!(
            capability.rfcs.contains(&rfc),
            "{id} must name RFC {rfc}, so a search for the number lands here"
        );
    }

    // And no capability may claim either number as something it implements.
    for capability in &register.capability {
        if capability.id == "lightweight-cmp-profile" || capability.id == "acme-star" {
            continue;
        }
        for rfc in [9483u32, 8739] {
            assert!(
                !capability.rfcs.contains(&rfc),
                "{} claims RFC {rfc}; see the out-of-scope row for why that is \
                 the wrong document",
                capability.id
            );
        }
    }
}

/// FIPS 140-3 must never be claimed as a capability kipuka has.
///
/// `README.md` said "FIPS 140-3 via HSM integration", which a federal
/// buyer reads as validation. kipuka is not a cryptographic module.
#[test]
fn fips_140_3_stays_out_of_scope() {
    let register = register();
    let capability = register
        .capability
        .iter()
        .find(|c| c.id == "fips-140-3")
        .expect("the register must keep a row for fips-140-3");
    assert_eq!(
        capability.status, "out-of-scope",
        "kipuka is not a cryptographic module and cannot be FIPS 140-3 validated \
         in any configuration"
    );
}

/// The dashboard's endpoint table must name paths the router serves.
///
/// It listed `/.well-known/est/cmp` for several releases; the route is
/// `/.well-known/cmp`. An operator testing the documented path got a
/// 404 from a working endpoint.
#[test]
fn the_dashboard_lists_paths_the_router_serves() {
    let app_js = read("web/js/app.js");
    let router = read("src/routes/mod.rs");
    let est_router = read("src/routes/est.rs");

    let table = app_js
        .split("const endpoints = [")
        .nth(1)
        .expect("web/js/app.js must keep its endpoint table")
        .split("];")
        .next()
        .unwrap();

    let mut checked = 0;
    for line in table.lines() {
        let Some(path) = line
            .split("path: '")
            .nth(1)
            .and_then(|s| s.split('\'').next())
        else {
            continue;
        };
        checked += 1;

        // The last segment is what the route literal carries; the nests
        // that prefix it live in mod.rs.
        let leaf = path
            .trim_end_matches("/*")
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let served = router.contains(&format!("\"/{leaf}\""))
            || est_router.contains(&format!("\"/{leaf}\""))
            || router.contains(&format!("/{leaf}\""))
            || est_router.contains(&format!("/{leaf}\""));
        assert!(
            served,
            "the dashboard lists {path} but no route literal mentions {leaf:?}"
        );

        // `/cmp` is nested at the well-known root, not under /est.
        if leaf == "cmp" {
            assert!(
                !path.contains("/est/"),
                "the dashboard lists {path}, but the route is /.well-known/cmp"
            );
        }
    }
    assert!(
        checked >= 8,
        "only {checked} dashboard paths were checked; the table shape must have \
         changed, so this test is no longer reading it"
    );
}

/// `README.md` must not carry its own capability statuses.
///
/// It is the document evaluators read and the one that drifted furthest.
/// Status belongs in the register; README points at it.
#[test]
fn the_readme_does_not_keep_its_own_status_legend() {
    let readme = read("README.md");
    for glyph in ['✅', '🟡', '⛔'] {
        assert!(
            !readme.contains(glyph),
            "README.md carries the status glyph {glyph}, which means it is keeping \
             its own copy of the capability status again. Put it in \
             docs/capabilities.toml and link to docs/capabilities.md."
        );
    }
}

/// `README.md` must not quote a test count.
///
/// It said "187 tests including 69 CoAP/DTLS-specific tests". Both
/// numbers were wrong, and the second described tests that do not exist:
/// it traces to a changelog line about "69 new tests covering DTLS
/// handshake" when no DTLS handshake test has ever existed. A number
/// that ages badly is worse than no number.
#[test]
fn the_readme_quotes_no_test_count() {
    let readme = read("README.md");
    let pattern = regex_lite_find_counts(&readme);
    assert!(
        pattern.is_empty(),
        "README.md quotes test counts {pattern:?}; a count in prose is stale \
         the next time anyone adds a test"
    );
}

/// Finds "<number> tests" without pulling in a regex dependency.
fn regex_lite_find_counts(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for pair in words.windows(2) {
            let number = pair[0].trim_matches(|c: char| !c.is_ascii_digit());
            let word = pair[1].trim_matches(|c: char| !c.is_ascii_alphabetic());
            if !number.is_empty()
                && number.parse::<u32>().is_ok()
                && (word.eq_ignore_ascii_case("tests") || word.eq_ignore_ascii_case("test"))
            {
                found.push(format!("{number} {word}"));
            }
        }
    }
    found
}

/// `AGENTS.md` must stay a pointer, not a second register.
///
/// It was an unannotated pre-audit twin of `CLAUDE.md` with no status
/// legend at all, repeating every retracted claim. Agents read it, which
/// is how retracted claims re-entered the work.
#[test]
fn agents_md_is_a_pointer_and_not_a_capability_list() {
    let agents = read("AGENTS.md");
    let lines = agents.lines().count();
    assert!(
        lines <= 40,
        "AGENTS.md is {lines} lines. It is meant to point at CLAUDE.md and \
         docs/capabilities.md, not to restate them — a second copy of the status \
         is a second copy to go stale."
    );
    assert!(
        !agents.contains("RFC "),
        "AGENTS.md names RFCs again. Conformance claims belong in \
         docs/capabilities.toml, which is checked."
    );
    for pointer in ["CLAUDE.md", "docs/capabilities.md"] {
        assert!(
            agents.contains(pointer),
            "AGENTS.md must point at {pointer}"
        );
    }
}

/// The rendered `docs/capabilities.md` must be in step with the register.
///
/// A rendered document that lags its source is the problem this whole
/// file exists to prevent, one level down.
#[test]
fn the_rendered_register_is_current() {
    let rendered = read("docs/capabilities.md");
    for capability in register().capability {
        assert!(
            rendered.contains(&capability.name),
            "docs/capabilities.md does not mention {:?}. Re-render it with \
             `cargo run --bin render-capabilities`.",
            capability.name
        );
        assert!(
            rendered.contains(&format!("`{}`", capability.id)),
            "docs/capabilities.md does not list the id {:?}",
            capability.id
        );
    }
}

/// No document may name a key-derivation function kipuka does not use.
///
/// Two separate false claims of this shape existed.
/// `docs/compliance/niap-ca-pp.md` said OTP tokens are hashed with
/// argon2id; no argon2 exists anywhere in the tree or in any manifest,
/// and the real construction is an unsalted SHA-256 over a 256-bit
/// CSPRNG token — sound for a high-entropy secret, but not a
/// password-hashing KDF. `README.md` said CMP MAC protection uses PBKDF2
/// key derivation; no PBKDF2 exists either, and RFC 4210 §5.1.3.1's
/// PasswordBasedMac is an iterated one-way function over
/// `secret || salt`.
///
/// Both invite a reviewer to look for a construction that is not there,
/// and both read as stronger than what is implemented.
#[test]
fn no_document_claims_a_password_hashing_kdf() {
    for relative in [
        "README.md",
        "CLAUDE.md",
        "AGENTS.md",
        "docs/compliance/niap-ca-pp.md",
        "docs/compliance/cab-forum.md",
        "docs/capabilities.md",
    ] {
        let path = repo_root().join(relative);
        if !Path::new(&path).exists() {
            continue;
        }
        // Line breaks are flattened before splitting into sentences: a
        // denial such as "must not be described as argon2id" wraps across
        // lines in prose and in the rendered register, so anything
        // line-scoped reads the tail of it as an assertion. Sentence
        // enders only, and not '.', which falls inside file names.
        let text = read(relative).to_lowercase().replace('\n', " ");
        for kdf in ["argon2", "bcrypt", "scrypt", "pbkdf2"] {
            for sentence in text.split(['|', ';']) {
                if !sentence.contains(kdf) {
                    continue;
                }
                let line = sentence.trim();
                assert!(
                    DENIALS.iter().any(|d| line.contains(d)),
                    "{relative} names {kdf} other than to deny it: {line:?}. \
                     kipuka uses neither. OTP tokens are an unsalted SHA-256 over \
                     a high-entropy CSPRNG token, and CMP MAC protection is RFC \
                     4210 §5.1.3.1's iterated one-way function."
                );
            }
        }
    }
}

/// Every `snake_case` identifier a compliance document quotes in backticks must
/// exist in the tree.
///
/// This guard exists because the same defect occurred five times, and it is the
/// most dangerous kind a compliance document can carry: a row that names a
/// configuration key which does not exist reads as "this control is available,
/// switch it on", so an operator does not build the control they have been told
/// they already have. The five were `allowed_key_types` and `require_san` (CA/B
/// Forum, key and extension rows), `require_ct` (cited twice in the Certificate
/// Transparency section, which also claimed the feature could be *disabled*
/// with it), and `hmac_key` — that last one introduced while correcting the
/// other four, which is the clearest argument for checking this mechanically
/// rather than by reading carefully.
///
/// `require_san` is why the comparison is on whole normalised tokens rather
/// than substrings: the real key is `require_san_match`, so a substring test
/// would have accepted the citation and missed that the two are different
/// controls — one a certificate profile rule, the other enrollment
/// authorization.
#[test]
fn every_identifier_a_compliance_doc_quotes_exists_in_the_tree() {
    use std::collections::HashSet;

    /// Normalise an identifier for comparison: case and separators carry no
    /// meaning across a `#[serde(rename_all = "snake_case")]` boundary, where
    /// `DropOldest` in Rust is `drop_oldest` in TOML and the literal
    /// `drop_oldest` appears in no source file.
    fn normalise(token: &str) -> String {
        token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect()
    }

    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for sub in ["src", "crates", "tests", "migrations", "contrib", "web"] {
        walk(&root.join(sub), &mut files);
    }
    files.push(root.join("Cargo.toml"));
    files.push(root.join("kipuka.toml.example"));

    // Every identifier-shaped token the tree contains, plus every file stem,
    // since a document may cite a test by its file name.
    let mut known: HashSet<String> = HashSet::new();
    for path in &files {
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            known.insert(normalise(stem));
        }
        let interesting = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "rs" | "sql" | "toml" | "example" | "js"));
        if !interesting {
            continue;
        }
        // This file is excluded from the corpus it builds. The doc comment
        // above names the four dead identifiers as examples, and including it
        // put all four into `known` — so the guard was blind to precisely the
        // defects it was written to catch, and passed when they were
        // reintroduced. Found by probing it rather than by reading it.
        if path.ends_with("tests/capability_claims.rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if !token.is_empty() {
                known.insert(normalise(token));
            }
        }
    }

    // Not identifiers in the tree: an architecture name, and a log filename
    // from a vendor's own configuration example. A document that needs to
    // *deny* an identifier — to say a configuration key or test does not
    // exist — must write it without backticks, as the HSM document's
    // corrected test section does, rather than be added here.
    const PROSE: &[&str] = &["e_g", "i_e", "x86_64", "kipuka_pkcs11"];

    let docs = [
        "docs/compliance/cab-forum.md",
        "docs/compliance/niap-ca-pp.md",
        "docs/compliance/hsm-compatibility.md",
        "docs/support-boundaries.md",
        "docs/capabilities.md",
        "README.md",
        "CLAUDE.md",
        "AGENTS.md",
    ];

    let token_shaped = |t: &str| {
        !t.is_empty()
            && t.contains('_')
            && t.starts_with(|c: char| c.is_ascii_lowercase())
            && t.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };

    let mut missing: Vec<String> = Vec::new();
    for doc in docs {
        let path = root.join(doc);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        // Backtick-quoted spans only. Prose outside them is not a citation.
        for (i, span) in text.split('`').enumerate() {
            if i % 2 == 0 {
                continue; // outside backticks
            }
            for token in span.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if !token_shaped(token) || PROSE.contains(&token) {
                    continue;
                }
                if !known.contains(&normalise(token)) {
                    missing.push(format!("{doc}: `{token}`"));
                }
            }
        }
    }
    missing.sort();
    missing.dedup();

    assert!(
        missing.is_empty(),
        "these documents quote identifiers that exist nowhere in the tree. A \
         configuration key that does not exist reads as an available control, \
         so an operator will not build it themselves. Either the identifier is \
         misspelled, or it was renamed, or the control was never implemented \
         and the row should say so:\n  {}",
        missing.join("\n  ")
    );
}

/// A qualified bullet in CLAUDE.md's Architecture section must cite an open issue.
///
/// This mirrors [`every_gap_cites_an_open_issue`], which guards the register, and
/// exists because the register guard did not cover CLAUDE.md's prose — so while
/// the register and the "Not wired / partial today" list were being corrected,
/// the Architecture bullets a few lines above them went stale and ended up
/// contradicting their own file. Four bullets were still marked 🟡 against issues
/// that had just been closed (`/fullcmc` on #16, CMP on #15, multi-CA HA on #8),
/// and the revocation bullet asserted that OCSP stapling was "built but not wired
/// into TLS" on #12 after it had been wired.
///
/// A ✅ bullet may cite a closed issue freely: "the ⛔ claim (#10) was stale" is
/// history worth keeping, and is the sort of note that stops a fixed finding from
/// being refiled. Only 🟡 and ⛔ assert a *present* gap, so only those need
/// something open behind them. The glyph is read from the start of the bullet,
/// not from anywhere in its text, so prose about a ⛔ claim does not make a ✅
/// bullet look qualified.
#[test]
fn every_qualified_claim_in_claude_md_cites_an_open_issue() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let body = std::fs::read_to_string(root.join("CLAUDE.md")).expect("CLAUDE.md is readable");

    let start = body
        .find("## Architecture")
        .expect("CLAUDE.md still has an Architecture section");
    let end = body[start..]
        .find("### Not wired / partial today")
        .map(|i| start + i)
        .unwrap_or(body.len());
    let architecture = &body[start..end];

    let issues = issues();

    let mut stale: Vec<String> = Vec::new();
    for bullet in architecture.split("\n- ") {
        let trimmed = bullet.trim_start();
        if !(trimmed.starts_with('🟡') || trimmed.starts_with('⛔')) {
            continue;
        }

        // Drop cross-repository citations (`czinda/synta#2`) before reading issue
        // numbers: they are not issues of this repository and `docs/issues.json`
        // knows nothing about them.
        let local: String = bullet
            .split("czinda/synta#")
            .enumerate()
            .map(|(i, piece)| {
                if i == 0 {
                    piece.to_string()
                } else {
                    piece
                        .trim_start_matches(|c: char| c.is_ascii_digit())
                        .to_string()
                }
            })
            .collect();

        let cited: Vec<u32> = local
            .match_indices('#')
            .filter_map(|(at, _)| {
                let digits: String = local[at + 1..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                digits.parse().ok()
            })
            .collect();

        let open = cited.iter().any(|n| {
            issues
                .iter()
                .any(|issue| issue.number == *n && issue.state == "open")
        });
        if !open {
            let label: String = bullet.chars().take(70).collect();
            stale.push(format!("{label} — cites {cited:?}"));
        }
    }

    assert!(
        stale.is_empty(),
        "these CLAUDE.md Architecture bullets claim a present gap (🟡 or ⛔) but cite \
         no open issue in docs/issues.json. Either the gap was closed and the bullet \
         should be promoted and reworded, or the residual gap needs an issue of its \
         own to cite:\n  {}",
        stale.join("\n  ")
    );
}
