//! Renders `docs/capabilities.toml` into `docs/capabilities.md`.
//!
//! The register is the source of truth and the markdown is a view of it.
//! Hand-editing the markdown is how five documents came to disagree with
//! each other in the first place, so `tests/capability_claims.rs` checks
//! that the rendered file is in step and tells you to run this.
//!
//! ```text
//! cargo run --bin render-capabilities
//! ```
//!
//! Writing is deliberate: pass `--check` to verify without writing, which
//! is what a pre-commit hook or CI would call.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Register {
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
    /// A document carrying this capability's own gap breakdown, for the
    /// compliance frameworks tracked per requirement rather than per issue.
    #[serde(default)]
    tracked_by: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

/// The glyph for each status, matching CLAUDE.md's legend plus the
/// category it lacked.
fn glyph(status: &str) -> &'static str {
    match status {
        "working" => "✅",
        "partial" => "🟡",
        "not-wired" => "⛔",
        "out-of-scope" => "➖",
        _ => "?",
    }
}

fn describe_default(default: &str) -> &'static str {
    match default {
        "on" => "on by default",
        "off" => "opt-in",
        "n-a" => "—",
        _ => "?",
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = root.join("docs/capabilities.toml");
    let target = root.join("docs/capabilities.md");

    let register: Register = toml::from_str(&std::fs::read_to_string(&source)?)?;
    let rendered = render(&register);

    let check_only = std::env::args().any(|arg| arg == "--check");
    if check_only {
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        if current != rendered {
            eprintln!(
                "docs/capabilities.md is out of step with docs/capabilities.toml.\n\
                 Run: cargo run --bin render-capabilities"
            );
            std::process::exit(1);
        }
        println!("docs/capabilities.md is current");
        return Ok(());
    }

    std::fs::write(&target, rendered)?;
    println!("wrote {}", target.display());
    Ok(())
}

fn render(register: &Register) -> String {
    let mut out = String::new();

    out.push_str(
        "<!-- Generated from docs/capabilities.toml by \
         `cargo run --bin render-capabilities`. Do not edit by hand: \
         tests/capability_claims.rs checks that this file matches the \
         register, and an edit here is a claim nothing checks. -->\n\n",
    );
    out.push_str("# kipuka capability register\n\n");
    let _ = writeln!(out, "Schema version {}.\n", register.schema_version);
    out.push_str(
        "This is the normative record of what kipuka does. `README.md`, \
         `CLAUDE.md`, the dashboard and the compliance documents describe it; \
         they do not define it. Where one of them disagrees with this file, \
         this file is right and the other is a bug.\n\n",
    );
    out.push_str("| | Status | Meaning |\n|---|---|---|\n");
    out.push_str("| ✅ | `working` | Reachable and exercised at runtime. |\n");
    out.push_str("| 🟡 | `partial` | Implemented but limited, or a subset works. |\n");
    out.push_str("| ⛔ | `not-wired` | Code exists but is dead at runtime, or the claim is unimplemented. |\n");
    out.push_str(
        "| ➖ | `out-of-scope` | Not something kipuka conforms to, by design. \
         A boundary, not a gap. |\n\n",
    );
    out.push_str(
        "**No status here establishes RFC conformance, NIAP certification, FIPS \
         module validation or CA/B Forum compliance.** Those need independent \
         interoperability evidence and evaluation, which unit tests, algorithm \
         names and source review do not supply. See \
         [support boundaries](support-boundaries.md).\n\n",
    );

    // Summary first: the thing a reader wants before the detail.
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for capability in &register.capability {
        *counts.entry(capability.status.as_str()).or_default() += 1;
    }
    out.push_str("## Summary\n\n");
    for status in ["working", "partial", "not-wired", "out-of-scope"] {
        let _ = writeln!(
            out,
            "- {} **{}** — {}",
            glyph(status),
            counts.get(status).copied().unwrap_or(0),
            status
        );
    }
    out.push('\n');

    out.push_str("## Capabilities\n\n");
    out.push_str("| | Capability | Default | RFCs | Issues | id |\n");
    out.push_str("|---|---|---|---|---|---|\n");
    for capability in &register.capability {
        let rfcs = if capability.rfcs.is_empty() {
            "—".to_string()
        } else {
            capability
                .rfcs
                .iter()
                .map(|r| format!("RFC {r}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let issues = if capability.issues.is_empty() {
            "—".to_string()
        } else {
            capability
                .issues
                .iter()
                .map(|i| format!("#{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | `{}` |",
            glyph(&capability.status),
            capability.name,
            describe_default(&capability.default),
            rfcs,
            issues,
            capability.id,
        );
    }
    out.push('\n');

    out.push_str("## Notes\n\n");
    out.push_str(
        "Every capability that is not plainly `working` carries a note saying \
         what the status leaves out. A bare \"partial\" says nothing about which \
         part, and that is the form these claims used to take.\n\n",
    );
    for capability in &register.capability {
        let Some(notes) = capability.notes.as_ref().filter(|n| !n.trim().is_empty()) else {
            continue;
        };
        let _ = writeln!(
            out,
            "### {} {} — `{}`\n",
            glyph(&capability.status),
            capability.name,
            capability.id
        );
        out.push_str(notes.trim());
        out.push_str("\n\n");
        if !capability.code.is_empty() {
            let _ = writeln!(
                out,
                "*Code:* {}\n",
                capability
                    .code
                    .iter()
                    .map(|c| format!("`{c}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if let Some(document) = &capability.tracked_by {
            let _ = writeln!(out, "*Tracked per requirement in:* `{document}`\n");
        }
        if !capability.tests.is_empty() {
            let _ = writeln!(
                out,
                "*Tests:* {}\n",
                capability
                    .tests
                    .iter()
                    .map(|t| format!("`{t}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }

    out
}
