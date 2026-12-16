# AGENTS.md — kipuka EST Server

Read [CLAUDE.md](CLAUDE.md). It is the working brief for this repository and
this file does not duplicate it.

## Why this file is short

It used to be an unannotated twin of `CLAUDE.md`, carrying its own copy of the
capability list with no status legend, and so it kept asserting claims that had
already been retracted elsewhere — CNSA Suite validation, post-quantum CMS
pairing, "all 35+ CMC control OIDs", FIPS 140-3. Agents read this file, which
is how retracted claims re-entered the work.

A second copy of the status is a second copy to go stale. So there is one copy:

- **[docs/capabilities.md](docs/capabilities.md)** — what kipuka does, rendered
  from `docs/capabilities.toml`, which is normative. A claim there is backed by
  an open issue, a running test, or a line of code that exists, because
  `tests/capability_claims.rs` fails CI otherwise.
- **[docs/support-boundaries.md](docs/support-boundaries.md)** — what is
  deliberately not claimed, and why. Read before writing anything about
  conformance.

`tests/capability_claims.rs` holds this file to 40 lines and to naming no RFCs.
If you were about to add a capability or a standard here, add it to the register
instead.

## Build & test

- Build: `cargo build`
- Test: `cargo test`
- Check: `cargo check --all-features`
- Clippy: `cargo clippy --all-features -- -D warnings`
- Run: `cargo run -- --config kipuka.toml`
- Re-render the register: `cargo run --bin render-capabilities`
