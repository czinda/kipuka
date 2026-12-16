# Dependency review — 2026-12-16

Kipuka pins all seven Synta crates to [Fedora Forge v0.5.2](https://forge.fedoraproject.org/freeipa/synta/src/commit/0a1d4bcc380bb0ed4b075b58796ecf61664c3967)
(`0a1d4bcc380bb0ed4b075b58796ecf61664c3967`). This includes the upstream CMC
implementation. The only allowed Git repository is Fedora Forge freeipa/synta.
Keep the same full revision on the five direct dependencies and verify the
two generated-code dependencies in Cargo.lock after updates.

Synta and Kipuka share native-ossl 0.4.0. Cargo permits one native-ossl-sys
provider for libssl. The Synta Python bindings and SQLite benchmarks are
outside Kipuka's dependency graph. Kipuka uses libsqlite3-sys through SQLx.

## Scoped exceptions: none

`contrib/security/audit.py` carries an empty `EXCEPTIONS` table, so every
vulnerability advisory and every unsoundness warning fails the Security Audit
job. Nothing is suppressed.

The previous exception for RSA 0.9.10 / RUSTSEC-2023-0071 (reviewed 2026-09-05,
expiring 2026-10-05) has been removed: SQLx 0.9 no longer pulls `rsa` into the
graph, so the entry matched nothing and would have failed on expiry regardless.

### Adding one

An exception is keyed by `(advisory id, package name, package version)` and
carries an expiry date, so it stops being honoured rather than being inherited.
Record the reachability argument here before adding a key, and reassess on any
dependency change that touches the affected path.

## Advisories cleared in this review

Lockfile-only updates, no source changes:

| Advisory | Package | Was | Now | Patched from |
| --- | --- | --- | --- | --- |
| RUSTSEC-2026-0594 | `cookie` | 0.18.1 | 0.18.4 | 0.18.3 |
| RUSTSEC-2026-0459 | `libsqlite3-sys` | 0.30.1 | 0.40.0 | 0.39.0 |
| RUSTSEC-2026-0538 | `quinn-udp` | 0.5.15 | 0.5.16 | 0.5.16 |
| RUSTSEC-2026-0486 (unsound) | `rustix` | 1.1.4 | 1.1.6 | 1.1.6 |

`quinn-udp` reaches the lockfile through an optional `reqwest` feature that this
workspace does not enable; it is resolved here because `cargo audit` reads
`Cargo.lock`, which is feature-independent.

The yanked `serde` 1.0.229 (with `serde_core`/`serde_derive`), `spin` 0.9.8 and
`pin-project-lite` 0.2.17 were moved to their current releases in the same pass.

## Removed unmaintained dependencies

- [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
  covered `chrono` 0.4.45. Kipuka now uses `time` 0.3.55 and SQLx's `time`
  feature. OTP and STAR still read the existing RFC 3339 database records.
- [RUSTSEC-2025-0134](https://rustsec.org/advisories/RUSTSEC-2025-0134.html)
  covered `rustls-pemfile` 2.2.0. Kipuka reads certificates and private keys
  with `PemObject` from `rustls-pki-types` 1.14.1 via the rustls re-export.

Both packages left the lockfile. Neither advisory requires an exception.

## Pinning note: `foreign-types`

`crates/kipuka-coap` must declare `foreign-types = "0.3"` — the major that the
`openssl` crate itself depends on — so that `SslRef` implements the
`ForeignTypeRef` trait imported for `as_ptr()`. A 0.5 bump puts a second
`foreign-types-shared` in the graph and breaks the build with E0599. Dependabot
is configured to ignore major and minor updates to it; bump it only together
with `openssl`.
