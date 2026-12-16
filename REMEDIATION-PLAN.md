# kipuka remediation plan

Derived from a gap audit of `claude/gifted-curie-qqxno6` @ `0c0a4ba`, followed by seven
parallel planning passes. Every claim below was verified against the tree; `path:line`
citations are to that commit.

**Status of this document:** complete. All seven workstreams planned; every finding below
re-verified against the tree, including the ones the planning passes got wrong.

---

## 0. Baseline

| Check | Result |
|---|---|
| `cargo check --all-features --all-targets` | clean *(requires `libkrb5-dev`; see §6.7)* |
| `cargo clippy --workspace --locked --all-features --all-targets -- -D warnings` | clean |
| `cargo test --workspace --locked --all-features` | **468 passed, 0 failed, 66 ignored** |
| `cargo test --workspace -- --list` | 534 collected test cases |

Of the 66 ignored: 63 unit/integration cases and 3 doc-tests. The tree carries 64
`#[ignore]` attributes (62 in `tests/`, 2 in `crates/`), of which **45 carry the single stale
reason `"stub: requires full server wiring"`**; the other 19 give honest reasons (PKCS#11
hardware, OpenSSL 3.5+, transport). `cargo doc` additionally reports four pre-existing broken
intra-doc links (`src/auth/cms_auth.rs:650`, `src/auth/gssapi.rs:515`,
`src/routes/serverkeygen.rs:675`, `src/ca/issue.rs:752`) and one unclosed HTML tag — not in
scope here, but the crate publishes `cargo doc` to kipuka.dev.

The tree is lint-clean and green. Nothing must be repaired before work can start. The
problems are (a) three defects with security or data-integrity consequences, (b) advertised
features with no runtime path, and (c) a test suite that does not exercise the main path.

---

## 1. Security and data-integrity findings

These are not feature gaps. They lead the plan and should be fixed independently of it.

### 1.1 — Audit log rotation deletes files kipuka does not own, and cannot be disabled

**Severity: high (data destruction). Affects default, packaged deployments.**
**Filed as [#49](https://github.com/czinda/kipuka/issues/49).**

`src/main.rs:673-770` spawns a rotation task that, every 86 400 s, renames
`[audit].log_path` and then deletes files in its parent directory:

```rust
if name.starts_with(&base) && name != base { rotated.push(entry.path()); }
rotated.sort();
while rotated.len() > retention_count as usize { tokio::fs::remove_file(old).await; }
```
— `src/main.rs:755-766`

Four facts combine into a hazard:

1. **kipuka has no file audit sink.** `grep -rn "OpenOptions|append(true)|File::create" src/audit/ src/main.rs` → nothing. It never writes `log_path`.
2. **The only startable configuration is the default.** `src/config/audit.rs:208-215` rejects any non-default `log_path`, `rotation_policy`, `max_file_size`, `retention_count` or `rotation_check_interval_secs`. So `log_path` is always `/var/log/kipuka/audit.log` (`:160-162`) and policy is always `Daily`.
3. **It cannot be turned off.** The task exits early on `rotation_policy == Never` (`src/main.rs:682`), but `Never` is non-default and therefore rejected at startup. The only escape is `[audit].enabled = false`, which disables all auditing.
4. **The directory exists in packaged installs.** `kipuka.spec:85` creates `%{_localstatedir}/log/%{crate}` owned by the service user.

So: if anything — an rsyslog rule, a journald export, packaging, an operator's collection
script, a previous kipuka version — writes `/var/log/kipuka/audit.log`, kipuka renames it
out from under that writer and garbage-collects the history. The deletion predicate is
`starts_with("audit.log")`, which is broader than its own `audit.log.<timestamp>` naming:
`audit.log.gz`, `audit.log.1`, `audit.log.bak` all match.

For a project targeting NIAP CA PP FAU_STG.1 ("Protected Audit Trail Storage"), a
background task that silently deletes audit files is the opposite of the claim.

**Fix:** delete the rotation task and its five fields outright (§6.6, Item 3). The position
is already documented — `docs/support-boundaries.md:26-27` says file rotation is not
implemented and external logging should be used. The code should match the doc.

### 1.2 — CMP enrollment performs no authorization

**Severity: high. Ships disabled (`[cmp].enabled` defaults false, `src/config/cmp.rs:90`).**
**Filed as [#50](https://github.com/czinda/kipuka/issues/50).**

Every EST enrollment route calls `enroll_authz`:

```
src/routes/simpleenroll.rs:486   src/routes/fullcmc.rs:288
src/routes/cms_est.rs:176,348,485,710   src/routes/coap.rs:280,427
src/routes/serverkeygen.rs:133
```

`src/routes/cmp.rs` calls it **nowhere**. Its only authorization is for revocation
(`:1122-1213`). `process_enrollment_request` (`:960-1085`) takes `CertTemplate.subject` and
`.extensions` straight to `issue_crmf_certificate` at `:1038` with no identity binding and
no name allowlist — no `require_cn_match`, no `require_san_match`, no
`permitted_dns_names` (`src/auth/enroll_authz.rs:41-56`).

This matters because `src/ca/issue.rs:581-585` deliberately copies the requested
`subjectAltName` into the issued certificate, on a stated precondition:

> `// SANs are the requested identities already authorized by the route policy.`

CMP does not satisfy that precondition. A client authenticated to CMP — including one
holding only a shared MAC secret, since `[cmp].allow_mac_protection` defaults **true**
(`src/config/cmp.rs:95`) — can enroll a certificate with any CN and any dNSName SAN.

**Not** a proof-of-possession weakness: `issue_crmf_certificate`'s PoP
(`src/ca/issue.rs:1247-1263`) is equivalent to the PKCS#10 path and in signature coverage
strictly stronger — it signs the whole `CertTemplate` plus `controls`, where PKCS#10 signs
only the `CertificationRequestInfo`. It correctly rejects `raVerified`,
`keyEncipherment`, `keyAgreement` and absent PoP. The gap is one layer up, at the route.

**Fix:** `authorize_cert_template` over the existing `check_names` core
(`src/auth/enroll_authz.rs:94-99`), called from CMP and from the new `/fullcmc` CRMF arm
(§6.5, item S1). ~6 h, merges independently.

### 1.3 — HSM-backed CAs can only issue with an RSA key

**Severity: medium (hard failure, not silent corruption).**

`HsmCertificateSigner::signature_algorithm_der` (`src/ca/issue.rs:1123-1151`) emits
`sha{256,384,512}WithRSAEncryption` OIDs chosen **solely from `hash_algorithm`**, never
consulting the key type. `HsmContext::sign_data` (`crates/kipuka-hsm/src/lib.rs:432-441`)
maps the same three strings to `Sha256RsaPkcs`/`Sha384RsaPkcs`/`Sha512RsaPkcs` with no EC
branch at all.

- **ECDSA HSM CA** → `C_Sign` with `CKM_SHA256_RSA_PKCS` against an EC key →
  `CKR_KEY_TYPE_INCONSISTENT`. Fails at first issuance; no certificate is produced.
- **ML-DSA HSM CA** → `src/main.rs:145-150` sets `hash_algorithm = "none"` → `"unsupported
  hash algorithm for HSM RSA signing: none"`.

kipuka already knows how to sign ECDSA in a token: the rustls TLS path selects
`Mechanism::Ecdsa` and DER-wraps the raw signature (`crates/kipuka-hsm/src/lib.rs:374-390`).
That capability is simply not on the issuance path.

README's HSM matrix claims ECDSA signing for all four vendors. True only for RSA.

**Fix:** §6.3, item W11 (~8 h), tracked separately from the PQC work.

### 1.4 — No revocation checking runs on a default configuration

**Severity: medium (control absent, and claimed present).**

`check_revocation` is now called from every path that presents a client certificate —
`src/auth/mtls.rs:75`, `src/routes/coap.rs:88`, all four CMS-EST routes
(`src/routes/cms_est.rs:148,287,464,607`), CMP (`:568`), admin mTLS
(`src/routes/admin/mod.rs:204`), re-enroll (`src/routes/simplereenroll.rs:120`);
`simpleenroll` is correctly exempt, since no client certificate exists. That part of #19 is
genuinely fixed.

But the function's first branch is:

```rust
if !ocsp_config.enabled {
    debug!("OCSP checking disabled, skipping revocation check");
    return Ok(());
}
```
— `src/auth/mtls.rs:312-316`

and `OcspConfig::enabled` defaults **false** (`src/ocsp/mod.rs:174`). So on a stock config
**no revocation check of any kind runs on any path.** With OCSP enabled, `soft_fail`
defaults **true** (`src/config/tls.rs:203-205`), and both `OcspStatus::Unknown` and a
transport error then return `Ok(())`. CRL is reached only when OCSP is enabled **and**
`soft_fail = false` **and** the OCSP request errored (`:355-358`).

Two doc comments state the opposite of the code:

- `src/auth/mtls.rs:308-309` — *"falls back to CRL checking when the OCSP responder is unreachable and soft-fail is **enabled**."* The code takes the CRL branch when soft-fail is **disabled**. A reader fixing a bug against this comment would invert the control.
- `crates/kipuka-coap/src/dtls.rs:335-337` — *"configured to request (but not require) a client certificate."* `:361` sets `SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT`, which does require one.

These defaults are defensible on their own — an enrollment server may have no responder.
The defect is that `CLAUDE.md:71` records OCSP checking as ✅, `docs/compliance/niap-ca-pp.md:62`
marks **FIA_X509_EXT.1 "Done"** citing `check_crl_fallback`, and
`docs/compliance/cab-forum.md:90` states CRL checking is implemented — none of which is true
of a deployment as shipped.

**Fix:** make CRL an independent source rather than an OCSP fallback
(`[revocation].sources = ["ocsp", "crl"]`), and warn at startup when no source is
configured. Correct the two inverted doc comments immediately — they are a one-line change
and they actively mislead. Narrow #19 to this; see §6.7 W18.

### 1.5 — The audit hash chain cannot be verified by an operator

**Severity: low (assurance gap, not a defect).**

Both the original audit and `docs/support-boundaries.md:27` understate what exists: a
tamper-evident chain **is** implemented and always on. `src/audit/mod.rs:465-512` writes
`prev_hash` and `record_hash = H(prev || canonical)` inside the writer lock, so concurrent
writes chain correctly; columns come from `src/db/schema.rs:712-721`; `H` is SHA-256, or
HMAC-SHA256 when `[audit].signed` supplies `integrity_key` (`:248-260`).

But `verify_chain` (`src/audit/mod.rs:592`) has **no caller outside its own `#[cfg(test)]`
module** (`:820,850,865,899,927,960`). No admin route, no CLI subcommand. An auditor is told
the trail is tamper-evident and has no way to check it.

**Fix:** expose it — `GET /admin/audit/verify` (auditor role) or a `kipuka-cli` subcommand.
~3 h. This is what actually blocks NIAP FAU_SAR.1, which `docs/compliance/niap-ca-pp.md:26`
currently marks Done on a stale justification.

---

## 2. Corrections to the original audit

Recorded so the plan is not built on them.

| Original claim | Correction |
|---|---|
| "`cargo check --all-features` is clean" | Never ran. `libgssapi-sys` panics without Kerberos headers; I read an exit code from a redirect, not from cargo. Clean now, after installing `libkrb5-dev`. |
| "CRMF is unsupported (#16)" | CRMF works over **CMP** today (`src/ca/issue.rs:1223`, called from `src/routes/cmp.rs:1038`). It is refused only on `/fullcmc` (`:261`). #16 is "extend to a second transport", not "build from nothing". |
| "PoP is enforced at the `issue_certificate` chokepoint, so every path inherits it" | The real chokepoint is **`issue_verified_request`** (`src/ca/issue.rs:461`), with two callers: `issue_certificate:449` and `issue_crmf_certificate:1282`. Anything added to `issue_certificate` is bypassed by every CMP CRMF request. |
| "Seven audit config fields exist only to be rejected" | Wrong twice. `signed`/`integrity_key` are **implemented** (HMAC-SHA256 hash chain, `src/audit/mod.rs:248-266`); the five rotation fields drive a **live file-mutating task** (§1.1). |
| "No tamper-evident chain is claimed" | An unkeyed SHA-256 chain is always active; `signed = true` upgrades it to HMAC. `docs/support-boundaries.md` understates what exists. |
| "42 ignored tests pass today" | True but misleading: ~19 pass **vacuously** (`if status.is_success()` guards, `assert!(a || b)` tautologies, silent self-skips). |
| "264 passed, 51 ignored" (my own §0 baseline, now corrected) | **Wrong.** A clean `cargo test --workspace --locked --all-features` reports **468 passed, 0 failed, 66 ignored** across 43 result lines. The earlier figure undercounted the workspace crates' own unit tests. Of 64 `#[ignore]` attributes, 45 carry the stale reason — not 62, and not 17 honest ones but **19**. |
| "HSM PQC unreachable via the static vendor tables" | Right about the library API, wrong about the server: `HsmKeyPair::generate` has **no callers**. The server dies at §1.3 instead. |
| "CNSA delegated to synta-x509-verification" (from CLAUDE.md) | Dangling reference. `PolicyDefinition::new_server_cnsa()` is named in synta's own comments; `grep` returns zero hits. Implement here. |
| "EST-coaps is plaintext; DTLS not implemented (#9)" | **Backwards.** DTLS is real and mandatory: OpenSSL `SslMethod::dtls()` (`crates/kipuka-coap/src/dtls.rs:339`), `FAIL_IF_NO_PEER_CERT` (`:361`), DTLS 1.2 floor (`:364`), and `encrypt()` refuses to write before the handshake completes (`:510-512`). **There is no plaintext datapath.** What is missing is a test: `DtlsContext::new` is called only at `server.rs:1419` and in a doc example. |
| "STAR is not wired (#7)" | Wired: manager built and restored at `src/main.rs:318-324`, renewal worker spawned at `:342-350`, router nested at `src/routes/mod.rs:107`. The 503 arms in `src/routes/star.rs:103,324,388` are unreachable — `main.rs:318` builds the manager under exactly the `[star].enabled` condition the handlers require. |
| "`/cms/*` implements RFC 8295" (CLAUDE.md:53,99) | No. The routes work, but they are a kipuka-specific CMS profile, not RFC 8295 PAL packages. `README.md:182` and `docs/support-boundaries.md:11-12` have this right; `CLAUDE.md` does not. |
| "No tamper-evident chain is claimed" (support-boundaries.md:27) | Understated twice over — the chain is implemented and always on (§1.5). |

---

## 3. Issue hygiene

**Seven open issues describe code that now works** and should close: #6 (OTP), #7 (STAR
runtime — wired at `src/main.rs:318-324`, renewal spawned `:342`), #10 (CMS-EST routes), #11
(fullcmc route), #17 (serverkeygen), #18 (CoAP serverkeygen), #24 (CoAP audit *persistence* —
which does **not** close #23, since `src/routes/coap.rs:150` still writes fire-and-forget and
`:162` drops the event when no runtime is available).

**Two should be narrowed, not closed** — the thing they describe is fixed, and a different,
larger gap is now visible behind it:

- **#9** — DTLS is real and mandatory (`crates/kipuka-coap/src/dtls.rs:339,361,364`, bound `src/main.rs:394`). Retitle to *"EST-coaps DTLS has no automated handshake test"*: `DtlsContext::new` is exercised by nothing, and `tests/est_coap_flow.rs:115` still carries `#[ignore = "requires DTLS transport implementation"]` — a reason that is false and reads, to anyone grepping, as a confession the feature is missing.
- **#19** — the uniformity complaint is fixed (`check_revocation` now runs on all eight client-certificate paths). Retitle to *"CRL is only an OCSP fallback and no revocation check runs by default"*: see §1.4.

**Two issues propose fixes that do not exist** and need correcting, not just closing:

- **#13** blames token advertisement for PQC being unreachable. The cause is that kipuka never asks (`C_GetMechanismList` appears nowhere), and the server-side blocker is §1.3 regardless.
- **#14** says to probe `C_GetTokenInfo CKF_*` flags for FIPS. **PKCS#11 defines no FIPS flag**; `cryptoki-0.12.1`'s `TokenInfoFlags` (`slot/token_info.rs:17-36`) has none. The workable route is PKCS#11 3.2 `CKO_VALIDATION` objects — a weaker, self-reported claim.

**Also — citation hygiene.** The repository's issues are **#5–#24** (#5 closed), plus #49 and
#50 filed from this audit. The numbers `CLAUDE.md` cites outside that range are **not
phantoms** — they are pull requests, which share GitHub's numbering with issues:

| Cited as | Actually |
|---|---|
| #3 | PR "Fix enrollment security, protocol behavior and CI validation" (closed) |
| #4 | PR "chore(deps): bump the rust-dependencies group" (closed) |
| #25 | PR "docs(compliance): add OE security assessment and AGENTS.md" (closed) |
| #26 | PR "NIAP CA PP v2.0 Tier 1: enrollment authz, auditor role, and auth lockout" (closed) |

So `CLAUDE.md:130`'s *"Tier 1 authz/RBAC/lockout landed (issues #3–#7, MR !1)"* is wrong in a
more specific way than "those issues don't exist": the work it describes is **PR #26**, while
#5, #6 and #7 are unrelated issues (CSR PoP, OTP, STAR). A reader following the citation
lands on a dependency bump.

Remaining mis-citations: HA attributed to #12 (it is **#8**; same error at
`src/config/mod.rs:547`), CSR PoP to #9 (it was **#5**, closed), and
`src/ca/issue.rs:1379` citing "#9/#17/#25" where it means **#21**. `src/main.rs:50` and
`crates/kipuka-util/src/tls.rs:209` cite #17 for the rustls provider migration, which belongs
to #13.

---

## 4. Recommended deletions

Four items are better removed than built. Each is dead or actively harmful.

| Item | Why delete |
|---|---|
| **Audit rotation task + 5 fields** (`src/main.rs:673-770`, `src/config/audit.rs:68-73,96-108,148-153`) | §1.1. No file sink; only reachable config mutates files kipuka does not own; cannot be disabled. |
| **`SoftwarePqcFallback`** (`crates/kipuka-hsm/src/sign.rs:375-461`) | Pure stub — all three methods ignore every parameter and return `Err` unconditionally. Refusal messages at `key.rs:239,299` tell operators to "consider using" it. A CA key that is supposed to be token-resident but signs in host memory is a different trust story, not a degraded mode; and the honest version already exists (configure a PEM CA). |
| **HA `QueueAndRetry`** (`src/ha/strategy.rs:41`, `src/ha/pool.rs:191,258,360`) | Unreachable (`Reject` hardcoded `src/ha/mod.rs:115`; no `fallback` field in `src/config/ha.rs`, which is `deny_unknown_fields`). Retrying an enrollment against a different CA contradicts `docs/support-boundaries.md`: *"Selecting a different issuer is an authorization decision."* |
| **`[coap].dtls_enabled`** (`src/config/coap.rs:35`) | Defined and defaulted `true` (`:83`), **never read**. Dead because DTLS is already unconditional — there is no plaintext datapath to toggle (§2, and `crates/kipuka-coap/src/dtls.rs:339,361,510`). A config key that appears to control transport security but does nothing is worse than no key. Delete with a one-release explicit rejection, so an operator who set it `false` and believed it gets a real message rather than serde's. |
| **`auditable_events`** (`src/config/audit.rs:146`) | Nothing reads it; rejecting any non-empty value is correct and final (FAU_GEN.1 requires recording everything). |

Plus **14 of the 17 empty test stubs** (`tests/est_enroll.rs`, `tests/est_cacerts.rs` entirely;
3 of 5 in `tests/est_coap_flow.rs`) — 11 of them duplicate tests that already exist and pass.

---

## 5. Recommended deferrals

| Item | Why defer |
|---|---|
| **RFC 9688/9882/9936 pairing validation (#21)** | Which document covers what could not be established. synta attributes 9688 only to three **HKDF** OIDs (`synta-cmc/src/oids.rs:28-31`), contradicting `CLAUDE.md`'s description of it as ML-DSA digest pairing. IETF hosts are blocked from this environment. A wrong digest-pairing table rejects valid production traffic. Needs a human with spec access first. |
| **CNSA 2.0** | RFC 8603 is CNSA **1.0** and is classical-only (RSA-3072+/P-384/SHA-384). The CNSA 2.0 algorithm set is a separate NSA publication. Adding a `Cnsa2_0` config name without the implementation is how `README.md:55` happened. |
| **CRL-related `genm` info types** (`id-it-currentCRL`, `crlStatusList`, `crls`) | `CaState.crl_cache` is populated only by `src/main.rs:914`, which lives in the binary, not the lib. A handler would answer "none" whenever the regeneration task has not run. `unsupportedOIDs` is the honest answer. |

---

## 6. Workstreams

### 6.1 Test suite and CI — ~17.5 h (+6 optional) — **DONE**

> **Landed** on `claude/gifted-curie-qqxno6`: W1 `86f7165`, W2 `aead0cc`, W3 `dfdfdc3`,
> W4 `d348083`, W5+W9 `049130a`, CI flags `85888c5`.
>
> **468 passed / 0 failed / 66 ignored → 541 / 0 / 21.** Zero
> `"stub: requires full server wiring"` ignores remain; all 45 were false. The 21 left are
> a PKCS#11 token (6), OpenSSL 3.5+ or an ML-KEM placeholder (7), the declared CoAP
> `todo!()` stubs (5), and HSM/PQC placeholders named as such (3).
>
> Beyond the planned scope: `tests/est_cacerts.rs` and `tests/est_enroll.rs` were ~80%
> commented-out scaffolding with `todo!()` helpers, so the eleven tests in them were
> *written*, not just un-ignored. `est_pqc_flow::csrattrs_pqc_oids` now configures an
> ML-DSA OID and checks the published DER, so it tests what its name claims and runs
> without OpenSSL 3.5. Two guards in `tests/operations_regression.rs` police the ignore
> reasons and confine `todo!()`; both were verified to fail when their defect is
> reintroduced.
>
> Not fixed, deliberately: the three `serverkeygen_mlkem*` tests request an **RSA** key,
> so they carry no ML-KEM evidence at all. Their assertion and ignore reason now say so;
> they are candidates for deletion rather than repair (#13). Also observed:
> `/admin/cas` reports a CA's health as `"unknown"` while `/admin/health/ca` reports
> `"Healthy"` for the same CA — pinned as-is, not addressed.

The deliverable is **not** removing `#[ignore]`. Un-ignoring 45 tests without fixing their
assertions makes the suite look 45 tests healthier while proving nothing more — the exact
failure that produced the current state.

Two defects mean **no certificate has ever been issued over HTTP in this suite**:

- `GenerateOtpRequest` requires `entity_id` (`src/routes/admin/otp.rs:30`); every test posts `{"subject": …}` (`tests/admin_api.rs:27,94`, `tests/est_full_flow.rs:49`) → unconditional 422. So `est_full_flow.rs:193 simpleenroll_with_otp_issues_cert`, the headline enrollment test, prints `SKIP` and returns.
- The harness puts CA material only in `CaState` in memory, while every signing path reads the key from disk via `resolve_signing_key_sync`. `tests/common/mod.rs:378` sets `key_file = "/dev/null"`.

| # | Item | Hours |
|---|---|---|
| W1 | CA material to a `TempDir`; rewrite `config.ca.key_file`/`cert_file`. **Blocks everything; fixes the 503.** | 2 |
| W2 | `TestClient::provision_otp` using `entity_id`/`token`; replace every call site | 2 |
| W3 | The three real failures (two are test bugs: `{"reason": "keyCompromise"}` vs `u32`; non-integer OTP id vs `i64`) | 1.5 |
| W4 | **Tighten the vacuous assertions.** The actual deliverable. | 3 |
| W5 | Remove the 45 stale ignores; leave the 19 honest ones | 0.5 |
| W6 | Delete the dead stub files (§4) | 1 |
| W7 | Write 2 CoAP tests worth having: block-wise reassembly, HTTP↔CoAP status mapping | 4 |
| W8 | Fix the PQC gate (probe the **linked library**, not the `openssl` CLI); delete the three "ML-KEM" tests that send RSA CSRs | 2 |
| W9 | CI: `--ignored` job + a guard rejecting the stale reason and `todo!()` in `tests/` | 1.5 |
| W10 | *(optional)* PQC container job on OpenSSL 3.5 | 6 |

### 6.2 OCSP stapling (#12) — ~16 h

`OcspStapler` is never constructed (`src/tls/mod.rs:303`); neither TLS branch sets a
response. rustls 0.23.48 `CertifiedKey.ocsp` is a public `Option<Vec<u8>>`
(`crypto/signer.rs:139-149`), so no new API is needed — but the bytes must live *inside* the
`Arc<CertifiedKey>` the resolver returns, so the software branch's `with_single_cert` must
move to a resolver too. That touches the default (non-HSM) TLS path for every deployment.

Three further defects found: `extract_aia_ocsp_url` (`:476-490`) is `let _ = …; None`, making
the documented AIA fallback unreachable; `next_update` is stored but never compared to the
clock, so soft-fail keeps a stale staple forever; `has_must_staple_extension` (`:534-545`) is
a raw byte scan that false-positives on any AIA URL containing the same OID bytes.

**Ordering constraint:** harden the must-staple detector *before* adding the startup gate
that refuses to boot on a must-staple leaf — a false positive would refuse to start a working
server.

#### DONE

Landed in that order.

- `has_must_staple_extension` is replaced by `must_staple_requirement`, which parses the
  certificate, finds the extension by OID and decodes its `SEQUENCE OF INTEGER`, requiring
  `status_request(5)`. It returns `Result<MustStaple, _>`, so an unreadable server
  certificate is reported rather than silently answered either way. Two false positives the
  byte scan produced are pinned against OpenSSL-built certificates
  (`tests/tls_ocsp_stapling.rs`): a TLS Feature Extension that lists only
  `status_request_v2(17)`, and the OID plus its value nested inside an unrelated extension.
  Both cases were confirmed to fail against the byte scan before the fix was kept.
- `extract_aia_ocsp_url` now calls a new `ocsp::responder_url_from_certificate`, factored out
  of `OcspClient::resolve_responder_url` so the two cannot drift. Returning `Option<String>`
  removes the lifetime the stub blamed for returning `None`.
- `StapledOcspResponse::is_current_at` compares `next_update` to the clock. On a failed
  refresh, soft-fail keeps a cached response only while it is still current and otherwise
  stops stapling; hard-fail clears it as before. An absent `next_update` does not expire
  (RFC 6960 §4.2.2.1).
- Both key paths now resolve through one `StaplingCertResolver`, which swaps a fresh
  `Arc<CertifiedKey>` in on each refresh — so `resolve()` stays a refcount bump and a
  handshake under way keeps its snapshot. `OcspStapler::publish` writes there, and
  `tests/tls_ocsp_stapling.rs` proves the bytes arrive at a client's `ServerCertVerifier`
  during a real handshake, not merely in a cache beside it.
- Moving the software path off `with_single_cert` gave up its certificate/key pair check, so
  `StaplingCertResolver::check_keys_match` restores it at startup (`keys_match`, with an
  HSM signer's "cannot report a public key" treated as not-a-mismatch — PKCS#11 checks that
  pair itself). A mismatched pair is pinned.
- `build_tls_endpoint` replaces `build_tls_acceptor` as the entry point and returns the
  stapler; `main.rs` primes it before binding (so `soft_fail = false` refuses to start) and
  then spawns the refresh loop, for the admin listener too. `build_tls_acceptor` remains for
  callers that do not staple and now *refuses* a config with stapling enabled, rather than
  silently returning an unstapled listener — the shape of the original defect.
- The startup gate refuses a must-staple certificate while `[tls.ocsp_stapling]` is disabled.
- `[tls.ocsp_stapling]` is documented in `kipuka.toml.example`.

Not done here: `[tls.ocsp_stapling]` is still `enabled = false` by default, and nothing
checks the fetched response's own signature or `thisUpdate` before stapling it — the
responder's answer is passed through as rustls received it. Issue #12 should stay open until
a deployment with a live responder has been exercised; CLAUDE.md's ⛔ entry is left as-is in
line with its own rule.

### 6.3 HSM PQC and FIPS (#13, #14) — ~36 h (+11 for W11)

Build `TokenCapabilities` over `C_GetMechanismList` (`cryptoki` 0.12.1,
`context/slot_token_management.rs:128`), cached on `HsmContext`, probed after login. Fail
closed if the probe fails. Reduce the five identical static vendor tables
(`crates/kipuka-hsm/src/providers/*.rs`, none of which lists any `ML_*` mechanism) to
documentation plus a startup drift warning.

Note `MechanismType` derives neither `Hash` nor `Ord` (`mechanism/mod.rs:33`) — set-based
implementations will not compile. And `get_mechanism_list` silently drops vendor-defined
mechanisms (`:154-157`).

`[hsm].require_fips = "off" | "attested" | "per-operation"` over `CKO_VALIDATION` objects,
three-state from the start so it can be widened without breaking configs. **In no
configuration does kipuka become FIPS 140-3 validated** — it is not a cryptographic module,
and its own crypto (ring via rustls, OpenSSL via native-ossl, the RFC 5649 unwrap in
`kwp.rs`, serial generation) sits outside any HSM boundary.

Software ML-DSA is blocked at **build** time: synta gates its ML-DSA arms on
`cfg(ossl_mldsa)`, emitted only when `pkg-config --atleast-version 3.3.0 openssl` succeeds —
but ML-DSA needs **3.5**. On 3.3/3.4 the code compiles in and fails at runtime with a
misleading "unsupported key type". **Report upstream to synta.**

Repo contradiction to settle: `providers/kryoptic.rs:3,19,23` calls Kryoptic "FIPS 140-3
validated"; `docs/compliance/hsm-compatibility.md:161` says it is not.

#### DONE — commit `18cb222`

`TokenCapabilities` (`crates/kipuka-hsm/src/capabilities.rs`) probes `C_GetMechanismList`
once, inside `HsmContext::new` so no call site can skip it, and **fails closed**: a token that
will not say what it supports stops startup rather than falling back to a table.

All six mechanism gates now read the probe — `key.rs` (RSA, ECDSA, ML-DSA, ML-KEM) and
`subscriber.rs` (AES key gen, AES-KWP, RSA, ECDSA). `tests/operations_regression.rs::
no_mechanism_gate_reads_the_provider_tables` asserts none of them reads
`supported_mechanisms` again; it fires on a reintroduced read.

**This is the real content of #13.** The five static tables named no `CKM_ML_*` mechanism
between them, and those tables were the gate, so `[hsm].serverkeygen` with an ML-DSA algorithm
returned "not supported by HSM" on a token that supports it. The tokens were never the
blocker; a hand-written list was. The tables survive as documentation, with
`log_drift_from` warning at startup when a token disagrees, so a stale table gets noticed
instead of quietly misdescribing a vendor.

Both documented `cryptoki` traps were real and are handled: `MechanismType` derives neither
`Hash` nor `Ord`, so the list is a linearly-searched `Vec` (a few dozen entries, consulted
once per key generation); and `get_mechanism_list` silently drops mechanism values the crate
cannot name, with no raw count recoverable, so `require` reports *what the token reported*
rather than claiming the token lacks the mechanism. kipuka uses no vendor-defined mechanism,
so none of its own gates is affected.

`[hsm].require_fips` shipped three-state as planned — `off` (default) / `attested` /
`per-operation` — over `CKO_VALIDATION` objects. `attested` requires the token to expose one
at startup and refuses otherwise; the claim is recorded, never verified against CMVP.
`per-operation` is **accepted by config and refused at startup**, with a message saying it is
not implemented, rather than silently behaving as `attested` — which is the whole reason for
shipping three states rather than a bool. Pinned by
`per_operation_is_refused_rather_than_treated_as_attested` and by config round-trip tests
covering the kebab-case spelling and the refusal of an unknown value.

**In no configuration does kipuka become FIPS 140-3 validated.** That sentence is now in the
code, in `config::RequireFips` and in `capabilities::FipsPosture`, naming what sits outside
any token boundary: ring via rustls, OpenSSL via native-ossl, the RFC 5649 unwrap in `kwp.rs`,
serial generation.

The repo contradiction is settled by asserting nothing: `kryoptic.rs` claimed FIPS 140-3
validation, `docs/compliance/hsm-compatibility.md` denied it, neither was checkable from here,
and a module's validation status is specific to a version and operating configuration. Both
now point at `require_fips = "attested"` as the way to ask the token itself.

**Still open, unchanged:** software ML-DSA remains blocked at build time — synta gates its
ML-DSA arms on `cfg(ossl_mldsa)`, emitted when `pkg-config --atleast-version 3.3.0 openssl`
succeeds, while ML-DSA needs 3.5, so on 3.3/3.4 the code compiles in and fails at runtime with
a misleading "unsupported key type". **Still to report upstream to synta.** And the PKCS#11
calls themselves remain uncovered by CI (`tests/hsm_serverkeygen.rs` needs a token), so what is
verified here is the gating logic, not a real `C_GetMechanismList` round trip.

### 6.4 CNSA 1.0 and 2.0 (#20) — 31–46 h; #21 deferred (§5)

Hook `check_cnsa_profile` into **`issue_verified_request`** (`src/ca/issue.rs:461-481`), after
`check_key_size`, so CRMF inherits it. Reuse `IssuanceError::AlgorithmNotAllowed`
(`:51-53`) — already classified a client error → 400 → audited as `enroll.reject`, so no new
taxonomy.

Config as a three-valued `CnsaMode { Off, Cnsa1_0, Cnsa1_0Audit }`, default `Off`. The audit
mode matters: an operator needs to discover what their fleet actually sends before enforcing.

**Trap:** `EnrollmentProfile` is never loaded from config. All nine construction sites build
it from `::default()` with only `max_validity_days` overridden
(`simpleenroll.rs:185`, `simplereenroll.rs:180`, `cms_est.rs:845`, `fullcmc.rs:272`,
`serverkeygen.rs:464`, `coap.rs:310,470`, `cmp.rs:1030`, `star.rs:157`). A field added only
to the struct is dead on arrival.

**Prerequisite bug (work item 1, 2–3 h):** `src/ca/issue.rs:981` gates composite ML-DSA on
the Entrust arc `2.16.840.1.114027.80.5.2.`, but the pinned synta generates composites under
`1.3.6.1.5.5.7.6.x` (`synta-certificate/src/oids.rs:52-56`) and commit `e078ffb` moved
kipuka's keygen to that arc. Composite CSRs fall through to "unknown algorithm (skipping size
check)", so **`allow_composite_ml_dsa = false` rejects nothing today.** Also stale in
`crates/kipuka-est/src/{enroll.rs:51,54, lib.rs:21, csrattrs.rs:31-48}`.

Several CNSA constants (`saltLength = 48`, exact keyUsage sets, RSA exponent) could not be
verified against spec text. Build the mechanism, mark each constant `[CHECK]` inline, and
ship with the audit mode as the recommended first deployment.

#### DONE — commits `86602f6` (CNSA 1.0) and `cdfffef` (CNSA 2.0)

**CNSA 1.0.** `check_cnsa_profile` is called from `issue_verified_request` immediately after
`check_key_size`, so every direct-signing path and CRMF inherit it. Key-size failures are
reported first, as the narrower reason. Violations return
`IssuanceError::AlgorithmNotAllowed` → 400 → `enroll.reject`.

The config shape shipped was **not** the one planned above. `CnsaMode { Off, Audit, Enforce }`
says how strictly a suite applies; *which* suite is a separate field. That split was forced by
CNSA 2.0 (below) and is the better shape regardless: the modes are orthogonal to the suites.

**The trap was real.** `EnrollmentProfile::for_enrollment(est, ca_validity_days,
label_max_validity_days)` is now the single constructor, and all nine routes use it;
`tests/operations_regression.rs::every_enrollment_route_builds_its_profile_from_config`
asserts no route reverts to `::default()`. Without this the setting would have reached no
request.

A harness divergence surfaced while testing: `TestCa::to_ca_state` hardcoded
`hash_algorithm: "sha256"` and ignored the config, so two conforming requests were rejected
for the CA's hash. `to_ca_state_from(ca_config)` now mirrors `main.rs`, ML-DSA override
included. That bug would have hidden any future check that reads CA config.

Constants marked `[CHECK]` inline, unverified against spec text here: the RSA exponent
mandate, and RSASSA-PSS parameters (a PSS request passes on its OID alone — the SHA-384
pairing and 48-byte salt are not checked).

**CNSA 2.0.** Added as a second, independent setting rather than another `CnsaMode` variant.
`[est].cnsa_1_0` and `[est].cnsa_2_0` each take `off`/`audit`/`enforce`, because enforcing 1.0
while *auditing* 2.0 is the NSA migration path and a single field cannot express it.
`Config::validate` refuses both set to `enforce`: the suites admit disjoint algorithms, so
that config rejects every enrollment it will ever see, silently, one 400 at a time.

The 2.0 profile admits **ML-DSA-87** (`2.16.840.1.101.3.4.3.19`) and **ML-KEM-1024**
(`2.16.840.1.101.3.4.4.3`) only — Category 5. ML-DSA-44/65 and ML-KEM-512/768 are refused,
which is narrower than `allowed_ml_dsa_levels` (all three ML-DSA levels by default). The CA
hash must be sha384, sha512 or **`none`**; `none` is in the list because `main.rs` records it
for an ML-DSA CA key, so refusing it would refuse exactly the CAs able to issue under this
suite. LMS/XMSS are firmware-signing, out of scope. Composite ML-DSA is **refused**, marked
`[CHECK]`: whether 2.0 admits a composite pairing ML-DSA-87 with a classical algorithm could
not be settled from the text available here, and refusing is the conservative reading.

**Honest caveat.** `cnsa_2_0 = "enforce"` would reject everything a software-only kipuka can
issue: synta gates its ML-DSA arms on `cfg(ossl_mldsa)` (OpenSSL ≥3.3) while ML-DSA needs 3.5,
and no provider advertises the mechanisms (#13). It needs an ML-DSA-capable token. So the
*acceptance* path has no end-to-end test — there is no conforming request to enroll. It is
covered by nine unit tests in `src/ca/issue.rs::cnsa2_tests` over synthetic CSRs built from
DER directly (the profile check reads encoded algorithm identifiers and verifies no
signature; proof of possession is a separate check at the chokepoint). The *rejection* path
is covered end to end in `tests/cnsa_profile.rs`.

24 tests in all: 15 in `tests/cnsa_profile.rs`, 9 unit. Each was confirmed to fail against the
defective code — reverting the 2.0 dispatch and the validate check fails exactly three.

### 6.5 CMP `genm` (#15) and CRMF on `/fullcmc` (#16) — 44 h (18 h cut scope)

`genm` returns an empty `GenRepContent` (`src/routes/cmp.rs:1441`). Implement three info
types answerable from `CaState` as it stands: `id-it-caCerts` (`.17`) from
`CaState.cert_chain`, a minimal `id-it-certReqTemplate` (`.19`), and `id-it-unsupportedOIDs`
(`.7`) as the honest answer to everything else. synta defines **no** `id-it-*` constants
(`grep -c "ID_IT" out/cmp_generated.rs` → 0), so transcribe them locally with an RFC citation
and a `to_string()` assertion per constant.

An empty `GenMsgContent` means "tell me what you support" (RFC 4210 §5.3.19);
`tests/protocol_review_followup.rs:64` already sends exactly `vec![0x30, 0]`, so that branch is
live and must keep working.

CRMF on `/fullcmc` is **one `if`**: `src/ca/protocol.rs:145-147` rejects any tag but `[0]`, and
`CmcRequest.request_type: u32` (`:129-133`) already exists, hardcoded `0` at `:163`. synta
models `TaggedRequest` as `ANY` (`asn1/CMC.asn1:115-118`) and leaves the demux to kipuka.
Use `certReqId` as the body-part id (the `crm` arm carries no `bodyPartID`), and mirror the
existing explicit-then-implicit tag fallback at `:148-156`.

**Do not relax `raVerified`.** `/fullcmc` is RA-authenticated, so the plausible move is "the
RA vouched, accept it" — which makes the RA signature the only evidence a private key exists.
Policy is recorded at `src/ca/issue.rs:1221-1222`.

**Cut scope if needed:** G1–G6 + S1 (18 h) closes #15 fully and fixes §1.2, leaving #16 as a
small follow-up against a boundary now shown equivalent to the PKCS#10 one.

### 6.6 Runtime and config hygiene — 13–16 h

1. **HA `QueueAndRetry`** → delete (§4).
2. **`[coap].dtls_enabled`** → delete with a one-release rejection (§4).
3. **Audit rotation** → delete the task and five fields (§1.1). Keep `log_to_db` and its
   rejection of `false` (a real architectural invariant). Keep `signed`/`integrity_key`
   untouched — they work. Two validator branches (`:256-260`, `:262-264`) are unreachable
   dead code.
4. **CoAP audit durability (#23)** → `src/routes/coap.rs:145` spawns the DB insert and drops
   the handle. Make it durable; mirror whatever guarantee the HTTP paths provide.
5. **Admin status codes** → fix the tests, keep both handlers (§6.1 W3).

**Migration detail:** `AuditConfig` is `deny_unknown_fields` and `validate()` runs after
deserialization, so a removed key yields serde's generic message. Keep removed keys as
ignored `Option<T>` sinks for one release so `validate()` can emit a real explanation.

Note the `[ha]` example config half of #8 is **done twice over** —
`kipuka.toml.example:44-54` and a 124-line annotated `contrib/local-dev/kipuka-ha.toml`,
pinned by `src/config/mod.rs:552-588`. Only `probe_timeout_secs` and `endpoints` are missing
from the former: a 2-line gap.

### 6.7 Documentation and claim reconciliation (#22) — ~48 h

#### DONE — commits `62a8ac6`, `30ac742`, `3654c15`, `2d3c1c7`, `b933ff9`

W1–W6 landed earlier in the phase (issue map frozen in `docs/issues.json`,
code citations fixed, `docs/capabilities.toml` plus its guard, README and
CLAUDE.md rewritten against the register, dashboard corrected, RFC 8739
citations stripped from 23 sites).

**W7–W12 landed in `b933ff9`.** Both compliance documents were checked row by
row against the tree rather than against the audit's description of it, which
mattered: the audit's own predicted NIAP tally (24/7/2/1 over 34 SFRs) does
not match the real table (24/4/1/1 over 30), and four of its CA/B Forum
findings needed restating.

Corrections ran in both directions. Overstated: CN-in-SAN, weak-key/ROCA
screening, the ECDSA curve restriction (inverted — `min_ecdsa_curve` is a
floor, so P-521 is accepted everywhere), SAN presence, Certificate
Transparency, per-label subject-DN configuration, and audit retention.
Understated: the validity ceiling (derived from today's date and clamped per
request, not an operator duty), the audit hash chain (unconditional, not
"planned"), and CRL issuance (generated and signed, not "planned").

**Three findings this work surfaced that the audit did not have:**

1. **CRLs are generated and then discarded.** `regenerate_crl`
   (`src/main.rs:738`) builds and signs a real `CertificateList` per CA every
   `crl_refresh_interval_secs`, audits it as `CrlGenerate`, and stores it in
   `CaState.crl_cache` — which no code reads (`src/state.rs:288` is the only
   other mention). No route serves it, no file is written. Meanwhile
   `encode_cdp_extension` writes a CDP URL into every certificate. The work is
   done and thrown away, and the audit record says a CRL was generated.
2. **No weak-key screening of any kind.** No Debian weak-key list, no ROCA
   test, no blocklist. The CA/B Forum document asserted both databases.
3. **The HSM verification instructions could not run.** Three documented test
   names and a cargo feature that do not exist; `cargo test` exits 0 on a
   filter matching nothing, so two of the four commands read as a pass to
   anyone checking their token against the document.

**W15 (`star` → `autorenew` rename) deferred out of this phase.** It is a
mechanical rename with no correctness content, and landing it in the same
diff would bury the corrections above.

**New guard** (`tests/capability_claims.rs`, 15 tests now): every `snake_case`
identifier a compliance document quotes in backticks must exist in the tree.
The missing-config-key defect occurred five times — `allowed_key_types`,
`require_san`, `require_ct` twice, and `hmac_key`, that last one introduced
*while correcting the other four*. Two things about it are worth recording
because both were found by probing rather than by reading:

- Comparison is on whole normalised tokens, not substrings. `require_san`
  against the real `require_san_match` would pass a substring test, and the
  two are different controls — one a certificate-profile rule, the other
  enrollment authorization.
- The guard excludes its own source file from the corpus it builds. Its doc
  comment names the four dead identifiers as examples, which put all four into
  `known` and left the guard blind to precisely the defects it was written to
  catch. Reintroducing a false citation showed it passing.

The convention that falls out: a document that *denies* an identifier writes
it without backticks. Both compliance documents now do.



Not a writing task. Five documents each hold their own copy of the capability status, so
they drift independently; the fix is to make one of them normative and machine-check the
rest against it.

**The five layers, worst first:**

1. **`AGENTS.md`** — the unannotated pre-audit twin of `CLAUDE.md`, with **no status legend
   at all**, repeating every retracted claim: `:63` CNSA, `:64` RFC 9688/9882/9936, `:72`
   "All 35+ CMC control OIDs", `:73` CNSA validation, `:74` ML-DSA pairing, `:69` NIAP,
   `:70` FIPS 140-3, `:27` OCSP stapling. Agents read this file, which is how retracted
   claims re-enter the work.
2. **`README.md`** — the outlier evaluators read. False: CNSA (`:55`, `:207`), RFC 9688
   pairing (`:56`, `:208`), OCSP stapling (`:51`), FIPS "via HSM integration" (`:217`), the
   per-vendor HSM Key Gen / Signing / Key Wrap matrix (`:221-226`), and **"187 tests
   including 69 CoAP/DTLS-specific tests"** (`:85`) — both numbers wrong, and the "69 …
   DTLS" traces to `CHANGELOG.md:36` "69 new tests covering DTLS handshake" when **no DTLS
   handshake test exists at all**.
3. **`CLAUDE.md`** — right mechanism, stale content, and every issue citation in it is an
   untranslated or mistranslated GitLab number (§3).
4. **`docs/compliance/*.md`** — see below.
5. **`web/js/app.js:739-742`** — the shipped dashboard, and the one layer that *understates*:
   it tells a live operator that `/serverkeygen`, `/fullcmc` and `/cms/*` are **"Not
   implemented"** when all three are registered and working, and names the CMP path
   `/.well-known/est/cmp` when the route is `/.well-known/cmp` (`src/routes/mod.rs:118`).

`docs/support-boundaries.md` is the one accurate document and becomes the prose reference.

**The single source of truth:** `docs/capabilities.toml` (machine-readable: `id`, `status`,
`default`, `rfcs`, `code` as `path:line`, `tests`, `tests_ignored`, `issues`, `notes`) plus a
rendered `docs/capabilities.md`. Statuses map onto the existing ✅/🟡/⛔ legend, plus
**`out-of-scope`** — the category the legend lacks, and the reason STAR and RFC 9483 kept
being mislabelled ⛔ when they are simply not things kipuka can conform to.

**The guard: `tests/capability_claims.rs`.** `tests/operations_regression.rs:171-187` already
proves the pattern — it `include_str!`s `../README.md`, slices the toml block and
deserializes it into `kipuka::config::Config`, so a stale README config snippet fails CI
today. Extend it: every non-working capability must cite an issue that is open in a committed
`docs/issues.json` snapshot; every working one must cite a non-ignored test; every cited
`path:line` must exist; `README.md` must contain no status glyph and no bare test count
outside generated markers; `AGENTS.md` must stay under 40 lines with no `RFC ` token. Reading
a committed snapshot rather than GitHub keeps CI hermetic.

**Two RFC mis-citations of the same class.** Both are conformance misrepresentation, and an
evaluator who catches one will look for the other:

- **RFC 9483 → 9148**, 22 sites. RFC 9483 is the *Lightweight CMP Profile*; EST-coaps is RFC 9148. The citations carry section numbers from the wrong document (`src/routes/coap.rs:217` "§5.1", `:247` "§5.3"). Pure citation fix, ~2 h.
- **RFC 8739 / STAR**, 23 code citations across 11 files. `docs/support-boundaries.md:9-10` forbids representing the renewal routes as RFC 8739; the code asserts it throughout, including `src/star/mod.rs:23` claiming to implement §3.4's **problem document types** — ACME problem documents (`urn:ietf:params:acme:error:*`) that an EST endpoint does not emit.

**On the STAR rename:** strip the 23 citations (~2 h, non-negotiable), then rename the Rust
surface, config key and route path with back-compat aliases (`#[serde(alias = "star")]`, dual
`nest`, dual-spelling headers) — but **leave the database tables alone**. `star_orders` is not
a claim surface, and renaming it imports a three-backend migration risk (including a Postgres
`CREATE TYPE star_order_status`, `src/db/schema.rs:203`) on audit-adjacent data for zero
evaluator-visible benefit. A comment per table suffices. Adopt `README.md:34`'s existing
wording — "Custom EST automatic-renewal orders" — as the canonical name.

**Compliance mapping corrections.** Both documents contain invented features, and both also
*understate* real strengths. Be fair in each direction:

- `cab-forum.md:29` claims "CSR key checked against known-weak-key databases (Debian, ROCA)" — **verified absent**, zero hits for `roca`/`weak_key` across `src/` and `crates/`.
- Four cited config keys do not exist: `allowed_key_types` (`:26,27`), `require_san` (`:40`), `require_ct` (`:62,65`). The real `ct_enabled` (`src/ca/issue.rs:304`) is only ever *logged* (`:566`), never enforced.
- `:27` claims P-521 is restricted to private PKI. `min_ecdsa_curve` is a **floor** (`src/ca/issue.rs:927`), so P-521 exceeds it and is *always* accepted — the opposite of the claim.
- `:18` claims CN⊆SAN is enforced. `check_subject_dn_compliance` (`src/ca/issue.rs:859-880`) rejects **only** organizationalUnitName.
- `niap-ca-pp.md:84` (FTP_TRP.1) claims OTP uses **argon2id**. **Verified absent** — no argon2 anywhere in the tree or any manifest. OTP is unsalted SHA-256 of a 256-bit CSPRNG token (`src/auth/otp.rs:248`), which is *fine* for a high-entropy secret but is not a password-hashing KDF, and should not be described as one.
- `niap-ca-pp.md:24` (FAU_STG.1, "Done") justifies itself with an append-only **file** audit log that does not exist and a database GRANT kipuka never issues (`grep GRANT src/ migrations/` is empty; the application itself runs `DELETE FROM audit_events` at `src/audit/mod.rs:447`). The SFR is still met — on the hash chain (§1.5) — but on entirely different grounds.
- Conversely, **FAU_STG.4 is understated** ("Partial — still needs configurable overflow behavior"): `overflow_policy = halt` is enforced at `src/audit/mod.rs:320,381`, refuses operation admission at `:331`, ships in `kipuka.toml.example:31` and is regression-tested at `tests/star_flow.rs:241`. And **FAU_ARP.1 is missing from the table entirely** despite being implemented (`src/config/audit.rs:125-139`, `src/audit/mod.rs:348`).
- `FCS_TLSC_EXT.1` is marked **N/A** — "kipuka is a server, not a client". It *is* a TLS client: Dogtag REST over mTLS, OCSP fetches, CRL fetches, `kipuka-cli`.
- `FMT_SMR.1:69` claims three roles including "user". `AdminRole` defines **two**; an EST client is a subject, not a managed role.
- **Be fair on CA/B:** the validity schedule (`src/ca/issue.rs:1067-1081`) is correct, currently in effect, and **fail-closed per issuance** (`ValidityTooLong`, `:1004-1017`) — not the "startup warning" `:54` describes. It tightens automatically as the SC-081v3 schedule steps down, with no reconfiguration. State it as the strength it is.

Net SFR tally: 24 Done / 5 Partial / 2 Planned / 2 N/A → **24 / 7 / 2 / 1** over 34 SFRs. The
headline Done count is unchanged, but FAU_SAR.1 and FIA_X509_EXT.1 drop while FAU_STG.4 and
FAU_ARP.1 rise. **Say that plainly in the PR** rather than letting the promotions quietly
offset the demotions in a buyer-visible document.

**Also:** `README.md`'s "Build from source" lists no system dependencies while
`.github/workflows/ci.yml:39-42` installs seven — a contributor without Kerberos headers
cannot build `--all-features` at all (§2).

| # | Item | Depends on | Hours |
|---|---|---|---|
| W1 | Freeze the issue map; commit `docs/issues.json`; produce the GitLab↔GitHub offset table | — | 1.5 |
| W2 | Fix issue citations in code (`src/ca/issue.rs:1379`, `src/config/mod.rs:547`, `src/main.rs:50`, `crates/kipuka-util/src/tls.rs:209`); delete the stale comments at `src/routes/est.rs:46` and `src/routes/mod.rs:104`; correct the false ignore reason at `tests/est_coap_flow.rs:115` | W1 | 1.5 |
| W3 | Author `docs/capabilities.toml` + rendered `.md` (~45 entries) | W1 | 6 |
| W4 | `tests/capability_claims.rs` + the `xtask` renderer | W3 | 6 |
| W5 | Rewrite `README.md`; wrap the standards tables in generated markers; delete the test counts; rewrite the HSM table header | W3, W4 | 4 |
| W6 | Rewrite `CLAUDE.md`; replace `## Compliance` with a pointer; fix the issue ranges | W3, W4 | 3 |
| W7 | Collapse `AGENTS.md` to a pointer | W6 | 0.5 |
| W8 | Fix `web/js/app.js:734-743` (statuses, CMP path, add renewal-info) | W1 | 1 |
| W9 | Correct `docs/compliance/niap-ca-pp.md` — 12 rows + FAU_ARP.1 + header note | W1, W3 | 4 |
| W10 | Correct `docs/compliance/cab-forum.md` — 14 rows + header note | W1, W3 | 3.5 |
| W11 | Update `docs/support-boundaries.md` — correct the two understatements | W9, W10 | 1 |
| W12 | Fix `kipuka.spec:37-38` | W3 | 0.5 |
| W13 | RFC 9483 → 9148 across 22 sites, §-numbers re-derived | W2 | 2 |
| W14 | Strip all 23 RFC 8739 citations; comment the 4 schema sites | W2 | 2 |
| W15 | `star` → `autorenew` rename behind deprecation aliases; **tables unchanged** | W14 | 6 |
| W16 | Advisory `--ignored` CI step | — | 0.5 |
| W17 | Document build prerequisites in `README.md` | — | 0.5 |
| W18 | Correct the two inverted doc comments (§1.4) | — | 0.25 |
| W19 | Issue hygiene: close 7, narrow 2, file 4 new | W1 + all above landed | 2.5 |
| W20 | Expose `verify_chain` (§1.5) — `GET /admin/audit/verify`, auditor role, or a CLI subcommand | — | 3 |

Critical path W1 → W3 → W4 → W5/W6 → W19 ≈ 22.5 h. W15 touches
`#[serde(deny_unknown_fields)]` tables, where a missing alias is a hard startup failure for
existing operators, not a warning — `tests/operations_regression.rs:184` and
`src/config/mod.rs:555` are the regression net and must pass on both sides of it.

**Four new issues to file:** `verify_chain` unreachable (§1.5); no weak-key screening;
BR §7.1.4.2 name scoping absent; RFC 9483 cited for RFC 9148.

---

## 7. Sequencing

**Phase 0 — land independently, now.** ~13–16 h total.
1. §1.1 audit rotation deletion *(data destruction, default deployments)*
2. §1.2 `authorize_cert_template` + CMP retrofit *(authorization bypass)*
3. §6.4 composite ML-DSA arc fix *(a security control that silently does nothing)*
4. §6.7 W18 — the two inverted doc comments *(15 minutes; they misdescribe a security control to the next person who reads them)*

**Phase 1 — make the suite able to catch regressions. ✅ COMPLETE.** §6.1
W1→W2→W3/W4→W5→W9. The suite now exercises the enroll path end to end: a certificate is
genuinely issued over HTTP, checked against the requested subject, and confirmed to reach
the inventory — none of which any test did before. Everything after this is safer to land.

**Phase 2 — close the advertised-but-absent gaps.** §6.2 (OCSP), §6.5 G1–G6 (`genm`),
§6.6 deletions. Parallelisable.

**Phase 3 — the larger features.** §6.3 (HSM discovery, FIPS posture, then W11),
§6.4 (CNSA 1.0), §6.5 C1–C4 (CRMF on `/fullcmc`).

**Phase 4 — reconcile the claims.** §6.7, last, so it describes what is actually true.
Within it: W1→W2→W13/W14 can land immediately (citation fixes, no behaviour change),
W3→W4 builds the guard, W5–W12 apply it, W15 is the rename, W19 closes out. Close #6, #7,
#10, #11, #17, #18, #24; narrow #9 (test coverage only) and #19 (CRL as an independent
source); correct the premises of #13 and #14 before closing them.

Issue hygiene goes **last on purpose** — closing an issue while `CLAUDE.md` still cites it as
an open blocker just moves the inconsistency.

---

## 8. Effort

| Workstream | Hours |
|---|---|
| §6.1 Test suite and CI | 17.5 (+6 optional) |
| §6.2 OCSP stapling | 16 |
| §6.3 HSM PQC and FIPS | 36 (+11 for W11) |
| §6.4 CNSA 1.0 | 31–46 |
| §6.5 CMP `genm` + CRMF | 44 (18 cut) |
| §6.6 Runtime and config hygiene | 13–16 |
| §6.7 Documentation and claims | 48 |
| **Total** | **~206–234 h** |

Phase 0 alone is roughly **11–14 h** and addresses everything with a security or
data-integrity consequence. Phase 0 plus §6.1 (the test-suite repair that makes any of it
verifiable) is about **30 h**.

Deferred and excluded from the total: RFC 9688/9882/9936 pairing validation (#21), CNSA 2.0,
and the CRL-related `genm` info types — see §5 for why each waits.
