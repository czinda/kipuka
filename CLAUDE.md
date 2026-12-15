# CLAUDE.md — kipuka EST Server

## Project Overview
kipuka is a Rust-based EST (RFC 7030) enrollment server. Built on the Synta ASN.1/X.509
library; architecture inspired by the Akamu ACME server. It targets Multi-CA High
Availability, PKCS#11 HSM support (Entrust, Utimaco, Kryoptic, Thales CSP/TCT), and NIAP
CA PP compliance — but see **Status legend** below: several of these are implemented in the
tree yet not wired into the running server today.

## Status legend
Capability claims in this file are tagged:
- ✅ **working** — reachable and exercised at runtime.
- 🟡 **partial** — implemented but limited, or a subset works.
- ⛔ **not wired** — code exists but is dead at runtime (routes commented out, `Option` field
  never set, feature gate undefined) or the claim is unimplemented.

A gap audit on 2026-09-15 filed tracking issues **#5–#22** for every ⛔/🟡 item. Do not
describe a ⛔ item as working in commits, docs, or user-facing output until its issue closes.
(#23 and #24 track the CoAP audit-durability gaps and came from the NIAP Tier-1 set, not
this audit; #25 and #26 are pull requests, not issues.)

Issue numbers in this file are GitHub `czinda/kipuka` numbers. The GitLab source project
numbers the same issues **+4** (GitHub #5 = GitLab #9) — never copy a GitLab number here.

## Build & Test
- Build: `cargo build`
- Test: `cargo test`
- Check: `cargo check --all-features`
- Clippy: `cargo clippy --all-features -- -D warnings`
- Run: `cargo run -- --config kipuka.toml`

## Architecture
- Workspace with internal crates: kipuka-est, kipuka-hsm, kipuka-otp, kipuka-util, kipuka-dogtag, kipuka-coap (plus kipuka-cli, kipuka-keygen)
- ✅ EST operations: /cacerts, /simpleenroll, /simplereenroll, /csrattrs
- 🟡 /serverkeygen — reachable but signs the client CSR; does **not** generate a server-side key pair (RFC 7030 §4.4) — #17
- ⛔ /fullcmc — route commented out and `fullcmc` feature gate undefined (#11); CRMF requests unsupported even once enabled (#16)
- ⛔ CMS-EST endpoints (RFC 8295) /cms/* — router nest commented out; not reachable (#10)
- 🟡 CMP protocol (RFC 4210) — general-message (genm) returns empty GenRepContent; request/response ASN.1 partial (#15)
- 🟡 STAR certificates (RFC 8739) — the runtime wiring **has** landed: `StarManager` is built and `spawn_renewal_task` started from `main.rs` when `[star].enabled`, and `tests/star_flow.rs` drives issuance/renewal/restart/cancellation through the production router. Routes return 503 only when STAR is disabled in config. Residual gap (#7): `contrib/conformance/kipuka-conformance.toml` still sets `min_lifetime_secs`/`max_lifetime_secs`/`max_renewals`, which are not `StarConfig` fields, so that config fails to parse under `deny_unknown_fields`
- 🟡 synta-cmc: RFC 5272 CMC (PKIData/PKIResponse builders/parsers) — PKCS#10 only; see #16/#20/#21
- ✅ CMS SignedData verification and EnvelopedData construction (RFC 5652)
- 🟡 Multi-CA HA failover — HaManager **is** wired (main.rs:328-331) and runs when `[ha].enabled`; failover strategies, circuit breaker, and the health loop are exercised by `tests/ha_failover.rs`/`tests/multi_ca_ha.rs`. Residual gaps (#8): `QueueAndRetry` unreachable (`Reject` hardcoded), and the commented `[ha]` block in `kipuka.toml.example` omits `probe_timeout_secs` and the `endpoints` map; the HA-*disabled* `/admin/health` count that used to falsely report "healthy" is now fixed (merged: 7568d75, PR #31 / MR !6)
- ✅ PKCS#11 HSM integration for CA key protection (generic PKCS#11; vendors are library-path mappings, no FIPS-mode enforcement — #14)
- ✅ Dogtag PKI integration (CA enrollment, KRA key generation, CMC passthrough)
- ✅ mTLS and GSSAPI/Kerberos authentication; ⛔ OTP authentication — `OtpStore::placeholder()` wired instead of the real store; non-functional (#6)
- 🟡 Revocation/security: OCSP checking ✅; CRL fallback only on mTLS re-enroll path (#19); OCSP stapling built but not wired into TLS (#12); ✅ CSR self-signature/PoP **is** enforced at the `ca::issue::issue_certificate` chokepoint (RFC 7030 §4.2), so every direct-signing path inherits it; a failed PoP now returns 400 and is audited as enroll.reject (tracked by #5, now closed; see tests/csr_pop.rs)
- ⛔ CoAP transport (RFC 7252/9148/9483): EST-coaps enrollment works over **plaintext** CoAP; DTLS not implemented (#9); serverkeygen over CoAP returns error (#18)
- ✅ /serverkeygen — generates a real server-side key pair and returns it with the issued
  certificate as `multipart/mixed` (RFC 7030 §4.4). Three backends: Dogtag CA SSKG profile
  with KRA archival, local software, and local HSM (`[hsm].serverkeygen`, keys generated in
  the token and wrapped out via `C_WrapKey`; the PKCS#11 calls are not covered by CI — see
  `tests/hsm_serverkeygen.rs`). `[est].serverkeygen` is **opt-in and false by default**, by
  design. Key part is `application/pkcs8`, or CMS EnvelopedData addressed to the requester
  when `[est].serverkeygen_encrypt_key` is set. Generated keys are inventoried in
  `server_generated_keys`; kipuka never escrows the key itself. Local ML-KEM is refused —
  a KEM key cannot self-sign the request the local path rebuilds, so ML-KEM needs the
  KRA-backed path (`[dogtag].sskg_ml_kem_parameter_sets`). The earlier claim that this
  endpoint merely signed the client CSR was wrong (#17).
- 🟡 /fullcmc — the route **is** registered (`routes/est.rs`, despite a stale "TODO:
  re-enable" comment above it) and gated by `[est].fullcmc`, false by default; CRMF
  requests remain unsupported (#16)
- ✅ CMS-EST endpoints (RFC 8295) /cms/* — the router nest is live at `routes/est.rs`;
  `/cms/serverkeygen` is exercised by `tests/serverkeygen_protocol_response.rs`. The ⛔
  claim (#10) was stale.
- 🟡 CMP protocol (RFC 4210) — general-message (genm) returns empty GenRepContent; request/response ASN.1 partial (#15)
- ⛔ STAR certificates (RFC 8739) — fully implemented but StarManager/renewal task never started; routes return 503 (#7)
- 🟡 synta-cmc: RFC 5272 CMC (PKIData/PKIResponse builders/parsers) — PKCS#10 only; see #16/#20/#21
- ✅ CMS SignedData verification and EnvelopedData construction (RFC 5652)
- 🟡 Multi-CA HA failover — HaManager **is** wired (main.rs:328-331) and runs when `[ha].enabled`; failover strategies, circuit breaker, and the health loop are exercised by `tests/ha_failover.rs`/`tests/multi_ca_ha.rs`. Residual gaps (#12): `QueueAndRetry` unreachable (`Reject` hardcoded), no shipped `[ha]` example config; the HA-*disabled* `/admin/health` count that used to falsely report "healthy" is now fixed (merged: 7568d75, PR #31 / MR !6)
- ✅ PKCS#11 HSM integration for CA key protection, and for subscriber keys when
  `[hsm].serverkeygen` is set (generic PKCS#11; vendors are library-path mappings, no
  FIPS-mode enforcement — #14)
- ✅ Dogtag PKI integration (CA enrollment, KRA key generation, CMC passthrough)
- ✅ mTLS and GSSAPI/Kerberos authentication; ✅ OTP authentication — validated directly
  against `otp_tokens` by `auth::otp` (SHA-256 hashed tokens, constant-time compare, atomic
  single-use consume, FIA_AFL.1 lockout, audit on rejection), covered by `tests/otp_auth.rs`.
  The `OtpStore::placeholder()` that made this look unimplemented was never read and has
  been removed (#6). Note `kipuka-otp`'s `DbOtpStore`/`OtpGenerator`/`OtpValidator` are
  still unused by the server.
- 🟡 Revocation/security: OCSP checking ✅; CRL fallback only on mTLS re-enroll path (#19); OCSP stapling built but not wired into TLS (#12); ✅ CSR self-signature/PoP **is** enforced at the `ca::issue::issue_certificate` chokepoint (RFC 7030 §4.2), so every direct-signing path inherits it; a failed PoP now returns 400 and is audited as enroll.reject (#9 core done; see tests/csr_pop.rs)
- 🟡 CoAP transport (RFC 7252/9148/9483): EST-coaps enrollment works over **plaintext**
  CoAP; DTLS not implemented (#9). ✅ serverkeygen over CoAP returns the key and certificate
  in an RFC 8710 `multipart/core` container; the part ordering has not been re-checked
  against RFC 9148 §5.5 (the IETF hosts are blocked from the build environment) and is
  pinned by `tests/coap_serverkeygen.rs`. A Dogtag-backed label is HTTP-only (#18).
- ✅ SQLite/PostgreSQL/MariaDB database backends (via sqlx Any driver)
- Container image: quay.io/czinda/kipuka (x86_64 latest, arm64 latest-arm64)
- API docs: kipuka.dev (GitLab Pages, cargo doc)
- CI/CD: GitLab CI (see `.gitlab-ci.yml`)

### Not wired / partial today (see tracking issues #5–#22)
These are advertised elsewhere but do **not** serve traffic in the current build:
OTP auth (#6), EST-coaps DTLS (#9), CMS-EST routes (#10), /fullcmc (#11), OCSP stapling
(#12), PQC issuance (#13), server-side keygen (#17 for HTTP, #18 for CoAP), CNSA validation
(#20), RFC 9688 CMC validation (#21). CoAP audit events are written fire-and-forget rather
than awaited (#23) and are not yet persisted to the audit trail (#24). STAR is no longer in
this list — its runtime wiring landed; see the Architecture bullet for the residual #7 gap.

## Compliance

Legend: ✅ working · 🟡 partial · ⛔ not wired at runtime (see #5–#22).

### Core Protocol RFCs
- ✅ RFC 7030 (EST — Enrollment over Secure Transport) — /cacerts, /simpleenroll, /simplereenroll, /csrattrs; ⛔ /fullcmc (#11), 🟡 /serverkeygen (#17)
- ✅ RFC 8951 (EST clarifications)
- ⛔ RFC 8295 (CMS-EST — EST with CMS) — routes disabled (#10)
- 🟡 RFC 4210 (CMP — Certificate Management Protocol) — genm empty, ASN.1 partial (#15)
- 🟡 RFC 8739 (STAR — Short-Term Automatic Renewal) — wired at runtime behind `[star].enabled`; shipped conformance config does not parse (#7)
- 🟡 RFC 5272 (CMC — Certificate Management over CMS) + RFC 6402 (CMC Updates) — PKCS#10 only (#16)
- RFC 5273 (CMC Transport Protocols)
- RFC 5274 (CMC Compliance Requirements)
- RFC 5652 (CMS — Cryptographic Message Syntax)
- RFC 4211 (CRMF — Certificate Request Message Format)
- RFC 2986 (PKCS#10 — Certification Request Syntax)
- RFC 5280 (X.509 PKI Certificate and CRL Profile)
- draft-ietf-lamps-rfc5272bis (CMC next-gen, tracking)
- draft-ietf-lamps-est-renewal-info (EST Renewal Information)
- RFC 9908 (CSR Attributes Clarification — draft-ietf-lamps-rfc7030-csrattrs)

### CoAP/DTLS Transport RFCs
- ✅ RFC 7252 (CoAP — Constrained Application Protocol) — plaintext only
- ⛔ RFC 9483 (DTLS as Transport for EST) — DTLS not bound to the CoAP listener (#9)
- 🟡 RFC 9148 (EST-coaps — EST over CoAP) — enrollment/authz work over plaintext; DTLS missing (#9), serverkeygen missing (#18)
- ✅ RFC 7959 (CoAP Block-Wise Transfers)

### Algorithm and Security RFCs
- RFC 5753 (ECC Algorithms in CMS)
- RFC 5754 (SHA-2 Algorithms with CMS)
- RFC 5816 (ESSCertIDv2 for CMS)
- ⛔ RFC 8603 (CNSA Suite Profile) — OIDs defined; profile validation not implemented (#20)
- ⛔ RFC 9688/9882/9936 (Post-Quantum ML-DSA/ML-KEM in CMS) — signing unreachable (no provider advertises the mechanisms) and CMC pairing validation absent (#13, #21)
- 🟡 RFC 7906 (NSA CMS Key Management Attributes)

### Compliance Frameworks
- CA/B Forum Baseline Requirements (target)
- NIAP CA Protection Profile v2.0 — Tier 1 authz/RBAC/lockout landed in `afa2b0d` (PR #26 / MR !1); the per-requirement GitLab issues for Tier 1 were not mirrored to GitHub, so there are no GitHub issue numbers for them; gap work ongoing
- 🟡 FIPS 140-3 (via HSM) — depends on a FIPS-validated token; kipuka does not assert/enforce FIPS mode (#14)

### synta-cmc Coverage (RFC 5272 implementation)
- ✅ PKIData/PKIResponse builders and parsers
- ✅ CMCStatus/CMCFailInfo with HTTP status mapping
- 🟡 CMC control OIDs — the id-cmc arc is defined, but only a small subset (~5) is exercised in enrollment paths; the "35+" figure describes defined constants, not enforced controls
- ⛔ CNSA Suite profile validation (RFC 8603) — delegated to synta-x509-verification, not implemented (#20)
- ⛔ ML-DSA digest pairing and ML-KEM wrap validation (RFC 9688) — not implemented in the CMC module (#21)
- 🟡 RFC 5274 compliance checks per agent type (EE/RA/CA)

## Conventions
- Match Akamu patterns: config TOML, multi-CA, axum routes, sqlx DB
- All crypto operations through Synta or PKCS#11
- Audit every security-relevant event (NIAP FAU_GEN.1)
- Never store plaintext OTP tokens or private keys
