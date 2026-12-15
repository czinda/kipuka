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

A gap audit on 2026-09-15 filed tracking issues for every ⛔/🟡 item. Do not describe a ⛔
item as working in commits, docs, or user-facing output until its issue closes.

**Issue numbering**: that audit was mirrored from GitLab and this file originally cited the
GitLab numbers. The GitHub numbers are four lower (GitLab #21 is GitHub #17). References
below are GitHub numbers on `czinda/kipuka`.

**The audit was run against branch `niap-tier1-authz` and some of its findings were already
stale when filed, or have since been fixed. Verify against the tree before repeating a
claim from it** — notably #17 (serverkeygen) and #10 (CMS-EST routes), both of which
described working code as absent.

## Build & Test
- Build: `cargo build`
- Test: `cargo test`
- Check: `cargo check --all-features`
- Clippy: `cargo clippy --all-features -- -D warnings`
- Run: `cargo run -- --config kipuka.toml`

## Architecture
- Workspace with internal crates: kipuka-est, kipuka-hsm, kipuka-otp, kipuka-util, kipuka-dogtag, kipuka-coap (plus kipuka-cli, kipuka-keygen)
- ✅ EST operations: /cacerts, /simpleenroll, /simplereenroll, /csrattrs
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
- 🟡 CMP protocol (RFC 4210) — ✅ general-message (genm) answers `id-it-caCerts` (RFC 9480
  §2.1, the chain `/cacerts` serves, byte-identical) and a minimal
  `id-it-certReqTemplate` (§2.4, issuer only, no publicKey), and reports anything else in
  an `id-it-unsupportedOIDs` entry (RFC 4210 §5.3.19.4) rather than dropping it; an empty
  GenMsgContent is answered with every supported type. The `id-it-*` constants are
  transcribed locally (synta generates none) and pinned by `id_it_oids_match_the_registry`.
  Covered by `tests/cmp_genm.rs`. Request/response ASN.1 elsewhere remains partial (#15)
- ⛔ STAR certificates (RFC 8739) — fully implemented but StarManager/renewal task never started; routes return 503 (#7)
- 🟡 synta-cmc: RFC 5272 CMC (PKIData/PKIResponse builders/parsers) — PKCS#10 only; see #16/#20/#21
- ✅ CMS SignedData verification and EnvelopedData construction (RFC 5652)
- 🟡 Multi-CA HA failover — HaManager **is** wired (main.rs:328-331) and runs when `[ha].enabled`; failover strategies, circuit breaker, and the health loop are exercised by `tests/ha_failover.rs`/`tests/multi_ca_ha.rs`. Residual gaps (#8): `QueueAndRetry` and its retry-queue machinery were unreachable and have been **deleted** — a failed enrollment is rejected, never re-routed to another issuer, because selecting one is an authorization decision; `[ha]` example configs are shipped (`kipuka.toml.example`, `contrib/local-dev/kipuka-ha.toml`); the HA-*disabled* `/admin/health` count that used to falsely report "healthy" is now fixed (merged: 7568d75, PR #31 / MR !6)
- ✅ PKCS#11 HSM integration for CA key protection, and for subscriber keys when
  `[hsm].serverkeygen` is set (generic PKCS#11; vendors are library-path mappings).
  Mechanism support is **probed from the token** with `C_GetMechanismList` at startup
  (`kipuka-hsm::capabilities::TokenCapabilities`), fails closed, and is what every gate
  reads; the per-vendor tables are advisory and a startup warning reports drift. 🟡
  `[hsm].require_fips` (`off` default / `attested` / `per-operation`) checks the token's own
  `CKO_VALIDATION` claim — `attested` requires one at startup and records it without
  verifying it against CMVP; `per-operation` is accepted by config and refused at startup, not
  implemented. **No setting makes kipuka FIPS 140-3 validated**: kipuka is not a cryptographic
  module and its own crypto (ring via rustls, OpenSSL via native-ossl, the RFC 5649 unwrap,
  serial generation) is outside any token boundary (#14)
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

### Not wired / partial today (see tracking issues #9–#26)
These are advertised elsewhere but do **not** serve traffic in the current build:
STAR runtime (#7), EST-coaps DTLS (#9), software PQC issuance (#13 — HSM-backed is now
reachable, software is blocked by the OpenSSL version), RFC 9688 CMC validation (#21).

Resolved since that audit, verified against this tree: server-side key generation (#17),
CMS-EST routes (#10), OTP authentication (#6), serverkeygen over CoAP (#18), HSM-backed
subscriber key generation (#14 in part — implemented, PKCS#11 calls unverified by CI),
OCSP stapling (#12), CMP genm info types (#15 in part), CRMF on `/fullcmc` (#16),
CNSA 1.0 profile validation (#20).

## Compliance

Legend: ✅ working · 🟡 partial · ⛔ not wired at runtime (see #9–#26).

### Core Protocol RFCs
- ✅ RFC 7030 (EST — Enrollment over Secure Transport) — /cacerts, /simpleenroll,
  /simplereenroll, /csrattrs, /serverkeygen (opt-in); 🟡 /fullcmc — registered, no CRMF (#16)
- ✅ RFC 8951 (EST clarifications)
- ✅ RFC 8295 (CMS-EST — EST with CMS) — routes live; responses wrapped in EnvelopedData
- 🟡 RFC 4210 (CMP — Certificate Management Protocol) — genm answers caCerts, certReqTemplate and unsupportedOIDs; other ASN.1 partial (#15)
- ⛔ RFC 8739 (STAR — Short-Term Automatic Renewal) — not wired at runtime (#7)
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
- 🟡 RFC 9148 (EST-coaps — EST over CoAP) — enrollment, authz and serverkeygen work over
  plaintext; DTLS missing (#9)
- ✅ RFC 7959 (CoAP Block-Wise Transfers)

### Algorithm and Security RFCs
- RFC 5753 (ECC Algorithms in CMS)
- RFC 5754 (SHA-2 Algorithms with CMS)
- RFC 5816 (ESSCertIDv2 for CMS)
- ✅ RFC 8603 (CNSA 1.0 Suite Profile) — enforced at the `issue_verified_request` chokepoint
  via `[est].cnsa_1_0` (`off` default / `audit` / `enforce`): ECDSA P-384 or RSA ≥3072 with
  exponent 65537, request signed with SHA-384, CA `hash_algorithm` sha384. RSASSA-PSS passes
  on its OID alone — parameters unchecked, marked `[CHECK]` in `src/ca/issue.rs`. Covered by
  `tests/cnsa_profile.rs` (#20)
- 🟡 CNSA 2.0 (post-quantum suite) — `[est].cnsa_2_0` checks the same chokepoint for
  ML-DSA-87 / ML-KEM-1024 (Category 5 only; ML-DSA-44/65 and ML-KEM-512/768 refused) with a
  sha384/sha512/none CA hash. Rejection is exercised end to end; **acceptance is not**, because
  kipuka cannot sign with ML-DSA in software on this build (#13) — `enforce` needs an
  ML-DSA-capable token. Composite ML-DSA is refused, marked `[CHECK]`. Enforcing both suites
  at once is refused at startup: their algorithm sets are disjoint. Unit-covered by
  `src/ca/issue.rs::cnsa2_tests`
- 🟡 RFC 9688/9882/9936 (Post-Quantum ML-DSA/ML-KEM in CMS) — HSM-backed signing is no longer
  gated by a static table: mechanisms are probed from the token, so a token offering
  `CKM_ML_DSA_*` is used. Software signing is still blocked at build time (synta gates ML-DSA
  on `cfg(ossl_mldsa)`, emitted at OpenSSL ≥3.3, while ML-DSA needs 3.5) and the PKCS#11 calls
  are uncovered by CI. CMC pairing validation remains absent (#13, #21)
- 🟡 RFC 7906 (NSA CMS Key Management Attributes)

### Compliance Frameworks
- CA/B Forum Baseline Requirements (target)
- NIAP CA Protection Profile v2.0 — Tier 1 authz/RBAC/lockout landed (issues #3–#7, MR !1); gap work ongoing
- 🟡 FIPS 140-3 (via HSM) — depends on a FIPS-validated token. `[hsm].require_fips =
  "attested"` requires the token to expose a `CKO_VALIDATION` object at startup and records
  the claim; nothing verifies it, `per-operation` is not implemented, and kipuka itself is
  never within a module's validated boundary (#14)

### synta-cmc Coverage (RFC 5272 implementation)
- ✅ PKIData/PKIResponse builders and parsers
- ✅ CMCStatus/CMCFailInfo with HTTP status mapping
- 🟡 CMC control OIDs — the id-cmc arc is defined, but only a small subset (~5) is exercised in enrollment paths; the "35+" figure describes defined constants, not enforced controls
- ✅ CNSA Suite profile validation (RFC 8603) — implemented in kipuka at the issuance
  chokepoint, not in synta-x509-verification; `synta-cmc`'s `PolicyDefinition::new_server_cnsa()`
  referenced by `compliance.rs:5` does not exist in the pinned synta (#20)
- ⛔ ML-DSA digest pairing and ML-KEM wrap validation (RFC 9688) — not implemented in the CMC module (#21)
- 🟡 RFC 5274 compliance checks per agent type (EE/RA/CA)

## Conventions
- Match Akamu patterns: config TOML, multi-CA, axum routes, sqlx DB
- All crypto operations through Synta or PKCS#11
- Audit every security-relevant event (NIAP FAU_GEN.1)
- Never store plaintext OTP tokens or private keys
