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

- ➖ **out-of-scope** — not something kipuka conforms to, by design. A boundary, not a gap.

The fourth category was missing, and its absence is why ACME STAR (RFC 8739) and the
Lightweight CMP Profile (RFC 9483) kept being marked ⛔: a reader saw a gap where there
was a boundary, and 23 code sites asserted RFC 8739 conformance in contradiction of
`docs/support-boundaries.md`.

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
- ✅ /fullcmc — the route is registered (`routes/est.rs`) and gated by `[est].fullcmc`,
  false by default. Accepts PKCS#10 and CRMF (RFC 4211); #16 is closed. The stale
  "TODO: re-enable" comment that sat above the live route — and caused #11 to be filed
  against working code — has been removed.
- ✅ CMS-EST endpoints (RFC 8295) /cms/* — the router nest is live at `routes/est.rs`;
  `/cms/serverkeygen` is exercised by `tests/serverkeygen_protocol_response.rs`. The ⛔
  claim (#10) was stale.
- 🟡 CMP protocol (RFC 4210) — ✅ general-message (genm) answers `id-it-caCerts` (RFC 9480
  §2.1, the chain `/cacerts` serves, byte-identical) and a minimal
  `id-it-certReqTemplate` (§2.4, issuer only, no publicKey), and reports anything else in
  an `id-it-unsupportedOIDs` entry (RFC 4210 §5.3.19.4) rather than dropping it; an empty
  GenMsgContent is answered with every supported type. The `id-it-*` constants are
  transcribed locally (synta generates none) and pinned by `id_it_oids_match_the_registry`.
  Covered by `tests/cmp_genm.rs`. Request/response ASN.1 for ir/cr/kur/rr remains
  partial (#57; #15 covered only the empty GenRepContent and is closed). Enrollment now
  runs `authorize_cert_template` (#50 closed).
- ✅ Automatic-renewal orders — StarManager is constructed and restored at
  `main.rs:338` and the renewal task spawned at `:362`, when `[star].enabled`, which is
  off by default. The 503 that #7 described is what an operator gets with the feature
  switched off; #7 is closed. The renewal **model** is the one RFC 8739 specifies
  for ACME, served over EST; that is not the ACME protocol and not RFC 8739 conformance
  (➖ `acme-star` in the register)
- 🟡 synta-cmc: RFC 5272 CMC (PKIData/PKIResponse builders/parsers) — PKCS#10 and CRMF;
  RFC 9688 ML-DSA digest pairing is still unvalidated (#21). Note the crate lives only on
  synta's unmerged `feature/synta-cmc` branch (#59), and two upstream defects are filed
  against it (czinda/synta#2, #3)
- ✅ CMS SignedData verification and EnvelopedData construction (RFC 5652)
- ✅ Multi-CA HA failover — HaManager is wired (main.rs:328-331) and runs when
  `[ha].enabled`, off by default; failover strategies, circuit breaker and the health loop
  are exercised by `tests/ha_failover.rs`/`tests/multi_ca_ha.rs`. All three parts of #8 are
  resolved and it is closed: `QueueAndRetry` and its retry queue were unreachable and have
  been **deleted** — a failed enrollment is rejected, never re-routed to another issuer,
  because selecting one is an authorization decision, which is a boundary rather than a
  gap; `[ha]` example configs ship (`kipuka.toml.example`, `contrib/local-dev/kipuka-ha.toml`);
  and the HA-*disabled* `/admin/health` count that falsely reported "healthy" is fixed
  (7568d75, pull request #31)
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
- 🟡 Revocation/security: ✅ CSR self-signature/PoP **is** enforced at the
  `ca::issue::issue_verified_request` chokepoint (RFC 7030 §4.2), so every direct-signing
  path inherits it; a failed PoP returns 400 and is audited as enroll.reject (#5 closed;
  see `tests/csr_pop.rs`). ✅ OCSP stapling is wired into the rustls handshake and primed
  before the listener accepts (#12 closed). The open gaps are that **revocation checking
  is off by default** — `[ocsp].enabled` defaults false and `check_revocation` then returns
  Ok, so a default deployment accepts a revoked client certificate, and CRL checking is
  only an OCSP fallback on the mTLS re-enroll path (#19) — and that CRLs are generated,
  signed and audited, then stored where nothing reads them (#55). There is no weak-key or
  ROCA screening at all (#56).
- ✅ CoAP transport (RFC 7252/7959/9148): **DTLS is implemented and mandatory**, not
  absent. `CoapDtlsServer::bind` builds a `DtlsContext` with client-certificate
  verification and every datagram passes through `DtlsConnection::receive`; there is no
  plaintext datapath to fall back to. #9 has been **narrowed** to what is genuinely
  missing — no automated handshake test — rather than closed. ✅ serverkeygen over CoAP returns
  the key and certificate in an RFC 8710 `multipart/core` container; the part ordering
  has not been re-checked against RFC 9148 (the IETF hosts are blocked from the build
  environment) and is pinned by `tests/coap_serverkeygen.rs`. A Dogtag-backed label is
  HTTP-only (#18).
- ✅ SQLite/PostgreSQL/MariaDB database backends (via sqlx Any driver)
- Container image: quay.io/czinda/kipuka (x86_64 latest, arm64 latest-arm64)
- API docs: kipuka.dev (GitLab Pages, cargo doc)
- CI/CD: GitLab CI (see `.gitlab-ci.yml`)

### Not wired / partial today
Authoritative list: **[docs/capabilities.md](docs/capabilities.md)**. Summarised here
only so a reader of this file is not misled. **Ten issues are open**, and these are
all of them:

- **Software PQC issuance** (#13) — HSM-backed is reachable now that mechanisms are
  probed from the token; software ML-DSA is blocked at build time by synta's OpenSSL
  version gate (synta opens the gate at 3.3, OpenSSL shipped ML-DSA at 3.5).
- **CNSA 2.0 acceptance** (#13) — the rejection path is exercised end to end,
  acceptance is not, because this build cannot sign with ML-DSA.
- **`[hsm].require_fips = "per-operation"`** (#14) — accepted by config, refused at
  startup. `attested` records the token's own `CKO_VALIDATION` claim without checking
  it against CMVP. No setting makes kipuka FIPS 140-3 validated; that is a boundary
  (➖ `fips-140-3`), not a gap.
- **Revocation checking is off by default** (#19) — `[ocsp].enabled` defaults false
  and `check_revocation` then returns Ok, so a default deployment accepts a revoked
  client certificate on re-enroll. CRL checking is an OCSP fallback on one path.
- **RFC 9688 CMC pairing validation** (#21) — deliberately deferred: which document
  covers what could not be established from this environment.
- **CRLs are generated and discarded** (#55) — `regenerate_crl` builds, signs and
  audits a real CertificateList per CA, then stores it where nothing reads it. The
  audit trail says a CRL was generated; no artifact reaches anyone.
- **No weak-key screening** (#56) — no Debian list, no ROCA test, no blocklist. The
  CA/B Forum document asserted both databases until 2026-12.
- **CMP ASN.1 coverage for ir/cr/kur/rr** (#57) — `genm` is done; the other message
  types are routed and protected but incompletely parsed.
- **Audit chain verification is unreachable** (#58) — `verify_chain` is implemented
  and unit-tested, and no endpoint or CLI subcommand invokes it, so an auditor cannot
  verify the tamper-evidence.
- **EST-coaps handshake test** (#9) — DTLS is implemented and mandatory, with no
  plaintext datapath; nothing tests the handshake.
- **The synta pin is on an unmerged feature branch** (#59) — `synta-cmc` exists
  nowhere on synta's `main`, so the pin cannot move forward without dropping the
  crate that CMC, CMS-EST and the RFC 5272 builders rest on. Not a functional
  gap; a provenance one. `Cargo.toml` now says so at the pin.

Closed since that audit, each verified against this tree rather than against the
audit's description of it: server-side key generation (#17) and CMS-EST routes (#10),
both of which described working code as absent; `/fullcmc` route (#11), OTP
authentication (#6), automatic-renewal runtime (#7), multi-CA HA (#8), serverkeygen
over CoAP (#18), OCSP stapling (#12), CMP genm info types (#15), CRMF on `/fullcmc`
(#16), CNSA 1.0 profile validation (#20), CoAP audit durability (#23/#24), audit
rotation (#49), CMP authorization (#50), FreeIPA config parse (#51).

**Issue numbers**: the repository's issues are **#5–#24**, **#49–#51** and
**#55–#59**; all but the ten listed above are closed. Anything outside those ranges
is a pull request — GitHub numbers issues and pull requests from one sequence, so #3,
#4, #25 and #26 look like issues and are not. `docs/issues.json` is the committed
snapshot and `tests/capability_claims.rs` checks every cited number against it, and
fails when a qualified capability cites no *open* issue.

## Compliance

**Per-capability status, the standards each capability claims, and what is
deliberately not claimed: [docs/capabilities.md](docs/capabilities.md)**,
rendered from `docs/capabilities.toml`, which is normative.

Do not restate that status here. Five documents used to carry their own copy
and drifted independently in both directions — README claimed CNSA Suite
validation that did not exist, while the shipped dashboard told operators that
four working endpoints were "Not implemented". `tests/capability_claims.rs`
now fails CI when a claim in the register is not backed by an open issue (from
the committed `docs/issues.json` snapshot), a test that is not `#[ignore]`d, or
a `path:line` that exists.

To change a capability claim: edit `docs/capabilities.toml`, run
`cargo run --bin render-capabilities`, and let the test tell you what the claim
is missing.

Per-requirement compliance mappings, which the register points at rather than
duplicates:

- [docs/compliance/niap-ca-pp.md](docs/compliance/niap-ca-pp.md) — NIAP CA PP
  v2.0, per SFR
- [docs/compliance/cab-forum.md](docs/compliance/cab-forum.md) — CA/Browser
  Forum Baseline Requirements
- [docs/compliance/hsm-compatibility.md](docs/compliance/hsm-compatibility.md)
- [docs/support-boundaries.md](docs/support-boundaries.md) — the prose
  reference for what is out of scope

## Conventions
- Match Akamu patterns: config TOML, multi-CA, axum routes, sqlx DB
- All crypto operations through Synta or PKCS#11
- Audit every security-relevant event (NIAP FAU_GEN.1)
- Never store plaintext OTP tokens or private keys
