<!-- Generated from docs/capabilities.toml by `cargo run --bin render-capabilities`. Do not edit by hand: tests/capability_claims.rs checks that this file matches the register, and an edit here is a claim nothing checks. -->

# kipuka capability register

Schema version 1.

This is the normative record of what kipuka does. `README.md`, `CLAUDE.md`, the dashboard and the compliance documents describe it; they do not define it. Where one of them disagrees with this file, this file is right and the other is a bug.

| | Status | Meaning |
|---|---|---|
| ✅ | `working` | Reachable and exercised at runtime. |
| 🟡 | `partial` | Implemented but limited, or a subset works. |
| ⛔ | `not-wired` | Code exists but is dead at runtime, or the claim is unimplemented. |
| ➖ | `out-of-scope` | Not something kipuka conforms to, by design. A boundary, not a gap. |

**No status here establishes RFC conformance, NIAP certification, FIPS module validation or CA/B Forum compliance.** Those need independent interoperability evidence and evaluation, which unit tests, algorithm names and source review do not supply. See [support boundaries](support-boundaries.md).

## Summary

- ✅ **20** — working
- 🟡 **6** — partial
- ⛔ **3** — not-wired
- ➖ **3** — out-of-scope

## Capabilities

| | Capability | Default | RFCs | Issues | id |
|---|---|---|---|---|---|
| ✅ | /cacerts — CA certificate distribution | on by default | RFC 7030, RFC 8951 | — | `est-cacerts` |
| ✅ | /simpleenroll — initial enrollment | on by default | RFC 7030, RFC 8951, RFC 2986 | — | `est-simpleenroll` |
| ✅ | /simplereenroll — re-enrollment | on by default | RFC 7030, RFC 8951 | — | `est-simplereenroll` |
| ✅ | /csrattrs — CSR attributes template | on by default | RFC 7030, RFC 9908 | — | `est-csrattrs` |
| ✅ | /serverkeygen — server-side key generation | opt-in | RFC 7030 | — | `est-serverkeygen` |
| ✅ | /fullcmc — Full CMC enrollment | opt-in | RFC 7030, RFC 5272, RFC 6402, RFC 4211 | #16 | `est-fullcmc` |
| ✅ | /renewal-info — renewal hints | on by default | — | — | `est-renewal-info` |
| ✅ | CMS-wrapped EST endpoints at /cms/* | on by default | RFC 8295, RFC 5652 | #10 | `cms-est` |
| 🟡 | CMP at /.well-known/cmp | on by default | RFC 4210, RFC 9810, RFC 9480 | #57 | `cmp` |
| ✅ | Automatic-renewal orders at /est/star | opt-in | — | #7 | `autorenew` |
| ➖ | ACME STAR extension | — | RFC 8739 | — | `acme-star` |
| ✅ | EST over CoAP | opt-in | RFC 7252, RFC 7959, RFC 9148, RFC 8710 | #9 | `coap` |
| ➖ | Lightweight CMP Profile | — | RFC 9483 | — | `lightweight-cmp-profile` |
| ✅ | OCSP stapling in the TLS handshake | opt-in | RFC 6066, RFC 6960, RFC 7633 | #12 | `tls-ocsp-stapling` |
| ✅ | mTLS client authentication | opt-in | RFC 7030, RFC 5280 | — | `mtls-auth` |
| ✅ | One-time-password authentication | opt-in | RFC 7030 | #6 | `otp-auth` |
| ✅ | GSSAPI / Kerberos authentication | opt-in | RFC 4559 | — | `gssapi-auth` |
| 🟡 | OCSP checking of client certificates | opt-in | RFC 6960 | #19 | `ocsp-checking` |
| ✅ | PKCS#11 HSM key protection | opt-in | — | #14 | `hsm-pkcs11` |
| ➖ | FIPS 140-3 validation | — | — | — | `fips-140-3` |
| ✅ | CNSA 1.0 Suite certificate profile | opt-in | RFC 8603 | #20 | `cnsa-1-0` |
| 🟡 | CNSA 2.0 post-quantum certificate profile | opt-in | — | #13 | `cnsa-2-0` |
| 🟡 | ML-DSA / ML-KEM certificate issuance | opt-in | RFC 9688, RFC 9882, RFC 9936 | #13 | `pqc-issuance` |
| ⛔ | ML-DSA digest pairing and ML-KEM wrap validation in CMC | — | RFC 9688 | #21 | `rfc9688-cmc-validation` |
| ✅ | Multi-CA high availability | opt-in | — | — | `multi-ca-ha` |
| ✅ | Tamper-evident audit trail | on by default | — | — | `audit-trail` |
| ✅ | Dogtag PKI backend | opt-in | — | — | `dogtag` |
| ✅ | SQLite, PostgreSQL and MariaDB backends | on by default | — | — | `database-backends` |
| 🟡 | NIAP CA Protection Profile v2.0 | — | — | — | `niap-ca-pp` |
| 🟡 | CA/Browser Forum Baseline Requirements | — | — | — | `cab-forum-br` |
| ⛔ | Audit hash-chain verification | — | — | #58 | `audit-chain-verification` |
| ⛔ | CRL generation and publication | on by default | RFC 5280 | #55 | `crl-publication` |

## Notes

Every capability that is not plainly `working` carries a note saying what the status leaves out. A bare "partial" says nothing about which part, and that is the form these claims used to take.

### ✅ /serverkeygen — server-side key generation — `est-serverkeygen`

Opt-in by design: `[est].serverkeygen` is false by default, because a server
that generates subscriber keys is a different trust proposition from one that
only signs what a client sends.  Three backends — Dogtag SSKG with KRA
archival, local software, and local HSM.  kipuka never escrows the key.

Local ML-KEM is refused: a KEM key cannot self-sign the request the local path
rebuilds, so ML-KEM needs the KRA-backed path.

The HSM backend's PKCS#11 calls are not covered by CI — tests/hsm_serverkeygen.rs
needs a real token.

*Code:* `src/routes/serverkeygen.rs:1`

*Tests:* `tests/serverkeygen_protocol_response.rs`, `tests/serverkeygen_encrypted_key.rs`, `tests/coap_serverkeygen.rs`

### ✅ /fullcmc — Full CMC enrollment — `est-fullcmc`

Opt-in: gated by `[est].fullcmc`, false by default.  Accepts both PKCS#10
(`tcr`) and CRMF (`crm`) body parts; failures are reported per body part with
the matching CMCFailInfo.

#16 is closable.  The route was registered all along — a "TODO: re-enable"
comment above it is why the issue was filed.

*Code:* `src/routes/fullcmc.rs:1`, `src/ca/protocol.rs:1`

*Tests:* `tests/fullcmc_crmf.rs`

### ✅ /renewal-info — renewal hints — `est-renewal-info`

Tracks draft-ietf-lamps-est-renewal-info.  A draft is not an RFC and the
draft may change, so no RFC number is claimed.  Deliberately
label-independent: the cert_id (AKI plus serial) identifies a certificate
whichever label enrolled it.

*Code:* `src/routes/renewal_info.rs:1`

*Tests:* `tests/est_full_flow.rs`

### ✅ CMS-wrapped EST endpoints at /cms/* — `cms-est`

#10 is closable: the router nest has been live in est_router.  A comment in
routes/mod.rs claiming the routes were "disabled pending synta-cmc API update"
sat above no code at all and is why the issue was filed.

RFC 8295 also specifies PAL packages; those are not implemented, so this is
not RFC 8295 conformance.  See docs/support-boundaries.md.

*Code:* `src/routes/cms_est.rs:1`, `src/routes/est.rs:32`

*Tests:* `tests/serverkeygen_protocol_response.rs`

### 🟡 CMP at /.well-known/cmp — `cmp`

Routes ir/cr/kur/rr/genm with signature and password-based MAC protection.
genm answers id-it-caCerts and a minimal id-it-certReqTemplate (issuer only,
no publicKey), and reports anything else in id-it-unsupportedOIDs rather than
dropping it.  Request/response ASN.1 coverage within the other types is
partial; #15 covered only the empty GenRepContent defect and is closed, so the
residual coverage gap is tracked as #57.

The id-it-* constants are transcribed locally — synta generates none — and
pinned against the registry by a test.

*Code:* `src/routes/cmp.rs:1`

*Tests:* `tests/cmp_genm.rs`

### ✅ Automatic-renewal orders at /est/star — `autorenew`

#7 is closable: StarManager is constructed and restored at main.rs:338 and the
renewal task spawned at :362, when `[star].enabled`.  The 503 the issue
describes is what an operator gets with the feature switched off, which is
correct.

The renewal *model* is the one RFC 8739 specifies for ACME, served over EST.
That is not the ACME protocol and is not RFC 8739 conformance — see
capability `acme-star` below.  No RFC is claimed here.

*Code:* `src/star/mod.rs:1`, `src/routes/star.rs:1`, `src/main.rs:338`

*Tests:* `tests/star_flow.rs`

### ➖ ACME STAR extension — `acme-star`

Not implemented and not planned: kipuka is an EST server, so there is no ACME
account, order encoding, directory or urn:ietf:params:acme:error:* problem
document.  Listed because 23 code sites used to assert §-level RFC 8739
conformance in direct contradiction of docs/support-boundaries.md.

Labelled out-of-scope rather than not-wired: there is nothing here to wire.

*Code:* `src/star/mod.rs:1`

### ✅ EST over CoAP — `coap`

DTLS is implemented and mandatory, not absent: CoapDtlsServer::bind builds a
DtlsContext with client-certificate verification, and every datagram passes
through DtlsConnection::receive.  There is no plaintext datapath to fall back
to.  #9 should be narrowed to what is actually missing — no automated
handshake test — not closed.

serverkeygen over CoAP returns key and certificate in an RFC 8710
multipart/core container.  The part ordering has not been re-checked against
RFC 9148 (the IETF hosts are blocked from this build environment) and is
pinned by tests/coap_serverkeygen.rs as-is.

A Dogtag-backed label is HTTP-only.

*Code:* `crates/kipuka-coap/src/server.rs:1401`, `src/main.rs:378`

*Tests:* `tests/est_coap_authz.rs`, `tests/coap_serverkeygen.rs`

### ➖ Lightweight CMP Profile — `lightweight-cmp-profile`

No conformance claim.  Listed because 16 sites cited RFC 9483 for EST-coaps,
which is RFC 9148 — five of them carrying section numbers from this document.
Keeping the row makes the distinction hard to lose again.

### ✅ OCSP stapling in the TLS handshake — `tls-ocsp-stapling`

#12 is closable.  Enabled by `[tls.ocsp_stapling]`, absent by default.
`soft_fail = false` refuses to start if the first fetch fails and stops
stapling a cached response once its nextUpdate has passed.  The responder URL
comes from the certificate's AIA extension when not configured.

A must-staple certificate (RFC 7633) makes stapling mandatory at startup;
detection parses the TLS Feature extension rather than scanning bytes, so
status_request_v2 and the OID nested in an unrelated extension are no longer
false positives.

*Code:* `src/tls/mod.rs:1`

*Tests:* `tests/tls_ocsp_stapling.rs`

### ✅ One-time-password authentication — `otp-auth`

#6 is closable.  Validated directly against otp_tokens: SHA-256 hashed,
constant-time compare, atomic single-use consume, lockout, audited on
rejection.  The OtpStore::placeholder() the issue describes was never read and
has been removed.

The hash is an unsalted SHA-256 of a 256-bit CSPRNG token.  That is sound for
a high-entropy secret but is not a password-hashing KDF, and must not be
described as argon2id — docs/compliance/niap-ca-pp.md said so, wrongly.

kipuka-otp's DbOtpStore, OtpGenerator and OtpValidator remain unused by the
server.

*Code:* `src/auth/otp.rs:1`

*Tests:* `tests/otp_auth.rs`, `tests/auth_capacity_regression.rs`

### 🟡 OCSP checking of client certificates — `ocsp-checking`

Runs on all client-certificate paths.  CRL is only an OCSP fallback, not an
independent revocation source, and no revocation check runs by default — which
is what #19 should be narrowed to.

*Code:* `src/ocsp/mod.rs:1`, `src/auth/mtls.rs:322`

*Tests:* `tests/tls_client_auth.rs`

### ✅ PKCS#11 HSM key protection — `hsm-pkcs11`

Generic PKCS#11; a vendor is a library-path mapping plus advisory notes.
Mechanism support is probed from the token with C_GetMechanismList at startup
and fails closed; the per-vendor tables are documentation, and drift against a
real token is warned about.

`[hsm].require_fips` checks the token's own CKO_VALIDATION claim: `attested`
requires one at startup and records it without verifying it against CMVP,
`per-operation` is accepted by config and refused at startup as unimplemented.
No setting makes kipuka FIPS 140-3 validated — see capability `fips-140-3`.

The PKCS#11 calls themselves are not exercised by CI, so what CI verifies is
the gating logic.  #14's premise is wrong and should be corrected before it
closes: PKCS#11 defines no FIPS flag, and cryptoki's TokenInfoFlags has none.

*Code:* `crates/kipuka-hsm/src/capabilities.rs:1`, `crates/kipuka-hsm/src/lib.rs:1`

*Tests:* `tests/hsm_serverkeygen.rs`, `tests/operations_regression.rs`

### ➖ FIPS 140-3 validation — `fips-140-3`

kipuka is not a cryptographic module and cannot be FIPS 140-3 validated in any
configuration.  Its own cryptography sits outside any token's boundary: ring
via rustls, OpenSSL via native-ossl, the RFC 5649 key unwrap, serial
generation.  A validated token protects the CA key and performs its
signatures; it does not place kipuka inside its validation.

Listed as a capability precisely because README and the compliance docs
claimed "FIPS 140-3 via HSM", which reads to a buyer as the opposite.

*Code:* `src/config/hsm.rs:1`

### ✅ CNSA 1.0 Suite certificate profile — `cnsa-1-0`

#20 is closable.  `[est].cnsa_1_0` = off (default) / audit / enforce, applied
at the issuance chokepoint so every signing path and CRMF inherit it: ECDSA
P-384 or RSA at least 3072 bits with exponent 65537, request signed with
SHA-384, CA hash_algorithm sha384.

RSASSA-PSS passes on its OID alone — its parameters are not checked, marked
[CHECK] in the code, because the SHA-384 pairing and 48-byte salt could not be
confirmed against spec text from this environment.

*Code:* `src/ca/issue.rs:1`

*Tests:* `tests/cnsa_profile.rs`

### 🟡 CNSA 2.0 post-quantum certificate profile — `cnsa-2-0`

`[est].cnsa_2_0` admits ML-DSA-87 and ML-KEM-1024 only — Category 5, so
ML-DSA-44/65 and ML-KEM-512/768 are refused, which is narrower than
allowed_ml_dsa_levels.  CA hash must be sha384, sha512 or none.

Partial because *rejection* is exercised end to end but *acceptance* is not:
kipuka cannot sign with ML-DSA in software on this build, so there is no
conforming request to enroll.  Acceptance is covered by unit tests over
synthetic CSRs.  `enforce` needs an ML-DSA-capable token.

Composite ML-DSA is refused, marked [CHECK]: whether CNSA 2.0 admits a
composite pairing ML-DSA-87 with a classical algorithm could not be settled
from available text, and refusing is the conservative reading.

No RFC claimed: CNSA 2.0 is an NSA publication, not an RFC.

*Code:* `src/ca/issue.rs:1`

*Tests:* `tests/cnsa_profile.rs`

### 🟡 ML-DSA / ML-KEM certificate issuance — `pqc-issuance`

HSM-backed signing is no longer gated by a static table, so a token that
offers CKM_ML_DSA_* is used.  Software signing is blocked at *build* time:
synta gates its ML-DSA arms on cfg(ossl_mldsa), emitted when pkg-config finds
OpenSSL 3.3.0 or later, while ML-DSA needs 3.5 — so on 3.3 and 3.4 the code
compiles in and fails at runtime with a misleading "unsupported key type".
That is worth reporting upstream to synta.

#13's premise — "no PKCS#11 provider advertises the mechanisms" — was wrong:
kipuka never asked.  Correct the premise before closing.

Every test here is #[ignore]d for want of OpenSSL 3.5+, so this capability
cites no running test and is not `working`.

*Code:* `src/ca/keygen.rs:1`, `crates/kipuka-hsm/src/capabilities.rs:1`

*Tests:* `tests/est_pqc_flow.rs`

### ⛔ ML-DSA digest pairing and ML-KEM wrap validation in CMC — `rfc9688-cmc-validation`

Deliberately deferred, not merely absent.  Which document covers what could
not be established: synta attributes RFC 9688 to three HKDF OIDs, which
contradicts describing it as ML-DSA digest pairing, and the IETF hosts are
blocked from this environment.  A wrong digest-pairing table rejects valid
production traffic, so this needs a human with spec access first.

### ✅ Multi-CA high availability — `multi-ca-ha`

HaManager runs when `[ha].enabled`; failover strategies, the circuit breaker
and the health loop are exercised.  A failed enrollment is rejected and never
re-routed to another issuer: selecting an issuer is an authorization decision,
so QueueAndRetry and its retry queue were deleted rather than wired.  That is a
boundary, not a gap.

Promoted from partial once all three parts of #8 were resolved: the retry queue
deleted, `[ha]` example configs shipped, and the HA-disabled /admin/health count
fixed so it no longer reports CAs it never checked as healthy.

*Code:* `src/ha/mod.rs:1`, `src/main.rs:351`

*Tests:* `tests/ha_failover.rs`, `tests/multi_ca_ha.rs`

### ✅ Tamper-evident audit trail — `audit-trail`

Every security-relevant event is recorded, with a hash chain linking rows so a
deletion or an edit is detectable.  `[audit].signed = true` with an
`integrity_key` upgrades the chain to HMAC-SHA256, which additionally detects
forgery by someone who can recompute an unkeyed chain.

`overflow_policy = halt` refuses operation admission when the trail cannot be
written, which is the fail-closed behaviour NIAP FAU_STG.4 asks for — but the
default is `drop_oldest`, which deletes the oldest rows to make room.  A
deployment with a retention obligation must set `halt` explicitly.

Writing the chain works; verifying it is a separate row below, and is not
reachable in operation.

No file sink exists; the trail is in the database.  Claims elsewhere about an
append-only file log and a database GRANT describe neither.

*Code:* `src/audit/mod.rs:1`

*Tests:* `tests/operations_regression.rs`, `tests/star_flow.rs`

### ✅ SQLite, PostgreSQL and MariaDB backends — `database-backends`

Via the sqlx Any driver.  CI exercises SQLite; the other two share the same
migration path but are not covered by an automated run here.

*Code:* `src/db/schema.rs:1`

*Tests:* `tests/operations_regression.rs`

### 🟡 NIAP CA Protection Profile v2.0 — `niap-ca-pp`

Tier 1 enrollment authorization, RBAC and lockout landed (pull request #26 —
not "issues #3–#7", which are a dependency bump and three unrelated issues).
Per-SFR status is in docs/compliance/niap-ca-pp.md.

Certification is not established by source review or unit tests.  See
capability `fips-140-3` for the shape of that distinction.

*Code:* `docs/compliance/niap-ca-pp.md:1`

*Tracked per requirement in:* `docs/compliance/niap-ca-pp.md`

*Tests:* `tests/operations_regression.rs`

### 🟡 CA/Browser Forum Baseline Requirements — `cab-forum-br`

The validity schedule is implemented, currently in effect, and fail-closed per
issuance rather than a startup warning: a request exceeding the maximum is
refused with ValidityTooLong.  It tightens automatically as the SC-081v3
schedule steps down, with no reconfiguration.  That is a real strength and was
described as weaker than it is.

Other BR requirements are unimplemented, and some were claimed falsely — there
is no weak-key database check (Debian, ROCA) anywhere in the tree.  Target,
not a compliance claim.

*Code:* `src/ca/issue.rs:1`

*Tracked per requirement in:* `docs/compliance/cab-forum.md`

*Tests:* `tests/operations_regression.rs`

### ⛔ Audit hash-chain verification — `audit-chain-verification`

`verify_chain` is implemented and unit-tested, including keyed-HMAC cases, and
is reached by nothing: no admin endpoint, no CLI subcommand, no startup check.
An auditor asked to verify the trail has no supported way to do it.

Writing the chain is a separate row and works.  Tamper-evidence that cannot be
examined still deters nothing, which is why this is listed apart rather than
folded into the audit-trail row's status.

*Code:* `src/audit/mod.rs:592`

*Tests:* `src/audit/mod.rs`

### ⛔ CRL generation and publication — `crl-publication`

`regenerate_crl` queries revoked certificates, builds a CertificateList with
reason codes, signs it with the CA key, audits it as CrlGenerate, and stores it
in `CaState.crl_cache` — which nothing reads.  No route serves it and no file is
written.

Two problems, not one: the CRL is unreachable while `encode_cdp_extension` puts
a distribution point into every certificate, and the audit trail asserts a CRL
was generated when no artifact reached anyone.  The task runs by default
whenever a CA is configured.

*Code:* `src/main.rs:738`

