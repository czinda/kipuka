# CA/Browser Forum Baseline Requirements Compliance

This document maps relevant CA/Browser Forum Baseline Requirements (BR) to
the kipuka implementation.

Note: Not all BR requirements apply to an EST enrollment server. Requirements
related to domain validation (DCV), certificate transparency (CT), and
subscriber agreement are the responsibility of the RA/policy layer, which
may sit upstream of kipuka. This document covers what kipuka enforces directly.

> **kipuka is not a publicly-trusted CA and is not audited against the BRs.**
> Nothing here is an attestation. The table records which BR clauses the code
> happens to satisfy, so that an operator building a public-trust deployment
> knows which ones they still have to satisfy themselves.
>
> A 2026-12 review checked every row against the tree. **Seven rows claimed
> controls kipuka does not have**, four of them naming configuration keys that
> do not exist, and **three rows understated controls it does have**. Both are
> recorded inline; a false "Enforced" is the more dangerous of the two, because
> an operator will not build the control they have been told they already have.

## Certificate Profile Requirements (BR §7.1)

### Subject Fields

| BR Section | Requirement | kipuka Implementation |
|------------|-------------|----------------------|
| §7.1.4.2 | Subject CN must be a SAN value or omitted | **Not enforced at issuance.** `check_subject_dn_compliance` (`src/ca/issue.rs:922`) inspects the subject DN but rejects only organizationalUnitName; nothing compares CN to the SAN set. A *separate* control, `[est.labels.*].require_cn_match` (`src/auth/enroll_authz.rs`), requires the CN to equal the **authenticated identity** — which is enrollment authorization, not certificate profile, and is satisfied by a CN that appears in no SAN. **This row previously read "Enforced in CSR validation".** |
| §7.1.4.2 | organizationName allowed only with OV/EV validation | **Not enforced, and not configurable.** There is no per-label option to require or prohibit `O=`. The prohibited-attribute check is a hardcoded list of one OID. |
| §7.1.4.2 | serialNumber, businessCategory for EV only | **Not enforced.** Neither `2.5.4.5` nor `2.5.4.15` is rejected in a subject DN. |
| §7.1.2.10.2 | organizationalUnitName MUST NOT be present | Enforced unconditionally at `src/ca/issue.rs:937`. This is the one subject-DN rule kipuka actually applies, and it had no row. |

### Key Requirements

| BR Section | Requirement | kipuka Implementation |
|------------|-------------|----------------------|
| §6.1.5 | RSA: minimum 2048 bits | Enforced in `check_key_size`. The floor is `min_rsa_bits`. **This row previously named an allowed_key_types option as the per-label control; no such key exists anywhere in the codebase.** |
| §6.1.5 | ECDSA: P-256 or P-384 only for public trust | **Not enforced as an allow-list.** `min_ecdsa_curve` is a *floor*, compared with `<` (`src/ca/issue.rs:1343-1356`), so P-521 is accepted by every label, including one configured for public trust. **This row previously read "P-521 allowed only for private PKI labels", which inverts the behaviour.** |
| §6.1.5 | Post-quantum (ML-DSA, ML-KEM) | Not in the BRs for public trust. HSM-backed issuance is reachable; software ML-DSA is blocked at build time. See [the capability register](../capabilities.md) (`pqc-issuance`). |
| §6.1.5 | Key must not be a known weak key | **Not implemented.** There is no Debian weak-key list, no ROCA (CVE-2017-15361) test, and no blocklist of any kind in the tree. **This row previously read "CSR key checked against known-weak-key databases (Debian, ROCA)."** An operator relying on that sentence has no weak-key screening at all. |
| §7.1 | Serial number >= 64 bits of CSPRNG output | 20 bytes (160 bits) from the OS CSPRNG, `generate_serial_bytes` (`src/ca/issue.rs:802`). |

### Extensions

| BR Section | Requirement | kipuka Implementation |
|------------|-------------|----------------------|
| §7.1.2.3 | authorityKeyIdentifier MUST be present | Added from the CA certificate's public key (`src/ca/issue.rs:700`). |
| §7.1.2.7 | subjectKeyIdentifier MUST be present | `KeyIdMethod::Rfc5280Sha1` (`src/ca/issue.rs:682-684`), i.e. method 1 of RFC 5280 §4.2.1.2. |
| §7.1.2.1 | basicConstraints: cA=FALSE for subscriber certs | Always set. CA certificates are never issued via EST enrollment. |
| §7.1.2.4 | keyUsage MUST be present and critical | Set from `profile.key_usage`; the default is digitalSignature + keyEncipherment (`src/ca/issue.rs:386`). Note this default is applied to EC keys too — `keyEncipherment` is meaningless for ECDSA. **This row previously claimed the default was algorithm-dependent.** |
| §7.1.2.2 | subjectAlternativeName MUST be present | **Not enforced.** A CSR with no SAN is issued. **The require_san option this row cited does not exist.** The real `require_san_match` (`src/config/est.rs:356`, default **false**) checks that the authenticated identity *appears among* the SANs when there are any — an authorization control, not a presence requirement. |
| §7.1.2.8 | CRL Distribution Points or AIA OCSP | A CDP is added when the CA config sets `crl_url` (`encode_cdp_extension`, `src/ca/issue.rs:1464`); never taken from the CSR. Omitted when `crl_url` is unset. |

## Validity Period (BR §6.3.2)

| Effective Date | Maximum Validity | kipuka Implementation |
|----------------|-----------------|----------------------|
| Before 15 March 2026 | 398 days | `cab_forum_max_validity_days()` returns 398. |
| 15 March 2026 (active) | 200 days | Currently returned. |
| 15 March 2027 | 100 days | Scheduled. |
| 15 March 2029 | 47 days | Scheduled. |

**This section understated kipuka.** It said the operator is responsible for
updating `max_validity_days` as the BRs change, and that a startup warning is
logged if the configured value exceeds the current limit. Neither is true, and
the truth is stronger: `cab_forum_max_validity_days()` (`src/ca/issue.rs:1482`)
derives the ceiling from today's date against the SC-081v3 schedule, and
`EnrollmentProfile::for_enrollment` applies `.min(…)` to it
(`src/ca/issue.rs:429-431`). A configured value above the ceiling is silently
clamped down, per request, by every one of the nine enrollment entry points.
An over-long request fails closed with `ValidityTooLong`. There is no startup
warning because none is needed; the schedule advances without an operator
touching the config.

The remaining operator duty is the opposite one: a value *below* the ceiling is
honoured as-is, so a label that wants shorter certificates must still say so.

## Certificate Transparency (BR §7.1.2.5)

| Requirement | kipuka Implementation |
|-------------|----------------------|
| Precertificate submission to CT logs | **Not implemented.** No precertificate is built and no log is contacted; there is no RFC 6962 code in the tree. |
| SCT embedding in certificate | **Not implemented.** |
| Minimum CT log count | **No such setting.** |

`EnrollmentProfile.ct_enabled` exists (`src/ca/issue.rs:303`) and is **only ever
written to a log line** (`:629`). It gates nothing. The configuration key
**A require_ct key, cited twice in this section before, does not exist** — so
the sentence claiming private PKI labels could disable CT with it described
turning off something that was never on.

**A deployment that needs publicly-trusted TLS certificates cannot get SCTs from
kipuka.** Submit precertificates from the layer above it.

## Key Generation for /serverkeygen (BR §6.1.1.3)

| Requirement | kipuka Implementation |
|-------------|----------------------|
| Keys generated using approved CSPRNG | `rand::rngs::OsRng` for the software path, PKCS#11 `C_GenerateKeyPair` for the HSM path. Neither kipuka's own RNG nor its use of a token's RNG is inside a validated cryptographic module boundary; see [`fips-140-3`](../capabilities.md). |
| Key archival for recovery | kipuka does not escrow subscriber private keys. `server_generated_keys` records key type, size and — where an external Dogtag KRA holds a copy — that authority's archive identifier; it has no column for key material. Recovery is a KRA operation. On a locally signed CA label no copy is retained and the row records `archived = 0`, so the inventory does not imply recoverability. Written by `db::enrollment::record_server_generated_key`. |
| Key transport encryption | `/cms/serverkeygen` (RFC 8295) wraps the cert-and-key response in CMS EnvelopedData (RFC 5652 §6). Plain `/serverkeygen` returns `application/pkcs8` protected only by the TLS channel, unless `[est].serverkeygen_encrypt_key` is set. |

## Audit Requirements (BR §8)

| BR Section | Requirement | kipuka Implementation |
|------------|-------------|----------------------|
| §8.1 | Record CA key lifecycle events | Key operations are written to `audit_events`. |
| §8.1 | Record certificate lifecycle events | Issuance and revocation are recorded. Expiry is not an event kipuka emits — nothing watches the clock — so an expired certificate leaves no audit record. |
| §8.4 | Audit log integrity | A SHA-256 hash chain over the canonical record, linking each row to its predecessor's `record_hash` (`src/audit/mod.rs:248`, `:472-503`). **This row previously said "Optional cryptographic chaining (planned)" — the chain is neither optional nor planned; it is unconditional and has been for some time.** It is *unkeyed*, so it detects tampering by anyone who cannot recompute the whole chain, and not by someone who can. |
| §8.6 | Audit log retention (minimum 7 years for CA events) | **kipuka can delete audit records.** With `[audit].max_rows` set and `overflow_policy` left at its default, reaching the limit deletes the oldest rows to make room (`src/audit/mod.rs:430-454`), breaking both retention and the hash chain's continuity with what was deleted. Setting `overflow_policy = "halt"` stops issuance instead, which is the configuration a seven-year retention obligation requires. **This row previously read "kipuka does not auto-delete audit records."** |

## Revocation (BR §4.9)

| Requirement | kipuka Implementation |
|-------------|----------------------|
| Support revocation within 24 hours | `certificates` tracks revocation status, reason and time; the admin API exposes a revocation endpoint. |
| CRL issuance | **Generated but not published.** `regenerate_crl` (`src/main.rs:738`) builds a real signed `CertificateList` on `crl_refresh_interval_secs` (default 3600), audits it as `CrlGenerate`, and stores it in `CaState.crl_cache` — which **nothing reads** (`src/state.rs:288` is the only other mention). No route serves it and no file is written, so the CDP URL kipuka puts in certificates is served by something else or by nothing. **This row previously read "Planned", which understates the generator and overstates the outcome.** |
| CRL checking | `check_crl_fallback` (`src/auth/mtls.rs:400`) — reached only on the mTLS re-enroll path, and only as a fallback when OCSP is unavailable. Not a general revocation check. |
| OCSP responder | Out of scope by design. Run a dedicated responder against the kipuka database. |
| OCSP client | `src/ocsp/mod.rs`, with caching and stapling. `[ocsp].enabled` defaults to **false**, so a default deployment performs no revocation checking at all. |
