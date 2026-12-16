# NIAP CA Protection Profile v2.0 Compliance Mapping

This document maps each Security Functional Requirement (SFR) from the
NIAP Protection Profile for Certificate Authorities (CA PP v2.0) to
the corresponding kipuka implementation.

**No certification is claimed.** A mapping written by the implementer is not
an evaluation. See [support and assurance
boundaries](../support-boundaries.md) and the [capability
register](../capabilities.md).

A 2026-12 review corrected rows that cited mechanisms kipuka does not have,
and rows that understated mechanisms it does. Both directions mattered: a
false "Done" is a finding in an evaluation, and a false "Partial" understates
a control a deployment can actually rely on. The corrections are noted inline.

**The headline Done count did not change, and that is worth stating rather
than leaving to be inferred.** Over 30 SFRs the tally went from 24 Done / 4
Partial / 1 Planned / 1 N/A to **24 Done / 5 Partial / 1 Planned / 0 N/A** —
because two promotions offset two demotions:

| SFR | Was | Now | Why |
|-----|-----|-----|-----|
| FAU_STG.4 | Partial | Done* | The "configurable overflow behavior" it waited for already existed — but `halt` is not the default, so the asterisk matters. |
| FAU_ARP.1 | *absent* | Done | Implemented, but had no row at all. |
| FIA_X509_EXT.1 | Done | Partial | Revocation checking is off by default. |
| FCS_TLSC_EXT.1 | N/A | Partial | kipuka is a TLS client on four paths. |

A reader comparing only the totals would see no change where two real
weakenings happened.

## Status Legend

| Status | Meaning |
|--------|---------|
| Done | Fully implemented and tested |
| Partial | Implemented but not all sub-requirements met |
| Planned | Designed, not yet implemented |
| N/A | Not applicable to this deployment model |

## Security Functional Requirements

### FAU -- Security Audit

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FAU_GEN.1 | Audit Data Generation | Done | `src/audit/` module records all security-relevant events to the `audit_events` table. Full `AuditEventType` enum with 22 event types organized by category: CA lifecycle (ca.start, ca.stop, ca.health-change), enrollment (enroll.request, cert.issue, cert.reenroll, enroll.reject), certificate operations (cert.revoke, crl.generate), key management (key.generate, key.load, key.destroy), OTP (otp.create, otp.use, otp.expire, otp.revoke), authentication (auth.success, auth.failure), admin (admin.login, admin.logout, admin.action), and security (security.violation). Protocol-specific event detail strings via state.rs dispatch: simpleenroll_success, simpleenroll_deferred, fullcmc_success, star_order_created, star_renewal_success, star_order_cancelled, cmp_* events. Each event captures timestamp, event type, actor, target, detail JSON, source IP, and session ID. |
| FAU_GEN.2 | User Identity Association | Done | Every audit event includes the authenticated identity (client cert subject DN, OTP entity ID, or admin principal). Unauthenticated events record the source IP. |
| FAU_STG.1 | Protected Audit Trail Storage | Done | Each row carries a SHA-256 hash chained to its predecessor, so deleting or editing a row is detectable; setting `[audit].signed = true` with an `[audit].integrity_key` upgrades the chain to HMAC-SHA256, which additionally detects forgery by someone who can recompute an unkeyed chain (`src/config/audit.rs:73`, `:222`; `signed` without a key is refused at startup). Verified by `audit::chain_tests`. **Corrected 2026-12:** the previous justification — "file-based audit log uses append-only mode" and "database table has no DELETE permission for the application role" — described neither. There is no file sink; the trail is in the database. No `GRANT` is issued anywhere in `src/` or `migrations/`, and the application itself executes `DELETE FROM audit_events` (`src/audit/mod.rs:447`) to roll back an audit row when an issuance commit fails. The SFR is met, on the hash chain, which is a stronger claim than a permission grant kipuka never makes. |
| FAU_ARP.1 | Security Alarms | Done | **Added 2026-12: this SFR was absent from the table entirely, despite being implemented.** Consecutive `security.violation` events are counted, and on reaching `[audit].alarm_threshold` (`src/config/audit.rs:90-105`) the configured `alarm_action` fires at `src/audit/mod.rs:348`: `"syslog"` logs at error severity, `"halt"` additionally latches the server into refusing further operations. Validated at startup to be one of those two values. FIA_AFL.1 below already referenced this counter, which is how its absence was noticed. |
| FAU_STG.4 | Prevention of Audit Data Loss | Done, in the evaluated configuration only | **Corrected 2026-12: this was marked Partial for want of "configurable overflow behavior", which exists — but the mechanism is off by default.** `[audit].overflow_policy = "halt"` is enforced at `src/audit/mod.rs:320,381` and refuses operation admission at `:331`, so an operation that cannot be audited does not proceed. It ships configured in `kipuka.toml.example` and is regression-tested (`tests/star_flow.rs`, `tests/operations_regression.rs::audit_halt_and_drop_policies_bound_actual_storage`). **The default is `drop_oldest`** (`src/config/audit.rs:24-25`), which deletes the oldest rows to make room and does *not* satisfy this SFR; a PP-conformant deployment must set `halt` explicitly. Fail-closed behaviour for `security.violation` events is additional, not the whole mechanism. |
| FAU_SAR.1 | Audit Review | Done | Read-only audit-trail review via `GET /admin/audit` (`src/routes/admin/audit.rs`), available to both operator and auditor roles. Supports filtering by `event_type` and `actor` with offset/limit pagination, newest-first. Each review is itself audited (`admin_audit_review`). Cryptographic integrity verification of the trail (hash chain) is tracked separately. |

### FCS -- Cryptographic Support

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FCS_CKM.1 | Cryptographic Key Generation | Done | CA key generation through PKCS#11 (HSM) or Synta library via `KeyType` enum in `src/ca/keygen.rs`. Supported algorithms: RSA (2048, 3072, 4096 bits), ECDSA (P-256, P-384, P-521), ML-DSA (FIPS 204: ML-DSA-44, ML-DSA-65, ML-DSA-87), ML-KEM (FIPS 203: ML-KEM-512, ML-KEM-768, ML-KEM-1024), and composite ML-DSA + classical hybrid signing. Uses synta-certificate's `PrivateKeyBuilder` for key generation. Certificate serial numbers use 64+ bits from CSPRNG. `/serverkeygen` uses CSPRNG for subscriber key generation. |
| FCS_CKM.2 | Cryptographic Key Distribution | Done | CA certificates distributed via `/cacerts` endpoint. Server-generated keys are returned over the authenticated TLS channel by `/serverkeygen`; the key part is cleartext PKCS#8 by default and CMS EnvelopedData addressed to the requester when `[est].serverkeygen_encrypt_key` is set (always EnvelopedData on `/cms/serverkeygen`). CMS EnvelopedData (RFC 5652 §6) for encrypted key transport via `build_cms_enveloped_data()` in `src/auth/cms_auth.rs`. CMS-EST layer (RFC 8295) wraps responses in EnvelopedData for confidentiality. Supports AES-CBC content encryption. Key wrapping via CKM_AES_KEY_WRAP or CKM_RSA_PKCS_OAEP for HSM. |
| FCS_CKM.4 | Cryptographic Key Destruction | Partial | HSM keys destroyed via C_DestroyObject; `/serverkeygen` subscriber keys generated in a token are session objects destroyed when the session closes. Plaintext key material on the `/serverkeygen` paths (generated PKCS#8, PKCS#12 passwords, KRA-recovered keys, the assembled multipart body) is held in `Zeroizing` buffers and wiped on drop. Memory zeroization on process exit is best-effort. |
| FCS_COP.1(1) | Cryptographic Operation -- Signing | Done | RSA (PKCS#1 v1.5, PSS) and ECDSA signing via PKCS#11 or Synta. SHA-256, SHA-384, SHA-512 hash algorithms. |
| FCS_COP.1(2) | Cryptographic Operation -- Hashing | Done | SHA-256/384/512 via `sha2` crate (ring backend). Used for CSR hashing, audit integrity, OTP token hashing. |
| FCS_COP.1(3) | Cryptographic Operation -- TLS | Done | TLS 1.2/1.3 via rustls with ring crypto backend. AEAD-only cipher suites. ECDHE key exchange. |
| FCS_RBG_EXT.1 | Random Bit Generation | Done | `rand` crate with OS-provided CSPRNG (getrandom). PKCS#11 C_GenerateRandom for HSM-backed randomness. |

### FCS -- TLS

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FCS_TLSC_EXT.1 | TLS Client | Partial | **Corrected 2026-12: this was marked N/A on the grounds that "kipuka is a server, not a client". It is both.** kipuka makes outbound TLS connections on at least four paths: Dogtag REST over mTLS (`src/ca/pool.rs`), HA health probes (`src/ha/health.rs`), OCSP fetches (`src/ocsp/mod.rs`) and CRL fetches, plus `kipuka-cli`. Those connections verify server certificates through the platform trust store. The SFR's client-side requirements — reference-identifier matching, supported cipher suites, certificate-pinning options — have not been separately assessed against this profile, so Partial rather than Done. |
| FCS_TLSS_EXT.1 | TLS Server | Done | rustls with configurable minimum TLS version (1.2 or 1.3). Server certificate with id-kp-cmcRA EKU. Client certificate verification via configurable trust anchors. |

### FDP -- User Data Protection

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FDP_ITC.1 | Import of User Data | Done | CSR import via `/simpleenroll` and `/simplereenroll`. CSR validation includes: signature verification, key type/size checks, Subject DN policy, SAN policy, key usage constraints. |
| FDP_ITC.2 | Import with Security Attributes | Done | Client certificate chain validation during mTLS. Trust anchor verification. Revocation status checking (if CRL/OCSP configured). |
| FDP_ACF.1 | Security Attribute Based Access Control | Done | Subject/name authorization enforced in `src/auth/enroll_authz.rs`: per-EST-label policy (`require_cn_match`, `require_san_match`, `permitted_dns_names`, `permitted_ip_addresses`, `permitted_emails`) constrains which identities may request which CSR subject/SAN values. Enforced on `/simpleenroll`, `/simplereenroll`, and all CMS-EST enroll/serverkeygen endpoints (RFC 8295), and on the EST-coaps transport (RFC 9148) via shared label resolution (`LabelExtractor::resolve` in `src/routes/mod.rs`) so the same per-label policy applies regardless of transport; denials produce audit events and HTTP 403 (CoAP 4.03 Forbidden). |

### FIA -- Identification and Authentication

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FIA_AFL.1 | Authentication Failure Handling | Done | Per-identity lockout in `src/auth/failure_tracker.rs`, configured via `[auth_lockout]` (`max_failures`, `failure_window_secs`, `lockout_duration_secs`; `max_failures = 0` disables). Keyed on the **claimed identity** (OTP entity-id), never the client-supplied source IP, which is spoofable. After `max_failures` within the window, the identity is refused for `lockout_duration` even if it later presents a valid credential; the response is HTTP 429 with `Retry-After`. Reaching the threshold emits a `security.violation` audit event (also trips the FAU_ARP.1 alarm counter). Wired into OTP (HTTP Basic) authentication. |
| FIA_UAU.1 | Timing of Authentication | Done | `/cacerts` and `/csrattrs` are accessible without authentication. All other EST operations require authentication (OTP, mTLS, or GSSAPI) before processing. |
| FIA_UID.1 | Timing of Identification | Done | Identity established during TLS handshake (mTLS) or HTTP authentication (OTP/GSSAPI). Identity is bound to the audit session before any enrollment processing. |
| FIA_X509_EXT.1 | X.509 Certificate Validation | Partial | **Corrected 2026-12: was Done.** Path and signature validation via synta-certificate is unconditional. Revocation checking is not: `[ocsp].enabled` defaults to **false** (`src/ocsp/mod.rs:149`) and `check_revocation` returns `Ok(())` immediately when it is off (`src/auth/mtls.rs:326`), so a default deployment accepts a revoked client certificate. When enabled, OCSP runs on all client-certificate paths with response caching, and CRL (`check_crl_fallback`, `:400`) is reached only as an OCSP *fallback*, not as an independent source — which is issue #19. Done requires revocation checking that is on by default or refuses to start without it. |
| FIA_X509_EXT.2 | X.509 Certificate Path Validation | Done | Chain validation using synta-certificate's `default_signature_verifier()` for signature verification at each chain link. Trust anchor matching against configured CA certificates. Used in mTLS authentication, CMS SignedData verification, and CMP message protection. |

### FMT -- Security Management

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FMT_SMR.1 | Security Management Roles | Done | **Corrected 2026-12: two managed roles, not three.** `AdminRole` (`src/routes/admin/mod.rs:86`) defines exactly **operator** (full admin API: OTP provisioning, certificate/OTP revocation, CA management), **auditor** (read-only — audit trail and status endpoints only) . An EST enrollment client is a *subject* the TOE acts upon, not a role the TOE manages, and counting it inflated the role count. Admin role is resolved in `src/routes/admin/mod.rs` from the bearer token slot (`admin.bearer_token` → operator, `admin.auditor_bearer_token` → auditor) or mTLS DN allow-lists (`allowed_operators` / `allowed_auditors`, operator precedence; empty lists → operator for backward compatibility). Mutating handlers gate on `AdminAuth::require_operator()` (HTTP 403 for auditors). |
| FMT_SMF.1 | Specification of Management Functions | Partial | Admin API provides: OTP token provisioning/revocation (operator), certificate revocation (operator), CA status monitoring, and read-only audit-trail review via `GET /admin/audit` (operator or auditor). CA key management delegated to HSM administration tools. |
| FMT_MOF.1 | Management of Security Functions | Planned | Runtime configuration changes via admin API with audit trail. Restart required for TLS and CA certificate changes. |

### FPT -- Protection of the TSF

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FPT_TST.1 | TSF Self-Test | Partial | Health checks implemented: CA key accessibility verification at startup, HSM connectivity testing, database connectivity testing, periodic HA health checks (sign + verify test per CA). Still missing: comprehensive startup self-test suite. |
| FPT_STM.1 | Reliable Timestamps | Done | Timestamps from system clock (monotonic for ordering, wall-clock for certificates). NTP synchronization is an operational requirement documented in deployment guide. |

### FTP -- Trusted Path/Channels

| SFR | Title | Status | kipuka Implementation |
|-----|-------|--------|----------------------|
| FTP_TRP.1 | Trusted Path | Done | All EST operations over TLS 1.2+ with three authentication methods: mTLS with certificate chain validation and revocation checking (OCSP + CRL), GSSAPI/Kerberos authentication via libgssapi (SPNEGO token validation, AP-REQ processing), and OTP with SHA-256 hashing of a 256-bit CSPRNG token and constant-time comparison (not a password-hashing KDF: the token is high-entropy, so no salt or work factor applies, and no argon2 exists in the tree). CMS-EST (RFC 8295) for message-level security when TLS is terminated by a proxy. Admin API over separate TLS endpoint with mTLS requirement. |
| FTP_ITC.1 | Inter-TSF Trusted Channel | Done | PKCS#11 communication (local or network HSM), database connections with TLS, syslog over TLS for remote audit, Dogtag PKI integration over mTLS (agent certificate authentication), and CMP v3 message protection (signature-based and MAC-based). |

## Operational Environment Requirements

The following requirements are met by the deployment environment, not by kipuka itself:

- **OE.PHYSICAL**: Physical protection of the server and HSM hardware.
- **OE.NETWORK**: Network segmentation and firewall rules.
- **OE.TIME**: NTP synchronization for reliable timestamps.
- **OE.ADMIN**: Trained administrators following documented procedures.
