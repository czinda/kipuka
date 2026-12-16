# Support and assurance boundaries

This is an implementation under development, not a certified CA appliance.
No NIAP, FIPS module validation, CA/B Forum compliance or complete RFC conformance
is established by unit tests, algorithm names, source checks or this documentation.
Deployment controls and independent interoperability evidence remain necessary.

* RFC 9148 specifies EST over CoAP/DTLS. RFC 9483 is the Lightweight CMP Profile.
* RFC 8739 specifies the ACME STAR extension. Kipuka's custom EST renewal routes
  are not the ACME protocol and must not be represented as RFC 8739 conformance.
* RFC 8295 specifies EST extensions for PAL packages. Custom CMS-wrapped EST
  routes do not establish its implementation.
* Local CMC, CMS and CMP support must be assessed against actual returned
  certificates, protection, authentication and authorization. An unsupported
  operation returns an error rather than a synthetic success.
* HA requires explicit label CA pools. Selecting a different issuer is an
  authorization decision; global failover must not override label restrictions.
  Ambiguous remote writes must be reconciled, not retried against another CA.
* STAR restores committed orders and renews using their persisted enrollment
  policy. Legacy orders without that policy require re-admission. Run one
  renewal worker per database; cross-process worker leasing is not implemented.
* Every audit row carries a tamper-evident hash chain: `record_hash =
  H(prev_hash || record_bytes)`, computed inside the writer lock so concurrent
  writes chain correctly. `H` is SHA-256 by default, which detects in-place
  edits, deletions and reordering provided the chain head is anchored
  out-of-band; with `[audit].signed = true` and an `integrity_key`, `H` becomes
  HMAC-SHA256, which additionally prevents an attacker with database write
  access from forging a valid chain. **The verification routine is not reachable
  in operation** — no admin endpoint and no CLI subcommand invoke it, so an
  auditor cannot currently verify the chain. Signing itself is supported and
  accepted; an earlier revision of this document said it was rejected at
  configuration validation, which was wrong.
* Revocation checking is **off by default**. `[ocsp].enabled` defaults to
  false and `check_revocation` then returns success without checking, so a
  default deployment accepts a revoked client certificate on re-enrollment.
  CRL checking is a fallback beneath OCSP on the mTLS re-enroll path only; it
  is not a general revocation check.
* CRLs are generated but **not published**. The refresh task builds and signs a
  real `CertificateList` per CA and audits it, then stores it in an in-memory
  cache that nothing reads. No route serves it and no file is written. The CRL
  distribution point kipuka writes into certificates must be served by
  something else.
* Audit row bounds and halt policies use database persistence; operation
  admission must record a durable request before signing. The syslog alarm
  action sends LOG_AUTHPRIV/LOG_ALERT datagrams to the system logger; failures
  are reported.
* There is no file audit sink. `[audit].log_path` and the rotation keys
  (`rotation_policy`, `max_file_size`, `retention_count`,
  `rotation_check_interval_secs`) have been removed and setting any of them is
  now a startup error. Records go to the database and the process log; forward
  and rotate the process log with the system logging sink.
* `[audit].overflow_policy` defaults to `drop_oldest`, which deletes the oldest
  rows when `max_rows` is reached. That breaks both a retention obligation and
  the chain's continuity with what was deleted. A deployment with a retention
  requirement must set `halt`.
* Certificate profile enforcement is narrower than "validates CSRs against the
  CA/B Forum Baseline Requirements" suggests. There is no CN-in-SAN check, no
  SAN-presence requirement, no weak-key or ROCA screening, and no Certificate
  Transparency. `min_ecdsa_curve` is a floor, not an allow-list, so P-521 is
  accepted everywhere. See the per-clause table in
  [compliance/cab-forum.md](compliance/cab-forum.md).

* The synta dependency is pinned to the head of an **unmerged feature branch**
  (`feature/synta-cmc`), because `synta-cmc` exists nowhere on synta's default
  branch. CMC, CMS-EST and the RFC 5272 builders all rest on it. The pin cannot
  be moved forward to a merged revision without removing that crate. See
  issue #59.

Tests with ignored bodies or source-only assertions are development aids, not
end-to-end protocol certification. Hardware PKCS#11 and live remote database /
Dogtag integration require their respective environments.
