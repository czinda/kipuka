# Support and assurance boundaries

This is an implementation under development, not a certified CA appliance.
No NIAP, FIPS module validation, CA/B Forum compliance or complete RFC conformance
is established by unit tests, algorithm names, source checks or this documentation.
Deployment controls and independent interoperability evidence remain necessary.

* RFC 9148 specifies EST over CoAP/DTLS. RFC 9483 is the Lightweight CMP Profile.
* CMP name restrictions are opt-in. With `[cmp]` enabled and none of
  `require_cn_match`, `require_san_match` or the `permitted_*` lists set, any
  trusted signer or MAC secret holder can enroll for any name.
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
* Audit row bounds and halt policies use database persistence; operation
  admission must record a durable request before signing. The syslog alarm
  action sends LOG_AUTHPRIV/LOG_ALERT datagrams to the system logger; failures
  are reported.
* There is no file audit sink. `[audit].log_path` and the rotation keys
  (`rotation_policy`, `max_file_size`, `retention_count`,
  `rotation_check_interval_secs`) have been removed and setting any of them is
  now a startup error. Records go to the database and the process log; forward
  and rotate the process log with the system logging sink.

Tests with ignored bodies or source-only assertions are development aids, not
end-to-end protocol certification. Hardware PKCS#11 and live remote database /
Dogtag integration require their respective environments.
