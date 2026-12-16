# AGENTS.md — kipuka EST Server

## Project Overview
kipuka is a Rust-based EST (RFC 7030) enrollment server with Multi-CA High Availability,
HSM support (Entrust, Utimaco, Kryoptic, Thales CSP/TCT), and NIAP CA PP compliance.
Built on the Synta ASN.1/X.509 library. Architecture inspired by Akamu ACME server.

## Build & Test
- Build: `cargo build`
- Test: `cargo test`
- Check: `cargo check --all-features`
- Clippy: `cargo clippy --all-features -- -D warnings`
- Run: `cargo run -- --config kipuka.toml`

## Architecture
- Workspace with 6 internal crates: kipuka-est, kipuka-hsm, kipuka-otp, kipuka-util, kipuka-dogtag, kipuka-coap
- EST operations: /cacerts, /simpleenroll, /simplereenroll, /fullcmc, /serverkeygen, /csrattrs
- CMS-EST endpoints (RFC 8295): /cms/simpleenroll, /cms/simplereenroll, /cms/serverkeygen, /cms/fullcmc
- CMP protocol (RFC 4210): enrollment, revocation, general messages with MAC and signature protection
- STAR certificates (RFC 8739): short-lived auto-renewal with configurable lifetime
- synta-cmc: RFC 5272 CMC protocol implementation (PKIData/PKIResponse, 13 RFC coverage)
- CMS SignedData verification and EnvelopedData construction (RFC 5652)
- Multi-CA with HA failover (active-passive, round-robin, weighted, latency-based)
- PKCS#11 HSM integration for CA key protection
- Dogtag PKI integration (CA enrollment, KRA key generation, CMC passthrough)
- OTP, mTLS, and GSSAPI/Kerberos authentication for enrollment
- OCSP stapling, CRL fallback, CSR self-signature validation
- CoAP/DTLS transport (RFC 7252/9483): EST-coaps enrollment for constrained devices via kipuka-coap
- SQLite/PostgreSQL/MariaDB database backends (via sqlx Any driver)
- Container image: quay.io/czinda/kipuka — `.github/workflows/publish.yml` pushes a
  multi-arch (amd64 + arm64) manifest to `:latest`, `:<commit sha>` and release tags,
  gated on the quay repository secrets and not yet published. The images on quay today
  were pushed by hand; `:latest-arm64` is broken. Until then build from `Containerfile`.
- API docs: kipuka.dev (`cargo doc`). Was published by the retired GitLab pipeline's
  `pages` job; where the site is served from now is unconfirmed — verify before
  citing it as current.
- CI/CD: GitHub Actions — `.github/workflows/ci.yml` (fmt, clippy, test, doc, audit,
  deny, container build + smoke test on amd64 and arm64) and
  `.github/workflows/publish.yml` (multi-arch publication to quay.io). The GitLab
  pipeline under `.gitlab/` is **retired** — that instance is gone; its
  `container-publish` job never ran. Do not cite `.gitlab-ci.yml` as live CI.

## Compliance

### Core Protocol RFCs
- RFC 7030 (EST — Enrollment over Secure Transport)
- RFC 8951 (EST clarifications)
- RFC 8295 (CMS-EST — EST with CMS)
- RFC 4210 (CMP — Certificate Management Protocol)
- RFC 8739 (STAR — Short-Term Automatic Renewal)
- RFC 5272 (CMC — Certificate Management over CMS) + RFC 6402 (CMC Updates)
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
- RFC 7252 (CoAP — Constrained Application Protocol)
- RFC 9483 (DTLS as Transport for EST)
- RFC 9148 (EST-coaps — EST over CoAP)
- RFC 7959 (CoAP Block-Wise Transfers)

### Algorithm and Security RFCs
- RFC 5753 (ECC Algorithms in CMS)
- RFC 5754 (SHA-2 Algorithms with CMS)
- RFC 5816 (ESSCertIDv2 for CMS)
- RFC 8603 (CNSA Suite Profile)
- RFC 9688/9882/9936 (Post-Quantum ML-DSA/ML-KEM in CMS)
- RFC 7906 (NSA CMS Key Management Attributes)

### Compliance Frameworks
- CA/B Forum Baseline Requirements
- NIAP CA Protection Profile v2.0
- FIPS 140-3 (via HSM or FIPS-validated crypto modules)

### synta-cmc Coverage (RFC 5272 implementation)
- PKIData/PKIResponse builders and parsers
- CMCStatus/CMCFailInfo with HTTP status mapping
- All 35+ CMC control OIDs (id-cmc arc)
- CNSA Suite profile validation (RFC 8603)
- ML-DSA digest pairing and ML-KEM wrap validation (RFC 9688)
- RFC 5274 compliance checks per agent type (EE/RA/CA)

## Conventions
- Match Akamu patterns: config TOML, multi-CA, axum routes, sqlx DB
- All crypto operations through Synta or PKCS#11
- Audit every security-relevant event (NIAP FAU_GEN.1)
- Never store plaintext OTP tokens or private keys
