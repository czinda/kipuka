# HSM Compatibility Matrix

This document details PKCS#11 HSM compatibility with kipuka, including
per-vendor configuration, supported mechanisms, and known limitations.

## Compatibility Matrix

| Feature | Entrust nShield | Utimaco CryptoServer | Kryoptic | Thales Luna 7 |
|---------|----------------|---------------------|----------|---------------|
| PKCS#11 version | 2.40 | 2.40 | 2.40 | 2.40 |
| **Key Generation** | | | | |
| RSA 2048 | Yes | Yes | Yes | Yes |
| RSA 3072 | Yes | Yes | Yes | Yes |
| RSA 4096 | Yes | Yes | Yes | Yes |
| EC P-256 | Yes | Yes | Yes | Yes |
| EC P-384 | Yes | Yes | Yes | Yes |
| EC P-521 | Yes | Yes | Yes | Yes |
| ML-DSA-44 | Planned (1) | Planned (1) | Yes | Planned (1) |
| ML-DSA-65 | Planned (1) | Planned (1) | Yes | Planned (1) |
| ML-DSA-87 | Planned (1) | Planned (1) | Yes | Planned (1) |
| ML-KEM-768 | Planned (1) | Planned (1) | Yes | Planned (1) |
| ML-KEM-1024 | Planned (1) | Planned (1) | Yes | Planned (1) |
| **Signing** | | | | |
| CKM_RSA_PKCS | Yes | Yes | Yes | Yes |
| CKM_RSA_PKCS_PSS | Yes | Yes | Yes | Yes |
| CKM_ECDSA | Yes | Yes | Yes | Yes |
| CKM_ECDSA_SHA256 | Yes | Yes | Yes | Yes |
| CKM_ECDSA_SHA384 | Yes | Yes | Yes | Yes |
| CKM_SHA256_RSA_PKCS | Yes | Yes | Yes | Yes |
| CKM_SHA384_RSA_PKCS | Yes | Yes | Yes | Yes |
| **Key Wrapping** | | | | |
| CKM_AES_KEY_WRAP | Yes | Yes | Yes | Yes |
| CKM_RSA_PKCS_OAEP | Yes | Partial (1) | Yes | Yes |
| **Random Generation** | | | | |
| C_GenerateRandom | Yes | Yes | Yes | Yes |
| **Session Management** | | | | |
| Concurrent sessions | Yes (16+) | Yes (32+) | Yes | Yes (16+) |
| RW sessions | Yes | Yes | Yes | Yes |
| **FIPS 140 Level** | Level 3 | Level 3 | N/A (2) | Level 3 |

Notes:
1. Post-quantum algorithms (ML-DSA, ML-KEM): firmware-dependent support for hardware HSMs. Available via software (synta-certificate PrivateKeyBuilder) when HSM does not support them natively.
2. Utimaco CKM_RSA_PKCS_OAEP: supported with SHA-256 MGF only. SHA-384/SHA-512 MGF requires firmware >= 5.2.
3. Kryoptic is a software token for development and testing. Not FIPS-validated.

## Per-Vendor Configuration

### Entrust nShield Connect / Solo

```toml
[hsm]
library = "/opt/nfast/toolkits/pkcs11/libcknfast.so"
token_label = "kipuka-production"
pin_env = "KIPUKA_HSM_PIN"
```

**Prerequisites:**
- nShield Security World created and initialized
- `module` command available in PATH
- Application partition created for kipuka
- For HA: nShield Connect with multiple module support

**Environment variables:**
- `NFAST_HOME=/opt/nfast` (usually pre-set by nShield installation)
- `CKNFAST_OVERRIDE_SECURITY_ASSURANCES` -- do NOT set in production

**Known limitations:**
- Maximum object label length: 32 characters
- Session timeout: configurable via Security World settings
- Key export requires module-protected (OCS) key authorization

**Key generation:**
```bash
# Generate RSA key pair
/opt/nfast/bin/generatekey pkcs11 \
  --protect=module \
  --type=RSA --size=4096 \
  --plainname=kipuka-ca-rsa \
  --nvram=no

# Generate EC key pair
/opt/nfast/bin/generatekey pkcs11 \
  --protect=module \
  --type=EC --curve=NISTP384 \
  --plainname=kipuka-ca-ec
```

### Utimaco CryptoServer Se / CP5

```toml
[hsm]
library = "/usr/lib/libcs_pkcs11_R3.so"
slot = 0
pin_env = "KIPUKA_HSM_PIN"
```

**Prerequisites:**
- CryptoServer administration tools installed
- Device initialized with a Security Officer
- User created with appropriate key generation and signing permissions

**Configuration file** (`/etc/utimaco/cs_pkcs11_R3.cfg`):
```ini
[Global]
Logpath = /var/log/utimaco
Logfile = kipuka_pkcs11.log
Loglevel = 3

[CryptoServer]
Device = 192.168.1.100
Timeout = 30000
```

**Known limitations:**
- Firmware versions before 5.0 do not support CKM_ECDSA_SHA384
- Session limit depends on license (default: 32 concurrent)
- Network latency affects signing throughput (use local CryptoServer for high volume)

**Key generation:**
```bash
p11tool2 -l /usr/lib/libcs_pkcs11_R3.so \
  LoginUser=kipuka LoginPWD=$PIN \
  GenerateKeyPair=RSA Keysize=4096 \
  KeyLabel=kipuka-ca-rsa Modifiable=false Extractable=false
```

### Kryoptic (Development / Testing)

```toml
[hsm]
library = "/usr/lib/libkryoptic_pkcs11.so"
token_label = "kipuka-dev"
pin = "1234"  # OK for development only
```

**Prerequisites:**
- Kryoptic installed (`dnf install kryoptic` on Fedora/RHEL)
- Token initialized
- OpenSSL 3.2+ (required for post-quantum algorithm support)
- Container builds require clang (see Kryoptic Containerfile)

**Setup:**
```bash
# Initialize token
kryoptic-init --token-label kipuka-dev --pin 1234 --so-pin 12345678

# Generate test keys
pkcs11-tool --module /usr/lib/libkryoptic_pkcs11.so \
  --login --pin 1234 \
  --keypairgen --key-type EC:secp384r1 \
  --label "dev-ca-ec" --id 01

pkcs11-tool --module /usr/lib/libkryoptic_pkcs11.so \
  --login --pin 1234 \
  --keypairgen --key-type rsa:4096 \
  --label "dev-ca-rsa" --id 02
```

**Known limitations:**
- Software-only: no hardware protection for keys
- FIPS 140-3 status not asserted by kipuka: it depends on the version and
  operating configuration deployed. Use `[hsm].require_fips = "attested"` to
  require the token's own `CKO_VALIDATION` claim at startup.
- Token state stored on filesystem (default: `~/.local/share/kryoptic/`)
- Suitable for CI and development only

**Container build notes:**
- The Kryoptic Containerfile requires clang and OpenSSL 3.2+ for building
- Post-quantum algorithm support relies on OpenSSL 3.2+ cryptographic primitives

**CI integration:**
```bash
export KRYOPTIC_TOKEN_DIR=$(mktemp -d)
kryoptic-init --token-label ci-test --pin 1234 --so-pin 12345678
export KIPUKA_HSM_PIN=1234
cargo test --features hsm-tests
rm -rf "$KRYOPTIC_TOKEN_DIR"
```

### Thales Luna 7 (CSP11 / TCT)

```toml
[hsm]
library = "/usr/safenet/lunaclient/lib/libCryptoki2_64.so"
slot = 0
pin_env = "KIPUKA_HSM_PIN"
```

**Prerequisites:**
- Luna client software installed
- Network HSM registered and partition assigned
- Client certificate registered with the Luna appliance

**Configuration** (`/etc/Chrystoki.conf`):
```ini
Chrystoki2 = {
  LibUNIX64 = /usr/safenet/lunaclient/lib/libCryptoki2_64.so;
}
Luna = {
  DefaultTimeOut = 500000;
  PEDTimeout1 = 100000;
  PEDTimeout2 = 200000;
  KeypairGenTimeOut = 2700000;
}
LunaSA Client = {
  ServerName00 = luna-hsm.example.com;
  ServerPort00 = 1792;
  ServerCAFile00 = /usr/safenet/lunaclient/cert/server/luna-ca.pem;
  ClientCertFile00 = /usr/safenet/lunaclient/cert/client/client-cert.pem;
  ClientPrivKeyFile00 = /usr/safenet/lunaclient/cert/client/client-key.pem;
}
```

**Known limitations:**
- Luna Network HSM: network latency affects signing throughput
- Concurrent session limit depends on partition configuration (default: 16)
- For HA: use Luna HA groups (configured in `Chrystoki.conf`, transparent to kipuka)
- TCT (Trusted Connect Toolkit) variant has different library path:
  `/opt/thales/dpodclient/lib/libCryptoki2_64.so`

**Key generation:**
```bash
/usr/safenet/lunaclient/bin/cmu generatekeypair \
  -keyType=EC -curvetype=NISTP384 \
  -labelPublic=kipuka-ca-ec-pub -labelPrivate=kipuka-ca-ec-priv \
  -sign=true -verify=true -extractable=false
```

## Key Wrapping for /serverkeygen

Set `[hsm].serverkeygen = true` to generate EST subscriber keys inside the
token. It is off by default: a token configured for CA key protection is not
automatically put on the enrollment path, because a key-pair generation plus a
wrap per enrollment is markedly slower on a network HSM than generating in
software.

Subscriber keys use their own PKCS#11 template, deliberately distinct from CA
keys:

| Attribute | CA key | Subscriber key |
|-----------|--------|----------------|
| `CKA_TOKEN` | `true` | `false` — session-only, gone at logout |
| `CKA_SENSITIVE` | `true` | `true` |
| `CKA_EXTRACTABLE` | `false` (FCS_CKM.1) | `true` — may leave only via `C_WrapKey` |

A subscriber key cannot be non-extractable: EST `/serverkeygen` exists to give
the key to the client. Rather than relax the CA template, subscriber keys have
a separate code path (`kipuka_hsm::subscriber`).

| Method | Mechanism | Status |
|--------|-----------|--------|
| AES Key Wrap with padding | `CKM_AES_KEY_WRAP_KWP` (RFC 5649) | Implemented. The token generates a session AES-256 key-encryption key, wraps the subscriber private key with it, and the host undoes the wrap to obtain the PKCS#8. |
| RSA-OAEP | `CKM_RSA_PKCS_OAEP` | Not used. OAEP cannot carry a private key: an RSA-2048 key is ~1200 bytes against an OAEP capacity of ~190. |

### What the HSM does and does not protect here

EST delivers a PKCS#8 private key to the client, so the plaintext must exist in
host memory for as long as it takes to build the response. This is inherent to
server-side key generation, not an implementation shortcut. What the token
provides is that generation — the RNG and the key construction — happens inside
the validated module, which is what FCS_CKM.1 asks of key generation, and that
the key is never written to the token's persistent object store and never
crosses the PKCS#11 boundary in the clear. The unwrapped key is held in
`Zeroizing` and scrubbed once the response is built.

Post-quantum subscriber keys are refused on this path: no provider in the
supported set advertises ML-DSA or ML-KEM key-pair generation together with
wrap-out. They are served by the software path.

### Verification status

The RFC 5649 unwrap is checked in CI against the NIST CAVS KWP-AD vectors. The
PKCS#11 calls are **not** covered in CI, because Kryoptic requires OpenSSL 3.2
or later and the build container ships 3.0.13. `tests/hsm_serverkeygen.rs`
holds an ignored integration test for a real token; run it with
`KIPUKA_HSM_LIBRARY` set before relying on HSM-backed `/serverkeygen` in a
deployment.

## Testing Instructions

### Automated HSM tests

**Corrected 2026-12.** This section previously told you to run a cargo test
filtered on an "hsm-tests" feature, naming three per-operation tests (RSA
signing, ECDSA signing, key wrap). No such feature exists and no tests carry
those names, so all four commands failed — and `cargo test` exits 0 when a filter
matches nothing, so the two that did not name the missing feature looked like
a pass. Verifying a token against this document gave you nothing.

The real integration test is `tests/hsm_serverkeygen.rs`. It is `#[ignore]`d,
so it needs `--ignored`, and it skips with a `SKIP:` line rather than failing
if `KIPUKA_HSM_LIBRARY` is unset — read the output, do not trust the exit
code alone:

```bash
KIPUKA_HSM_LIBRARY=/usr/lib/libkryoptic_pkcs11.so \
KIPUKA_HSM_PIN=1234 \
KIPUKA_HSM_TOKEN_LABEL=kipuka-dev \
cargo test --test hsm_serverkeygen -- --ignored --nocapture
```

Mechanism support is not covered by any automated test against real hardware.
kipuka probes it from the token with `C_GetMechanismList` at startup and fails
closed, so the authoritative answer for your token is kipuka's own startup
log, not this document's tables.

### Manual verification

```bash
# List objects in the HSM token
pkcs11-tool --module $LIBRARY --login --pin $PIN --list-objects

# Test signing with the CA key
echo "test data" | pkcs11-tool --module $LIBRARY --login --pin $PIN \
  --sign --mechanism ECDSA-SHA384 --label kipuka-ca-ec

# Verify the PKCS#11 library is accessible
pkcs11-tool --module $LIBRARY --show-info
pkcs11-tool --module $LIBRARY --list-slots
pkcs11-tool --module $LIBRARY --list-mechanisms --slot 0
```
