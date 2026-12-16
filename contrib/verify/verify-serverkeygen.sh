#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════
# Kipuka EST Server — /serverkeygen verification (RFC 7030 §4.4)
# ═══════════════════════════════════════════════════════════════════════
# Exercises server-side key generation end to end against a running
# kipuka.  The decisive check is that the private key kipuka returns is
# NOT the key in the submitted CSR: a server that merely signs the
# client's CSR would pass every status-code check and still be wrong.
#
# Requires a profile with [est].serverkeygen = true — see
# contrib/local-dev/kipuka-sskg.toml.  Against a profile where the
# endpoint is disabled, run with EXPECT_DISABLED=1 to assert the 403.
#
# Against a profile backed by an external CA, EXPECT_ISSUER asserts which
# CA actually signed the result.  Without it a silent fall back to
# kipuka's own signing key passes every other check in this script: the
# key is still server-generated, still fresh, and still bound to the
# certificate.  Only the issuer distinguishes the two.
#
# Usage:
#   ./verify-serverkeygen.sh
#   EXPECT_DISABLED=1 ./verify-serverkeygen.sh
#   EXPECT_ENCRYPTED=1 ./verify-serverkeygen.sh   # serverkeygen_encrypt_key = true
#   VERIFY_PROFILE=dogtag ./verify-serverkeygen.sh            # issuer asserted
#   EXPECT_ISSUER='My CA' ./verify-serverkeygen.sh            # any other CA
# ═══════════════════════════════════════════════════════════════════════

set -uo pipefail

# [est].serverkeygen is false by default, so the sqlite profile cannot
# serve this endpoint; name the profile that can in the start hint.
# Set before sourcing: common.sh applies its own default to an unset
# VERIFY_PROFILE, so assigning after it would always lose to "sqlite".
VERIFY_PROFILE="${VERIFY_PROFILE:-sskg}"

source "$(dirname "$0")/common.sh"

BOUNDARY="estServerKeyGenBoundary"
EXPECT_DISABLED="${EXPECT_DISABLED:-0}"
EXPECT_ENCRYPTED="${EXPECT_ENCRYPTED:-0}"

# The dogtag profile exists to prove issuance goes through Dogtag, so it
# asserts the issuer by default.  The DN is the one contrib/dogtag's
# entrypoint gives pki_ca_signing_subject_dn; override for another CA.
if [[ "${VERIFY_PROFILE}" == "dogtag" ]]; then
    EXPECT_ISSUER="${EXPECT_ISSUER:-Kipuka Dogtag Test CA}"
fi
EXPECT_ISSUER="${EXPECT_ISSUER:-}"

echo "═══════════════════════════════════════════════════════════════"
echo " /serverkeygen — RFC 7030 §4.4 server-side key generation"
echo "═══════════════════════════════════════════════════════════════"
require_server

# ── Helpers ─────────────────────────────────────────────────────────────

# fresh_auth — OTP tokens are single-use (max_usage = 1), so every request
# needs its own.  Falls back to the admin bearer token where OTP issuance
# is unavailable.  Populates the global AUTH array.
fresh_auth() {
    local body token
    body=$(generate_otp "sskg-test-client")
    token=$(json_field "$body" "token")
    if [[ -n "$token" ]]; then
        AUTH=(-u "sskg-test-client:${token}")
    else
        AUTH=("${ADMIN_AUTH[@]}")
    fi
}

# post_serverkeygen <b64-csr> <outfile> [header-dump-file]
# Echoes the HTTP status; writes the raw body to <outfile> and, when a
# third argument is given, the response headers to that file.  Mints a
# fresh credential for each call.
post_serverkeygen() {
    local b64_csr="$1" out="$2" hdr="${3:-/dev/null}"
    fresh_auth
    # Encrypted delivery addresses the EnvelopedData to the requester's
    # certificate, so the request has to present one; kipuka refuses with
    # 403 rather than silently falling back to cleartext.
    local -a client=()
    if [[ "$EXPECT_ENCRYPTED" == "1" && -r "$AGENT_CERT" && -r "$AGENT_KEY" ]]; then
        client=(--cert "$AGENT_CERT" --key "$AGENT_KEY")
    fi
    curl -sk --cacert "$CA_CERT" "${client[@]}" "${AUTH[@]}" \
        -X POST "$EST_URL/serverkeygen" \
        -H "Content-Type: application/pkcs10" \
        -H "Content-Transfer-Encoding: base64" \
        --data-binary "$b64_csr" \
        -D "$hdr" \
        -o "$out" -w "%{http_code}"
}

# part_body <multipart-file> <part-index 1|2> — base64 payload of one MIME part
part_body() {
    python3 - "$1" "$2" "$BOUNDARY" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
idx, boundary = int(sys.argv[2]), sys.argv[3]
parts = [p for p in raw.split("--" + boundary) if p.strip() and not p.startswith("--")]
if len(parts) < idx:
    sys.exit(1)
head, _, body = parts[idx - 1].partition("\r\n\r\n")
print("".join(body.split()))
PY
}

# part_content_type <multipart-file> <part-index>
part_content_type() {
    python3 - "$1" "$2" "$BOUNDARY" <<'PY'
import sys, re
raw = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
idx, boundary = int(sys.argv[2]), sys.argv[3]
parts = [p for p in raw.split("--" + boundary) if p.strip() and not p.startswith("--")]
if len(parts) < idx:
    sys.exit(1)
head = parts[idx - 1].split("\r\n\r\n", 1)[0]
m = re.search(r"(?im)^Content-Type:\s*(.+?)\s*$", head)
print(m.group(1) if m else "")
PY
}

# spki_fingerprint_from_key <pkcs8-der> — SHA-256 over the SubjectPublicKeyInfo
spki_fingerprint_from_key() {
    openssl pkey -inform DER -in "$1" -pubout -outform DER 2>/dev/null |
        openssl dgst -sha256 -r 2>/dev/null | cut -d' ' -f1
}

# spki_fingerprint_from_csr <csr-pem>
spki_fingerprint_from_csr() {
    openssl req -in "$1" -pubkey -noout 2>/dev/null |
        openssl pkey -pubin -pubout -outform DER 2>/dev/null |
        openssl dgst -sha256 -r 2>/dev/null | cut -d' ' -f1
}

# ── Build a template CSR (RSA) ─────────────────────────────────────────
section "Request setup"

CSR_KEY="$TMPDIR/csr-rsa-key.pem"
CSR_PEM="$TMPDIR/csr-rsa.pem"
openssl req -new -nodes -newkey rsa:2048 -keyout "$CSR_KEY" -out "$CSR_PEM" \
    -subj "/CN=sskg-rsa.kipuka.test/O=Kipuka Test" 2>/dev/null
B64_CSR=$(openssl req -in "$CSR_PEM" -outform DER 2>/dev/null | base64 | tr -d '\n')
check_true "template CSR generated" test -s "$CSR_PEM"

AUTH=()
fresh_auth
if [[ "${AUTH[0]}" == "-u" ]]; then
    echo "  auth: OTP (minted fresh per request — tokens are single-use)"
else
    echo "  auth: admin bearer (OTP issuance unavailable)"
fi

# ── Disabled-endpoint contract ─────────────────────────────────────────
if [[ "$EXPECT_DISABLED" == "1" ]]; then
    section "Endpoint disabled"
    code=$(post_serverkeygen "$B64_CSR" "$TMPDIR/disabled.out")
    # A disabled optional endpoint is a policy refusal, not a malformed
    # request: 403, never 400 (and never 501, which would advertise it as
    # unimplemented).
    check_exact "disabled /serverkeygen returns 403 Forbidden" "$code" "403"
    summary
fi

# ── Core: the key must be server-generated ─────────────────────────────
section "Server-side key generation"

BODY="$TMPDIR/sskg.multipart"
HDR="$TMPDIR/sskg.headers"
code=$(post_serverkeygen "$B64_CSR" "$BODY" "$HDR")
check_exact "POST /serverkeygen" "$code" "200"

if [[ "$code" != "200" ]]; then
    echo "  response body:"
    head -c 400 "$BODY" | sed 's/^/    /'
    summary
fi

CT=$(grep -i '^content-type:' "$HDR" | tr -d '\r')
echo "  $CT"
check_true "response is multipart/mixed" grep -qi "multipart/mixed" <<<"$CT"
check_true "boundary is advertised" grep -qi "boundary=" <<<"$CT"

cert_ct=$(part_content_type "$BODY" 1)
key_ct=$(part_content_type "$BODY" 2)
echo "  part 1: ${cert_ct:-<none>}"
echo "  part 2: ${key_ct:-<none>}"
check_true "part 1 is a certs-only PKCS#7" grep -qi "pkcs7-mime" <<<"$cert_ct"

# Certificate part must parse and chain to the CA.
part_body "$BODY" 1 | base64 -d > "$TMPDIR/cert.p7" 2>/dev/null
check_true "certificate part parses as PKCS#7" \
    openssl pkcs7 -inform DER -in "$TMPDIR/cert.p7" -print_certs -noout
openssl pkcs7 -inform DER -in "$TMPDIR/cert.p7" -print_certs \
    -out "$TMPDIR/issued.pem" 2>/dev/null

# ── Key part ───────────────────────────────────────────────────────────
part_body "$BODY" 2 | base64 -d > "$TMPDIR/key.bin" 2>/dev/null
check_true "key part is non-empty" test -s "$TMPDIR/key.bin"

if [[ "$EXPECT_ENCRYPTED" == "1" ]]; then
    section "Encrypted key delivery"
    check_true "key part is CMS EnvelopedData" \
        grep -qi "smime-type=server-generated-key" <<<"$key_ct"
    # Decrypt with the requester's own certificate and key.
    if [[ -r "$AGENT_CERT" && -r "$AGENT_KEY" ]]; then
        openssl cms -decrypt -inform DER -in "$TMPDIR/key.bin" \
            -recip "$AGENT_CERT" -inkey "$AGENT_KEY" \
            -out "$TMPDIR/key.der" 2>/dev/null
        check_true "EnvelopedData decrypts for the requester" test -s "$TMPDIR/key.der"
    else
        skip_test "EnvelopedData decrypt" "no requester cert/key at $AGENT_CERT"
        cp "$TMPDIR/key.bin" "$TMPDIR/key.der"
    fi
else
    check_true "key part is cleartext application/pkcs8" \
        grep -qi "application/pkcs8" <<<"$key_ct"
    cp "$TMPDIR/key.bin" "$TMPDIR/key.der"
fi

check_true "key part parses as PKCS#8 PrivateKeyInfo" \
    openssl pkey -inform DER -in "$TMPDIR/key.der" -noout

# ── THE decisive assertion ─────────────────────────────────────────────
section "Key provenance"

csr_fp=$(spki_fingerprint_from_csr "$CSR_PEM")
key_fp=$(spki_fingerprint_from_key "$TMPDIR/key.der")
echo "  CSR public key : ${csr_fp:0:32}…"
echo "  returned key   : ${key_fp:0:32}…"

if [[ -z "$key_fp" ]]; then
    echo -e "  ${RED}FAIL${NC} returned key has no recoverable public key"
    ((failed++))
elif [[ "$csr_fp" == "$key_fp" ]]; then
    echo -e "  ${RED}FAIL${NC} returned key IS the CSR key — kipuka signed the client's"
    echo "         CSR instead of generating a key (RFC 7030 §4.4 violation)"
    ((failed++))
else
    echo -e "  ${GREEN}PASS${NC} returned key differs from the CSR key (server-generated)"
    ((passed++))
fi

# The issued certificate must carry the generated key, not the CSR key.
cert_fp=$(openssl x509 -in "$TMPDIR/issued.pem" -pubkey -noout 2>/dev/null |
    openssl pkey -pubin -pubout -outform DER 2>/dev/null |
    openssl dgst -sha256 -r 2>/dev/null | cut -d' ' -f1)
if [[ -n "$cert_fp" ]]; then
    check_true "issued certificate binds the generated key" \
        test "$cert_fp" = "$key_fp"
else
    skip_test "certificate/key binding" "could not read the issued certificate"
fi

# ── Issuer provenance ───────────────────────────────────────────────────
# Which CA signed this is not implied by anything checked above.  A server
# that generated a fresh key and then signed the certificate itself, having
# failed to reach the configured external CA, satisfies every preceding
# assertion.  Compare the issuer DN, and fail loudly rather than skip when
# it cannot be read: an unreadable issuer is not a passing result.
if [[ -n "$EXPECT_ISSUER" ]]; then
    issuer=$(openssl x509 -in "$TMPDIR/issued.pem" -noout -issuer 2>/dev/null |
        sed 's/^issuer=//')
    if [[ -z "$issuer" ]]; then
        echo -e "  ${RED}FAIL${NC} issued certificate carries no readable issuer"
        ((failed++))
    elif [[ "$issuer" == *"$EXPECT_ISSUER"* ]]; then
        echo -e "  ${GREEN}PASS${NC} issued by the expected CA: $issuer"
        ((passed++))
    else
        echo -e "  ${RED}FAIL${NC} wrong issuer — kipuka may have signed this itself"
        echo "         expected to contain: $EXPECT_ISSUER"
        echo "         got:                 $issuer"
        ((failed++))
    fi
else
    skip_test "issuer provenance" "EXPECT_ISSUER not set for profile ${VERIFY_PROFILE}"
fi

# Two requests must not return the same key.
BODY2="$TMPDIR/sskg2.multipart"
code=$(post_serverkeygen "$B64_CSR" "$BODY2")
if [[ "$code" == "200" ]]; then
    part_body "$BODY2" 2 | base64 -d > "$TMPDIR/key2.bin" 2>/dev/null
    if [[ "$EXPECT_ENCRYPTED" == "1" && -r "$AGENT_KEY" ]]; then
        openssl cms -decrypt -inform DER -in "$TMPDIR/key2.bin" \
            -recip "$AGENT_CERT" -inkey "$AGENT_KEY" -out "$TMPDIR/key2.der" 2>/dev/null
    else
        cp "$TMPDIR/key2.bin" "$TMPDIR/key2.der"
    fi
    key2_fp=$(spki_fingerprint_from_key "$TMPDIR/key2.der")
    check_true "a second request returns a different key" \
        test -n "$key2_fp" -a "$key_fp" != "$key2_fp"
else
    skip_test "key freshness across requests" "second request returned $code"
fi

# ── Key type is honoured, not downgraded ───────────────────────────────
section "Key type negotiation"

# An EC P-384 template must come back as EC P-384.  The pre-fix handler
# mapped every unrecognised SPKI to RSA-2048.
EC_KEY="$TMPDIR/csr-ec-key.pem"
EC_CSR="$TMPDIR/csr-ec.pem"
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
    -keyout "$EC_KEY" -out "$EC_CSR" \
    -subj "/CN=sskg-ec.kipuka.test/O=Kipuka Test" 2>/dev/null
B64_EC=$(openssl req -in "$EC_CSR" -outform DER 2>/dev/null | base64 | tr -d '\n')

EC_BODY="$TMPDIR/sskg-ec.multipart"
code=$(post_serverkeygen "$B64_EC" "$EC_BODY")
if [[ "$code" == "200" ]]; then
    part_body "$EC_BODY" 2 | base64 -d > "$TMPDIR/ec-key.bin" 2>/dev/null
    if [[ "$EXPECT_ENCRYPTED" == "1" && -r "$AGENT_KEY" ]]; then
        openssl cms -decrypt -inform DER -in "$TMPDIR/ec-key.bin" \
            -recip "$AGENT_CERT" -inkey "$AGENT_KEY" -out "$TMPDIR/ec-key.der" 2>/dev/null
    else
        cp "$TMPDIR/ec-key.bin" "$TMPDIR/ec-key.der"
    fi
    # openssl pkey reports the algorithm family and, for EC, the curve.
    keytext=$(openssl pkey -inform DER -in "$TMPDIR/ec-key.der" -noout -text 2>/dev/null)
    curve=$(grep -i -m1 'NIST CURVE\|ASN1 OID' <<<"$keytext" | sed 's/^ *//')
    echo "  returned: ${curve:-<unreadable>}"
    check_true "EC template does not come back as RSA" \
        bash -c '! grep -qi "^RSA\|rsaEncryption\|Private-Key: (2048 bit, 2 primes)" <<<"$1"' _ "$keytext"
    check_true "EC P-384 template yields a P-384 key" \
        grep -qiE 'P-384|secp384r1' <<<"$keytext"
else
    check_exact "EC P-384 template accepted" "$code" "200"
fi

summary
