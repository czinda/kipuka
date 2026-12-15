#!/usr/bin/env bash
# ── Provision Dogtag CA (+ KRA) and publish credentials for kipuka ─────
#
# Steps, in order:
#   1. Create and start a 389 Directory Server instance.
#   2. pkispawn the CA subsystem.
#   3. pkispawn the KRA subsystem, joining the CA's security domain.
#   4. Export the CA signing certificate and split the admin PKCS#12 into
#      the PEM certificate/key pair kipuka's [dogtag] section reads.
#   5. Run the instance in the foreground.
#
# Idempotent: an already-provisioned instance is started, not rebuilt, so
# restarting the container keeps the CA's keys and issued certificates.
#
# Everything here uses development passwords supplied through the
# environment.  This provisions a throwaway test CA, nothing more.
# ────────────────────────────────────────────────────────────────────────

set -euo pipefail

PKI_INSTANCE="${PKI_INSTANCE:-pki-tomcat}"
ADMIN_PW="${PKI_ADMIN_PASSWORD:-Secret.123}"
DS_PW="${PKI_DS_PASSWORD:-Secret.123}"
CLIENT_PW="${PKI_CLIENT_DB_PASSWORD:-Secret.123}"
SECURITY_DOMAIN="${PKI_SECURITY_DOMAIN:-KIPUKA-TEST}"
HTTPS_PORT="${PKI_HTTPS_PORT:-8443}"
HTTP_PORT="${PKI_HTTP_PORT:-8080}"
INSTALL_KRA="${PKI_INSTALL_KRA:-true}"
SHARED_DIR="${SHARED_DIR:-/shared}"

DS_INSTANCE="localhost"
DS_PORT=389

log() { printf '\n[dogtag] %s\n' "$*"; }
fail() { printf '\n[dogtag] ERROR: %s\n' "$*" >&2; exit 1; }

mkdir -p "${SHARED_DIR}"

# ── 1. Directory server ────────────────────────────────────────────────
# The CA and KRA use separate suffixes under one instance, matching
# contrib/beaker/pkispawn-{ca,kra}.cfg.  dscreate only needs the instance
# and a root suffix; pkispawn creates its own backends with
# pki_ds_create_new_db.
if [ ! -d "/etc/dirsrv/slapd-${DS_INSTANCE}" ]; then
    log "Creating 389 Directory Server instance '${DS_INSTANCE}'"
    cat > /tmp/ds.inf <<EOF
[general]
config_version = 2

[slapd]
instance_name = ${DS_INSTANCE}
port = ${DS_PORT}
root_dn = cn=Directory Manager
root_password = ${DS_PW}
self_sign_cert = False

[backend-userroot]
suffix = dc=kipuka,dc=test
sample_entries = no
create_suffix_entry = yes
EOF
    dscreate from-file /tmp/ds.inf || fail "dscreate failed"
    rm -f /tmp/ds.inf
else
    log "Directory Server instance already exists"
fi

log "Starting Directory Server"
# dsctl's start uses systemctl, which is not available here; ns-slapd is
# started directly and left in the background for pkispawn to use.
if ! pgrep -x ns-slapd >/dev/null 2>&1; then
    /usr/sbin/ns-slapd -D "/etc/dirsrv/slapd-${DS_INSTANCE}" \
        -i "/run/dirsrv/slapd-${DS_INSTANCE}.pid" \
        || fail "ns-slapd failed to start"
fi

log "Waiting for LDAP on ${DS_PORT}"
for _ in $(seq 1 60); do
    if ldapsearch -x -H "ldap://localhost:${DS_PORT}" -s base -b "" vendorName \
        >/dev/null 2>&1; then
        log "LDAP is up"
        break
    fi
    sleep 1
done
ldapsearch -x -H "ldap://localhost:${DS_PORT}" -s base -b "" vendorName \
    >/dev/null 2>&1 || fail "LDAP did not come up on port ${DS_PORT}"

# ── 2. CA subsystem ────────────────────────────────────────────────────
if [ ! -d "/var/lib/pki/${PKI_INSTANCE}/ca" ]; then
    log "Installing CA subsystem (pkispawn)"
    cat > /tmp/ca.cfg <<EOF
[DEFAULT]
pki_instance_name = ${PKI_INSTANCE}
pki_https_port = ${HTTPS_PORT}
pki_http_port = ${HTTP_PORT}

pki_admin_password = ${ADMIN_PW}
pki_client_database_password = ${CLIENT_PW}
pki_client_pkcs12_password = ${CLIENT_PW}

pki_ds_hostname = localhost
pki_ds_ldap_port = ${DS_PORT}
pki_ds_password = ${DS_PW}
pki_ds_bind_dn = cn=Directory Manager
pki_ds_base_dn = dc=ca,dc=kipuka,dc=test
pki_ds_create_new_db = True
pki_ds_remove_data = True

pki_security_domain_name = ${SECURITY_DOMAIN}

[CA]
pki_admin_nickname = PKI CA Administrator
pki_import_admin_cert = False

pki_ca_signing_nickname = ca_signing
pki_ca_signing_subject_dn = CN=Kipuka Dogtag Test CA,O=Kipuka Test,C=US
pki_ca_signing_key_size = 3072
pki_ca_signing_key_type = rsa
pki_ca_signing_signing_algorithm = SHA256withRSA

pki_ocsp_signing_nickname = ca_ocsp_signing
pki_ocsp_signing_subject_dn = CN=Kipuka Test CA OCSP Signing,O=Kipuka Test,C=US

pki_audit_signing_nickname = ca_audit_signing
pki_audit_signing_subject_dn = CN=Kipuka Test CA Audit Signing,O=Kipuka Test,C=US

pki_subsystem_subject_dn = CN=Kipuka Test CA Subsystem,O=Kipuka Test,C=US
pki_sslserver_subject_dn = CN=dogtag-ca,O=Kipuka Test,C=US

pki_serial_number_range_start = 1
pki_serial_number_range_end = 10000000
pki_request_number_range_start = 1
pki_request_number_range_end = 10000000
EOF
    pkispawn -s CA -f /tmp/ca.cfg -v || fail "pkispawn CA failed"
    rm -f /tmp/ca.cfg
    log "CA installed"
else
    log "CA subsystem already installed"
fi

# ── 3. KRA subsystem ───────────────────────────────────────────────────
# The KRA is what makes /serverkeygen archival real: it generates the
# subscriber key and escrows it, so kipuka never holds one.
if [ "${INSTALL_KRA}" = "true" ] && [ ! -d "/var/lib/pki/${PKI_INSTANCE}/kra" ]; then
    log "Installing KRA subsystem (pkispawn)"
    cat > /tmp/kra.cfg <<EOF
[DEFAULT]
pki_instance_name = ${PKI_INSTANCE}
pki_https_port = ${HTTPS_PORT}
pki_http_port = ${HTTP_PORT}

pki_admin_password = ${ADMIN_PW}
pki_client_database_password = ${CLIENT_PW}
pki_client_pkcs12_password = ${CLIENT_PW}

pki_ds_hostname = localhost
pki_ds_ldap_port = ${DS_PORT}
pki_ds_password = ${DS_PW}
pki_ds_bind_dn = cn=Directory Manager
pki_ds_base_dn = dc=kra,dc=kipuka,dc=test
pki_ds_create_new_db = True
pki_ds_remove_data = True

pki_security_domain_hostname = localhost
pki_security_domain_https_port = ${HTTPS_PORT}
pki_security_domain_password = ${ADMIN_PW}

[KRA]
pki_admin_cert_file = /root/.dogtag/${PKI_INSTANCE}/ca_admin.cert
pki_admin_nickname = PKI KRA Administrator
pki_import_admin_cert = True

pki_storage_nickname = kra_storage
pki_storage_subject_dn = CN=Kipuka Test KRA Storage,O=Kipuka Test,C=US

pki_transport_nickname = kra_transport
pki_transport_subject_dn = CN=Kipuka Test KRA Transport,O=Kipuka Test,C=US

pki_audit_signing_nickname = kra_audit_signing
pki_audit_signing_subject_dn = CN=Kipuka Test KRA Audit Signing,O=Kipuka Test,C=US

pki_subsystem_subject_dn = CN=Kipuka Test KRA Subsystem,O=Kipuka Test,C=US
EOF
    pkispawn -s KRA -f /tmp/kra.cfg -v || fail "pkispawn KRA failed"
    rm -f /tmp/kra.cfg
    log "KRA installed"
elif [ "${INSTALL_KRA}" = "true" ]; then
    log "KRA subsystem already installed"
fi

# ── 4. Publish credentials for kipuka ──────────────────────────────────
# kipuka's [dogtag] section wants three PEM files: the CA signing
# certificate as its trust anchor, and an agent certificate/key pair to
# authenticate to /ca/rest/agent/*.  pkispawn leaves the admin identity
# in a PKCS#12; the CA administrator is a member of the agent groups, so
# splitting that bundle yields usable agent credentials.
#
# This step is the one contrib/ansible never had, which is why the
# Dogtag backend could not previously be driven end to end.
log "Publishing credentials to ${SHARED_DIR}"

pki-server cert-export ca_signing \
    --cert-file "${SHARED_DIR}/dogtag-ca.pem" \
    -i "${PKI_INSTANCE}" \
    || fail "could not export the CA signing certificate"

ADMIN_P12="/root/.dogtag/${PKI_INSTANCE}/ca_admin_cert.p12"
if [ -f "${ADMIN_P12}" ]; then
    openssl pkcs12 -in "${ADMIN_P12}" -clcerts -nokeys \
        -passin "pass:${CLIENT_PW}" \
        -out "${SHARED_DIR}/agent.pem" \
        || fail "could not extract the agent certificate"
    openssl pkcs12 -in "${ADMIN_P12}" -nocerts -nodes \
        -passin "pass:${CLIENT_PW}" \
        -out "${SHARED_DIR}/agent.key" \
        || fail "could not extract the agent key"
    chmod 644 "${SHARED_DIR}/agent.pem" "${SHARED_DIR}/dogtag-ca.pem"
    chmod 600 "${SHARED_DIR}/agent.key"
else
    fail "admin PKCS#12 not found at ${ADMIN_P12}"
fi

log "Credentials published:"
openssl x509 -in "${SHARED_DIR}/dogtag-ca.pem" -noout -subject 2>/dev/null \
    | sed 's/^/  CA:    /'
openssl x509 -in "${SHARED_DIR}/agent.pem" -noout -subject 2>/dev/null \
    | sed 's/^/  agent: /'

# Mark readiness only once the credentials exist, so kipuka's healthcheck
# cannot start it against a half-provisioned CA.
touch "${SHARED_DIR}/.ready"

# ── 5. Serve ───────────────────────────────────────────────────────────
# pki-server run keeps tomcat in the foreground; the usual
# pki-tomcatd@.service wrapper needs systemd, which a container has not.
log "Starting ${PKI_INSTANCE} in the foreground (port ${HTTPS_PORT})"
exec pki-server run -i "${PKI_INSTANCE}"
