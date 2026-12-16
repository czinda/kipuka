#!/usr/bin/env bash
# ── Provision Dogtag CA (+ KRA) and publish credentials for kipuka ─────
#
# Steps, in order:
#   1. Create and start a 389 Directory Server instance.
#   2. pkispawn the CA subsystem.
#   3. Start the instance, then pkispawn the KRA subsystem into it.
#   4. Export the CA signing certificate and split the admin PKCS#12 into
#      the PEM certificate/key pair kipuka's [dogtag] section reads.
#   5. Run the instance in the foreground.
#
# Idempotent: an already-provisioned instance is started, not rebuilt, so
# restarting the container keeps the CA's keys and issued certificates.
#
# ── Running pkispawn without systemd ───────────────────────────────────
# pkispawn drives the instance through systemd, which a container has not
# ("System has not been booted with systemd as init system").  Three of
# its deployment steps have to be steered around, each by a supported
# configuration flag or by doing systemd's job ourselves:
#
#   a. pki_systemd_service_create = False, in the [Tomcat] section
#      Skips the unit file, the drop-in overrides and the
#      `systemctl daemon-reload` in instance_layout.py, which are wrapped
#      in `if config.str2bool(mdict['pki_systemd_service_create'])`.
#
#      It is set under [Tomcat] because that is where default.cfg sets
#      it.  pkispawn merges default.cfg and this file into one
#      ConfigParser, then flattens it in flatten_master_dict():
#
#          mdict.update(dict(main_config.items('DEFAULT')))
#          mdict.update(dict(main_config.items('Tomcat')))
#          mdict.update(dict(main_config.items(subsystem_type)))
#
#      Setting it under [DEFAULT] also ends up False, because the
#      subsystem step's items() carries DEFAULT values as fallbacks and
#      default.cfg's [CA]/[KRA] do not set this key -- but only after the
#      [Tomcat] step has flipped it to True in between.  Setting it in
#      [Tomcat] overrides default.cfg's value directly instead of
#      depending on that fallback order.
#
#   b. pki_{cert,request,key}_id_generator = random, per subsystem section
#      The configuration scriptlet starts the server mid-install when a
#      subsystem uses the *legacy* ID generator, to hand out serial number
#      ranges over HTTP, and that `instance.start()` is not behind the
#      flag in (a).  Random IDs need no range allocation and no running
#      server.  Dogtag 11.6 and 11.7 already default these to random, in
#      [CA] and [KRA]; they are repeated in the matching sections here so
#      the guarantee does not depend on a distribution's default.
#
#   c. Start the instance ourselves before the KRA.
#      The KRA is the second subsystem in the instance, so it takes the
#      configuration scriptlet's `else` branch, which calls
#      `subsystem.enable(wait=True)` and `wait_for_startup()` — it deploys
#      the webapp into a *live* Tomcat and polls until it answers.  It also
#      joins the CA's security domain over HTTPS.  Both need the CA
#      serving, so `pki-server run` is started in the background for the
#      KRA install and replaced by the foreground instance in step 5.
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

# The CA's SSL server certificate is issued for this name and the KRA
# reaches the security domain by it, so the two cannot be allowed to
# drift: joining over "localhost" failed verification against a
# CN=dogtag-ca certificate ("certificate is not valid for 'localhost'").
# compose.dogtag.yaml sets the container's hostname to dogtag-ca, which
# is also the name kipuka uses in [dogtag].ca_url.
CA_HOSTNAME="${PKI_CA_HOSTNAME:-$(hostname)}"

log() { printf '\n[dogtag] %s\n' "$*"; }
fail() { printf '\n[dogtag] ERROR: %s\n' "$*" >&2; exit 1; }

SERVER_PID=""

# Start the instance in the background and wait for the CA to answer.
# Used only to host the KRA install (see (c) in the header); step 5
# replaces it with a foreground instance.
start_server_bg() {
    log "Starting ${PKI_INSTANCE} in the background for the KRA install"

    # Capture the server's own output.  Interleaved with the rest of
    # compose's log it is easy to lose, and reporting only "exited while
    # starting" throws away the one thing needed to tell a bad argument
    # from a missing runuser, an unusable NSS database or a port clash.
    # The log is echoed on failure and its path is always named.
    local runlog="${SERVER_LOG:-/tmp/pki-server-run.log}"
    : > "${runlog}"

    # `pki-server run` takes the instance as a positional argument; -i is
    # rejected ("run: error: unrecognized arguments: -i").  Other
    # subcommands, such as cert-export, do take -i.
    pki-server run "${PKI_INSTANCE}" >>"${runlog}" 2>&1 &
    SERVER_PID=$!

    local status_url="https://localhost:${HTTPS_PORT}/ca/admin/ca/getStatus"
    for _ in $(seq 1 "${PKI_STARTUP_TIMEOUT:-180}"); do
        if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
            SERVER_PID=""
            printf '\n[dogtag] ---- pki-server run output (%s) ----\n' \
                "${runlog}" >&2
            sed 's/^/  | /' "${runlog}" >&2
            printf '[dogtag] ---- end of output ----\n' >&2
            fail "the PKI server exited while starting"
        fi
        # getStatus answers XML (<Status>running</Status>) by default and
        # JSON when asked; match either.
        if curl -sk --max-time 5 "${status_url}" 2>/dev/null \
            | grep -qi 'running'; then
            log "CA is answering on ${HTTPS_PORT} (server log: ${runlog})"
            return 0
        fi
        sleep 1
    done

    printf '\n[dogtag] ---- pki-server run output (%s) ----\n' "${runlog}" >&2
    tail -n 60 "${runlog}" | sed 's/^/  | /' >&2
    printf '[dogtag] ---- end of output ----\n' >&2
    fail "the CA did not come up on port ${HTTPS_PORT}"
}

stop_server_bg() {
    [ -n "${SERVER_PID}" ] || return 0
    log "Stopping the background instance"

    # `pki-server run` is a Python wrapper that waits on a Java child it
    # starts through `runuser -u pkiuser`.  Signalling only the wrapper
    # leaves Tomcat holding 8443, and step 5's foreground instance then
    # cannot bind, so take the child down as well and wait for the port.
    local catalina="catalina.base=/var/lib/pki/${PKI_INSTANCE}"
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
    pkill -f "${catalina}" 2>/dev/null || true

    for _ in $(seq 1 30); do
        pgrep -f "${catalina}" >/dev/null 2>&1 || break
        sleep 1
    done
    if pgrep -f "${catalina}" >/dev/null 2>&1; then
        log "Tomcat did not exit; sending SIGKILL"
        pkill -9 -f "${catalina}" 2>/dev/null || true
        sleep 2
    fi

    SERVER_PID=""
}

mkdir -p "${SHARED_DIR}"

# Print the entrypoint's own fingerprint.  podman reuses an existing
# image unless --build is passed, so a fix to this file can sit in the
# repository while the container keeps running the previous copy; that
# is invisible in the log without a marker like this one.
log "entrypoint $(sha256sum "$0" 2>/dev/null | cut -c1-12), dogtag-pki $(rpm -q --qf '%{VERSION}-%{RELEASE}' dogtag-pki 2>/dev/null || echo unknown)"

# ── 1. Directory server ────────────────────────────────────────────────
# The CA and KRA use separate suffixes under one instance, matching
# contrib/beaker/pkispawn-{ca,kra}.cfg.  dscreate only needs the instance
# and a root suffix; pkispawn creates its own backends with
# pki_ds_create_new_db.
DS_CONF="/etc/dirsrv/slapd-${DS_INSTANCE}"
DS_DB="/var/lib/dirsrv/slapd-${DS_INSTANCE}"

# 389-ds keeps its configuration under /etc/dirsrv and its LDAP database
# under /var/lib/dirsrv.  If only the first is on a volume, a recreated
# container finds an instance that claims to exist with no database
# behind it, and ns-slapd exits.  compose.dogtag.yaml now persists both;
# this handles a volume set created before it did.
#
# The CA's certificate repository, requests and security domain live in
# that database, so a CA in /var/lib/pki without it holds keys and no
# records.  Both are cleared together rather than left half-present:
# this is a throwaway test CA, and a silent empty repository would be
# worse than reinstalling.
if [ -d "${DS_CONF}" ] && [ ! -d "${DS_DB}" ]; then
    log "DS configuration exists but its database is missing" \
        "(${DS_DB}); the instance and any CA installed against it are" \
        "being removed so both are rebuilt together"
    rm -rf "${DS_CONF}" \
           "/var/log/dirsrv/slapd-${DS_INSTANCE}" \
           "/var/lib/pki/${PKI_INSTANCE}" \
           "/etc/sysconfig/pki/tomcat/${PKI_INSTANCE}" \
           "/etc/sysconfig/${PKI_INSTANCE}" \
           "/var/log/pki/${PKI_INSTANCE}"
fi

if [ ! -d "${DS_CONF}" ]; then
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
#
# Its own output and the instance's error log are echoed on failure: a
# bare "ns-slapd failed to start" does not distinguish a missing
# database from a port clash or a bad dse.ldif.
DS_LOG="${DS_LOG:-/tmp/ns-slapd-start.log}"
if ! pgrep -x ns-slapd >/dev/null 2>&1; then
    mkdir -p "/run/dirsrv"
    if ! /usr/sbin/ns-slapd -D "${DS_CONF}" \
            -i "/run/dirsrv/slapd-${DS_INSTANCE}.pid" \
            >"${DS_LOG}" 2>&1; then
        printf '\n[dogtag] ---- ns-slapd output (%s) ----\n' "${DS_LOG}" >&2
        sed 's/^/  | /' "${DS_LOG}" >&2
        if [ -f "/var/log/dirsrv/slapd-${DS_INSTANCE}/errors" ]; then
            printf '[dogtag] ---- last 30 lines of the instance error log ----\n' >&2
            tail -n 30 "/var/log/dirsrv/slapd-${DS_INSTANCE}/errors" \
                | sed 's/^/  | /' >&2
        fi
        printf '[dogtag] ---- end of output ----\n' >&2
        fail "ns-slapd failed to start"
    fi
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
    # A pkispawn that failed part-way leaves the instance behind without
    # the CA subsystem.  The next run then logs "Reusing ..." for every
    # file it would have created and carries on over the wreckage, which
    # buries the original failure.  Clear the remains first.  Safe here:
    # reaching this branch means the CA subsystem was never completed,
    # and this is a throwaway test CA on a named volume.
    if [ -d "/var/lib/pki/${PKI_INSTANCE}" ]; then
        log "Clearing a partially installed instance from an earlier run"
        pkidestroy -s CA -i "${PKI_INSTANCE}" --force --remove-logs \
            >/dev/null 2>&1 || true
        rm -rf "/var/lib/pki/${PKI_INSTANCE}" \
               "/etc/sysconfig/pki/tomcat/${PKI_INSTANCE}" \
               "/etc/sysconfig/${PKI_INSTANCE}" \
               "/var/log/pki/${PKI_INSTANCE}"
    fi

    log "Installing CA subsystem (pkispawn)"
    cat > /tmp/ca.cfg <<EOF
[DEFAULT]
pki_instance_name = ${PKI_INSTANCE}
pki_https_port = ${HTTPS_PORT}
pki_http_port = ${HTTP_PORT}

pki_admin_password = ${ADMIN_PW}
pki_client_database_password = ${CLIENT_PW}
pki_client_pkcs12_password = ${CLIENT_PW}

# pki_ds_hostname/pki_ds_ldap_port are deprecated and were being
# ignored: pkispawn logged "Connecting to LDAP server at
# ldap://dogtag-ca:389" while they said localhost, so the value came
# from the pki_ds_url default, not from here.
pki_ds_url = ldap://${CA_HOSTNAME}:${DS_PORT}
pki_ds_password = ${DS_PW}
pki_ds_bind_dn = cn=Directory Manager
pki_ds_base_dn = dc=ca,dc=kipuka,dc=test
pki_ds_create_new_db = True
pki_ds_remove_data = True

pki_security_domain_name = ${SECURITY_DOMAIN}

[Tomcat]
# No systemd in a container: skips the unit file and daemon-reload.
# This MUST live in [Tomcat], not [DEFAULT] -- see (a) in the header.
pki_systemd_service_create = False

[CA]
# Random IDs need no serial-range allocation, so the installer never
# starts the server to hand ranges out over HTTP.  See (b) in the header.
# These belong in [CA] for the same precedence reason as above.
pki_cert_id_generator = random
pki_request_id_generator = random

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
pki_sslserver_subject_dn = CN=${CA_HOSTNAME},O=Kipuka Test,C=US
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
    # The KRA joins the CA's security domain over HTTPS and is deployed
    # into a live Tomcat, so the CA has to be serving first.  See (c).
    start_server_bg

    log "Installing KRA subsystem (pkispawn)"
    cat > /tmp/kra.cfg <<EOF
[DEFAULT]
pki_instance_name = ${PKI_INSTANCE}
pki_https_port = ${HTTPS_PORT}
pki_http_port = ${HTTP_PORT}

pki_admin_password = ${ADMIN_PW}
pki_client_database_password = ${CLIENT_PW}
pki_client_pkcs12_password = ${CLIENT_PW}

# pki_ds_hostname/pki_ds_ldap_port are deprecated and were being
# ignored: pkispawn logged "Connecting to LDAP server at
# ldap://dogtag-ca:389" while they said localhost, so the value came
# from the pki_ds_url default, not from here.
pki_ds_url = ldap://${CA_HOSTNAME}:${DS_PORT}
pki_ds_password = ${DS_PW}
pki_ds_bind_dn = cn=Directory Manager
pki_ds_base_dn = dc=kra,dc=kipuka,dc=test
pki_ds_create_new_db = True
pki_ds_remove_data = True

pki_security_domain_hostname = ${CA_HOSTNAME}
pki_security_domain_https_port = ${HTTPS_PORT}
pki_security_domain_password = ${ADMIN_PW}

[Tomcat]
pki_systemd_service_create = False

[KRA]
pki_key_id_generator = random
pki_request_id_generator = random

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
    if ! pkispawn -s KRA -f /tmp/kra.cfg -v; then
        stop_server_bg
        fail "pkispawn KRA failed"
    fi
    rm -f /tmp/kra.cfg
    log "KRA installed"
    stop_server_bg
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
# Any instance started for the KRA install was stopped above, so this
# exec leaves exactly one Tomcat, as the container's main process, which
# is what makes `podman stop` shut the CA down cleanly.
stop_server_bg
log "Starting ${PKI_INSTANCE} in the foreground (port ${HTTPS_PORT})"
exec pki-server run "${PKI_INSTANCE}"
