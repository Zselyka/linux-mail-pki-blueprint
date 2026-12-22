#!/usr/bin/env bash
# =============================================================================
# Reproducible Internal OpenSSL Root CA & Mail Server PKI Provisioner
# Target OS: Rocky Linux 9 (OpenSSL 3.x)
#
# Generates:
#   1. 4096-bit RSA Internal Root CA key (chmod 600) & X.509 v3 Root CA cert
#   2. 2048-bit RSA Mail server key (chmod 640, group-readable by Postfix) & CSR
#   3. X.509 v3 leaf certificate with SANs (DNS + IP) signed by the Internal CA
#   4. Fullchain bundle (leaf + CA) for Postfix & Dovecot
#   5. Optional 2048-bit Diffie-Hellman parameters for Dovecot (--with-dhparam)
#
# Usage:
#   sudo MAIL_FQDN=mail.lab.internal MAIL_DOMAIN=lab.internal \
#        MAIL_IP=192.168.200.5 ./openssl-ca-init.sh [--with-dhparam] [--force]
# =============================================================================

set -euo pipefail

# Restrict newly created file permissions by default
umask 077

# --- Parameterized Configuration (override via environment variables) ---
PKI_ROOT="${PKI_ROOT:-/etc/pki/mail-lab}"
MAIL_FQDN="${MAIL_FQDN:-mail.lab.internal}"
MAIL_DOMAIN="${MAIL_DOMAIN:-lab.internal}"
MAIL_IP="${MAIL_IP:-192.168.200.5}"
ORG_NAME="${ORG_NAME:-Lab Internal PKI}"
COUNTRY="${COUNTRY:-MY}"
STATE="${STATE:-Kuala Lumpur}"
LOCALITY="${LOCALITY:-Bukit Jalil}"
CA_DAYS="${CA_DAYS:-1825}"
CERT_DAYS="${CERT_DAYS:-397}"
CA_KEY_BITS="${CA_KEY_BITS:-4096}"
SERVER_KEY_BITS="${SERVER_KEY_BITS:-2048}"
POSTFIX_GROUP="${POSTFIX_GROUP:-postfix}"
DOVECOT_DH_PATH="${DOVECOT_DH_PATH:-/etc/dovecot/dh.pem}"

WITH_DHPARAM=false
FORCE=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --with-dhparam   Generate 2048-bit Diffie-Hellman parameters at \$DOVECOT_DH_PATH
  --force          Overwrite existing CA and server key material in \$PKI_ROOT
  -h, --help       Display this help message

Environment Overrides:
  PKI_ROOT         Default: /etc/pki/mail-lab
  MAIL_FQDN        Default: mail.lab.internal
  MAIL_DOMAIN      Default: lab.internal
  MAIL_IP          Default: 192.168.200.5
  POSTFIX_GROUP    Default: postfix
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-dhparam) WITH_DHPARAM=true; shift ;;
    --force)        FORCE=true; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              echo "[ERROR] Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

command -v openssl >/dev/null 2>&1 || {
  echo "[ERROR] openssl binary not found in PATH." >&2
  exit 1
}

CA_DIR="${PKI_ROOT}/ca"
CERTS_DIR="${PKI_ROOT}/certs"
PRIVATE_DIR="${PKI_ROOT}/private"
CSR_DIR="${PKI_ROOT}/csr"

CA_KEY="${CA_DIR}/ca.key.pem"
CA_CERT="${CERTS_DIR}/ca.cert.pem"
SERVER_KEY="${PRIVATE_DIR}/${MAIL_FQDN}.key.pem"
SERVER_CSR="${CSR_DIR}/${MAIL_FQDN}.csr.pem"
SERVER_CERT="${CERTS_DIR}/${MAIL_FQDN}.cert.pem"
FULLCHAIN="${CERTS_DIR}/${MAIL_FQDN}.fullchain.pem"

if [[ -f "${CA_KEY}" && "${FORCE}" != "true" ]]; then
  echo "[ERROR] Existing CA key found at ${CA_KEY}. Re-run with --force to rotate." >&2
  exit 1
fi

echo "[*] Creating PKI directory hierarchy under ${PKI_ROOT}"
mkdir -p "${CA_DIR}" "${CERTS_DIR}" "${PRIVATE_DIR}" "${CSR_DIR}"
chmod 700 "${CA_DIR}"
chmod 750 "${PRIVATE_DIR}"
chmod 755 "${PKI_ROOT}" "${CERTS_DIR}" "${CSR_DIR}"

TMP_EXT_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_EXT_DIR}"' EXIT

cat > "${TMP_EXT_DIR}/ca.cnf" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
C = ${COUNTRY}
ST = ${STATE}
L = ${LOCALITY}
O = ${ORG_NAME}
CN = ${ORG_NAME} Root CA

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
EOF

cat > "${TMP_EXT_DIR}/server.ext" <<EOF
[v3_server]
basicConstraints = critical, CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${MAIL_FQDN},DNS:${MAIL_DOMAIN},IP:${MAIL_IP}
EOF

echo "[*] Generating ${CA_KEY_BITS}-bit Internal Root CA key and certificate..."
openssl genrsa -out "${CA_KEY}" "${CA_KEY_BITS}" 2>/dev/null
chmod 600 "${CA_KEY}"

openssl req -x509 -new -nodes \
  -key "${CA_KEY}" \
  -sha256 \
  -days "${CA_DAYS}" \
  -config "${TMP_EXT_DIR}/ca.cnf" \
  -out "${CA_CERT}"
chmod 644 "${CA_CERT}"

echo "[*] Generating ${SERVER_KEY_BITS}-bit server private key and CSR for ${MAIL_FQDN}..."
openssl genrsa -out "${SERVER_KEY}" "${SERVER_KEY_BITS}" 2>/dev/null
chmod 640 "${SERVER_KEY}"

openssl req -new \
  -key "${SERVER_KEY}" \
  -sha256 \
  -subj "/C=${COUNTRY}/ST=${STATE}/L=${LOCALITY}/O=${ORG_NAME}/CN=${MAIL_FQDN}" \
  -out "${SERVER_CSR}"
chmod 644 "${SERVER_CSR}"

echo "[*] Signing leaf certificate with Internal Root CA (valid ${CERT_DAYS} days, with SANs)..."
openssl x509 -req \
  -in "${SERVER_CSR}" \
  -CA "${CA_CERT}" \
  -CAkey "${CA_KEY}" \
  -CAcreateserial \
  -CAserial "${CA_DIR}/ca.srl" \
  -out "${SERVER_CERT}" \
  -days "${CERT_DAYS}" \
  -sha256 \
  -extfile "${TMP_EXT_DIR}/server.ext" \
  -extensions v3_server
chmod 644 "${SERVER_CERT}"

echo "[*] Building fullchain bundle at ${FULLCHAIN}"
cat "${SERVER_CERT}" "${CA_CERT}" > "${FULLCHAIN}"
chmod 644 "${FULLCHAIN}"

# Apply strict group-read ACLs for Postfix while keeping CA key root-only (600)
if [[ "$(id -u)" -eq 0 ]]; then
  if getent group "${POSTFIX_GROUP}" >/dev/null 2>&1; then
    chgrp "${POSTFIX_GROUP}" "${PRIVATE_DIR}" "${SERVER_KEY}"
    chmod 750 "${PRIVATE_DIR}"
    chmod 640 "${SERVER_KEY}"
    echo "[+] Applied root:${POSTFIX_GROUP} (0640) ACL on ${SERVER_KEY}"
  else
    echo "[WARN] Group '${POSTFIX_GROUP}' does not exist yet. Install Postfix and run:"
    echo "       sudo chgrp ${POSTFIX_GROUP} ${PRIVATE_DIR} ${SERVER_KEY} && sudo chmod 640 ${SERVER_KEY}"
  fi
else
  echo "[INFO] Non-root execution detected; skipping chgrp. On target host run:"
  echo "       sudo chown root:${POSTFIX_GROUP} ${PRIVATE_DIR} ${SERVER_KEY}"
  echo "       sudo chmod 750 ${PRIVATE_DIR} && sudo chmod 640 ${SERVER_KEY}"
fi

if [[ "${WITH_DHPARAM}" == "true" ]]; then
  echo "[*] Generating 2048-bit Diffie-Hellman parameters at ${DOVECOT_DH_PATH}..."
  mkdir -p "$(dirname "${DOVECOT_DH_PATH}")"
  openssl dhparam -out "${DOVECOT_DH_PATH}" 2048
  chmod 644 "${DOVECOT_DH_PATH}"
fi

echo "[*] Verifying certificate chain and X.509 v3 extensions..."
openssl verify -CAfile "${CA_CERT}" "${SERVER_CERT}"
openssl x509 -in "${SERVER_CERT}" -noout -subject -issuer -dates -ext subjectAltName

echo ""
echo "[+] PKI provisioning complete."
echo "    Root CA Cert (import into client trust store): ${CA_CERT}"
echo "    Server Fullchain (Postfix & Dovecot):          ${FULLCHAIN}"
echo "    Server Private Key (chmod 640):                ${SERVER_KEY}"
