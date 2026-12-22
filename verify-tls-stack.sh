#!/usr/bin/env bash
# =============================================================================
# Mail & PKI TLS Stack Verifier (OpenSSL 3.x / Wireshark / tshark)
# Target OS: Rocky Linux 9 / Ubuntu 22.04+ (OpenSSL 3.x)
#
# Modes:
#   1. --audit-cert <cert.pem> --ca <ca.pem> [--key <key.pem>]
#      Offline X.509 v3 verification: CA chain trust, SAN presence, signature
#      hygiene, minimum RSA/EC key length, expiry threshold, private key mode
#      enforcement (0600/0640 only), and cert/key modulus match.
#
#   2. --audit-live <host> [--ca <ca.pem>] [--smtps-port 465] [--imaps-port 993]
#      Live TLS handshake verification on SMTPS (465) and IMAPS (993):
#      confirms TLS 1.2/1.3 negotiation succeeds and legacy TLS 1.0/1.1 fails.
#
#   3. --verify-pcap <file.pcap> --canary <marker>
#      Packet-capture ciphertext verification via tshark (with strings/binary
#      fallback) confirming zero plaintext occurrences of the canary string.
# =============================================================================

set -euo pipefail

# --- Counters ---
PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

# --- Defaults ---
MODE=""
CERT_FILE=""
CA_FILE=""
KEY_FILE=""
WARN_DAYS=30
MIN_RSA_BITS=2048
MIN_EC_BITS=256

LIVE_HOST=""
SMTPS_PORT=465
IMAPS_PORT=993
LIVE_TIMEOUT=5

PCAP_FILE=""
CANARY_MARKER=""

# --- Output Helpers ---
log_pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS] %s\n' "$*"
}

log_warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  printf '[WARN] %s\n' "$*"
}

log_fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '[FAIL] %s\n' "$*" >&2
}

log_info() {
  printf '[INFO] %s\n' "$*"
}

usage() {
  cat <<EOF
Usage: $(basename "$0") <MODE> [OPTIONS]

Modes (choose one):
  --audit-cert <cert.pem>     Offline X.509 v3 certificate & key hygiene audit
    --ca <ca.pem>             Internal/Root CA certificate bundle (required)
    --key <key.pem>           Server private key for ACL & modulus match check
    --warn-days <N>           Expiry warning threshold in days (default: 30)
    --min-bits <N>            Minimum RSA key length in bits (default: 2048)

  --audit-live <host>         Live SMTPS (465) & IMAPS (993) TLS audit
    --ca <ca.pem>             Optional CA certificate for strict chain verification
    --smtps-port <port>       SMTPS port (default: 465)
    --imaps-port <port>       IMAPS port (default: 993)
    --timeout <sec>           Per-probe connect timeout in seconds (default: 5)

  --verify-pcap <file.pcap>   Verify zero plaintext leakage in a packet capture
    --canary <marker>         Synthetic canary string that must NOT appear in plaintext

General:
  -h, --help                  Show this help message

Examples:
  $(basename "$0") --audit-cert /etc/pki/mail-lab/certs/mail.lab.internal.cert.pem \\
    --ca /etc/pki/mail-lab/certs/ca.cert.pem \\
    --key /etc/pki/mail-lab/private/mail.lab.internal.key.pem

  $(basename "$0") --audit-live mail.lab.internal --ca /etc/pki/mail-lab/certs/ca.cert.pem

  $(basename "$0") --verify-pcap capture.pcap --canary TLS-CANARY-VERIFY-993465
EOF
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" || "${2:0:2}" == "--" ]]; then
    echo "[ERROR] Option $1 requires a value." >&2
    exit 2
  fi
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "[ERROR] Required binary '$1' not found in PATH." >&2
    exit 2
  }
}

# --- Argument Parsing ---
if [[ $# -eq 0 ]]; then
  usage
  exit 2
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --audit-cert)
      require_arg "$@"
      [[ -z "$MODE" ]] || { echo "[ERROR] Specify only one mode." >&2; exit 2; }
      MODE="audit-cert"
      CERT_FILE="$2"
      shift 2
      ;;
    --audit-live)
      require_arg "$@"
      [[ -z "$MODE" ]] || { echo "[ERROR] Specify only one mode." >&2; exit 2; }
      MODE="audit-live"
      LIVE_HOST="$2"
      shift 2
      ;;
    --verify-pcap)
      require_arg "$@"
      [[ -z "$MODE" ]] || { echo "[ERROR] Specify only one mode." >&2; exit 2; }
      MODE="verify-pcap"
      PCAP_FILE="$2"
      shift 2
      ;;
    --ca)
      require_arg "$@"
      CA_FILE="$2"
      shift 2
      ;;
    --key)
      require_arg "$@"
      KEY_FILE="$2"
      shift 2
      ;;
    --warn-days)
      require_arg "$@"
      WARN_DAYS="$2"
      shift 2
      ;;
    --min-bits)
      require_arg "$@"
      MIN_RSA_BITS="$2"
      shift 2
      ;;
    --smtps-port)
      require_arg "$@"
      SMTPS_PORT="$2"
      shift 2
      ;;
    --imaps-port)
      require_arg "$@"
      IMAPS_PORT="$2"
      shift 2
      ;;
    --timeout)
      require_arg "$@"
      LIVE_TIMEOUT="$2"
      shift 2
      ;;
    --canary)
      require_arg "$@"
      CANARY_MARKER="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

# Validate numeric flags
for num_var in WARN_DAYS MIN_RSA_BITS SMTPS_PORT IMAPS_PORT LIVE_TIMEOUT; do
  if ! [[ "${!num_var}" =~ ^[0-9]+$ ]]; then
    echo "[ERROR] ${num_var} must be a non-negative integer (got '${!num_var}')." >&2
    exit 2
  fi
done

# =============================================================================
# Mode 1: Offline X.509 Certificate, Chain, SAN, Expiry & Private Key Audit
# =============================================================================
run_audit_cert() {
  require_cmd openssl

  if [[ -z "$CA_FILE" ]]; then
    echo "[ERROR] --audit-cert requires --ca <ca.pem>." >&2
    exit 2
  fi
  if [[ ! -r "$CERT_FILE" ]]; then
    echo "[ERROR] Certificate file not readable: $CERT_FILE" >&2
    exit 2
  fi
  if [[ ! -r "$CA_FILE" ]]; then
    echo "[ERROR] CA file not readable: $CA_FILE" >&2
    exit 2
  fi
  if [[ -n "$KEY_FILE" && ! -r "$KEY_FILE" ]]; then
    echo "[ERROR] Private key file not readable: $KEY_FILE" >&2
    exit 2
  fi

  log_info "Auditing X.509 certificate: ${CERT_FILE}"
  log_info "Trust anchor (CA):          ${CA_FILE}"
  log_info "OpenSSL runtime:            $(openssl version)"

  # 1. CA Chain Verification
  local verify_out=""
  if verify_out="$(openssl verify -CAfile "$CA_FILE" "$CERT_FILE" 2>&1)"; then
    log_pass "CA chain verification succeeded (${verify_out})"
  else
    log_fail "CA chain verification failed: ${verify_out}"
  fi

  # Extract certificate details once
  local cert_text=""
  if ! cert_text="$(openssl x509 -in "$CERT_FILE" -noout -text 2>&1)"; then
    log_fail "Failed to parse X.509 certificate: ${cert_text}"
    return
  fi

  # 2. X.509 Version 3 Check
  if grep -qE 'Version:[[:space:]]+3[[:space:]]' <<<"$cert_text"; then
    log_pass "Certificate is X.509 v3"
  else
    log_fail "Certificate is NOT X.509 v3 (required for SAN & Basic Constraints)"
  fi

  # 3. Subject Alternative Name (SAN) Presence
  local san_out=""
  san_out="$(openssl x509 -in "$CERT_FILE" -noout -ext subjectAltName 2>/dev/null || true)"
  if grep -qE '(DNS:|IP Address:)' <<<"$san_out"; then
    local san_summary
    san_summary="$(awk '/DNS:|IP Address:/ {gsub(/^[[:space:]]+/, ""); print}' <<<"$san_out" | paste -sd '; ' -)"
    log_pass "X.509 v3 SAN extension present: ${san_summary}"
  else
    log_fail "Missing X.509 v3 Subject Alternative Name (SAN) extension (required by RFC 2818 / modern TLS clients)"
  fi

  # 4. Signature Algorithm Hygiene
  local sig_alg=""
  sig_alg="$(awk -F': ' '/Signature Algorithm:/ {print $2; exit}' <<<"$cert_text" | tr -d '\r')"
  if [[ -z "$sig_alg" ]]; then
    log_warn "Could not determine certificate signature algorithm"
  elif grep -iqE '(md5|sha1)' <<<"$sig_alg"; then
    log_fail "Weak certificate signature algorithm detected: ${sig_alg}"
  else
    log_pass "Strong certificate signature algorithm: ${sig_alg}"
  fi

  # 5. Minimum Public Key Strength
  local key_alg="" key_bits=""
  key_alg="$(awk -F': ' '/Public Key Algorithm:/ {print $2; exit}' <<<"$cert_text" | tr -d '\r')"
  key_bits="$(sed -nE 's/.*Public-Key: \(([0-9]+) bit\).*/\1/p' <<<"$cert_text" | head -n 1)"

  if [[ -z "$key_bits" ]]; then
    log_fail "Unable to determine public key bit length (algorithm: ${key_alg:-unknown})"
  elif grep -iq 'rsa' <<<"$key_alg"; then
    if (( key_bits >= MIN_RSA_BITS )); then
      log_pass "RSA public key strength sufficient: ${key_bits} bits (>= ${MIN_RSA_BITS})"
    else
      log_fail "RSA public key too weak: ${key_bits} bits (minimum required: ${MIN_RSA_BITS})"
    fi
  elif grep -iq 'ec' <<<"$key_alg"; then
    if (( key_bits >= MIN_EC_BITS )); then
      log_pass "ECDSA public key strength sufficient: ${key_bits} bits (>= ${MIN_EC_BITS})"
    else
      log_fail "ECDSA public key too weak: ${key_bits} bits (minimum required: ${MIN_EC_BITS})"
    fi
  else
    log_info "Detected non-RSA/EC key algorithm '${key_alg}' (${key_bits} bits)"
    if (( key_bits >= 256 )); then
      log_pass "Public key length acceptable for ${key_alg}: ${key_bits} bits"
    else
      log_fail "Public key length too short for ${key_alg}: ${key_bits} bits"
    fi
  fi

  # 6. Certificate Expiration & Threshold Check
  local enddate_raw="" enddate_str="" end_epoch="" now_epoch="" days_left=""
  enddate_raw="$(openssl x509 -in "$CERT_FILE" -noout -enddate)"
  enddate_str="${enddate_raw#notAfter=}"
  now_epoch="$(date -u +%s)"

  if end_epoch="$(date -u -d "$enddate_str" +%s 2>/dev/null)"; then
    days_left="$(( (end_epoch - now_epoch) / 86400 ))"
    if (( end_epoch <= now_epoch )); then
      log_fail "Certificate is EXPIRED (notAfter: ${enddate_str})"
    elif (( days_left < WARN_DAYS )); then
      log_warn "Certificate expires in ${days_left} day(s) (< warning threshold ${WARN_DAYS}d; notAfter: ${enddate_str})"
    else
      log_pass "Certificate validity healthy: ${days_left} day(s) remaining (notAfter: ${enddate_str})"
    fi
  else
    # Fallback using OpenSSL native -checkend if GNU date -d is unavailable
    local warn_secs="$(( WARN_DAYS * 86400 ))"
    if ! openssl x509 -in "$CERT_FILE" -noout -checkend 0 >/dev/null 2>&1; then
      log_fail "Certificate is EXPIRED (notAfter: ${enddate_str})"
    elif ! openssl x509 -in "$CERT_FILE" -noout -checkend "$warn_secs" >/dev/null 2>&1; then
      log_warn "Certificate expires within ${WARN_DAYS} days (notAfter: ${enddate_str})"
    else
      log_pass "Certificate valid beyond ${WARN_DAYS}-day threshold (notAfter: ${enddate_str})"
    fi
  fi

  # 7 & 8. Optional Private Key Checks (Permissions + Modulus/Public Key Match)
  if [[ -n "$KEY_FILE" ]]; then
    log_info "Auditing private key:       ${KEY_FILE}"

    local raw_mode="" mode=""
    if raw_mode="$(stat -c '%a' "$KEY_FILE" 2>/dev/null)"; then
      :
    elif raw_mode="$(stat -f '%Lp' "$KEY_FILE" 2>/dev/null)"; then
      :
    else
      log_fail "Unable to inspect file permissions on ${KEY_FILE}"
      raw_mode=""
    fi

    if [[ -n "$raw_mode" ]]; then
      # Strip a single leading 0 on 4-digit modes without special bits (e.g., 0600 -> 600)
      mode="${raw_mode#0}"
      if [[ "$mode" == "600" || "$mode" == "640" ]]; then
        log_pass "Private key permissions hardened: 0${mode} (${KEY_FILE})"
      else
        local other_perm="${mode: -1}"
        if [[ "$other_perm" != "0" ]]; then
          log_fail "Private key is WORLD-ACCESSIBLE (mode 0${mode}): ${KEY_FILE} — remediate with chmod 600 or chmod 640"
        else
          log_fail "Private key permissions too permissive (mode 0${mode}): ${KEY_FILE} — strictly require 0600 or 0640"
        fi
      fi
    fi

    # Modulus match (RSA) + SPKI DER digest match (all key types under OpenSSL 3.x)
    local cert_spki_hash="" key_spki_hash=""
    cert_spki_hash="$(openssl x509 -in "$CERT_FILE" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')"
    key_spki_hash="$(openssl pkey -in "$KEY_FILE" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')"

    if [[ -z "$cert_spki_hash" || -z "$key_spki_hash" ]]; then
      log_fail "Failed to extract public key material from certificate or private key"
    elif grep -iq 'rsa' <<<"$key_alg"; then
      local cert_mod_hash="" key_mod_hash=""
      cert_mod_hash="$(openssl x509 -in "$CERT_FILE" -noout -modulus 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')"
      key_mod_hash="$(openssl rsa -in "$KEY_FILE" -noout -modulus 2>/dev/null | openssl dgst -sha256 | awk '{print $NF}')"
      if [[ -n "$cert_mod_hash" && "$cert_mod_hash" == "$key_mod_hash" && "$cert_spki_hash" == "$key_spki_hash" ]]; then
        log_pass "Certificate and private key RSA modulus match (SHA-256: ${cert_mod_hash:0:16}...)"
      else
        log_fail "Certificate and private key RSA modulus MISMATCH!"
      fi
    else
      if [[ "$cert_spki_hash" == "$key_spki_hash" ]]; then
        log_pass "Certificate and private key SPKI public key match (SHA-256: ${cert_spki_hash:0:16}...)"
      else
        log_fail "Certificate and private key public key MISMATCH!"
      fi
    fi
  fi
}

# =============================================================================
# Mode 2: Live SMTPS (465) & IMAPS (993) TLS Handshake Audit
# =============================================================================
run_s_client() {
  local -a cmd=(openssl s_client "$@")
  if command -v timeout >/dev/null 2>&1; then
    timeout "${LIVE_TIMEOUT}" "${cmd[@]}" </dev/null 2>&1 || true
  else
    "${cmd[@]}" </dev/null 2>&1 || true
  fi
}

extract_cipher() {
  local text="$1"
  local c=""
  c="$(awk -F': ' '/^[[:space:]]*Cipher[[:space:]]*:/ {print $2; exit}' <<<"$text" | tr -d '\r')"
  if [[ -z "$c" || "$c" == "(NONE)" || "$c" == "0000" ]]; then
    c="$(sed -nE 's/.*New, TLSv[0-9.]+, Cipher is ([^[:space:]]+).*/\1/p' <<<"$text" | head -n 1 | tr -d '\r')"
  fi
  printf '%s' "$c"
}

tls_handshake_succeeded() {
  local text="$1"
  local proto_regex="$2"
  local cipher
  cipher="$(extract_cipher "$text")"
  if [[ -z "$cipher" || "$cipher" == "(NONE)" || "$cipher" == "0000" ]]; then
    return 1
  fi
  if grep -qE "(Protocol[[:space:]]*:[[:space:]]*${proto_regex}|New,[[:space:]]*${proto_regex},[[:space:]]*Cipher is )" <<<"$text"; then
    return 0
  fi
  return 1
}

probe_live_port() {
  local label="$1"
  local host="$2"
  local port="$3"

  log_info "Probing ${label} at ${host}:${port} (timeout: ${LIVE_TIMEOUT}s)..."

  local -a ca_args=()
  if [[ -n "$CA_FILE" ]]; then
    ca_args=(-CAfile "$CA_FILE")
  fi

  # 1. Verify modern TLS 1.2 and TLS 1.3
  local tls12_ok=false tls13_ok=false
  local out12="" out13="" cipher="" verify_line=""

  out12="$(run_s_client -connect "${host}:${port}" -servername "$host" -tls1_2 "${ca_args[@]}")"
  if tls_handshake_succeeded "$out12" 'TLSv1\.2'; then
    tls12_ok=true
    cipher="$(extract_cipher "$out12")"
    log_pass "${label} (${port}/tcp) negotiated TLSv1.2 (cipher: ${cipher})"
  else
    log_info "${label} (${port}/tcp) TLSv1.2 not negotiated"
  fi

  out13="$(run_s_client -connect "${host}:${port}" -servername "$host" -tls1_3 "${ca_args[@]}")"
  if tls_handshake_succeeded "$out13" 'TLSv1\.3'; then
    tls13_ok=true
    cipher="$(extract_cipher "$out13")"
    log_pass "${label} (${port}/tcp) negotiated TLSv1.3 (cipher: ${cipher})"
  else
    log_info "${label} (${port}/tcp) TLSv1.3 not negotiated"
  fi

  if [[ "$tls12_ok" != "true" && "$tls13_ok" != "true" ]]; then
    log_fail "${label} (${port}/tcp) failed both TLS 1.2 and TLS 1.3 handshakes (service unreachable or misconfigured)"
    return
  fi

  # Chain validation check when --ca is supplied
  if [[ -n "$CA_FILE" ]]; then
    local sample_out="$out13"
    [[ "$tls13_ok" == "true" ]] || sample_out="$out12"
    verify_line="$(grep -m1 'Verify return code:' <<<"$sample_out" | sed 's/^[[:space:]]*//' || true)"
    if grep -q 'Verify return code: 0 (ok)' <<<"$verify_line"; then
      log_pass "${label} (${port}/tcp) certificate chain trusted by ${CA_FILE}"
    else
      log_fail "${label} (${port}/tcp) certificate verification failed (${verify_line:-no verify line})"
    fi
  fi

  # 2. Verify legacy TLS 1.0 and TLS 1.1 are rejected by the server
  local leg_flag="" leg_name="" leg_regex="" leg_out=""
  for pair in "-tls1:TLSv1.0:TLSv1(\.0)?" "-tls1_1:TLSv1.1:TLSv1\.1"; do
    leg_flag="${pair%%:*}"
    local rest="${pair#*:}"
    leg_name="${rest%%:*}"
    leg_regex="${rest#*:}"
    # Lower local OpenSSL 3.x SECLEVEL=0 for the probe so the legacy ClientHello
    # actually reaches the server and tests server-side rejection.
    leg_out="$(run_s_client -connect "${host}:${port}" -servername "$host" "$leg_flag" -cipher 'ALL:@SECLEVEL=0')"
    if tls_handshake_succeeded "$leg_out" "$leg_regex"; then
      log_fail "${label} (${port}/tcp) ACCEPTED deprecated ${leg_name} — disable legacy protocols immediately!"
    else
      log_pass "${label} (${port}/tcp) rejected legacy ${leg_name}"
    fi
  done
}

run_audit_live() {
  require_cmd openssl
  if [[ -n "$CA_FILE" && ! -r "$CA_FILE" ]]; then
    echo "[ERROR] CA file not readable: $CA_FILE" >&2
    exit 2
  fi
  probe_live_port "SMTPS" "$LIVE_HOST" "$SMTPS_PORT"
  probe_live_port "IMAPS" "$LIVE_HOST" "$IMAPS_PORT"
}

# =============================================================================
# Mode 3: Packet Capture Plaintext Canary Verification
# =============================================================================
run_verify_pcap() {
  if [[ -z "$CANARY_MARKER" ]]; then
    echo "[ERROR] --verify-pcap requires --canary <marker>." >&2
    exit 2
  fi
  if [[ ! -r "$PCAP_FILE" ]]; then
    echo "[ERROR] Capture file not readable: $PCAP_FILE" >&2
    exit 2
  fi
  if [[ ! -s "$PCAP_FILE" ]]; then
    echo "[ERROR] Capture file is empty: $PCAP_FILE" >&2
    exit 2
  fi

  log_info "Inspecting capture file: ${PCAP_FILE}"
  log_info "Canary marker length:    ${#CANARY_MARKER} bytes"

  local tshark_matches=0 raw_matches=0 strings_matches=0 utf16_matches=0
  local used_tshark=false used_strings=false

  if command -v tshark >/dev/null 2>&1; then
    local escaped_canary="${CANARY_MARKER//\\/\\\\}"
    escaped_canary="${escaped_canary//\"/\\\"}"
    local tshark_out=""
    if tshark_out="$(tshark -r "$PCAP_FILE" -Y "frame contains \"${escaped_canary}\"" 2>/dev/null)"; then
      used_tshark=true
      if [[ -n "$tshark_out" ]]; then
        tshark_matches="$(wc -l <<<"$tshark_out" | tr -d ' ')"
      fi
      log_info "tshark packet dissection completed (matching frames: ${tshark_matches})"
    else
      log_info "tshark could not parse capture format; falling back to payload scan"
    fi
  else
    log_info "tshark not installed; falling back to strings/raw byte stream inspection"
  fi

  # Defense-in-depth strings + raw byte scan (catches ASCII, UTF-16LE, and raw payload bytes)
  if command -v strings >/dev/null 2>&1; then
    used_strings=true
    strings_matches="$(strings -n 4 "$PCAP_FILE" | grep -F -c -- "$CANARY_MARKER" || true)"
    utf16_matches="$(strings -e l -n 4 "$PCAP_FILE" | grep -F -c -- "$CANARY_MARKER" || true)"
  fi
  raw_matches="$(LC_ALL=C grep -aF -c -- "$CANARY_MARKER" "$PCAP_FILE" || true)"

  local total_hits="$(( tshark_matches + strings_matches + utf16_matches + raw_matches ))"
  local method_label="raw byte payload scan"
  if [[ "$used_tshark" == "true" ]]; then
    method_label="tshark + raw payload scan"
  elif [[ "$used_strings" == "true" ]]; then
    method_label="strings + raw payload scan"
  fi

  if (( total_hits == 0 )); then
    log_pass "Zero plaintext occurrences of canary marker in ${PCAP_FILE} (verified via ${method_label})"
  else
    log_fail "Plaintext canary leakage detected in ${PCAP_FILE}! (tshark=${tshark_matches}, strings=${strings_matches}, utf16=${utf16_matches}, raw=${raw_matches})"
  fi
}

# --- Dispatch ---
case "$MODE" in
  audit-cert)  run_audit_cert ;;
  audit-live)  run_audit_live ;;
  verify-pcap) run_verify_pcap ;;
  *)
    echo "[ERROR] No audit mode specified." >&2
    usage
    exit 2
    ;;
esac

echo ""
echo "============================================================================="
printf 'Audit Summary: PASS=%d | WARN=%d | FAIL=%d\n' "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
echo "============================================================================="

if (( FAIL_COUNT > 0 )); then
  exit 1
fi
exit 0
