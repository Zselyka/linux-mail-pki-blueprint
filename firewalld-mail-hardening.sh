#!/usr/bin/env bash
# =============================================================================
# Rocky Linux 9 Least-Privilege Mail Server firewalld Hardening Script
#
# Enforces an encrypted-only mail attack surface:
#   ALLOW:
#     - SSH (22/tcp or --ssh-port): restricted to --admin-subnet with rate limit
#       (or isolated inside an optional dedicated --admin-zone)
#     - 465/tcp  (SMTPS / RFC 8314 Implicit TLS Submission)
#     - 993/tcp  (IMAPS / Implicit TLS Mailbox Access)
#     - 587/tcp  (STARTTLS Submission) ONLY if --allow-submission is passed
#
#   EXPLICITLY BLOCK & LOG (plaintext / legacy mail ports):
#     - 25/tcp   (Cleartext SMTP)
#     - 110/tcp  (Cleartext POP3)
#     - 143/tcp  (Cleartext IMAP)
#     - 587/tcp  (Blocked by default unless --allow-submission is enabled)
#
# Usage:
#   ./firewalld-mail-hardening.sh --dry-run
#   sudo ./firewalld-mail-hardening.sh --admin-subnet 192.168.200.0/24
#   sudo ./firewalld-mail-hardening.sh --admin-zone mail-admin --allow-submission
# =============================================================================

set -euo pipefail

# --- Defaults ---
ZONE="public"
ADMIN_ZONE=""
ADMIN_SUBNET="192.168.200.0/24"
SSH_PORT="22"
SSH_RATE_LIMIT="6/m"
ALLOW_SUBMISSION=false
DRY_RUN=false
BLOCK_ACTION="reject"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --zone <name>             Primary firewalld zone (default: public)
  --admin-zone <name>       Optional dedicated admin zone for --admin-subnet
                            (removes SSH entirely from --zone and scopes it here)
  --admin-subnet <CIDR>     IPv4 CIDR permitted for rate-limited SSH
                            (default: 192.168.200.0/24)
  --ssh-port <port>         SSH TCP port (default: 22)
  --ssh-rate-limit <rate>   firewalld rich-rule rate limit (default: 6/m)
  --allow-submission        Explicitly permit 587/tcp (STARTTLS submission);
                            otherwise 587/tcp is explicitly blocked
  --block-action <act>      Action for legacy plaintext mail ports: reject|drop
                            (default: reject)
  --dry-run                 Print exact policy and firewall-cmd commands without
                            modifying host state (does not require root)
  -h, --help                Display this help message

Examples:
  $(basename "$0") --dry-run
  $(basename "$0") --dry-run --admin-zone mail-admin --allow-submission
  sudo $(basename "$0") --admin-subnet 192.168.200.0/24 --ssh-rate-limit 6/m
EOF
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" || "${2:0:2}" == "--" ]]; then
    echo "[ERROR] Option $1 requires a value." >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone)
      require_arg "$@"
      ZONE="$2"
      shift 2
      ;;
    --admin-zone)
      require_arg "$@"
      ADMIN_ZONE="$2"
      shift 2
      ;;
    --admin-subnet)
      require_arg "$@"
      ADMIN_SUBNET="$2"
      shift 2
      ;;
    --ssh-port)
      require_arg "$@"
      SSH_PORT="$2"
      shift 2
      ;;
    --ssh-rate-limit)
      require_arg "$@"
      SSH_RATE_LIMIT="$2"
      shift 2
      ;;
    --allow-submission)
      ALLOW_SUBMISSION=true
      shift
      ;;
    --block-action)
      require_arg "$@"
      BLOCK_ACTION="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=true
      shift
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

# --- Input Validation ---
if ! [[ "$ZONE" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "[ERROR] Invalid zone name: ${ZONE}" >&2
  exit 2
fi

if [[ -n "$ADMIN_ZONE" && ! "$ADMIN_ZONE" =~ ^[a-zA-Z0-9_-]+$ ]]; then
  echo "[ERROR] Invalid admin zone name: ${ADMIN_ZONE}" >&2
  exit 2
fi

if [[ -n "$ADMIN_ZONE" && "$ADMIN_ZONE" == "$ZONE" ]]; then
  echo "[ERROR] --admin-zone must differ from --zone (${ZONE})." >&2
  exit 2
fi

if ! [[ "$ADMIN_SUBNET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[1-2][0-9]|3[0-2])$ ]]; then
  echo "[ERROR] Invalid IPv4 CIDR for --admin-subnet: ${ADMIN_SUBNET}" >&2
  exit 2
fi

if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || (( SSH_PORT < 1 || SSH_PORT > 65535 )); then
  echo "[ERROR] Invalid TCP port for --ssh-port: ${SSH_PORT}" >&2
  exit 2
fi

if ! [[ "$SSH_RATE_LIMIT" =~ ^[0-9]+/[smhd]$ ]]; then
  echo "[ERROR] Invalid rate limit format '${SSH_RATE_LIMIT}' (expected e.g. 6/m, 10/m, 1/s)." >&2
  exit 2
fi

if [[ "$BLOCK_ACTION" != "reject" && "$BLOCK_ACTION" != "drop" ]]; then
  echo "[ERROR] --block-action must be 'reject' or 'drop' (got '${BLOCK_ACTION}')." >&2
  exit 2
fi

# --- Command Execution Wrapper ---
fw_exec() {
  if [[ "$DRY_RUN" == "true" ]]; then
    printf '[DRY-RUN] firewall-cmd'
    for arg in "$@"; do
      printf ' %q' "$arg"
    done
    printf '\n'
    return 0
  fi
  firewall-cmd "$@"
}

# Remove helper that ignores benign NOT_ENABLED warnings on idempotent re-runs
fw_remove_ignore_absent() {
  if [[ "$DRY_RUN" == "true" ]]; then
    fw_exec "$@"
    return 0
  fi
  local out=""
  if ! out="$(firewall-cmd "$@" 2>&1)"; then
    if grep -qiE 'NOT_ENABLED|not enabled' <<<"$out"; then
      return 0
    fi
    echo "[ERROR] firewall-cmd $* failed: ${out}" >&2
    return 1
  fi
}

# --- Pre-flight checks (live execution only) ---
if [[ "$DRY_RUN" != "true" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "[ERROR] Live firewalld modification requires root privileges (re-run with sudo or --dry-run)." >&2
    exit 1
  fi
  command -v firewall-cmd >/dev/null 2>&1 || {
    echo "[ERROR] firewall-cmd not found. Install firewalld on Rocky Linux 9." >&2
    exit 1
  }
  if [[ "$(firewall-cmd --state 2>/dev/null || true)" != "running" ]]; then
    echo "[ERROR] firewalld service is not running. Start it with: sudo systemctl enable --now firewalld" >&2
    exit 1
  fi
fi

# --- Compute Policy Arrays ---
ALLOWED_MAIL_PORTS=("465/tcp" "993/tcp")
BLOCKED_PLAINTEXT_PORTS=("25" "110" "143")

if [[ "$ALLOW_SUBMISSION" == "true" ]]; then
  ALLOWED_MAIL_PORTS+=("587/tcp")
else
  BLOCKED_PLAINTEXT_PORTS+=("587")
fi

STRIP_SERVICES=(
  "ssh"
  "cockpit"
  "dhcpv6-client"
  "smtp"
  "smtps"
  "smtp-submission"
  "imap"
  "imaps"
  "pop3"
  "pop3s"
)

echo "============================================================================="
echo " Rocky Linux 9 Mail Server firewalld Hardening Policy"
echo "============================================================================="
echo " Mode:                  $( [[ "$DRY_RUN" == "true" ]] && echo "DRY-RUN (no host changes)" || echo "LIVE APPLY" )"
echo " Primary Mail Zone:     ${ZONE}"
echo " Dedicated Admin Zone:  ${ADMIN_ZONE:-<disabled; rich rule inside ${ZONE}>}"
echo " Admin SSH CIDR:        ${ADMIN_SUBNET}"
echo " SSH Port & Rate Limit: ${SSH_PORT}/tcp (${SSH_RATE_LIMIT})"
echo " Allowed Mail Ports:    ${ALLOWED_MAIL_PORTS[*]}"
echo " Blocked Legacy Ports:  ${BLOCKED_PLAINTEXT_PORTS[*]} (action: ${BLOCK_ACTION})"
echo " Submission (587/tcp):  $( [[ "$ALLOW_SUBMISSION" == "true" ]] && echo "ALLOWED (--allow-submission)" || echo "BLOCKED (implicit TLS 465 only)" )"
echo "============================================================================="
echo ""

# 1. Strip broad/unrestricted services and legacy plaintext port openings from primary zone
echo "[*] Step 1: Removing unrestricted and legacy mail services from zone '${ZONE}'..."
for svc in "${STRIP_SERVICES[@]}"; do
  fw_remove_ignore_absent --permanent --zone="${ZONE}" --remove-service="${svc}"
done

for port in "${BLOCKED_PLAINTEXT_PORTS[@]}"; do
  fw_remove_ignore_absent --permanent --zone="${ZONE}" --remove-port="${port}/tcp"
done

# 2. Enforce encrypted mail ports on primary zone
echo "[*] Step 2: Allowing encrypted mail ports (${ALLOWED_MAIL_PORTS[*]}) on zone '${ZONE}'..."
for port_spec in "${ALLOWED_MAIL_PORTS[@]}"; do
  fw_exec --permanent --zone="${ZONE}" --add-port="${port_spec}"
done

# 3. Explicitly block and log legacy plaintext mail ports on primary zone
echo "[*] Step 3: Adding explicit ${BLOCK_ACTION} + audit-log rich rules for legacy plaintext ports..."
for port in "${BLOCKED_PLAINTEXT_PORTS[@]}"; do
  PLAINTEXT_RULE="rule family=\"ipv4\" port port=\"${port}\" protocol=\"tcp\" log prefix=\"MAIL_PLAINTEXT_BLOCK: \" level=\"warning\" limit value=\"10/m\" ${BLOCK_ACTION}"
  fw_exec --permanent --zone="${ZONE}" --add-rich-rule="${PLAINTEXT_RULE}"
done

# If --allow-submission was toggled on after a previous hardened run, clear stale 587 block rule
if [[ "$ALLOW_SUBMISSION" == "true" ]]; then
  STALE_587_RULE="rule family=\"ipv4\" port port=\"587\" protocol=\"tcp\" log prefix=\"MAIL_PLAINTEXT_BLOCK: \" level=\"warning\" limit value=\"10/m\" ${BLOCK_ACTION}"
  fw_remove_ignore_absent --permanent --zone="${ZONE}" --remove-rich-rule="${STALE_587_RULE}"
fi

# 4. Configure rate-limited SSH restricted to the admin subnet (in-zone or dedicated admin zone)
SSH_RICH_RULE="rule family=\"ipv4\" source address=\"${ADMIN_SUBNET}\" port port=\"${SSH_PORT}\" protocol=\"tcp\" log prefix=\"SSH_ADMIN_CONN: \" level=\"info\" limit value=\"${SSH_RATE_LIMIT}\" accept"

if [[ -n "$ADMIN_ZONE" ]]; then
  echo "[*] Step 4: Configuring dedicated admin zone '${ADMIN_ZONE}' for ${ADMIN_SUBNET}..."
  if [[ "$DRY_RUN" == "true" ]]; then
    fw_exec --permanent --new-zone="${ADMIN_ZONE}"
  else
    if ! firewall-cmd --permanent --get-zones | tr ' ' '\n' | grep -qx "${ADMIN_ZONE}"; then
      fw_exec --permanent --new-zone="${ADMIN_ZONE}"
    fi
  fi
  fw_exec --permanent --zone="${ADMIN_ZONE}" --set-target=DROP
  fw_exec --permanent --zone="${ADMIN_ZONE}" --add-source="${ADMIN_SUBNET}"
  # Admin hosts also need encrypted mail access when source-routed into ADMIN_ZONE
  for port_spec in "${ALLOWED_MAIL_PORTS[@]}"; do
    fw_exec --permanent --zone="${ADMIN_ZONE}" --add-port="${port_spec}"
  done
  for port in "${BLOCKED_PLAINTEXT_PORTS[@]}"; do
    PLAINTEXT_RULE="rule family=\"ipv4\" port port=\"${port}\" protocol=\"tcp\" log prefix=\"MAIL_PLAINTEXT_BLOCK: \" level=\"warning\" limit value=\"10/m\" ${BLOCK_ACTION}"
    fw_exec --permanent --zone="${ADMIN_ZONE}" --add-rich-rule="${PLAINTEXT_RULE}"
  done
  fw_exec --permanent --zone="${ADMIN_ZONE}" --add-rich-rule="${SSH_RICH_RULE}"
  # Ensure SSH rich rule is NOT duplicated in the primary zone
  fw_remove_ignore_absent --permanent --zone="${ZONE}" --remove-rich-rule="${SSH_RICH_RULE}"
else
  echo "[*] Step 4: Applying source-restricted, rate-limited SSH rich rule on zone '${ZONE}'..."
  fw_exec --permanent --zone="${ZONE}" --add-rich-rule="${SSH_RICH_RULE}"
fi

# 5. Reload firewalld and display resulting ruleset
echo "[*] Step 5: Reloading firewalld runtime policy..."
fw_exec --reload

echo "[*] Step 6: Verifying active zone configuration..."
fw_exec --zone="${ZONE}" --list-all
if [[ -n "$ADMIN_ZONE" ]]; then
  fw_exec --zone="${ADMIN_ZONE}" --list-all
fi

echo ""
if [[ "$DRY_RUN" == "true" ]]; then
  echo "[+] Dry-run complete. Re-run with sudo (without --dry-run) on Rocky Linux 9 to apply."
else
  echo "[+] Hardened mail firewalld policy applied and active."
fi
