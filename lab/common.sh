# Shared helpers for the lab scripts. Sourced, not run.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_LOG=/var/log/audit/audit.log
MARKER=/etc/linux-hunt-lab

require_root() {
  [[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
}

require_lab() {
  # Refuse to run attack simulations anywhere except a VM prepared by setup.sh.
  [[ -f $MARKER ]] || { echo "Not a linux-hunt lab VM ($MARKER missing). Run setup.sh first." >&2; exit 1; }
}

capture_start() {
  # Remember where the log ends now, so we can copy only what this run adds.
  CAPTURE_FROM=$(( $(wc -l < "$AUDIT_LOG") + 1 ))
}

capture_end() {
  local name=$1
  sleep 2  # let auditd flush
  mkdir -p "$LAB_DIR/captures"
  local out="$LAB_DIR/captures/${name}-$(date -u +%Y%m%dT%H%M%SZ).log"
  tail -n +"$CAPTURE_FROM" "$AUDIT_LOG" > "$out"
  chown "${SUDO_USER:-root}": "$out"
  echo "Captured $(wc -l < "$out") lines -> $out"
}

step() { echo; echo "== $*"; sleep 1; }
