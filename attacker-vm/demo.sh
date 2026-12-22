#!/usr/bin/env bash
# ============================================================
# VNC attacker-side verification demo — one-shot (Kali side)
#
#   Run:      cd ~/vnc-project && ./demo.sh <target_ip>
#   Password: VNC_PASSWORD=xxx ./demo.sh   (default: labpass1)
#
# Runs Phases 1-4 end to end and saves evidence to a
# timestamped dir under demo_runs/.
# ============================================================
set -uo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: ./demo.sh <target_ip>   (VNC_PASSWORD=xxx overrides the password)"
  exit 2
fi
TARGET="$1"
VNC_PASSWORD="${VNC_PASSWORD:-labpass1}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$DIR/demo_runs/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$RUN_DIR"

section() { printf '\n============================================================\n %s\n============================================================\n' "$1"; }
ok()   { printf '  [OK]    %s\n' "$1"; }
bad()  { printf '  [FAIL]  %s\n' "$1"; }

for t in nmap python3 nc; do
  command -v "$t" >/dev/null 2>&1 || { echo "missing required tool: $t"; exit 1; }
done

echo
echo "  VNC attacker-side verification demo"
echo "    Target:   $TARGET"
echo "    Time:     $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "    Evidence: $RUN_DIR"

section "Phase 1 — Kali network"
KALI_IP=$(ip -4 -o addr show eth0 2>/dev/null | awk '{print $4}' | head -n1)
echo "  Kali IP: ${KALI_IP:-unknown}"

section "Phase 2 — Reachability (ping + nc)"
if ping -c 2 -W 2 "$TARGET" >/dev/null 2>&1; then
  ok "ping $TARGET reachable"
else
  bad "ping $TARGET unreachable"
fi
for port in 5901 45001; do
  if nc -nzv -w 3 "$TARGET" "$port" >/dev/null 2>&1; then
    ok "port $port open"
  else
    bad "port $port closed/unreachable"
  fi
done

section "Phase 3 — Protocol: nmap service scan"
nmap -sV -p 5901,45001 "$TARGET" -oN "$RUN_DIR/nmap_services.txt" 2>/dev/null \
  | grep -E 'Nmap scan report|PORT|STATE|5901|45001|MAC Address'

section "Phase 3 — Protocol: RFB handshake probe"
python3 "$DIR/rfb_probe.py" "$TARGET" 5901  | tee "$RUN_DIR/rfb_handshake_5901.txt"
python3 "$DIR/rfb_probe.py" "$TARGET" 45001 | tee "$RUN_DIR/rfb_handshake_45001.txt"

section "Phase 4 — Credentialed access (same password, both servers)"
umask 077
PW_FILE="$(mktemp /tmp/vncpass_demo.XXXXXX)"
printf '%s' "$VNC_PASSWORD" > "$PW_FILE"
python3 "$DIR/rfb_auth.py" "$TARGET" 5901  "$PW_FILE" | tee "$RUN_DIR/rfb_auth_5901.txt"
python3 "$DIR/rfb_auth.py" "$TARGET" 45001 "$PW_FILE" | tee "$RUN_DIR/rfb_auth_45001.txt"

section "Bonus — framebuffer content (black or real desktop?)"
python3 "$DIR/rfb_framebuffer.py" "$TARGET" 5901  "$PW_FILE" | grep -E 'framebuffer:|VERDICT|ERROR'
python3 "$DIR/rfb_framebuffer.py" "$TARGET" 45001 "$PW_FILE" | grep -E 'framebuffer:|VERDICT|ERROR'

shred -u "$PW_FILE"

section "Summary"
H5901_OK=$(grep -c "CONFIRMED" "$RUN_DIR/rfb_handshake_5901.txt" 2>/dev/null || true)
H45001_OK=$(grep -c "CONFIRMED" "$RUN_DIR/rfb_handshake_45001.txt" 2>/dev/null || true)
if [ "${H5901_OK:-0}" -ge 1 ] && [ "${H45001_OK:-0}" -ge 1 ]; then
  echo "  Both 5901 (legit) and 45001 (hidden) are RFB 3.8 servers on the same host,"
  echo "  offering the same security types and accepting the SAME password."
  echo "  Network-level inspection cannot tell them apart; only endpoint-local"
  echo "  attributes (port, process name, binary path) differ."
  echo
  echo "  To show the desktop live:  vncviewer $TARGET::5901   (and ::45001)"
else
  echo "  WARNING: one or both VNC servers are NOT reachable."
  echo "  Bring them back up on the Ubuntu target, then re-run this demo."
fi
echo
echo "  Evidence saved to: $RUN_DIR"
