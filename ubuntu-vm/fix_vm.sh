#!/usr/bin/env bash
# fix_vm.sh — restore the VEIL lab listeners on the Ubuntu VM.
#
# Run inside the Ubuntu VM (shared folder auto-mounts as /media/sf_Ubuntu_Share):
#   bash "/media/sf_Ubuntu_Share/fix_vm.sh" 10.152.180.125
#
# What it does:
#   1. copies the updated veil_agent.py (sends honeypot/response logs) into ~/vnc-project
#   2. re-runs demo_setup.sh -> restarts LEGIT :2/5901 (all interfaces) and
#      HIDDEN kworker :5/45001 (clears the TigerVNC "Too many security failures"
#      lockout by killing and relaunching the server)
#   3. restarts the honeypot on 5900
#   4. restarts the VEIL agent pointed at the Windows SOC dashboard IP
set -u
SHARE_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJ="$HOME/vnc-project"
WIN_IP="${1:-10.152.180.125}"

if [ ! -d "$PROJ" ]; then
  echo "ERROR: $PROJ not found" >&2
  exit 1
fi

SRC_AGENT="$SHARE_DIR/Def vnc-project/vnc-project/veil_agent.py"
if [ -f "$SRC_AGENT" ]; then
  cp "$SRC_AGENT" "$PROJ/veil_agent.py"
  echo "[1/4] veil_agent.py updated from shared folder"
else
  echo "[1/4] shared veil_agent.py not found — keeping existing copy"
fi

cd "$PROJ" || exit 1

echo "[2/4] restarting VNC lab (legit :2/5901 + hidden kworker :5/45001)..."
bash ./demo_setup.sh

echo "[3/4] restarting honeypot on 5900..."
for pid in $(ss -tlnp 2>/dev/null | grep ':5900\b' | grep -oP 'pid=\K[0-9]+' | sort -u); do
  kill "$pid" 2>/dev/null
done
sleep 1
setsid -f python3 detector/honeypot.py > /tmp/honeypot-stdout.log 2>&1
sleep 1

echo "[4/4] restarting VEIL agent -> ws://$WIN_IP:8765 ..."
pkill -f 'veil_agent[.]py' 2>/dev/null && sleep 1
setsid -f python3 veil_agent.py "$WIN_IP" > veil_agent.log 2>&1
sleep 2

echo
echo "== listeners (expect 0.0.0.0:* for 5900, 5901, 45001) =="
ss -ltnp | grep -E ':(5900|5901|45001)\b' || echo "  !! no listeners"
echo
echo "== addresses (expect 192.168.56.101 optional host-only + 10.152.180.36 LAN) =="
ip -4 -o addr show | awk '{print "  "$2": "$4}'
echo
echo "== agent log =="
tail -5 veil_agent.log 2>/dev/null || true
echo
echo "If 5901/45001 still show 127.0.0.1 or a ufw block persists:"
echo "  sudo ufw allow 5900/tcp; sudo ufw allow 5901/tcp; sudo ufw allow 45001/tcp"
