#!/usr/bin/env bash
# run_all.sh — run the entire VNC-lab SOC demo in one command.
#
#   1) start the VNC lab (legit 5901 + hidden "kworker" 45001)  -> demo_setup.sh
#   2) run the endpoint detector                                 -> detector/detect.py
#   3) start the VNC honeypot on 5900 (background)               -> detector/honeypot.py
#   4) verify the tamper-evident finding log                     -> detector/verify_log.py
#   5) start the VEIL agent (prompts for the Windows SOC IP)     -> veil_agent.py
#
# The healer (detector/healer.py) is deliberately NOT auto-run: it is
# human-in-the-loop and would prompt for confirmation.
#
# Usage: ./run_all.sh [windows_ip]    (omit the IP to be prompted)
set -u
cd "$(dirname "$0")"

say() { printf '\n== %s ==\n' "$*"; }

say "1/5 — start VNC lab"
bash ./demo_setup.sh

say "2/5 — run detector"
python3 detector/detect.py

say "3/5 — start honeypot on 5900 (background)"
for pid in $(ss -tlnp 2>/dev/null | grep ':5900\b' | grep -oP 'pid=\K[0-9]+' | sort -u); do
  kill "$pid" 2>/dev/null
done
sleep 1
setsid -f python3 detector/honeypot.py > /tmp/honeypot-stdout.log 2>&1
sleep 2
ss -tlnp | grep -E ':(5900|5901|45001)\b'

say "4/5 — verify finding-log integrity (hash chain)"
python3 detector/verify_log.py

say "5/5 — VEIL agent (Windows SOC dashboard)"
WIN_IP="${1:-}"
if [ -z "$WIN_IP" ] && [ -t 0 ]; then
  read -rp "  Enter Windows SOC dashboard IP (blank to skip): " WIN_IP
fi
if [ -n "$WIN_IP" ] && [ -f veil_agent.py ]; then
  pkill -f 'veil_agent[.]py' 2>/dev/null && { echo "  stopped previous agent"; sleep 1; }
  setsid -f python3 veil_agent.py "$WIN_IP" > veil_agent.log 2>&1
  sleep 1
  echo "  agent -> ws://$WIN_IP:8765"
  echo "  log   -> ./veil_agent.log   (follow: tail -f veil_agent.log)"
  echo "  stop  -> pkill -f veil_agent.py"
else
  echo "  skipped (no Windows IP provided)"
fi

printf '\nAll components running.\n'
printf '  VNC lab   : <this-VM>:5901 (legit) | <this-VM>:45001 (hidden kworker)\n'
printf '  Honeypot  : <this-VM>:5900\n'
printf '  Detector  : python3 detector/detect.py   (re-run any time)\n'
printf '  Agent     : python3 veil_agent.py <windows_ip>   (prompted above)\n'
printf '  Remediate : python3 detector/healer.py   (interactive, human-in-the-loop)\n'

# Hold the window open when run interactively (e.g. double-clicked .desktop launcher).
if [ -t 0 ]; then
  printf '\n'
  read -rp 'Press Enter to close this window... ' _
fi
