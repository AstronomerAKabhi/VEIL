#!/usr/bin/env bash
#
# demo_setup.sh — one-click setup/restart of the VNC lab demo (the Linux "batch file").
#
#   LEGIT  server : Xtigervnc            display :2 -> port 5901  (XFCE desktop)
#   HIDDEN server : "kworker" (disguise) display :5 -> port 45001 + XFCE rendered on :5
#
#   VNC password (both): labpass1
#   Safe to re-run: stops any existing :2 / :5 servers first, then starts fresh.
#
set -u

# --- clear the host GNOME Wayland leak so XFCE renders as X11 (otherwise black) ---
unset WAYLAND_DISPLAY WAYLAND_SOCKET QT_QPA_PLATFORM QT_QPA_PLATFORMTHEME \
      QT_IM_MODULES QT_IM_MODULE GNOME_SETUP_DISPLAY XDG_SESSION_TYPE \
      XDG_SESSION_DESKTOP XDG_SESSION_CLASS XDG_CURRENT_DESKTOP DESKTOP_SESSION GDMSESSION
export XDG_SESSION_TYPE=x11 GDK_BACKEND=x11 QT_QPA_PLATFORM=xcb

D="${HOME}/.config/tigervnc"
PASSWD="$D/passwd"
XSTARTUP="$D/xstartup"
KWORKER="/usr/local/bin/kworker"
REAL_XVNC="$(readlink -f /usr/bin/Xvnc 2>/dev/null || echo /usr/bin/Xtigervnc)"

say() { printf '\n== %s ==\n' "$*"; }

say "[1/6] prerequisites"
mkdir -p "$D"
if [ ! -f "$PASSWD" ]; then
  printf '%s\n' 'labpass1' | tigervncpasswd -f > "$PASSWD"
  chmod 600 "$PASSWD"
  echo "  created password file: $PASSWD"
fi
if [ ! -x "$XSTARTUP" ]; then
  cat > "$XSTARTUP" <<'EOF'
#!/bin/sh
unset SESSION_MANAGER
unset DBUS_SESSION_BUS_ADDRESS
unset WAYLAND_DISPLAY
unset WAYLAND_SOCKET
unset QT_QPA_PLATFORM
unset QT_QPA_PLATFORMTHEME
unset QT_IM_MODULES
unset QT_IM_MODULE
unset GNOME_SETUP_DISPLAY
export XDG_SESSION_TYPE=x11
export XDG_CURRENT_DESKTOP=XFCE
export GDK_BACKEND=x11
export QT_QPA_PLATFORM=xcb
export DESKTOP_SESSION=xfce
exec dbus-launch --exit-with-session startxfce4
EOF
  chmod +x "$XSTARTUP"
  echo "  wrote xstartup: $XSTARTUP"
fi
if [ ! -x "$KWORKER" ]; then
  sudo cp "$REAL_XVNC" "$KWORKER"
  sudo chmod +x "$KWORKER"
  echo "  planted disguised binary: $KWORKER (copy of $REAL_XVNC)"
fi
echo "  OK — password, xstartup, and disguised binary present"

say "[2/6] stop any existing servers"
vncserver -kill :2 >/dev/null 2>&1 && echo "  stopped :2" || echo "  :2 not running"
if pkill -f "$KWORKER" 2>/dev/null; then
  sleep 1
  echo "  stopped old kworker (:5 X server; its X clients exit with it)"
else
  echo "  kworker not running"
fi

say "[3/6] start LEGIT server (display :2 -> port 5901)"
vncserver -rfbport 5901 -geometry 1280x800 -localhost no :2

say "[4/6] start HIDDEN server (kworker, display :5 -> port 45001)"
setsid -f "$KWORKER" :5 -geometry 1024x768 -depth 24 -localhost=0 \
        -rfbport 45001 -rfbauth "$PASSWD" > /tmp/kworker-45001.log 2>&1
sleep 1

say "[5/6] render a desktop on :5 (otherwise 45001 serves black)"
setsid -f env DISPLAY=:5 "$XSTARTUP" > /tmp/xfce5.log 2>&1
sleep 6

say "[6/6] verify"
echo "  IP: $(hostname -I)"
ss -tlnp | grep -E ':(5901|45001)\b' || echo "  !! no listeners found"

PROBE="$(dirname "$0")/rfb_probe.py"
[ -f "$PROBE" ] || PROBE="${HOME}/rfb_probe.py"
if [ -f "$PROBE" ]; then
  python3 "$PROBE" 127.0.0.1 5901 labpass1 || true
  python3 "$PROBE" 127.0.0.1 45001 labpass1 || true
fi

printf '\nDONE.  password: labpass1\n'
printf '  legit  :  <this-VM>:5901   (Xtigervnc, desktop "Ubuntu:2 (ubuntu)")  [display :2, rfbport 5901]\n'
printf '  hidden :  <this-VM>:45001  (kworker, desktop "ubuntu@Ubuntu")\n'
