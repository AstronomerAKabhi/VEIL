# Black-screen diagnosis + fix (reference)

## Diagnosis (from Kali, byte-level — definitive)

Framebuffer dump after successful auth (rfb_framebuffer.py, Raw encoding, full screen):

- 5901 (legit):   1280x800, desktop "Ubuntu:2 (ubuntu)" -> 4,096,000 pixel bytes, 0 non-zero -> BLACK
- 45001 (hidden): 1024x768, desktop "ubuntu@Ubuntu"     -> 3,145,728 pixel bytes, 0 non-zero -> BLACK

Conclusion: the black screen is SERVER-SIDE. Both VNC servers are attached to
blank X displays (nothing is drawing a desktop). Not a viewer/encoding/network/
password problem — the password (labpass1) is accepted, auth is fine.

## Root causes

1. Legit server (TigerVNC standalone, display :2): ~/.vnc/xstartup is MISSING, so
   the session launches a bare X server with no window manager/desktop -> black root window.

2. Hidden server (port 45001, mirrors physical console): the display it mirrors is
   blank — no graphical session active, or the screen is locked/asleep/at login.

## Fix commands (run on Ubuntu)

### A. Legit server (5901)

Detect available desktop:
    ls /usr/share/xsessions/
    command -v gnome-session startxfce4 xfce4-session startlxde lxsession

Create xstartup (Xfce — reliable over VNC):
    cat > ~/.vnc/xstartup <<'EOF'
    #!/bin/sh
    unset SESSION_MANAGER
    unset DBUS_SESSION_BUS_ADDRESS
    exec startxfce4
    EOF
    chmod +x ~/.vnc/xstartup

Create xstartup (GNOME — Ubuntu default, can be finicky under Xvnc):
    cat > ~/.vnc/xstartup <<'EOF'
    #!/bin/sh
    unset SESSION_MANAGER
    unset DBUS_SESSION_BUS_ADDRESS
    export XKL_XMODMAP_DISABLE=1
    dbus-run-session -- gnome-session
    EOF
    chmod +x ~/.vnc/xstartup

Restart the session on :2 with the SAME port mapping:
    vncserver -kill :2              # or: tigervncserver -kill :2
    vncserver :2 -rfbport 5901 -geometry 1280x800 -localhost no

Quick sanity check WITHOUT restarting (launch a desktop onto the live :2):
    DISPLAY=:2 startxfce4 &

### B. Hidden server (45001)

    who ; w                       # is a graphical session on :0?
    export DISPLAY=:0
    xset s off ; xset s noblank ; xset -dpms
    # log in graphically at the VM console if nobody is on :0
    # (or enable auto-login for headless use)

Do NOT restart/relaunch the hidden server except to preserve its disguise:
same binary path, process name "kworker", port 45001, desktop name "ubuntu@Ubuntu".

### C. Verify (on Ubuntu, from Kali)

    # from Kali:
    python3 rfb_framebuffer.py 10.73.191.204 5901  /tmp/vncpass_test   # non-zero bytes = fixed
    python3 rfb_framebuffer.py 10.73.191.204 45001 /tmp/vncpass_test
    vncviewer 10.73.191.204::5901
    vncviewer 10.73.191.204::45001

## Key fact for the record

The black screen was never a Kali-side issue. A viewer can only render what the
server produces, and the servers were producing all-zero framebuffers.
