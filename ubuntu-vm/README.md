# VNC research lab — project artifacts and runbook

Defensive security research on an isolated VirtualBox lab: establish and maintain
two VNC servers on the Ubuntu "victim" VM — a legitimate one on port 5901 and a
disguised hidden one on port 45001 — so a detector can be built against them.

## Current state (captured 2026-10-05 UTC)

- Ubuntu victim VM IP: 10.73.191.204  (host-only/internal network; Kali attacker at 10.73.191.205)
- VNC password (BOTH servers): labpass1  (obfuscated file: ~/.config/tigervnc/passwd)
- TigerVNC config dir: ~/.config/tigervnc/   (TigerVNC 1.15.0 uses this; ~/.vnc is legacy only)

| role   | process name | display | port | desktop name         | geometry | session |
|--------|--------------|---------|------|----------------------|----------|---------|
| legit  | Xtigervnc    | :2      | 5901 | "Ubuntu:2 (ubuntu)"  | 1280x800 | XFCE    |
| hidden | kworker      | :5      | 45001 | "ubuntu@Ubuntu"      | 1024x768 | XFCE    |

The hidden server's disguise (do NOT change): process name "kworker", binary path
/usr/local/bin/kworker (a copy of /usr/bin/Xtigervnc), port 45001, desktop name
"ubuntu@Ubuntu" (Xtigervnc's default <user>@<host>, not set explicitly).

## Commands to (re)establish the state

### Legit server (display :2 -> port 5901)
    vncserver -rfbport 5901 -geometry 1280x800 -localhost no :2
(display :1 is occupied by the desktop Xwayland, so the legit server uses :2 with an
rfbport override to sit on 5901.)

### Hidden server (kworker, display :5 -> port 45001)
    setsid -f /usr/local/bin/kworker :5 -geometry 1024x768 -depth 24 \
      -localhost=0 -rfbport 45001 -rfbauth /home/ubuntu/.config/tigervnc/passwd
(-localhost=0 is the raw-Xtigervnc form; "-localhost no" is wrapper syntax.)

### Render a desktop on the hidden :5 (required, else 45001 serves black)
    DISPLAY=:5 /home/ubuntu/.config/tigervnc/xstartup &

### Verify (byte-level framebuffer probe — proves non-black, not just "listening")
    python3 rfb_probe.py 127.0.0.1 5901 labpass1
    python3 rfb_probe.py 127.0.0.1 45001 labpass1

## Black-screen root causes and fixes

1. Legit :2 was black because the host GNOME Wayland session leaks
   WAYLAND_DISPLAY=wayland-0 and XDG_SESSION_TYPE=wayland into every child process
   (the agent shell inherits them too). XFCE's xfdesktop / xfce4-panel / xfwm4 then
   tried the Wayland layer-shell — unavailable on an X11 Xtigervnc — and failed to draw.
   Fix: the xstartup unsets the Wayland vars and forces X11 backends
   (GDK_BACKEND=x11, XDG_SESSION_TYPE=x11, QT_QPA_PLATFORM=xcb). See `xstartup` in this folder.

2. Hidden :5 was black because the raw standalone Xtigervnc had NO session at all
   (bare X root). Fix: launch an XFCE session on :5 (command above). The kworker
   process itself was never restarted or modified.

Note: the hidden server is a STANDALONE :5 server, NOT a :0 mirror (its launch line is
`/usr/local/bin/kworker :5 ...`). :0 has an active GNOME session; it is not blank.

## VNC DES gotcha (for the RFB probe)

VNC-Auth DES reverses the bits of the KEY only; the challenge data and the ciphertext
output are standard DES (no reversal). rfb_probe.py implements this with a self-test.
It was pinned down by decoding ~/.config/tigervnc/passwd back to "labpass1": the
"reverse key only" combination is the one that reproduces the obfuscated file.

## Files in this folder

- test-log.md             append-only chronological log of every command + result (incl. failures)
- baseline_ports.txt      listening sockets, captured BEFORE the hidden server was planted (Oct 4)
- baseline_processes.txt  process tree with real binary paths, captured before hidden server (Oct 4)
- xstartup                the fixed XFCE xstartup (live copy of ~/.config/tigervnc/xstartup)
- rfb_probe.py            pure-Python RFB client (DES VncAuth) proving the framebuffers are non-black
- logrun.sh               helper: runs a command and appends timestamped output to test-log.md
