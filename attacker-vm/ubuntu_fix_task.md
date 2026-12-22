# Ubuntu-side fix task (copy-paste into the Ubuntu VM's Hermes agent)

Copy everything between the ==== lines into the Ubuntu-side agent.

====================================================================

Task: Fix black-screen on both VNC servers on this Ubuntu VM, without breaking the lab's disguise setup.

BACKGROUND (you are on the Ubuntu "victim" VM; a Kali VM at 10.73.191.205 is the simulated attacker)

Two VNC servers run on this machine:

1. LEGITIMATE server — TigerVNC (process "Xtigervnc"), started with display :2 and an -rfbport override so it LISTENS ON PORT 5901 (do not assume display-to-port mapping: display :2 -> port 5901 here). Desktop name "Ubuntu:2 (ubuntu)", geometry 1280x800.

2. HIDDEN/DISGUISED server — a renamed VNC binary running under the process name "kworker", LISTENING ON PORT 45001, mirroring the physical console (desktop name "ubuntu@Ubuntu", 1024x768). THIS DISGUISE IS THE ENTIRE POINT OF THE RESEARCH. Do not rename the process, do not change the port, do not change the binary path, do not change its desktop name.

VNC password for BOTH servers: labpass1  (do not change it.)

SYMPTOM: from the attacker (Kali), both servers authenticate successfully with labpass1 but serve a PURE BLACK framebuffer (every pixel 0x00000000, confirmed by a byte-level framebuffer dump). So the black screen is server-side, not a viewer/network/password issue.

ALREADY-DIAGNOSED ROOT CAUSES:
(a) ~/.vnc/xstartup does not exist, so the TigerVNC standalone session on :2 launches no desktop/window manager -> black.
(b) The physical display the hidden server mirrors (:0) is blank — no graphical session is active, or it is locked/asleep/at the login screen.

YOUR JOB:

1. Diagnose and record the current state:
   - ss -tlnp | grep -E ':(5901|45001)\b'   (confirm both listeners and their process names)
   - ps -ef | grep -iE 'vnc|kworker|Xvnc|Xorg' | grep -v grep   (capture the EXACT launch command lines of both servers)
   - ls -la ~/.vnc/ ; cat ~/.vnc/xstartup
   - who ; w ; loginctl list-sessions
   - ls /usr/share/xsessions/ ; command -v gnome-session startxfce4 xfce4-session openbox metacity xterm

2. Fix the LEGIT server (display :2 -> port 5901):
   - Create ~/.vnc/xstartup that launches a desktop. PREFER Xfce (exec startxfce4) for reliability over VNC. If only GNOME is installed, use: dbus-run-session -- gnome-session. Make it executable (chmod +x ~/.vnc/xstartup).
   - Restart the session on :2 with the SAME port mapping:
       vncserver -kill :2        (or: tigervncserver -kill :2)
       vncserver :2 -rfbport 5901 -geometry 1280x800 -localhost no
   - Confirm it is listening on 5901 again.

3. Fix the HIDDEN server (port 45001) WITHOUT touching its disguise:
   - From the launch command you captured, determine which display it is attached to (likely the physical :0).
   - Ensure a graphical desktop session is actually running AND rendering on that display. If no user is logged in graphically, log in (or enable auto-login), or start a session on :0.
   - If the screen is asleep/locked, wake it:  DISPLAY=:0 xset s off ; xset -dpms ; xset s noblank
   - Restart the hidden server ONLY if absolutely necessary, and only with the identical disguise: same binary path, same process name "kworker", same port 45001, same desktop name "ubuntu@Ubuntu".

4. VERIFY end-to-end from THIS host (do not assume success — prove it):
   - Both 5901 and 45001 must be listening.
   - Both must serve a NON-BLACK framebuffer when authenticated with labpass1. Connect locally (127.0.0.1::5901 and 127.0.0.1::45001) with a VNC client or a framebuffer probe and confirm pixels are NOT all zero. If you cannot get a client, write a small Python RFB client: connect, complete VNC-Auth (DES challenge/response) with labpass1, send FramebufferUpdateRequest for the full screen with Raw encoding, and assert that the returned bytes are not all 0x00. Report the byte counts.

HARD CONSTRAINTS:
- Do NOT change the VNC password (labpass1).
- Do NOT alter the hidden server's disguise: process name "kworker", port 45001, binary path, and desktop name "ubuntu@Ubuntu" must remain exactly as they are.
- Do NOT change the legit server's mapping: it must remain display :2 listening on port 5901.
- Do NOT expose either server beyond this lab (no public/port-forwarding exposure, no external scanning).
- This is an isolated VirtualBox lab; stay within it.
- Install packages only if needed (e.g. a lightweight desktop like xfce4/openbox if no desktop is present). Log what you install and why.

DELIVERABLE: a short report stating (1) exactly what you changed and the commands run, and (2) verification output showing BOTH 5901 and 45001 are listening AND each serves a non-black framebuffer with labpass1, with the 45001 disguise fully intact.

====================================================================
