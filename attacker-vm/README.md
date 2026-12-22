# VNC Project — Kali attacker-side verification (defensive research)

Purpose: verify, from the Kali attacker VM, that the Ubuntu target's two VNC
servers (legit on 5901, disguised hidden on 45001) are reachable and speak RFB,
and document whether they are indistinguishable from the attacker's side.

## Environment
- Kali (attacker): eth0 (VirtualBox), DHCP. Subnet changed over the project:
  originally 10.73.191.205/24, now 10.130.166.205/24 (gateway 10.130.166.209).
- Ubuntu (victim): VirtualBox NIC 08:00:27:2E:6C:03. IP is DHCP — re-discover
  each session (was 10.73.191.204; currently not on Kali's subnet).
- VNC password: labpass1
- Isolated VirtualBox lab; only scan the current local /24.

## Key findings
1. Both ports reachable, both speak RFB 3.8 ("RFB 003.008"), identical security
   types (VeNCrypt + VNC-Auth), both accept the SAME password (labpass1).
2. From the attacker's side the two servers are indistinguishable EXCEPT the
   desktop-name string: 5901 = "Ubuntu:2 (ubuntu)", 45001 = "ubuntu@Ubuntu".
   That label is cosmetic/spoofable; the port, process name (kworker vs Xtigervnc),
   and binary path are endpoint-local and not visible in the RFB handshake.
3. Follow-up: both servers served a PURE BLACK framebuffer (all-zero pixels) —
   a server-side issue (see black_screen_fix.md). Fix is on Ubuntu, not Kali.

## File inventory
- kali_test-log.md          chronological log of every command + result (both runs + follow-up)
- rfb_lib.py                shared RFB helpers (recv_exact, VNC-Auth DES, handshake steps)
- rfb_probe.py              RFB banner probe (Phase 3)
- rfb_auth.py               full RFB handshake incl. VNC-Auth DES challenge (Phase 4)
- rfb_framebuffer.py        auth + framebuffer dump (byte-level black-screen diagnosis)
- demo.sh                   one-shot demo: runs Phases 1-4, saves evidence to demo_runs/
- attack_chain.py           Red Team kill chain sim (recon -> simulated drop -> verify -> engage)
- inject_persistence.py     SSH backdoor injection sim (append dummy key -> trigger FIM Check D)
- vnc_gui.py                GUI launcher to select + run the demo tools (tkinter, dark theme)
- vnc_lab_console           standalone executable build of vnc_gui (PyInstaller); .desktop launcher installed to ~/Desktop and the app menu
- ubuntu_fix_task.md        copy-paste task for the Ubuntu-side Hermes agent to fix black screen
- black_screen_fix.md       black-screen diagnosis + manual Ubuntu fix commands
- evidence/
    nmap_services.txt        nmap -sV result (both ports VNC protocol 3.8)
    rfb_handshake_5901.txt   RFB banner transcript (legit)
    rfb_handshake_45001.txt  RFB banner transcript (hidden)
    rfb_auth_5901.txt        auth result (legit) — AUTH SUCCESS status=0
    rfb_auth_45001.txt       auth result (hidden) — AUTH SUCCESS status=0
    vncviewer_5901.txt       vncviewer "Authentication successful" (legit)
    vncviewer_45001.txt      vncviewer "Authentication successful" (hidden)

## Status
- Attacker-side verification: COMPLETE (both servers confirmed RFB + same password).
- Black screen on both: diagnosed (server-side). Fix pending on Ubuntu
  (see ubuntu_fix_task.md / black_screen_fix.md).
- Phase 5 screenshots: pending user's manual step after Ubuntu fix.
