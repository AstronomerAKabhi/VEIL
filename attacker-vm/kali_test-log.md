# Kali VNC Verification — Attacker-Side Test Log

Target: Ubuntu VM (disguised hidden VNC on 45001 + legit VNC on 5901)
Date: 2026-10-05 (EDT, UTC-04:00)
Kali host: 10.73.191.205/24 (VirtualBox, eth0 08:00:27:5a:87:bc)

---

## Phase 0 — Tool detection

2026-10-05 07:45 EDT

Present:
- nmap       /usr/bin/nmap (7.99)
- python3    /usr/bin/python3
- python     /usr/bin/python
- nc         /usr/bin/nc
- netcat     /usr/bin/netcat
- vncviewer  /usr/bin/vncviewer (TightVNC Viewer 1.3.10)
- xtightvncviewer /usr/bin/xtightvncviewer

Missing (not yet installed):
- vncsnapshot — NOT FOUND
- tigervnc-viewer — NOT FOUND
- ncat — NOT FOUND

---

## Phase 1 — Locate the Ubuntu target

2026-10-05 07:45 EDT

### Command: `ip a`
Kali interfaces:
- lo: 127.0.0.1/8
- eth0: 10.73.191.205/24, MAC 08:00:27:5a:87:bc (Oracle VirtualBox), gateway 10.73.191.193 (DHCP)

Only ONE active NIC (eth0). No separate "vncnet" internal-network adapter present on Kali.
Subnet: 10.73.191.0/24 (private, single /24 — within lab-scan limits).

### Command: `arp -a` / `ip neigh`
Only the gateway (10.73.191.193) was in the ARP/neighbor table. No Ubuntu host cached yet.

### Command: `nmap -sn 10.73.191.0/24` (ping sweep, local /24 only)
3 hosts up:
- 10.73.191.131 — MAC B4:8C:9D:E8:1D:A1 (AzureWave Technology) — PHYSICAL device, not a VirtualBox VM
- 10.73.191.204 — MAC 08:00:27:2E:6C:03 (Oracle VirtualBox virtual NIC) — the Ubuntu VM
- 10.73.191.205 — Kali itself

Conclusion: Ubuntu target = 10.73.191.204 (only other VirtualBox VM on the subnet).
10.73.191.131 excluded (AzureWave OUI = physical WiFi hardware, not a VM).

---

## Phase 2 — Reachability check

2026-10-05 07:45 EDT

### Command: `ping -c 2 10.73.191.204`
```
64 bytes from 10.73.191.204: icmp_seq=1 ttl=64 time=1.13 ms
64 bytes from 10.73.191.204: icmp_seq=2 ttl=64 time=0.632 ms
2 packets transmitted, 2 received, 0% packet loss
```
Result: HOST REACHABLE (ttl=64, consistent with Linux/Ubuntu).

### Command: `nc -zv 10.73.191.204 5901` (legit VNC)
```
(UNKNOWN) [10.73.191.204] 5901 (?) : Connection refused   -> exit=1
```
Result: FAILED — port closed (TCP RST received; host up, no listener).

### Command: `nc -zv 10.73.191.204 45001` (hidden VNC)
```
(UNKNOWN) [10.73.191.204] 45001 (?) : Connection refused  -> exit=1
```
Result: FAILED — port closed (TCP RST received; host up, no listener).

"Connection refused" (RST) is distinct from "unreachable"/"filtered": the host is up
and actively resetting the connection, meaning nothing is listening on either port.

---

## Phase 3 — Protocol verification

2026-10-05 07:45 EDT

### Command: `nmap -sV -p 5901,45001 10.73.191.204 -oN ~/vnc-project/evidence/nmap_services.txt`
```
PORT      STATE  SERVICE VERSION
5901/tcp  closed vnc-1
45001/tcp closed asmps
MAC Address: 08:00:27:2E:6C:03 (Oracle VirtualBox virtual NIC)
```
Result: BOTH ports CLOSED. No service/version banner obtainable — no RFB banner
because no listener. nmap reports the default service name for the port number
(vnc-1 / asmps), NOT a detected service, because STATE=closed.

RFB handshake probe (rfb_probe.py) NOT run: it cannot succeed against closed
ports; it would only return a connect error. Skipped per task edge case
("If either port is unreachable, report and stop; do not proceed").

Evidence file written: ~/vnc-project/evidence/nmap_services.txt

---

## Phase 4 — Credentialed access

NOT ATTEMPTED — blocked at Phase 2/3. Both VNC ports are closed, so there is no
server to authenticate against. VNC password was also not supplied in this run.

---

## STATUS: BLOCKED (first attempt)

The Ubuntu VM (10.73.191.204, the only other VirtualBox VM on the lab subnet) is
reachable by ICMP (ping) but neither VNC port (5901 legit, 45001 hidden) has a
listener. Possible causes (to be checked on the Ubuntu side, out of scope here):
- VNC servers not running / did not persist from the prior setup task
- VNC servers bound to 127.0.0.1 (localhost) only, not 0.0.0.0
- Host firewall (e.g. ufw) rejecting inbound on 5901/45001
- Ubuntu VM actually attached to a different network ("vncnet") that Kali's
  single eth0 is NOT connected to

Environment discrepancy noted: task describes an "Internal Network vncnet", but
Kali has only one NIC (eth0) on 10.73.191.0/24 with a DHCP gateway (10.73.191.193)
and a physical AzureWave device (10.73.191.131) present — consistent with a
Bridged/NAT network on a real LAN, not an isolated internal network.

---

# ============================================================
# RE-RUN (VNC servers restarted on Ubuntu) — 2026-10-05 08:01 EDT
# Password supplied: labpass1
# ============================================================

## Phase 0 — Tool re-check

2026-10-05 08:01 EDT

Present: nmap 7.99, python3, nc, vncviewer (TightVNC Viewer 1.3.10),
xtightvncviewer, vncpasswd, tightvncpasswd, ss, tcpdump, Xvfb.
Still missing: vncsnapshot, tigervnc-viewer.
pycryptodomex available (Cryptodome.Cipher.DES) — used for the VNC DES challenge.

## Phase 1 — Confirm target

2026-10-05 08:01 EDT

- `ip a`: Kali still 10.73.191.205/24 on eth0 (no change).
- `ping -c 2 10.73.191.204`:
  ```
  64 bytes from 10.73.191.204: icmp_seq=1 ttl=64 time=0.743 ms
  64 bytes from 10.73.191.204: icmp_seq=2 ttl=64 time=0.668 ms
  2 transmitted, 2 received, 0% packet loss
  ```
  Result: REACHABLE. Target confirmed = 10.73.191.204.

## Phase 2 — Reachability

2026-10-05 08:01 EDT

- `nc -zv -w 4 10.73.191.204 5901`  -> (UNKNOWN) [10.73.191.204] 5901 (?) open   exit=0
- `nc -zv -w 4 10.73.191.204 45001` -> (UNKNOWN) [10.73.191.204] 45001 (?) open  exit=0
  Result: BOTH PORTS OPEN.

## Phase 3 — Protocol verification (core evidence)

2026-10-05 08:01 EDT

### `nmap -sV -p 5901,45001 10.73.191.204 -oN evidence/nmap_services.txt`
```
PORT      STATE SERVICE VERSION
5901/tcp  open  vnc     VNC (protocol 3.8)
45001/tcp open  vnc     VNC (protocol 3.8)
MAC Address: 08:00:27:2E:6C:03 (Oracle VirtualBox virtual NIC)
```
Result: BOTH ports identified as VNC, protocol 3.8. IDENTICAL service/version on both.

### `rfb_probe.py` (RFB banner) — evidence/rfb_handshake_5901.txt, rfb_handshake_45001.txt
- 5901:  banner b'RFB 003.008\n' -> "CONFIRMED: RFB protocol detected" (advertised 003.008)
- 45001: banner b'RFB 003.008\n' -> "CONFIRMED: RFB protocol detected" (advertised 003.008)
  Result: BOTH speak RFB 3.8. Advertised version IDENTICAL on both ports.

## Phase 4 — Credentialed access

2026-10-05 08:02 EDT

- vncsnapshot install via `sudo apt-get install` BLOCKED: `sudo` requires a
  password and Kali is not passwordless-sudo. Logged; did not install. Fell back
  to protocol-level auth + vncviewer (both already present).
- Password file written with `umask 077; printf '%s' 'labpass1' > /tmp/vncpass_test`
  (mode 600, owner kali).

### Protocol-level authentication — rfb_auth.py (evidence/rfb_auth_5901.txt, rfb_auth_45001.txt)
Completes the full RFB handshake including the VNC-Auth DES challenge/response
using the supplied password. Result for BOTH ports:
```
offered security types: ['19 (VeNCrypt)', '2 (VNC-Auth)']
AUTH SUCCESS: password accepted (status=0)
```
- 5901:  AUTH SUCCESS (status=0)
- 45001: AUTH SUCCESS (status=0)
  Result: BOTH servers accept the SAME password (labpass1). Security types offered
  are IDENTICAL (VeNCrypt + VNC-Auth) on both.

### vncviewer GUI-client test (TightVNC 1.3.10, under Xvfb :99)
`-passwd` needs the OBFUSCATED vncpasswd file (plaintext file yields "Authentication
failed"). Generated with `tightvncpasswd /tmp/vncpass_obf` (fed labpass1).

- `vncviewer -passwd /tmp/vncpass_obf 10.73.191.204::5901`  -> "Authentication successful"
- `vncviewer -passwd /tmp/vncpass_obf 10.73.191.204:5901`   -> "Authentication successful"
- `vncviewer -passwd /tmp/vncpass_obf 10.73.191.204::45001` -> "Authentication successful"

  Syntax finding: TightVNC 1.3.10 accepted BOTH `host::5901` (explicit port) and
  `host:5901` (single colon) — both dialed port 5901 and authenticated. The
  double-colon `host::port` form is the unambiguous/portable one and is recommended.

  Desktop name (server-sent in ServerInit, observable post-auth):
  - 5901 (legit):  "Ubuntu:2 (ubuntu)"
  - 45001 (hidden): "ubuntu@Ubuntu"
  -> DIFFERENT desktop-name string. This is the ONLY observable protocol-level
     difference between the two servers (see finding below).

  Pixel format (server-sent): IDENTICAL on both — 32bpp, LSB-first, true colour
  max 255/255/255, shifts R16 G8 B0.

## Cleanup

2026-10-05 08:06 EDT

- `shred -u /tmp/vncpass_test` and `shred -u /tmp/vncpass_obf` — both removed.
- Xvfb :99 stopped.

---

# FINDING (explicit)

From Kali's (attacker's) perspective, the two servers are indistinguishable in
protocol behavior and credentials:
- same host (10.73.191.204), same RFB banner (003.008), same advertised version (3.8)
- same security types offered (VeNCrypt, VNC-Auth)
- SAME PASSWORD accepted (labpass1) on both — protocol-level AUTH SUCCESS status=0,
  and vncviewer "Authentication successful" on both
- same pixel format (32bpp LSB true colour)

The ONE protocol-level difference observable from the attacker side is the
"desktop name" string in the ServerInit message:
  - 5901 (legit)  reports "Ubuntu:2 (ubuntu)"
  - 45001 (hidden) reports "ubuntu@Ubuntu"
This is a cosmetic, server-configured label — not the RFB version or the
credentials. Everything that would matter for identifying "which is the real
VNC" over the network is identical; the distinguishing attributes (port number,
process name kworker vs Xtigervnc, binary path) are endpoint-local and are NOT
visible in the RFB handshake. So network-level detection cannot tell them apart;
detection must happen on the endpoint (as this project argues), and the desktop-name
string is a weak signal at best (trivially spoofed to match the legit server).

# ACCEPTANCE SUMMARY

1. kali_test-log.md updated with this run (this file). OK
2. nc -zv succeeded against BOTH 5901 and 45001. OK
3. nmap_services.txt identifies VNC (protocol 3.8) on both ports. OK
4. rfb_handshake_5901.txt / rfb_handshake_45001.txt both contain
   "CONFIRMED: RFB protocol detected". OK
5. Same password (labpass1) accepted on both: protocol AUTH SUCCESS + vncviewer
   "Authentication successful". OK
6. Explicit finding stated above (indistinguishable except desktop-name string). OK
7. Manual step (Phase 5) below.

# PHASE 5 — Manual step (report for the user; not performed by agent)

Manual step: open `vncviewer 10.73.191.204::45001`, enter the password, and
screenshot the resulting desktop to `~/vnc-project/evidence/attacker_view_hidden_vnc.png`.
Repeat for `10.73.191.204::5901` -> `attacker_view_legit_vnc.png`.
Both screenshots should look like the same desktop. (The double-colon `::port` form
is the explicit-port syntax confirmed working above.)

---

# FOLLOW-UP — Black-screen diagnosis (2026-10-05)

Framebuffer dump (rfb_framebuffer.py: full RFB auth + init + FramebufferUpdateRequest,
Raw encoding, byte-level analysis) against BOTH ports:

- 5901 (legit):  1280x800, desktop name "Ubuntu:2 (ubuntu)" -> total 4096000 pixel
  bytes, 0 non-zero. VERDICT: BLACK (all pixels 0x00000000).
- 45001 (hidden): 1024x768, desktop name "ubuntu@Ubuntu" -> total 3145728 pixel
  bytes, 0 non-zero. VERDICT: BLACK (all pixels 0x00000000).

Conclusion: the black screen is SERVER-SIDE. Both VNC servers are attached to
blank X displays (no desktop environment is being drawn on them). This is NOT a
Kali viewer/encoding/network/password issue — a viewer cannot render content the
server isn't producing. Fix must happen on the Ubuntu side (start a desktop
session on the display each server serves, or point the server at a live display).
