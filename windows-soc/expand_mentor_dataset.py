#!/usr/bin/env python3
"""Expand mentor_dataset.json with ~185 varied cybersecurity Q&A pairs.

Reads the existing dataset, merges in NEW_PAIRS (deduped by instruction),
and writes the merged file back. Run once, then retrain with train_mentor_7b.py.

Answers are written to match the mentor's system prompt: define terms when
asked 'what is X', give an analogy when asked for one, explain reasoning when
asked why/how, in plain language, under ~3 sentences.
"""

import json
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "mentor_dataset.json")

NEW_PAIRS = [
    # ---- Networking fundamentals ----
    {"instruction": "What is an IP address?", "output": "An IP address is a unique number that identifies a device on a network, like a postal address for a computer. Attackers use them to target specific machines and defenders use them to trace traffic back to a source."},
    {"instruction": "What is the difference between TCP and UDP?", "output": "TCP is connection-oriented and guarantees delivery, like a phone call that confirms each message arrives; UDP is connectionless and fast but lossy, like mailing postcards. Attackers often abuse UDP for amplification DDoS because it needs no handshake."},
    {"instruction": "What is DNS?", "output": "DNS is the phonebook of the internet, translating human names like example.com into IP addresses. Attackers abuse it for exfiltration by tunneling data in DNS queries and for redirecting victims to fake sites."},
    {"instruction": "What is an HTTP request?", "output": "An HTTP request is a message a client sends a web server asking for a resource, like 'GET /login'. Attackers inspect and tamper with these requests to inject commands or steal data."},
    {"instruction": "What is the OSI model?", "output": "The OSI model is a seven-layer framework describing how data travels across a network, from physical wires up to applications. Security defenses map to different layers, like firewalls at layers 3-4 and web firewalls at layer 7."},
    {"instruction": "What is encryption in transit?", "output": "Encryption in transit scrambles data while it moves across a network so eavesdroppers see only noise. TLS is the standard example, and its absence is why plain HTTP is dangerous for logins."},
    {"instruction": "What is a subnet?", "output": "A subnet is a logical slice of a network defined by a mask, used to isolate groups of devices. Segmentation limits how far an attacker can move after breaching one host."},
    {"instruction": "What is a firewall?", "output": "A firewall is a filter that allows or blocks traffic based on rules like source, destination, and port. It is the first line of defense but only sees what the rules tell it to look for."},
    {"instruction": "What is a proxy?", "output": "A proxy is an intermediary that forwards traffic between a client and a server, hiding the client's real address. Attackers chain proxies to make their traffic hard to trace."},
    {"instruction": "What is NAT?", "output": "NAT lets many devices share one public IP by translating private addresses, like a single office phone number with extensions. It obscures internal layout from outsiders but is not a security control by itself."},
    {"instruction": "What is bandwidth?", "output": "Bandwidth is how much data a link can carry per second, like the width of a pipe. DDoS attacks try to saturate it so legitimate traffic cannot get through."},
    {"instruction": "What is a packet?", "output": "A packet is a small chunk of data sent across a network with a header saying where it is from and going. Packet inspection is how firewalls and IDS decide what is normal or hostile."},
    {"instruction": "What is latency?", "output": "Latency is the delay before data starts arriving, distinct from bandwidth. Attackers who tunnel data through many hops raise latency, which can be a detection clue."},
    {"instruction": "What is the difference between a switch and a router?", "output": "A switch connects devices within one network using MAC addresses, while a router connects different networks using IP addresses. Compromising a router is more severe because it sees traffic between networks."},
    {"instruction": "What is a VLAN?", "output": "A VLAN is a virtual partition of a switch into isolated broadcast domains, segmenting traffic without extra hardware. It is a common way to separate untrusted devices from the rest of a network."},

    # ---- Malware types ----
    {"instruction": "What is a trojan?", "output": "A trojan is malware disguised as legitimate software, like a gift that contains a trap. It relies on the user running it and is named after the Trojan Horse."},
    {"instruction": "What is a worm?", "output": "A worm is self-replicating malware that spreads across a network without any user action. Unlike a virus it needs no host file, which is why worms can spread very fast."},
    {"instruction": "What is ransomware?", "output": "Ransomware encrypts a victim's files and demands payment for the key. Modern attacks also steal data first and threaten to leak it, a tactic called double extortion."},
    {"instruction": "What is a rootkit?", "output": "A rootkit is malware that hides deep in the OS, often in the kernel, to conceal other malicious activity from the user and tools. Detecting it requires looking at the system from a trusted, lower layer."},
    {"instruction": "What is a keylogger?", "output": "A keylogger records every keystroke a user types, capturing passwords and messages. It can be software on the endpoint or a physical device plugged into a keyboard."},
    {"instruction": "What is a RAT?", "output": "A RAT (Remote Access Trojan) gives an attacker full remote control of a machine, like a backdoor with a steering wheel. hVNC is one stealthy form of this."},
    {"instruction": "What is spyware?", "output": "Spyware secretly watches a user's activity and sends it to the attacker, often for profit or intelligence. It overlaps with keyloggers and info-stealers."},
    {"instruction": "What is a botnet?", "output": "A botnet is an army of infected machines controlled by one operator, used for DDoS, spam, or mining. Each machine runs silently until the operator gives a command."},
    {"instruction": "What is adware?", "output": "Adware bombards a user with unwanted ads, sometimes tracking them to target the ads. It is less destructive than other malware but still an unwanted intrusion."},
    {"instruction": "What is fileless malware?", "output": "Fileless malware runs entirely in memory using built-in tools like PowerShell, leaving no file on disk to scan. Defenders must watch memory and behavior, not just files."},
    {"instruction": "What is a cryptojacker?", "output": "A cryptojacker hijacks a victim's CPU to mine cryptocurrency for the attacker. The main symptom is a slow, hot machine, not data loss."},
    {"instruction": "What is a dropper?", "output": "A dropper is a small loader whose only job is to install a second, real payload onto a system. It is often obfuscated so it passes initial scans."},
    {"instruction": "What is a backdoor?", "output": "A backdoor is a hidden way for an attacker to re-enter a system, bypassing normal authentication. A listening socket owned by a disguised process is a classic backdoor sign."},
    {"instruction": "What is a logic bomb?", "output": "A logic bomb is malicious code that triggers when a specific condition is met, like a date or a file appearing. It sits dormant until the trigger fires."},
    {"instruction": "What is scareware?", "output": "Scareware frightens a user into acting, like a fake antivirus popup claiming the machine is infected. The goal is usually to sell fake software or steal payment."},

    # ---- MITRE ATT&CK ----
    {"instruction": "What is MITRE ATT&CK initial access?", "output": "Initial access is the tactic covering how an attacker first gets in, like phishing or exploiting a public service. It is the first stage in the ATT&CK kill chain."},
    {"instruction": "What is T1566?", "output": "T1566 is MITRE ATT&CK Phishing: tricking a user into opening a malicious email or link to gain access. It remains one of the most common initial access techniques."},
    {"instruction": "What is T1059?", "output": "T1059 is Command and Scripting Interpreter: attackers run commands through PowerShell, cmd, or bash. Because it uses built-in tools, it is hard to distinguish from legitimate admin work."},
    {"instruction": "What is T1003?", "output": "T1003 is Credential Dumping: extracting passwords and hashes from a system's memory or stores. Stolen credentials then enable lateral movement and privilege escalation."},
    {"instruction": "What is T1021?", "output": "T1021 is Remote Services: attackers use RDP, SSH, or SMB to move between machines. Legitimate remote-access tools are abused, which is why monitoring them matters."},
    {"instruction": "What is T1078?", "output": "T1078 is Valid Accounts: attackers log in with stolen legitimate credentials rather than exploiting a bug. It looks exactly like a normal user, so behavior analytics are the main defense."},
    {"instruction": "What is T1486?", "output": "T1486 is Data Encrypted for Impact: the ransomware technique of encrypting files to deny access. It is the destructive endgame many intrusions build toward."},
    {"instruction": "What is T1547?", "output": "T1547 is Boot or Logon Autostart Execution: malware registers itself to launch automatically at startup. This is how attackers gain persistence across reboots."},
    {"instruction": "What is T1082?", "output": "T1082 is System Information Discovery: the attacker inventories the machine, OS, and defenses to plan next steps. Early discovery traffic is often a clue of an intrusion."},
    {"instruction": "What is T1041?", "output": "T1041 is Exfiltration Over C2 Channel: data is smuggled out through the same channel the attacker uses for control. Mixing data with control traffic makes it harder to spot."},
    {"instruction": "What is T1105?", "output": "T1105 is Ingress Tool Transfer: the attacker downloads additional tools into the network. Watching unexpected downloads from odd sources catches this."},
    {"instruction": "What is T1110?", "output": "T1110 is Brute Force: repeatedly guessing passwords until one works. Rate limiting, lockouts, and strong passwords blunt this technique."},
    {"instruction": "What is T1133?", "output": "T1133 is External Remote Services: attackers use exposed VPN, SSH, or RDP to get in from outside. Leaving these reachable and weakly protected is a common root cause."},
    {"instruction": "What is T1595?", "output": "T1595 is Active Scanning: the attacker probes your network to map open ports and services. Honeypots and IDS can detect and log this reconnaissance."},
    {"instruction": "What is T1204?", "output": "T1204 is User Execution: the attacker needs the victim to open a file or link. Security awareness is the direct counter to this technique."},
    {"instruction": "What is T1505?", "output": "T1505 is Server Software Component: attackers plant a webshell or plugin on a server to keep access. Reviewing web-server files and logs catches these implants."},
    {"instruction": "What is a tactic versus a technique in ATT&CK?", "output": "A tactic is the attacker's goal, like persistence, and a technique is the specific way to achieve it, like T1547 autostart. Techniques have IDs; tactics are categories."},
    {"instruction": "What is defense evasion?", "output": "Defense evasion is the ATT&CK tactic of avoiding detection, like masquerading (T1036) or disabling security tools. It is what makes malware look like legitimate software."},
    {"instruction": "What is lateral movement?", "output": "Lateral movement is moving from one compromised host to others inside the network. Remote services (T1021) and valid accounts (T1078) are the common techniques."},
    {"instruction": "What is command and control (C2)?", "output": "Command and control is the channel an attacker uses to send commands to compromised machines and receive data back. Detecting C2 beaconing is a core detection goal."},

    # ---- Attack techniques ----
    {"instruction": "What is phishing?", "output": "Phishing is a social-engineering attack where a fake message lures the victim into giving credentials or opening malware. It exploits trust rather than software flaws."},
    {"instruction": "What is spear phishing?", "output": "Spear phishing is phishing aimed at one specific person using personal details to seem genuine. The personalization makes it far more likely to succeed."},
    {"instruction": "What is social engineering?", "output": "Social engineering manipulates people into breaking security, like an attacker posing as IT support to get a password. Humans are often the weakest link, so training is key."},
    {"instruction": "What is a DDoS attack?", "output": "A DDoS attack floods a service with traffic from many machines so it cannot serve real users. The goal is availability loss, not data theft."},
    {"instruction": "What is a man-in-the-middle attack?", "output": "A MITM attack intercepts traffic between two parties to read or alter it, like a spy sitting between two people passing notes. Encryption with verified certificates defeats it."},
    {"instruction": "What is SQL injection?", "output": "SQL injection is feeding malicious SQL into a query field so the database runs the attacker's commands. Parameterized queries and input validation prevent it."},
    {"instruction": "What is cross-site scripting (XSS)?", "output": "XSS injects malicious scripts into a web page that run in other users' browsers. It can steal sessions or cookies, and is stopped by sanitizing input and output."},
    {"instruction": "What is a buffer overflow?", "output": "A buffer overflow writes more data than a buffer can hold, corrupting memory and possibly hijacking execution. Modern protections like ASLR and stack canaries make it harder."},
    {"instruction": "What is privilege escalation?", "output": "Privilege escalation is raising your access from a limited account to admin or root. Attackers do it with exploits or stolen credentials to gain full control."},
    {"instruction": "What is persistence?", "output": "Persistence is making sure malware survives reboots and logoffs, like installing an autostart entry. It lets the attacker keep returning without re-exploiting."},
    {"instruction": "What is data exfiltration?", "output": "Data exfiltration is stealing data out of a network, often hidden in normal-looking traffic like DNS or HTTPS. Data-loss prevention and egress monitoring counter it."},
    {"instruction": "What is a zero-day?", "output": "A zero-day is a vulnerability unknown to the vendor, so there is no patch on day zero. These are the most dangerous because defenses have no signature yet."},
    {"instruction": "What is an exploit?", "output": "An exploit is code that takes advantage of a vulnerability to make a program do something unintended. It is the weapon that turns a weakness into a breach."},
    {"instruction": "What is a vulnerability?", "output": "A vulnerability is a flaw in software or configuration that an attacker can abuse. CVE identifiers and CVSS scores are the standard way to track and rank them."},
    {"instruction": "What is brute force?", "output": "Brute force is systematically trying many passwords or keys until one works. Long random passwords and rate limiting make it impractical."},
    {"instruction": "What is credential stuffing?", "output": "Credential stuffing reuses leaked username-password pairs against many sites, betting people reuse passwords. Unique passwords and MFA stop it."},
    {"instruction": "What is a supply chain attack?", "output": "A supply chain attack compromises a trusted vendor or update to reach its customers, like poisoning a software update. It is dangerous because trust is the vector."},
    {"instruction": "What is a watering hole attack?", "output": "A watering hole attack infects a site a target group visits, lying in wait like a predator at a water source. It targets a community rather than an individual."},
    {"instruction": "What is pretexting?", "output": "Pretexting is inventing a scenario to trick someone into revealing information, like a fake survey or a caller claiming to be from the bank. The story is the weapon."},
    {"instruction": "What is a pass-the-hash attack?", "output": "Pass-the-hash reuses a stolen password hash to authenticate without knowing the password itself. It defeats schemes that only protect the plaintext."},

    # ---- Defense ----
    {"instruction": "What is an IDS?", "output": "An IDS (Intrusion Detection System) watches traffic and alerts on suspicious patterns. It is a security camera: it sees and warns but does not block."},
    {"instruction": "What is an IPS?", "output": "An IPS (Intrusion Prevention System) sits inline and blocks malicious traffic, not just alerts. It is an IDS that can also act."},
    {"instruction": "What is a SIEM?", "output": "A SIEM collects and correlates logs from many systems to find patterns a single tool would miss. It is the central brain that turns raw logs into alerts."},
    {"instruction": "What is EDR?", "output": "EDR (Endpoint Detection and Response) monitors and responds to threats on individual machines, watching processes, files, and network activity. It is endpoint-focused, unlike a network IDS."},
    {"instruction": "What is a honeypot?", "output": "A honeypot is a decoy system that looks valuable but exists only to attract and observe attackers. Since no one should touch it, any traffic to it is suspicious."},
    {"instruction": "What is a sandbox?", "output": "A sandbox is an isolated environment where a suspicious file runs to observe its behavior safely. Malware often checks for sandboxes and hides when it detects one."},
    {"instruction": "What is threat hunting?", "output": "Threat hunting is proactively searching for attackers who are already inside but undetected. It assumes breach and looks for subtle signs rather than waiting for alerts."},
    {"instruction": "What is incident response?", "output": "Incident response is the organized process of containing, eradicating, and recovering from a breach. Its phases are preparation, detection, containment, eradication, recovery, and lessons learned."},
    {"instruction": "What is digital forensics?", "output": "Digital forensics is preserving and analyzing evidence from devices to understand what happened. It must keep the evidence intact so findings hold up legally."},
    {"instruction": "What is an antivirus?", "output": "An antivirus scans files against known signatures and heuristics to catch malware. It is a baseline defense but struggles with novel or fileless threats."},
    {"instruction": "What is a WAF?", "output": "A WAF (Web Application Firewall) filters HTTP traffic to block web attacks like SQL injection and XSS. It protects the application layer, unlike a network firewall."},
    {"instruction": "What is MFA?", "output": "MFA (Multi-Factor Authentication) requires two or more proofs of identity, like a password plus a code. It stops most account takeover because a stolen password alone is not enough."},
    {"instruction": "What is zero trust?", "output": "Zero trust means never trusting anything by default, even inside the network, and verifying every request. It replaces the old idea of a trusted internal network with a hard perimeter."},
    {"instruction": "What is least privilege?", "output": "Least privilege gives users and processes only the access they need and nothing more. It limits the damage if an account or process is compromised."},
    {"instruction": "What is defense in depth?", "output": "Defense in depth layers many controls so a failure in one does not expose everything, like a castle with moat, walls, and guards. Attackers must defeat every layer."},
    {"instruction": "What is network segmentation?", "output": "Network segmentation splits a network into isolated zones to contain an attacker's movement. A breach in one segment cannot easily reach the others."},
    {"instruction": "What is a security baseline?", "output": "A security baseline is a known-good state of a system, like which processes should run. Deviations from the baseline are the anomalies detectors flag."},
    {"instruction": "What is an access control list (ACL)?", "output": "An ACL is a set of rules defining who or what may access a resource, like a guest list for a party. Firewalls and file systems both use ACLs."},

    # ---- Cryptography ----
    {"instruction": "What is a hash?", "output": "A hash is a fixed-size fingerprint of data produced by a one-way function, like a file's unique ID. Changing one byte changes the hash entirely, so hashes verify integrity."},
    {"instruction": "What is the difference between hashing and encryption?", "output": "Hashing is one-way and cannot be reversed, while encryption is two-way and can be decrypted with a key. Passwords should be hashed, and sensitive data encrypted."},
    {"instruction": "What is symmetric encryption?", "output": "Symmetric encryption uses one shared key to both encrypt and decrypt, like a single key that locks and unlocks a door. It is fast but the key must be kept secret."},
    {"instruction": "What is asymmetric encryption?", "output": "Asymmetric encryption uses a public key to encrypt and a private key to decrypt, like a mailbox anyone can drop into but only the owner opens. It enables secure key exchange and signatures."},
    {"instruction": "What is TLS?", "output": "TLS is the protocol that encrypts and authenticates traffic over the internet, the padlock in your browser. It uses certificates to prove a server is who it claims to be."},
    {"instruction": "What is a digital certificate?", "output": "A digital certificate binds a public key to an identity, vouched for by a certificate authority. Browsers trust it to confirm a site is genuine."},
    {"instruction": "What is a digital signature?", "output": "A digital signature proves a message came from the holder of a private key and was not altered. It provides authenticity and integrity in one."},
    {"instruction": "What is salting a password?", "output": "Salting adds a random value to each password before hashing so identical passwords produce different hashes. It defeats rainbow-table attacks."},
    {"instruction": "What is a rainbow table?", "output": "A rainbow table is a precomputed list of hashes for common passwords, used to reverse hashes quickly. Salting makes these tables useless."},
    {"instruction": "What is public key infrastructure (PKI)?", "output": "PKI is the system of certificate authorities and keys that lets parties trust each other's public keys. It is the backbone of TLS and email signing."},
    {"instruction": "What is end-to-end encryption?", "output": "End-to-end encryption means only the sender and receiver can read a message, not even the service carrying it. It protects content from interception by any middle party."},
    {"instruction": "What is AES?", "output": "AES is a widely used symmetric encryption standard trusted for securing data at rest and in transit. Its strength comes from the key size, like 256 bits."},
    {"instruction": "What is an HMAC?", "output": "An HMAC is a keyed hash that proves a message is authentic and untampered, using a secret key. It combines integrity and authentication in one operation."},
    {"instruction": "What is a nonce?", "output": "A nonce is a number used once in a cryptographic protocol to prevent replay attacks. Reusing a nonce can break encryption, which is why they must be unique."},

    # ---- Detection concepts ----
    {"instruction": "What is an invariant?", "output": "An invariant is a property that must always hold, like a kernel thread never owning a socket. Violations of invariants are strong, explainable detection signals."},
    {"instruction": "What is a false positive?", "output": "A false positive is an alert for activity that is actually harmless, like crying wolf. Too many false positives cause alert fatigue and missed real threats."},
    {"instruction": "What is a false negative?", "output": "A false negative is a real attack that the detector missed entirely. The goal is to balance false positives and false negatives for a useful detection."},
    {"instruction": "What is an indicator of compromise (IoC)?", "output": "An IoC is a piece of evidence an attack happened, like a malicious hash, IP, or filename. IoCs are concrete but attackers change them easily."},
    {"instruction": "What is a TTP?", "output": "A TTP is a tactic, technique, or procedure: the behavior of an attacker rather than a static artifact. Detecting TTPs is harder to evade than matching IoCs."},
    {"instruction": "What is anomaly detection?", "output": "Anomaly detection flags behavior that deviates from a learned normal baseline. It catches novel attacks but needs a well-defined baseline to avoid noise."},
    {"instruction": "What is alert fatigue?", "output": "Alert fatigue is when analysts tune out alerts because too many are false. Prioritizing and reducing noise is as important as detecting."},
    {"instruction": "What is a detection rule?", "output": "A detection rule is a precise condition that, when met, raises an alert, like an 'Alert if' statement. Good rules are specific enough to be actionable."},
    {"instruction": "What is telemetry?", "output": "Telemetry is the stream of events and measurements a system reports, like process starts and socket opens. Detectors mine telemetry for invariant violations."},
    {"instruction": "What is a baseline in security monitoring?", "output": "A baseline is the normal pattern of behavior on a system, established over time. Comparing current activity to the baseline reveals anomalies worth investigating."},
    {"instruction": "What is the difference between signature-based and behavior-based detection?", "output": "Signature-based detection matches known bad patterns, while behavior-based detection flags unusual activity. Signatures miss novel threats; behavior catches them but risks false positives."},
    {"instruction": "What is an 'Alert if' rule in VEIL?", "output": "An 'Alert if' rule is the human-readable detection logic VEIL proposes for each finding, like 'Alert if a kernel-named process owns a socket.' It makes the anomaly actionable."},

    # ---- Endpoint / OS specifics ----
    {"instruction": "What is a process?", "output": "A process is a running program with its own memory and ID (PID). Every action on a system, good or bad, happens inside some process."},
    {"instruction": "What is a PID?", "output": "A PID is the unique number the OS assigns to each running process. Detectors reference PIDs to point at the exact process doing something suspicious."},
    {"instruction": "What is PPID?", "output": "PPID is the parent process ID, showing which process spawned another. A kernel thread always has PPID 2, so a different parent is a clue of masquerading."},
    {"instruction": "What is /proc in Linux?", "output": "/proc is a virtual filesystem exposing live kernel and process data, like /proc/<pid>/exe pointing to a process's binary. It is how detectors verify a process is what its name claims."},
    {"instruction": "What is a daemon?", "output": "A daemon is a background service that runs without user interaction, like a web server. Attackers hide malware as daemons to stay resident."},
    {"instruction": "What is a system call?", "output": "A system call is how a user program asks the kernel to do something, like open a file or create a socket. Malware's syscall patterns can reveal its intent."},
    {"instruction": "What is an executable?", "output": "An executable is a file the OS can run as a program, like a binary on disk. A kernel thread has no executable on disk, which is why a named process with one is suspicious."},
    {"instruction": "What is process masquerading detection?", "output": "Process masquerading detection compares a process's claimed name with its real executable and parent. A mismatch, like a 'kworker' with a real binary, signals T1036."},
    {"instruction": "What is a listening port?", "output": "A listening port is a port where a service waits for incoming connections. Unexpected listening ports are a common sign of backdoors."},
    {"instruction": "What is a non-standard port?", "output": "A non-standard port is an unusual number for a given service, like a web server on 45001. Attackers use odd ports to evade port-based scanners."},
    {"instruction": "What is the difference between a process and a service?", "output": "A service is a long-running background program, often managed by the OS, while a process is any running program. Services are just processes with a special lifecycle."},
    {"instruction": "What is process injection?", "output": "Process injection runs malicious code inside a legitimate process's memory to hide it. The code appears to belong to a trusted process."},

    # ---- Security general ----
    {"instruction": "What is a CVE?", "output": "A CVE is a unique identifier for a publicly known vulnerability, like CVE-2021-44228 for Log4Shell. It gives everyone a shared name for a specific flaw."},
    {"instruction": "What is a CVSS score?", "output": "A CVSS score rates a vulnerability's severity from 0 to 10 based on exploitability and impact. Higher scores mean patch faster."},
    {"instruction": "What is patch management?", "output": "Patch management is the process of applying vendor fixes to close vulnerabilities. Unpatched systems are the leading cause of breaches."},
    {"instruction": "What is a security policy?", "output": "A security policy is the set of rules defining acceptable use and required controls. It is the foundation that technical controls enforce."},
    {"instruction": "What is the CIA triad?", "output": "The CIA triad is Confidentiality, Integrity, and Availability: the three core goals of security. Every control protects one or more of these."},
    {"instruction": "What is a threat model?", "output": "A threat model maps what you protect, who might attack, and how. It decides where to spend limited defensive effort."},
    {"instruction": "What is a kill chain?", "output": "A kill chain is the sequence of stages an attack follows, from reconnaissance to action. Defenders try to break the chain at the earliest stage."},
    {"instruction": "What is an insider threat?", "output": "An insider threat is an attack or leak from someone with legitimate access, like an employee. It is hard to detect because the activity looks authorized."},
    {"instruction": "What is security through obscurity?", "output": "Security through obscurity is relying on secrecy of design rather than real controls. It fails because secrets get out, and it should never be the only defense."},
    {"instruction": "What is a red team?", "output": "A red team simulates real attackers to test defenses from an adversary's view. A blue team defends, and the two exercise together."},
    {"instruction": "What is a blue team?", "output": "A blue team is the defensive side that monitors and responds to attacks. Red versus blue exercises improve both."},
    {"instruction": "What is penetration testing?", "output": "Penetration testing is authorized simulated attacking to find weaknesses before real attackers do. It ends in a report of vulnerabilities and fixes."},
    {"instruction": "What is hardening?", "output": "Hardening is reducing a system's attack surface by disabling unneeded services and tightening configs. Fewer doors means fewer ways in."},
    {"instruction": "What is a security operations center (SOC)?", "output": "A SOC is the team and tools that monitor, detect, and respond to threats around the clock. VEIL is a dashboard in the style of a SOC."},

    # ---- Analogies ----
    {"instruction": "Give me an analogy for a firewall.", "output": "A firewall is like a bouncer at a club checking a list before letting anyone through the door. It only allows the traffic that matches the rules."},
    {"instruction": "Give me an analogy for a honeypot.", "output": "A honeypot is like leaving a marked wallet on a bench to see who takes it. Anyone who touches it has revealed themselves as a thief."},
    {"instruction": "Give me an analogy for encryption.", "output": "Encryption is like writing a letter in a code only the recipient can read. An eavesdropper sees the words but cannot understand them."},
    {"instruction": "Give me an analogy for a zero-day.", "output": "A zero-day is like a lock with a hidden flaw that the lockmaker does not know about yet. Until it is discovered and fixed, the door is silently open."},
    {"instruction": "Give me an analogy for lateral movement.", "output": "Lateral movement is like a thief who breaks into one apartment and then walks through the shared walls into the neighbors. One entry lets them roam the whole building."},
    {"instruction": "Give me an analogy for a rootkit.", "output": "A rootkit is like a spy living inside your walls, quietly patching the peepholes so you never see them. The longer they stay, the more they control."},
    {"instruction": "Give me an analogy for phishing.", "output": "Phishing is like a letter that looks exactly like your bank's but asks you to call a fake number. The bait is trust, and the hook is urgency."},
    {"instruction": "Give me an analogy for a botnet.", "output": "A botnet is like thousands of sleepwalking people following one hypnotist's command at once. Individually harmless, together they overwhelm anything."},
    {"instruction": "Give me an analogy for a sandbox.", "output": "A sandbox is like letting a suspicious package explode in a sealed bomb-proof room instead of your living room. You watch what it does without risk."},
    {"instruction": "Give me an analogy for least privilege.", "output": "Least privilege is like giving each employee only the keys to the rooms they need, not a master key. A stolen key then opens very little."},
    {"instruction": "Give me an analogy for defense in depth.", "output": "Defense in depth is like a castle with a moat, a wall, and guards inside. Even if one layer falls, the others still stand."},
    {"instruction": "Give me an analogy for an IDS.", "output": "An IDS is like a security camera that records and warns when it sees a break-in, but cannot tackle the burglar itself. The IPS is the guard who can."},
    {"instruction": "Give me an analogy for a SIEM.", "output": "A SIEM is like a control room that watches every camera and sensor in the building at once, spotting the pattern that one camera alone would miss."},
    {"instruction": "Give me an analogy for hashing.", "output": "Hashing is like putting a document through a shredder that always produces the same confetti for the same document. You cannot rebuild the document, but you can tell if it was altered."},
    {"instruction": "Give me an analogy for a false positive.", "output": "A false positive is a smoke alarm that blares when you merely burn toast. After enough of these, you start ignoring the alarm and miss a real fire."},
    {"instruction": "Give me an analogy for an invariant.", "output": "An invariant is like a law of physics for your system: a ball thrown up must come down. If a ball keeps rising, you know something is wrong without knowing exactly what."},
    {"instruction": "Give me an analogy for command and control.", "output": "Command and control is like a puppeteer's strings running to each marionette. Pull a string and the puppet moves; cut the strings and it collapses."},
    {"instruction": "Give me an analogy for a VPN.", "output": "A VPN is like a private tunnel under a busy city, letting your traffic travel unseen beneath the public streets. The tunnel protects what moves inside."},
    {"instruction": "Give me an analogy for MFA.", "output": "MFA is like a bank requiring both your card and a separate PIN, two independent proofs. Stealing one is not enough to get in."},
    {"instruction": "Give me an analogy for threat hunting.", "output": "Threat hunting is like a detective who assumes a thief is already in the building and searches room by room, rather than waiting for an alarm."},
    {"instruction": "Give me an analogy for a vulnerability.", "output": "A vulnerability is like a loose floorboard in a hallway: unnoticed by everyone except someone looking to break in. A patch is nailing it down."},
    {"instruction": "Give me an analogy for social engineering.", "output": "Social engineering is like a con artist who wins trust with a smile instead of a crowbar. The human is the lock they pick."},
    {"instruction": "Give me an analogy for a trojan.", "output": "A trojan is like a gift horse: it looks welcome but carries soldiers hidden inside. The moment you accept it, they are in."},
    {"instruction": "Give me an analogy for DNS.", "output": "DNS is like a phone book that translates a person's name into their phone number. If an attacker swaps the page, your call goes to the wrong person."},
    {"instruction": "Give me an analogy for data exfiltration.", "output": "Exfiltration is like a thief smuggling valuables out in tiny, ordinary-looking packages over many trips. Each package alone looks harmless, but together they empty the house."},

    # ---- Reasoning (why / how) ----
    {"instruction": "Why is least privilege important?", "output": "Least privilege limits the blast radius: if an account or process is compromised, the attacker only gets the access that account already had. It turns one breach into a small problem instead of a total takeover."},
    {"instruction": "Why do attackers use non-standard ports?", "output": "Attackers use non-standard ports to evade scanners and firewalls that only expect well-known ports like 443 or 22. Blending into an unusual port hides the service from casual inspection."},
    {"instruction": "Why is patching important?", "output": "Patching closes known vulnerabilities that attackers actively exploit, often within days of disclosure. Unpatched software is the single most common entry point in real breaches."},
    {"instruction": "Why should passwords be hashed and salted?", "output": "Hashing makes a breach reveal only fingerprints, not passwords, and salting stops attackers from using precomputed tables against every user at once. Together they turn a password leak into slow, per-user cracking."},
    {"instruction": "How does phishing usually start?", "output": "Phishing usually starts with an urgent, believable message that pressures the victim to click a link or open an attachment. The urgency short-circuits caution, which is exactly the point."},
    {"instruction": "Why is DNS monitoring useful for detection?", "output": "DNS is almost never blocked, so malware uses it to reach its controller, and attackers tunnel stolen data inside it. Watching DNS for odd queries catches activity that looks like normal traffic."},
    {"instruction": "How does ransomware spread within a network?", "output": "Ransomware typically spreads using stolen credentials and remote services like SMB or RDP once inside. One infected machine then locks the whole network file by file."},
    {"instruction": "Why is a baseline important for anomaly detection?", "output": "A baseline tells the detector what normal looks like, so any deviation stands out. Without it, the detector cannot tell a real anomaly from ordinary activity."},
    {"instruction": "How does a keylogger capture passwords?", "output": "A keylogger hooks into the keyboard input path and records every keystroke, including what you type into login forms. The captured text is sent back to the attacker for mining."},
    {"instruction": "Why do attackers use legitimate tools like PowerShell?", "output": "Attackers use built-in tools like PowerShell because they are already trusted, signed, and everywhere, so their use looks like normal administration. Living off the land avoids downloading obvious malware."},
    {"instruction": "How does credential dumping work?", "output": "Credential dumping reads password hashes from where the OS stores them, like the SAM database or LSASS memory. The hashes can then be cracked or reused to log into other machines."},
    {"instruction": "Why is network segmentation a good defense?", "output": "Segmentation walls off parts of the network so an attacker who breaches one zone cannot reach the others. It converts lateral movement from an open hallway into locked doors."},
    {"instruction": "How does a man-in-the-middle attack work in practice?", "output": "The attacker positions themselves between the victim and the real server, relaying traffic so both sides think they talk directly. Without proper certificate checks, the attacker reads and alters everything."},
    {"instruction": "Why do sandboxes sometimes fail to detect malware?", "output": "Malware can detect it is running in a sandbox and stay dormant, or wait for a human interaction that never comes. Evasive malware hides until it is on a real victim."},
    {"instruction": "How does an attacker establish persistence?", "output": "The attacker plants a mechanism that restarts the malware automatically, like a registry run key, a scheduled task, or a service. Each reboot silently revives the backdoor."},
    {"instruction": "Why is MFA effective against credential theft?", "output": "MFA demands a second factor that a stolen password alone cannot provide, like a code from a device the attacker does not have. It breaks the attack even when the password is known."},
    {"instruction": "How do honeypots detect attackers?", "output": "Honeypots have no legitimate purpose, so any connection or login attempt is by definition suspicious. They turn the attacker's own reconnaissance into a loud detection."},
    {"instruction": "Why is encryption alone not enough for security?", "output": "Encryption protects data in transit and at rest, but it does not stop phishing, malware, or an attacker with a valid session. It is one control among many, not a complete defense."},
    {"instruction": "How does behavioral detection differ from signature detection?", "output": "Signature detection matches exact known bad patterns, while behavioral detection flags anything that deviates from normal activity. Behavior catches new attacks but is harder to tune without false positives."},
    {"instruction": "Why do attackers target privileged accounts?", "output": "Privileged accounts open every door, so compromising one gives the attacker the keys to the whole system. That is why least privilege and strong admin controls matter."},
]


def main():
    existing = []
    if os.path.isfile(DATASET_PATH):
        with open(DATASET_PATH, encoding="utf-8") as f:
            existing = json.load(f)

    seen = {e["instruction"].strip().lower() for e in existing}
    merged = list(existing)
    added = 0
    for pair in NEW_PAIRS:
        key = pair["instruction"].strip().lower()
        if key in seen:
            continue
        seen.add(key)
        merged.append(pair)
        added += 1

    with open(DATASET_PATH, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2, ensure_ascii=False)

    print(f"Wrote {len(merged)} examples ({added} new, {len(existing)} kept) to {DATASET_PATH}")


if __name__ == "__main__":
    main()
