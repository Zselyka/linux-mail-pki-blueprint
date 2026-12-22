# Linux Encrypted Mail/PKI & Enterprise Cisco Australia Branch Infrastructure Suite


<!-- gkh-badges -->
[![CI](https://github.com/Zselyka/linux-mail-pki-blueprint/actions/workflows/ci.yml/badge.svg)](https://github.com/Zselyka/linux-mail-pki-blueprint/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Zselyka/linux-mail-pki-blueprint?style=flat-square&color=1F4E79)](https://github.com/Zselyka/linux-mail-pki-blueprint/releases) [![License: MIT](https://img.shields.io/badge/License-MIT-374151.svg?style=flat-square)](./LICENSE) ![Rocky%20Linux%209](https://img.shields.io/badge/Rocky%20Linux%209-OpenSSL%203.x%20%7C%20Cisco%20IOS-10B981?style=flat-square) [![Writeup](https://img.shields.io/badge/Case%20Study-khgan.com-1F4E79?style=flat-square)](https://khgan.com/writing/rocky-linux-mail-pki-tls-hardening/)

> **Companion Technical Case Study**: [Rocky Linux 9 Mail/PKI & Cisco Branch Writeup](https://khgan.com/writing/rocky-linux-mail-pki-tls-hardening/) · **Security Policy**: [`SECURITY.md`](./SECURITY.md)

Production-style, parameterized infrastructure-as-code templates, automated verification tooling, and network hardening blueprints combining:

1. **Rocky Linux 9 Encrypted Mail & Internal PKI Stack**: Automated OpenSSL 3.x X.509 v3 Root CA & SAN leaf provisioning, **Postfix (`SMTPS:465`) + Dovecot (`IMAPS:993`) + Fail2Ban**, least-privilege `firewalld` automation, and offline/live/PCAP TLS verification.
2. **Enterprise Cisco Australia Branch Network Pack (`cisco-au-branch/`)**: Hardened Cisco IOS templates for Router-on-a-Stick (`VLAN 40/50/60`), HSRP v2 gateway redundancy, LACP EtherChannel (`Port-channel 1`), Layer 2 Port Security & Rapid-PVST+ PortFast/BPDU Guard, WLC/LWAP trunking, OSPF Area 0, and a zero-dependency Python 3 `ipaddress` VLSM & addressing verifier.

> **Scope & Sanitization Note**: All domain names (`mail.lab.internal`, `lab.internal`, `au.lab.internal`), RFC 1918 subnets (`192.168.200.0/24`, `192.168.30.0/24`, `10.255.1.0/30`), and secret placeholders (`<VAULT_*>`, `<SSH_ADMIN_KEY>`) are sanitized for repeatable engineering drills and portfolio deployment with zero hardcoded credentials.

---

## Repository Structure

```text
linux-mail-pki-blueprint/
├── README.md                       # Suite documentation & verification runbook
├── openssl-ca-init.sh              # 4096-bit Root CA + SAN leaf cert + DH generator
├── verify-tls-stack.sh             # Offline cert/key audit, live 465/993 TLS probe & PCAP canary check
├── firewalld-mail-hardening.sh     # Least-privilege Rocky Linux 9 firewalld policy (--dry-run supported)
├── postfix-main.cf                 # Postfix TLS 1.2+, Dovecot SASL bridge, relay/banner hardening
├── postfix-master-smtps.cf         # RFC 8314 explicit TCP 465 implicit-TLS wrappermode listener
├── dovecot-tls.conf                # Dovecot 2.3 IMAPS:993, port=0 cleartext disable, SHA512-CRYPT auth
├── fail2ban-mail.local             # systemd + firewalld rich-rule jails (SSH, Postfix, Dovecot, Recidive)
└── cisco-au-branch/
    ├── au-router-roas-hsrp.ios     # AU-RTR-01: RoaS (Fa0/0.40/.50/.60), HSRP v2, OSPF Area 0, SSHv2
    ├── au-sw1-vlans-lacp.ios       # AU-SW-01: VLAN 40/50/60, LACP Po1 trunk, native VLAN 99, PortSec
    ├── au-sw2-portsec-stp.ios      # AU-SW-02: STP Root, PortSec max 2 restrict, PortFast/BPDU Guard, WLC/LWAP
    └── verify-subnets.py           # Python 3 ipaddress VLSM, gateway/VIP, DHCP pool & fault-injection verifier
```

---

## Part I: Rocky Linux 9 Encrypted Mail & Internal PKI Stack

### Architecture Overview

```text
+------------------------------------------+         Encrypted LAN (192.168.200.0/24)         +----------------------------------------------------+
|       Ubuntu Workstation Client          |                                                  |         Rocky Linux 9 Mail & PKI Server            |
|          client.lab.internal             |                                                  |                 mail.lab.internal                  |
|                                          |                                                  |                                                    |
|  +------------------------------------+  |   SMTPS (TCP 465 · Implicit TLS 1.2+/1.3)        |  +----------------------------------------------+  |
|  | Mozilla Thunderbird MUA            |--+------------------------------------------------->|  | Postfix MTA (smtpd wrappermode + TLS auth)   |  |
|  | (Imports Internal Root CA cert)    |  |                                                  |  +----------------------+-----------------------+  |
|  |                                    |  |   IMAPS (TCP 993 · Implicit TLS 1.2+/1.3)        |                         | SASL UNIX Socket         |
|  |                                    |--+---------------------------------------+          |                         | /var/spool/postfix/      |
|  +------------------------------------+  |                                       |          |                         | private/auth (0660)      |
|                                          |                                       v          |                         v                          |
|  +------------------------------------+  |                                 +------------------------------------------------------------------+  |
|  | Wireshark / tshark Verification    |  |                                 | Dovecot 2.3 (IMAPS:993 · SHA512-CRYPT passwd-file · Maildir)     |  |
|  | verify-tls-stack.sh --verify-pcap  |  |                                 +------------------------------------------------------------------+  |
|  | Proves zero plaintext on the wire  |  |                                                            ^                                          |
|  +------------------------------------+  |                                                            | X.509 v3 Fullchain + Key (0640)          |
|                                          |                                 +--------------------------+-----------------------+                  |
|  +------------------------------------+  |   Admin SSH (Rate-Limited)      | Internal OpenSSL Root CA (/etc/pki/mail-lab/)    |                  |
|  | Admin Jump Host (192.168.200.0/24) |--+-------------------------------->| + firewalld Hardening + Fail2Ban Rich Rules      |                  |
|  +------------------------------------+  |                                 +--------------------------------------------------+                  |
+------------------------------------------+                                                  +----------------------------------------------------+
```

### Port & Protocol Hardening Matrix

| Port / Proto | Service | Transport Security | Authentication | Posture |
| :--- | :--- | :--- | :--- | :--- |
| `465 / TCP` | Postfix (`submissions`) | Implicit TLS 1.2+ (`wrappermode=yes`) | Mandatory Dovecot SASL | **Allowed** (Client mail submission) |
| `993 / TCP` | Dovecot (`imaps`) | Implicit TLS 1.2+ (`ssl=required`) | `SHA512-CRYPT` over TLS | **Allowed** (Mailbox retrieval) |
| `22 / TCP` | OpenSSH (`sshd`) | SSHv2 | Key-based + Fail2Ban | **Rate-Limited** (`--admin-subnet` / `--admin-zone`) |
| `587 / TCP` | Postfix (`submission`) | Explicit STARTTLS | Mandatory SASL | **Blocked by default** (`--allow-submission` opt-in) |
| `25 / TCP` | Postfix (`smtp`) | Cleartext / Opportunistic | Disabled (`auth_only=yes`) | **Blocked & Logged** |
| `143 / TCP` | Dovecot (`imap`) | Cleartext / STARTTLS | Disabled (`port = 0`) | **Blocked & Logged** |
| `110 / TCP` | POP3 | Cleartext | Disabled (`protocols = imap`) | **Blocked & Logged** |

### Deployment & Hardening Quickstart

1. **Provision Internal PKI & Diffie-Hellman Parameters**
   ```bash
   sudo chmod +x openssl-ca-init.sh verify-tls-stack.sh firewalld-mail-hardening.sh
   sudo MAIL_FQDN=mail.lab.internal MAIL_DOMAIN=lab.internal MAIL_IP=192.168.200.5 \
     ./openssl-ca-init.sh --with-dhparam
   ```

2. **Audit Generated X.509 v3 Certificate & Private Key ACLs Offline**
   ```bash
   sudo ./verify-tls-stack.sh \
     --audit-cert /etc/pki/mail-lab/certs/mail.lab.internal.cert.pem \
     --ca /etc/pki/mail-lab/certs/ca.cert.pem \
     --key /etc/pki/mail-lab/private/mail.lab.internal.key.pem
   ```
   Verifies CA chain trust (`openssl verify`), X.509 v3 SAN presence, SHA-256+ signature hygiene, RSA key strength (`>= 2048` bits), days-until-expiry warning threshold, strict private key permissions (`0600` or `0640` only — rejects world-readable keys), and RSA modulus / SPKI match.

3. **Apply Least-Privilege `firewalld` Policy (Preview First via `--dry-run`)**
   ```bash
   # Safe dry-run preview (non-root)
   ./firewalld-mail-hardening.sh --dry-run --admin-subnet 192.168.200.0/24

   # Live enforcement on Rocky Linux 9 (blocks 25/110/143/587, permits 465/993 + rate-limited SSH)
   sudo ./firewalld-mail-hardening.sh --admin-subnet 192.168.200.0/24 --ssh-rate-limit 6/m

   # Optional: isolate admin SSH in a dedicated firewalld zone and enable 587/tcp submission
   sudo ./firewalld-mail-hardening.sh --admin-zone mail-admin --allow-submission
   ```

4. **Deploy Postfix, Dovecot & Fail2Ban**
   ```bash
   sudo useradd -m -s /sbin/nologin alice
   sudo mkdir -p /home/alice/Maildir/{cur,new,tmp} && sudo chown -R alice:alice /home/alice/Maildir
   printf 'alice:%s\n' "$(sudo doveadm pw -s SHA512-CRYPT)" | sudo tee -a /etc/dovecot/users >/dev/null
   sudo chown root:dovecot /etc/dovecot/users && sudo chmod 640 /etc/dovecot/users

   sudo cp postfix-main.cf /etc/postfix/main.cf
   cat postfix-master-smtps.cf | sudo tee -a /etc/postfix/master.cf >/dev/null
   sudo cp dovecot-tls.conf /etc/dovecot/local.conf
   sudo cp fail2ban-mail.local /etc/fail2ban/jail.local

   sudo postfix check && sudo doveconf -n >/dev/null
   sudo systemctl enable --now postfix dovecot fail2ban
   ```

5. **Live TLS & Ciphertext PCAP Verification**
   ```bash
   # Verify live SMTPS:465 & IMAPS:993 accept TLS 1.2/1.3 and reject legacy TLS 1.0/1.1
   ./verify-tls-stack.sh --audit-live mail.lab.internal --ca /etc/pki/mail-lab/certs/ca.cert.pem

   # Confirm zero plaintext leakage of synthetic canary string in captured traffic
   ./verify-tls-stack.sh --verify-pcap mail-session.pcap --canary TLS-CANARY-VERIFY-993465
   ```

---

## Part II: Enterprise Cisco Australia Branch Network Pack (`cisco-au-branch/`)

Refactored enterprise Cisco IOS blueprints and automated VLSM verification for the **Australia Branch** routed/switched/wireless campus topology.

### Branch Topology

```text
           OSPF Area 0 WAN (RFC 1918 P2P /30 + MD5 Auth)
         Serial2/0 (10.255.1.1/30)        Serial3/0 (10.255.1.5/30)
                 \                              /
                  +----------------------------+
                  |        AU-RTR-01           |
                  |  Router-on-a-Stick (Fa0/0) |
                  |  HSRP v2 VIPs .30/.62/.94  |
                  |  DHCP Relay -> 192.168.30.70
                  +-------------+--------------+
                                | 802.1Q Trunk (Native VLAN 99; Allowed 40,50,60)
                                | Fa0/24
                  +-------------+--------------+
                  |        AU-SW-02            |
                  |  Rapid-PVST+ Root Bridge   |
                  |  VLAN 60 IT & Wireless     |
                  +--+----+----+----+----+-----+
                     |    |    |    |    |
      LACP Po1 <-----+    |    |    |    +---> Gi0/1 Trunk: WLC (.71)
   (Fa0/22-23 Trunk)      |    |    +--------> Gi0/2 Trunk: LWAP0 (.77) -> WLAN Clients
         |                |    +-------------> Fa0/5 Trusted: DHCP Server (.70)
         v                +------------------> Fa0/1-4 PortSec(max 2): IT PC1-4 (.66-.69)
+--------+---------------+
|       AU-SW-01         |
|  VLAN 40 & 50 Access   |
|  PortSec + BPDU Guard  |
+----+--------------+----+
     |              |
Fa0/1-8 (VLAN 40)   Fa0/9-16 (VLAN 50)
Delivery PC1-8      Management PC1-8
(.2 - .9)           (.34 - .41) | SVIs: .60/.61
```

### VLSM, VLAN & HSRP Addressing Matrix

| VLAN | Department / Role | VLSM Subnet | Physical GW (`AU-RTR-01`) | HSRP v2 VIP | Broadcast | Assigned Endpoints & Services |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `40` | `DELIVERY_DEPT` | `192.168.30.0/27` | `192.168.30.1` (`Fa0/0.40`) | `192.168.30.30` | `192.168.30.31` | Delivery PC1–PC8 (`.2`–`.9`) on `AU-SW-01 Fa0/1–8` |
| `50` | `MANAGEMENT_DEPT` | `192.168.30.32/27` | `192.168.30.33` (`Fa0/0.50`) | `192.168.30.62` | `192.168.30.63` | Management PC1–PC8 (`.34`–`.41`), Switch SVIs `.60` / `.61` |
| `60` | `IT_WIRELESS` | `192.168.30.64/27` | `192.168.30.65` (`Fa0/0.60`) | `192.168.30.94` | `192.168.30.95` | IT PC1–PC4 (`.66`–`.69`), DHCP (`.70`), WLC (`.71`), Pool `.77`–`.93` (`LWAP0 .77`, WLAN clients `.79/.80/.84/.86`) |
| `99` | `TRUNK_NATIVE` | *(L2 Only)* | `Fa0/0.99 native` | — | — | Unused dedicated native VLAN across all 802.1Q trunks |
| `999` | `UNUSED_BLACKHOLE` | *(L2 Only)* | — | — | — | Shutdown parking VLAN for all unassigned switch ports |

### Engineering & Security Remediations Applied

- **Credential Elimination & SSHv2 Hardening**: Replaced legacy lab passwords and 1024-bit RSA keys with `scrypt` secret placeholders (`<VAULT_*>`, `<SSH_ADMIN_KEY>`), 2048-bit RSA SSHv2, management VTY ACLs (`MGMT-SSH-ALLOW`), and disabled HTTP/Telnet.
- **WLC IP Collision Resolution**: Standardized WLC management at `192.168.30.71` (matching DHCP Option 43) to prevent duplicate-IP conflict against IT PC2 (`192.168.30.67`).
- **DHCP Pool Boundary Fix**: Constrained the VLAN 60 DHCP pool to `192.168.30.77`–`192.168.30.93` (17 leases) so dynamic allocations never overlap the HSRP VIP (`192.168.30.94`) or subnet broadcast (`192.168.30.95`).
- **Layer 2 Defense-in-Depth**: Enabled `vtp mode transparent`, `switchport nonegotiate` (DTP disabled), explicit allowed-VLAN pruning (`40,50,60`), DHCP Snooping (trusted strictly on DHCP server `Fa0/5`, `Po1`, and router trunk `Fa0/24`), Port Security (`maximum 2`, `violation restrict`, `mac-address sticky`), and global + per-port STP `portfast` + `bpduguard`.
- **WAN RFC 1918 & OSPF Auth**: Migrated serial point-to-point transit links to RFC 1918 `/30` prefixes (`10.255.1.0/30`, `10.255.1.4/30`) with `passive-interface default` and OSPF Area 0 MD5 authentication.

### Live Automated Network Plan Verification

Run the zero-dependency Python 3 `ipaddress` verifier to validate all VLSM prefixes, gateway/VIP containment, DHCP pool reservations, and built-in negative fault-injection regression checks:

```bash
python3 cisco-au-branch/verify-subnets.py
# Or emit machine-readable JSON for CI pipelines:
python3 cisco-au-branch/verify-subnets.py --json
```
