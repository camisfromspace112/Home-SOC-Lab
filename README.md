# Linux XDR Detection & Active Defense Lab

A lightweight, end-to-end **Detection Engineering and Host-Based IPS (HIPS)** lab built on **Arch Linux** within a strict **8 GB RAM** host constraint. This project demonstrates live attack simulation, endpoint telemetry ingestion via **LimaCharlie Cloud XDR**, custom **MITRE ATT&CK**-mapped Detection & Response (D&R) rules, and automated SSH brute-force prevention with **Fail2ban** and **nftables**.

## Architecture

```mermaid
flowchart LR
    A[Simulated Attacks<br/>Nmap / SSH Brute Force / /tmp Staging] --> B[ArchMonitorVM1<br/>Arch Linux - 2 GB RAM]
    B --> C[Fail2ban + nftables<br/>Active HIPS Blocking]
    B --> D[LimaCharlie Sensor<br/>Endpoint Telemetry]
    D --> E[LimaCharlie Cloud XDR<br/>Custom D&R Rules]
    E --> F[Validated Alerts<br/>MITRE ATT&CK Mapped]
```

## Lab Specifications & Design Trade-Offs

* **Host Machine:** Windows laptop (8 GB total RAM) running Oracle VirtualBox.
* **Monitored Endpoint:** `ArchMonitorVM1` (Headless Arch Linux, 2 GB RAM, 2 vCPUs, ~300 MB idle memory footprint).
* **Why LimaCharlie instead of self-hosted Wazuh?** A self-hosted Wazuh all-in-one node requires 8 GB RAM minimum, which would exhaust a single 8 GB host. Offloading SIEM/XDR ingestion and rule evaluation to **LimaCharlie's cloud free tier** keeps local resource usage minimal while still delivering real-time process lineage, SHA-256 binary hashes, and custom D&R detection engineering.

## Detection & Prevention Matrix (MITRE ATT&CK)

| Control | Tool / Rule | MITRE ATT&CK | Trigger / Simulation | Action | Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Network Discovery** | LimaCharlie D&R ([`config/linux-nmap-discovery.yaml`](config/linux-nmap-discovery.yaml)) | `T1046` (Network Service Discovery) | `nmap -sS -sV 127.0.0.1` | `report` (`medium`) | [`photos/01-nmap-scan.png`](photos/01-nmap-scan.png), [`photos/02-limacharlie-timeline.png`](photos/02-limacharlie-timeline.png), [`photos/03-timeline-json.png`](photos/03-timeline-json.png), [`photos/05-limacharlie-detections.png`](photos/05-limacharlie-detections.png), [`source/alert-nmap-discovery.json`](source/alert-nmap-discovery.json) |
| **Malware Staging Execution** | LimaCharlie D&R ([`config/linux-tmp-shm-execution.yaml`](config/linux-tmp-shm-execution.yaml)) | `T1059.004` (Unix Shell) | Script staged in `/tmp/` & binary copied to `/dev/shm/` | `report` (`high`) | [`photos/05-limacharlie-detections.png`](photos/05-limacharlie-detections.png), [`source/alert-tmp-shm-execution.json`](source/alert-tmp-shm-execution.json) |
| **SSH Brute-Force Defense** | Fail2ban + `nftables` ([`config/jail.local`](config/jail.local)) | `T1110` (Brute Force) | 3 failed SSH logins within 5 minutes | Dynamic `nftables` IP ban (2m) | [`photos/04-fail2ban-ssh-ban.png`](photos/04-fail2ban-ssh-ban.png) |

## Repository Structure

* [`config/`](config/) — LimaCharlie D&R rules (`linux-nmap-discovery.yaml`, `linux-tmp-shm-execution.yaml`) and Fail2ban configuration (`jail.local`).
* [`source/`](source/) — Redacted sample detection payloads (`alert-nmap-discovery.json`, `alert-tmp-shm-execution.json`).
* [`photos/`](photos/) — Validation screenshots from attack simulations, LimaCharlie telemetry/detections, and Fail2ban.

## Validation Evidence

### 1. Live XDR Detections (Nmap Discovery + `/tmp` & `/dev/shm` Execution)
Both custom D&R rules fired in real time on `archmonitorvm1`, with LimaCharlie's built-in shared-memory execution rules corroborating the `/dev/shm` staging test.

![LimaCharlie Detections](photos/05-limacharlie-detections.png)

### 2. Endpoint Process Telemetry (LimaCharlie Timeline)
Process creation (`NEW_PROCESS`) and binary hash (`CODE_IDENTITY`) captured live during the Nmap SYN/version scan.

![LimaCharlie Timeline](photos/02-limacharlie-timeline.png)

### 3. Raw Telemetry Event View (JSON)
Underlying `NEW_PROCESS` JSON fields captured on the LimaCharlie timeline (`COMMAND_LINE`, `FILE_PATH`, `HASH`, and timestamps).

![LimaCharlie Timeline JSON](photos/03-timeline-json.png)

### 4. Active HIPS Prevention (Fail2ban + `nftables`)
After 3 failed SSH authentication attempts from the host (`192.168.4.26`), Fail2ban dynamically inserted a firewall drop rule via `nftables`, blocking subsequent connection attempts.

![Fail2ban SSH Ban](photos/04-fail2ban-ssh-ban.png)

### 5. Simulated Attack Trigger (Nmap Scan)
![Nmap Scan Terminal](photos/01-nmap-scan.png)

## Reproducing the Attack Simulations

```bash
# 1. Network Discovery (MITRE T1046)
sudo nmap -sS -sV 127.0.0.1

# 2. Suspicious Staging Execution (MITRE T1059.004)
printf '#!/bin/bash\necho "T1059 benign staging test"\n' > /tmp/stage_test.sh
chmod +x /tmp/stage_test.sh
/tmp/stage_test.sh

cp /usr/bin/id /dev/shm/staged_id
/dev/shm/staged_id

# Clean up test artifacts
rm -f /tmp/stage_test.sh /dev/shm/staged_id
```

## Key Takeaways

* **Defense-in-Depth:** Pairing cloud XDR (deep process visibility and telemetry) with a local HIPS (`fail2ban` + `nftables`) bridges passive alerting and active prevention.
* **Rule Tuning:** Matching both direct execution (`FILE_PATH` starting with `/tmp/` or `/dev/shm/`) and interpreter-based execution (`bash`, `sh`, `python3`, etc. referencing those directories) catches staged payloads while avoiding noisy false positives on benign commands like `ls /tmp/`.
* **Operational Security:** All Organization IDs, Sensor IDs, Sensor Keys, public IPs, and personal email addresses are redacted in the committed sample alert payloads.
