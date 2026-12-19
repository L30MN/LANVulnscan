# LANVulnscan — IoT & Network Scanner

Python LAN scanner for identifying IoT devices, network equipment, PCs, and smartphones, evaluating exposure through a **0–100 Composite Risk Index**, looking up **verified CVEs on NIST NVD API 2.0**, and generating a formatted **Word (`.docx`) report** with zero external dependencies beyond `requests` and `nmap`.

> **Responsible Use:** run this tool **only** on networks you own or have explicit authorization to test.

---

## Language Note

For my own personal/school workflow, the CLI flags, terminal messages, and generated Word (`.docx`) report inside `lanvulnscan.py` are currently written in **Italian**. Because the entire scanner is a single self-contained Python script, adapting its labels and output strings to English (or any other language) takes just a few minutes.

---

## Key Features

- **`nmap` XML Scan + Local Discovery**: collects IP, MAC (including randomized LAA MAC detection), `Vendor`, hostname, open TCP ports, and services; supports configurable port profiles (`--porte veloce|top100|top1000|tutte` or custom port lists); when running as root (`sudo`), automatically runs a targeted UDP scan (`53,123,161/udp` strictly `open` only) on live hosts; enriches hostnames and service versions via **UPnP/SSDP**, **NetBIOS**, and **mDNS**.
- **V2 Weighted Classification + Anti-False-Positive Filters**: distinguishes routers/gateways, network gear, IP cameras, printers, NAS, smart speakers, IoT/home-automation devices, and standard PCs/smartphones.
- **0–100 Composite Risk Index**: combines exposed ports/protocols, verified **CVE/CVSS** severity, and device context (role, active UPnP, exposed service count) into `Alto` (High), `Medio` (Medium), `Basso` (Low), and `Nessuno` (None).
- **Verified NIST NVD CVE Lookup (Zero False Positives)**: queries NVD API 2.0 using exact `cpeName` only (from `nmap -sV` or automatically resolved via NVD CPE API 2.0 for versioned services such as `libupnp`), filtering out `Rejected` / `disputed` entries and extracting official `Patch` / `Vendor Advisory` links.
- **Threat Context (Exploit-DB, CISA KEV & MITRE ATT&CK)**: checks local `searchsploit` (when available on Kali, graceful fallback elsewhere), cross-references the **CISA KEV** catalog (24h local cache + `requiredAction`), maps findings to defensive **MITRE ATT&CK** techniques, and escalates the 0–100 risk score accordingly.
- **Targeted Nmap NSE Checks (Automatic)**: runs `ssl-cert` & `ssl-enum-ciphers` on ports `443`/`8443` (expired/self-signed certs, SSLv3/TLS 1.0/TLS 1.1), `smb2-security-mode` on port `445` (SMB signing disabled/not required), and `snmp-info` on `161/udp` (root-only).
- **Automatic Scan Diff**: saves compact per-subnet snapshots in `.lanvulnscan_history/` (gitignored) and highlights new/disappeared hosts, changed ports, and newly discovered CVEs in Section 1 of the Word report.
- **Zero-Dependency Word (`.docx`) Report**: built in pure Python (`zipfile` + OOXML), featuring an executive summary, per-device cards for relevant hosts, a single-line summary for silent PCs/smartphones, CVE tables, and remediation recommendations.

---

## Repository Structure

- `lanvulnscan.py`: main CLI scanner (runs on Linux/Kali, Windows, and Google Colab).
- `run_scan.ps1`: PowerShell launcher to run scans from Windows inside a VirtualBox Kali VM over SSH (via Bitwarden SSH Agent) and download only the resulting `.docx` report.
- `RUNBOOK.md`: full operational guide (prerequisites, SSH key-only security checklist and optional `ufw` hardening, ready-to-use commands, and result interpretation).

---

## Quick Start

### 1. Simulation Mode (no network required)
```bash
python3 lanvulnscan.py --modalita simulazione --out-docx sim_report.docx
```

### 2. Real LAN Scan from Linux / Kali
```bash
sudo python3 lanvulnscan.py --modalita reale --cve --out-docx lan_report.docx
```

### 3. From Windows to a Kali VM (`run_scan.ps1`)
```powershell
.\run_scan.ps1
.\run_scan.ps1 -Porte top1000
.\run_scan.ps1 -Rete 192.168.1.1 -Porte tutte
.\run_scan.ps1 -Modalita simulazione
```
*(You can save your VM username/name in a local gitignored `run_scan.local.json` file so you don't need to pass `-VmUser` every time.)*

See [`RUNBOOK.md`](RUNBOOK.md) for all CLI flags, security hardening steps, and known limitations.

---

## Scope & Limitations

- **Lightweight LAN Triage & Inventory**: `LANVulnscan` is designed for unauthenticated LAN discovery, device classification, and preliminary security triage in small networks, home labs, and authorized educational environments.
- **Not an Enterprise VA Suite**: it does **not** replace full vulnerability assessment platforms such as Nessus, OpenVAS/Greenbone, or Qualys.
- **Technical Limitations**:
  - Unauthenticated scanning cannot inspect inside hosts with closed firewalls.
  - CVE matching relies on service banners/CPEs (possible false positives from vendor-backported patches, or false negatives when banners are stripped/obfuscated).
  - Risk levels reflect **LAN exposure** (a vulnerability reachable on the local network is not necessarily exposed on the WAN).
  - Port profiles balance speed (`veloce`/`top100` + targeted UDP/NSE) against full 65,535-port scans (`tutte`).
- **Authorized Use Only**: run only on networks you own or have explicit permission to test.

---

## License

Released under the [MIT License](LICENSE).
