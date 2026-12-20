# LANVulnscan — IoT & Network Scanner

Python LAN scanner for identifying IoT devices, network equipment, PCs, and smartphones, evaluating exposure through a **0–100 Composite Risk Index** alongside explicit **Analysis Coverage** and check states (`FINDING`, `NO_FINDING`, `NOT_EXECUTED`, `ERROR`), looking up **potentially applicable CVEs on NIST NVD API 2.0**, and generating a formatted **Word (`.docx`) report** with zero external dependencies beyond `requests` and `nmap`.

> **Responsible Use:** run this tool **only** on networks you own or have explicit authorization to test.

---

## Language Note

For my own personal/school workflow, the CLI flags, terminal messages, and generated Word (`.docx`) report are currently written in **Italian**. Because the codebase is cleanly split into a small flat package (`lanvulnscan/`), adapting labels and output strings to English (or any other language) mainly touches `lanvulnscan/reporting.py` and `lanvulnscan/config.py`.

---

## Key Features

- **`nmap` XML Scan + Local Discovery**: collects IP, MAC (including randomized LAA MAC detection), `Vendor`, hostname, open TCP ports, and services; supports configurable port profiles (`--porte veloce|top100|top1000|tutte` or custom port lists); when running as root (`sudo`), automatically runs a targeted UDP scan (`53,123,161/udp` strictly `open` only) on live hosts; enriches hostnames and service versions via **UPnP/SSDP**, **NetBIOS**, and **mDNS**.
- **V2 Weighted Classification + Confidence**: distinguishes routers/gateways, network gear, IP cameras, printers, NAS, smart speakers, IoT/home-automation devices, and standard PCs/smartphones, attaching a `Alta`/`Media`/`Bassa` **Classification Confidence** level (e.g., vendor-only matches stay conservative).
- **0–100 Composite Risk Index + Separate Analysis Coverage**: combines exposed ports/protocols, **CVE/CVSS** severity, and device context (role, active UPnP, exposed service count) into `Alto` (High), `Medio` (Medium), `Basso` (Low), and `Nessuno` (None), while reporting **Analysis Coverage** separately (only against checks planned for that scan/device, with explicit reasons when partial or limited).
- **Explicit Check States (No Silent Failures)**: every NSE, NVD, and Exploit-DB check tracks `FINDING`, `NO_FINDING`, `NOT_EXECUTED`, or `ERROR` — missing `searchsploit` or errors report `N/D` (never `No`/`0`), and NVD timeouts/HTTP 429/invalid JSON are explicitly surfaced instead of showing `0 CVEs`.
- **NIST NVD API 2.0 CVE Lookup (Banner/CPE-Based)**: queries NVD using exact `cpeName` (from `nmap -sV` or automatically resolved via NVD CPE API 2.0 for versioned services such as `libupnp`), filters out `Rejected` / `disputed` entries, extracts `Patch` / `Vendor Advisory` links, caches responses locally for 24h, retries HTTP `429`/`503` with backoff, and supports an optional **`NVD_API_KEY`** (env var or `~/.config/lanvulnscan/nvd_api_key`, `sudo`-safe via `SUDO_USER`) to lower the request delay from `6.0s` to `1.0s`. All matches are clearly labeled as *potentially applicable* and must be verified against actual firmware.
- **Threat Context (Exploit-DB, CISA KEV & MITRE ATT&CK)**: checks local `searchsploit` (when available on Kali, `N/D` otherwise), cross-references the **CISA KEV** catalog (24h local cache + `requiredAction`), maps findings to defensive **MITRE ATT&CK** techniques separating *observed evidence* from conditional *LAN scenarios*, and escalates the 0–100 risk score when public exploits or KEV entries exist.
- **Targeted Nmap NSE Checks (Automatic)**: runs `ssl-cert` & `ssl-enum-ciphers` on ports `443`/`8443` (expired/self-signed certs, SSLv3/TLS 1.0/TLS 1.1), `smb2-security-mode` on port `445` (SMB signing disabled/not required), and `snmp-info` on `161/udp` (root-only).
- **MAC-Keyed Scan Diff (Snapshot Schema v2)**: saves compact per-subnet snapshots in `.lanvulnscan_history/` (gitignored) keyed by MAC address (falling back to IP only when MAC is missing or randomized LAA) so DHCP IP changes don't trigger false new/disappeared hosts. Includes backward-compatible migration from v1 snapshots, notes when the `--porte` profile changes, writes atomically, and **never overwrites** the previous snapshot on empty or incomplete/failed scans.
- **Zero-Dependency Word (`.docx`) Report**: built in pure Python (`zipfile` + OOXML), featuring an executive summary, per-device cards for relevant hosts, a single-line summary for silent PCs/smartphones, CVE tables, and remediation recommendations.

---

## Repository Structure

- `lanvulnscan.py`: slim CLI entry point (`main()`) orchestrating the modular package (runs on Linux/Kali, Windows, and Google Colab).
- `lanvulnscan/`: flat modular package (zero circular dependencies, stdlib + optional `requests`):
  - `lanvulnscan/__init__.py`: public re-exports.
  - `lanvulnscan/config.py`: check state constants, scoring/classification rules, `ALIAS_PRODOTTI_NVD`, and shared pure helpers.
  - `lanvulnscan/scanner.py`: local network discovery (`ip route`, SSDP/UPnP, NetBIOS, mDNS), Nmap TCP/UDP scans, NSE execution, and XML parsing.
  - `lanvulnscan/classification.py`: heuristic device classification, confidence rating, and analysis coverage calculation.
  - `lanvulnscan/scoring.py`: 0–100 Composite Risk Index and risk-level mapping.
  - `lanvulnscan/intelligence.py`: CPE conversion, `NVD_API_KEY` loading, 24h NVD cache, NVD API 2.0 CVE lookup, Exploit-DB (`searchsploit`), CISA KEV, and MITRE ATT&CK mapping.
  - `lanvulnscan/history.py`: snapshot schema v2 (MAC-keyed), v1→v2 migration, safe Diff, and atomic persistence.
  - `lanvulnscan/reporting.py`: zero-dependency OOXML Word (`.docx`) and CSV exporters.
- `tests/test_lanvulnscan.py`: stdlib `unittest` suite (15 tests covering error handling, coverage, confidence, DOCX rigor, MAC-keyed Diff, port-profile notes, `NVD_API_KEY` loading, and NSE parsing).
- `run_scan.ps1`: hardened PowerShell launcher (input validation, POSIX argument quoting, exit-code and file verification) to sync `lanvulnscan.py` + `lanvulnscan/` to a VirtualBox Kali VM over SSH (via Bitwarden SSH Agent) and download the resulting timestamped `.docx` report (`report_reale_yyyy-MM-dd_HH-mm-ss.docx`).
- `RUNBOOK.md`: full operational guide (prerequisites, SSH key-only security checklist and optional `ufw` hardening, ready-to-use commands, and result interpretation).

---

## Quick Start

### 1. Simulation Mode (no network required)
```bash
python3 lanvulnscan.py --modalita simulazione --out-docx sim_report.docx
```

### 2. Run the Unit Test Suite
```bash
python3 -m unittest discover -s tests -v
```

### 3. Real LAN Scan from Linux / Kali
```bash
sudo python3 lanvulnscan.py --modalita reale --cve --out-docx lan_report.docx
```
*(Optional: request a free key from [NVD](https://nvd.nist.gov/developers/request-an-api-key) and set `NVD_API_KEY` or store it with `chmod 600` in `~/.config/lanvulnscan/nvd_api_key` — automatically detected even under `sudo`.)*

### 4. From Windows to a Kali VM (`run_scan.ps1`)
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
