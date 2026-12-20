# RUNBOOK — LANVulnscan (`lanvulnscan.py`)

Operational guide to run authorized network scans from a **Kali Linux VM**, classify PC and non-PC devices, verify CVE vulnerabilities on NIST NVD, and automatically retrieve the **Word (`.docx`)** report on a Windows host.

> **Note:** CLI flags and generated Word report strings are in Italian (see `README.md`).

---

## 1. Overview & Architecture

`lanvulnscan.py` follows a 6-stage pipeline:

1. **Target Selection**:
   - In `--modalita reale` without `--rete`, `rileva_info_rete_locale()` runs `ip -4 route`, ignores `default` and loopback, and extracts all private subnets attached to the VM.
   - Use `--rete <CIDR>` to manually target a specific subnet or single IP.
2. **`nmap` XML Scan + Local Discovery**:
   - Default (`--porte veloce`): runs `nmap -sT [-sV] -p 21,22,23,80,443,445,554,631,3389,4070,5000,8001,9100 -oX - <target>`.
   - Extended profiles: `--porte top100` (`--top-ports 100`), `--porte top1000` (`--top-ports 1000`), `--porte tutte` (`-p-`, recommended for single-IP targets), or a custom list/range (e.g., `--porte 22,80,8080`).
   - Targeted UDP scan (automatic when running with `sudo`/root): runs `nmap -sU -Pn -p 53,123,161 --max-retries 1 --host-timeout 15s -oX - <live_ips>` strictly keeping `state="open"` only (`161/udp` SNMP = **Medio** risk + MITRE `T1046`/`T1082`; `53/udp` DNS & `123/udp` NTP = informational).
   - Targeted NSE checks (automatic): runs `ssl-cert,ssl-enum-ciphers` on `443`/`8443`, `smb2-security-mode` on `445`, and `snmp-info` on `161/udp` (root-only), feeding findings into the risk score and Section 2.
   - Extracts IP, MAC, `Vendor` (with automatic randomized LAA MAC detection), hostname, open ports, services, and application `<cpe>` tags (`cpe:/a:...` converted to CPE 2.3).
   - Enriches unknown hostnames and UPnP services by querying **UPnP/SSDP** (`239.255.255.250:1900`), **NetBIOS** (`137/UDP`), and **mDNS** (`5353/UDP`), and excludes the scanner VM's own IP by default (override with `--includi-me`).
3. **V2 Weighted Classification + Vendor + Gateway + Confidence**:
   - Weights: **MAC OUI = +3** (5 known vendors), **Port = +2** (6 typical non-PC ports), **Hostname = +1** (9 keywords), plus automatic **Router / Gateway** detection and `nmap`'s `Vendor` database (network gear, cameras, printers, NAS, IoT/home automation, Smart TV/media, private-MAC smartphones/PCs).
   - Attaches a **`Alta` / `Media` / `Bassa` Classification Confidence** rating (e.g., vendor-only matches stay conservative).
   - **Standard PCs / devices** (`Score: 0`) are **included by default** (exclude with `--solo-non-pc`).
   - Anti-false-positive filter (disable with `--includi-dubbi`): ignores port `5000` when paired with `airtunes`/`airplay`/`controlcenter` or randomized-MAC devices with no other clues.
4. **Multi-Factor Risk Scoring (`Indice_Rischio` 0–100) + Analysis Coverage**:
   - Computes a **0–100 Composite Risk Index** via a weighted average of critical ports (`PORTE_RISCHIO`), verified **CVE/CVSS** scores, and device context (role, active UPnP, exposed service count), mapped to **`Alto` / `Medio` / `Basso` / `Nessuno`**.
   - Reports **Analysis Coverage** separately (only against checks planned for that scan/device) and tracks explicit check states (`FINDING`, `NO_FINDING`, `NOT_EXECUTED`, `ERROR`): missing `searchsploit` or errors report `N/D` (never `No`/`0`).
5. **NIST NVD API 2.0 CVE Lookup (`--cve`)**:
   - In `--modalita reale`: uses **exact `cpeName` only** (from `nmap -sV` or automatically resolved via **NVD CPE API 2.0** for versioned services such as `libupnp` from UPnP; unversioned services are skipped to avoid false positives), excludes `Rejected`/`disputed`/`unsupported` or OS-bound entries, and sorts by descending CVSS.
   - In `--modalita simulazione`: uses `keywordSearch` while verifying that the service name appears in vulnerable configurations.
6. **Threat Context & Export**:
   - Enriches CVEs with **Exploit-DB** (`searchsploit --cve`, optional when installed locally), **CISA KEV** (24h local cache in `~/.cache/cisa_kev.json` + official `requiredAction`), NVD `Patch`/`Vendor Advisory` links, and rule-based defensive **MITRE ATT&CK** mapping.
   - Saves **MAC-keyed Scan Diff (Snapshot Schema v2)** snapshots in `.lanvulnscan_history/` (gitignored), falling back to IP only when MAC is missing or randomized LAA so DHCP IP changes don't trigger false new/disappeared hosts. Includes backward-compatible v1→v2 migration, notes `--porte` profile changes, writes atomically, and **never overwrites** the previous snapshot on empty or failed scans.
   - **Always** generates a formatted, color-coded **Word (`.docx`)** report (zero external dependencies, pure `zipfile` + OOXML; **no Excel output**). Silent PCs/smartphones (0 open ports, 0 services, 0 CVEs) are summarized in a single line.
   - Optionally exports UTF-8 CSVs (`--out`, `--out-cve`).

### Scanned Ports (`veloce` profile: `13` TCP ports)

| Port | Service / Protocol | V2 Classification Role | Port Risk |
| :--- | :--- | :--- | :--- |
| **21** | FTP | — | **Alto** (cleartext credentials) |
| **22** | SSH | — | **Basso** (encrypted remote access) |
| **23** | Telnet | `Dispositivo IoT` (`+2`) | **Alto** (cleartext data/passwords) |
| **80** | HTTP | — | **Basso** (unencrypted web UI) |
| **443** | HTTPS | — | — |
| **445** | SMB | — | **Alto** (exposed file sharing) |
| **554** | RTSP | `Telecamera IP` (`+2`) | **Medio** (often unencrypted video) |
| **631** | IPP | `Stampante` (`+2`) | — |
| **3389** | RDP | — | **Medio** (exposed Remote Desktop) |
| **4070** | Smart Speaker | `Audio / Microfono Smart` (`+2`) | — |
| **5000** | NAS / HTTP Panel | `NAS / Storage` (`+2`) | **Medio** (HTTP admin panel) |
| **8001** | Web/stream service | — | — |
| **9100** | RAW Printing | `Stampante` (`+2`) | — |

*(When using extended profiles like `top100`/`top1000`/`tutte`, `PORTE_RISCHIO` also evaluates `5900` VNC [Alto], `6379` Redis [Alto], `1883` MQTT [Medio], `3306` MySQL [Medio], `5432` PostgreSQL [Medio], `8080`/`8000` alt HTTP [Basso], and `2222` alt SSH [Basso].)*

---

## 2. Prerequisites & Security

### Dependencies
- **On Kali VM**: `python3`, `nmap`, `python3-requests`, `iproute2` (`ip`), active VirtualBox Guest Additions.
- **On Windows**: OpenSSH client (`ssh.exe`, `scp.exe`), VirtualBox (`VBoxManage.exe`), **Bitwarden SSH Agent** (or another SSH agent) with your public key authorized in `~/.ssh/authorized_keys` on Kali.

Quick check on Kali VM:
```bash
python3 -m compileall -q ~/lanvulnscan.py ~/lanvulnscan && which nmap && python3 -c "import requests; print(requests.__version__)"
```

### Bridged + `sudo` vs NAT (Plan B)

| VM Network Mode | CIDR Auto-Detection | MAC Address & Vendor | Operational Notes |
| :--- | :--- | :--- | :--- |
| **Bridged + `sudo`** *(recommended)* | Detects real LAN (e.g., `192.168.1.0/24` or `10.0.4.0/22`) | **Visible** (L2 ARP discovery) | `PESO_MAC = +3` active; real `Vendor` |
| **NAT** *(plan B)* | Sees virtual NAT only (e.g., `10.0.2.0/24`) | **Missing** (`00:00:00:00:00:00`) | Requires manual `--rete <CIDR>`; no `PESO_MAC` |

### Minimum Security Checklist Before Switching to Bridged
1. **Authorization**: obtain explicit permission from the network owner/instructor and confirm the authorized scope.
2. **Check listening ports on the VM**:
   ```bash
   sudo ss -tulpn
   ```
   *(Only port `22` SSH should be listening.)*
3. **Key-only SSH (primary protection)**:
   ```bash
   echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/99-no-password.conf
   sudo sshd -t && sudo systemctl reload ssh
   ```
4. **Firewall `ufw` (Optional — extra hardening)**:
   *(Not strictly required if port `22` SSH is the only listening service and password authentication is disabled, since only your SSH key can authenticate.)*
   ```bash
   sudo apt update && sudo apt install -y ufw
   sudo ufw default deny incoming
   sudo ufw default allow outgoing
   sudo ufw limit from 192.168.0.0/16 to any port 22 proto tcp
   sudo ufw limit from 10.0.0.0/8 to any port 22 proto tcp
   sudo ufw --force enable
   sudo ufw status verbose
   ```

---

## 3. Ready-to-Use Commands

### Option A — From Windows via `run_scan.ps1` (recommended)
Runs the scanner inside your VirtualBox Kali VM over SSH and downloads **only the exact Word `.docx` report** into `reports\`. Adjust `-VmName` / `-VmUser` if your VM name or username differs.

```powershell
cd path\to\LANVulnscan

# 1. Full real scan (default: reale + sudo + CVE + top100)
.\run_scan.ps1

# 2. Extended port scan (top 1000 / all ports on a single IP)
.\run_scan.ps1 -Porte top1000
.\run_scan.ps1 -Rete 192.168.1.1 -Porte tutte

# 3. Quick simulation test (verifies SSH + generates DOCX without sudo)
.\run_scan.ps1 -Modalita simulazione

# 4. Manual subnet override + non-PC only + CSV export
.\run_scan.ps1 -Rete 10.0.4.0/24 -SoloNonPc -SalvaCsv
```
*(If PowerShell blocks local scripts, prepend `powershell -ExecutionPolicy Bypass -File`.)*

### Option B — Directly Inside Kali VM (terminal or SSH)
```bash
# Simulation (includes PCs)
python3 ~/lanvulnscan.py --modalita simulazione --out-docx ~/sim_report.docx

# Basic automatic real scan (auto-detection via ip -4 route)
sudo python3 ~/lanvulnscan.py --modalita reale --out-docx ~/lan_base.docx

# Full real scan with CVEs and CSVs
sudo python3 ~/lanvulnscan.py --modalita reale --cve --out ~/lan_dev.csv --out-cve ~/lan_cve.csv --out-docx ~/lan_cve.docx

# Manual subnet override + exclude standard PCs
sudo python3 ~/lanvulnscan.py --modalita reale --rete 192.168.1.0/24 --solo-non-pc --cve --max-cve 5 --out-docx ~/lan_nonpc.docx
```

### CLI Flags Quick Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--modalita` | `simulazione` | `simulazione` or `reale` |
| `--rete` | `""` (auto) | Target subnet/IP (e.g., `192.168.1.0/24`); empty = auto-detect |
| `--porte` | `veloce` | Port profile: `veloce` (13 ports), `top100`, `top1000`, `tutte` (`-p-`), or custom list (e.g., `22,80,8080`) |
| `--cve` | `False` | Enables `nmap -sV` and NIST NVD CVE lookup |
| `--max-cve` | `5` | Maximum CVEs per service |
| `--solo-non-pc` | `False` | Excludes `PC / Dispositivo standard` from results |
| `--includi-dubbi` | `False` | Disables anti-false-positive filter (LAA MAC / port `5000`) |
| `--includi-me` | `False` | Includes the scanner VM's own local IP in results |
| `--out` | `""` | Optional devices CSV path |
| `--out-cve` | `""` | Optional CVEs CSV path |
| `--out-docx` | `report_<ts>.docx` | Word `.docx` report path |

---

## 4. Reading Results & Known Limitations

- **Word Report (`.docx`)**: designed for immediate reading. Shows the executive summary (summarizing silent PCs/smartphones in a single line) and a detailed card for each relevant device (IP, Hostname, MAC, Vendor, Category, color-coded Risk, **0–100 Risk Index**, Services, recommended actions, and **its CVEs** right underneath).
- **Optional CSVs (`--out`, `--out-cve`)**:
  - Standard PCs have `Score: 0`, but their `Rischio` and `Indice_Rischio` (0–100) are still computed from open ports, CVEs, and context.
  - When opening in localized Excel, import using `65001: Unicode (UTF-8)` to preserve accents.
- **NIST NVD Rate Limit & `NVD_API_KEY`**: without an API key, the script sleeps `6.0` seconds between NVD API calls. Setting `NVD_API_KEY` or storing a free key (`chmod 600`) in `~/.config/lanvulnscan/nvd_api_key` (automatically detected even under `sudo` via `SUDO_USER`) lowers the delay to `1.0` second. Responses are cached locally for 24h and retried with backoff on HTTP `429`/`503`. With many hosts and `--cve`, run a base scan first, then target specific hosts or use `--solo-non-pc`.
- **`keywordSearch` vs `cpeName` Limitations**:
  - In `simulazione`, `keywordSearch` may return generic CVEs.
  - In `reale`, `cpeName` requires a versioned CPE (from `nmap -sV` or NVD CPE API 2.0): unversioned services (e.g., `CherryPy wsgiserver`) are skipped to avoid false positives, and banner-based CVEs should always be verified against vendor-backported patches.
- **Wi-Fi Client Isolation / Double NAT**: if only 1–2 hosts appear (e.g., gateway + VM) or all MACs are `00:00:00:00:00:00`, the network is isolating clients or you are behind NAT. Check the gateway first with `nmap -sn <gateway>` and document the limitation.

---

## 5. Scope & Limitations

- **Unauthenticated LAN Discovery & Triage**: `LANVulnscan` is a lightweight tool for small networks, labs, and preliminary audits. It does **not** replace enterprise Vulnerability Assessment platforms such as Nessus, OpenVAS/Greenbone, or Qualys.
- **Technical Limits**: hosts with closed firewalls cannot be inspected internally; banner/CPE CVE matching may produce false positives (backported patches) or false negatives (obfuscated banners); LAN exposure differs from WAN exposure; extended profiles (`top100` + targeted UDP/NSE) trade exhaustive 65,535-port coverage for speed.
- **Authorized Use Only**: use exclusively on networks you own or have explicit authorization to test.
