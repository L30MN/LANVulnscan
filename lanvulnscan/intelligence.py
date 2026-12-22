"""CPE, lookup CVE su NIST NVD API 2.0, cache locale, Exploit-DB, CISA KEV e MITRE ATT&CK."""

import json
import os
import re
import shutil
import subprocess
import time
from urllib.parse import quote

try:
    import requests
except ImportError:
    requests = None

from lanvulnscan.config import (
    STATO_ERROR,
    STATO_FINDING,
    STATO_NOT_EXECUTED,
    STATO_NO_FINDING,
)


def cpe22_to_23(cpe22, versione_fallback=""):
    if not cpe22 or not cpe22.startswith("cpe:/"):
        return "", False
    parti = cpe22[5:].split(":")
    if len(parti) < 3:
        return "", False
    part, vendor, product = parti[0] or "*", parti[1] or "*", parti[2] or "*"
    version = parti[3] if len(parti) > 3 and parti[3] else "*"
    if part == "o" and version in ("*", "-"):
        return "", False
    if version in ("*", "-") and versione_fallback:
        m = re.match(r"^(\d+(?:\.\d+)+)", versione_fallback.strip())
        if m:
            version = m.group(1)
    campi = [part, vendor, product, version, "*", "*", "*", "*", "*", "*", "*"]
    return "cpe:2.3:" + ":".join(campi), version not in ("*", "-")


def _estrai_cvss(cve):
    metriche = cve.get("metrics", {})
    if "cvssMetricV31" in metriche:
        d = metriche["cvssMetricV31"][0]["cvssData"]
        return d.get("baseScore", 0.0), d.get("baseSeverity", "N/D")
    if "cvssMetricV30" in metriche:
        d = metriche["cvssMetricV30"][0]["cvssData"]
        return d.get("baseScore", 0.0), d.get("baseSeverity", "N/D")
    if "cvssMetricV2" in metriche:
        m2 = metriche["cvssMetricV2"][0]
        return m2["cvssData"].get("baseScore", 0.0), m2.get("baseSeverity", "N/D")
    return 0.0, "N/D"


def _cve_valida_per_cpe(cve, cpe23):
    if cve.get("vulnStatus") == "Rejected":
        return False
    for tag_obj in cve.get("cveTags", []):
        if any(t in ("disputed", "unsupported-when-assigned") for t in tag_obj.get("tags", [])):
            return False

    parti = cpe23.split(":")
    if len(parti) < 5:
        return True
    target_vp = f":{parti[3]}:{parti[4]}:"

    for cfg in cve.get("configurations", []):
        nodi = cfg.get("nodes", [])
        if cfg.get("operator") == "AND":
            if any("cpe:2.3:o:" in m.get("criteria", "") for n in nodi for m in n.get("cpeMatch", [])):
                continue
        for nodo in nodi:
            for m in nodo.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                crit = m.get("criteria", "")
                if target_vp not in crit:
                    continue
                crit_parts = crit.split(":")
                crit_ver = crit_parts[5] if len(crit_parts) > 5 else "*"
                ha_bound = any(k in m for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))
                if crit_ver not in ("*", "-") or ha_bound:
                    return True
    return False


def _cve_valida_per_keyword(cve, parola_chiave):
    if cve.get("vulnStatus") == "Rejected":
        return False
    for tag_obj in cve.get("cveTags", []):
        if "disputed" in tag_obj.get("tags", []):
            return False
    tokens = [t for t in re.split(r"[^a-z0-9]+", parola_chiave.lower()) if len(t) >= 4]
    if not tokens:
        return True
    for cfg in cve.get("configurations", []):
        for nodo in cfg.get("nodes", []):
            for m in nodo.get("cpeMatch", []):
                if m.get("vulnerable") and any(tok in m.get("criteria", "").lower() for tok in tokens):
                    return True
    return False


def _carica_nvd_cache(cache_path):
    if not cache_path or not os.path.exists(cache_path):
        return {}
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception as e:
        print(f"[!] Avviso: cache NVD illeggibile ({e}), verrà ricreata.", flush=True)
        return {}


def _salva_nvd_cache(cache_path, cache_data):
    if not cache_path:
        return
    try:
        parent = os.path.dirname(cache_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(cache_path, "w", encoding="utf-8") as f:
            json.dump(cache_data, f)
    except Exception as e:
        print(f"[!] Avviso: impossibile salvare la cache NVD ({e}).", flush=True)


def carica_nvd_api_key(key_paths=None):
    """Legge NVD_API_KEY da env var o da ~/.config/lanvulnscan/nvd_api_key (compatibile anche con sudo)."""
    env_key = os.environ.get("NVD_API_KEY", "").strip()
    if env_key:
        return env_key

    if key_paths is None:
        candidati = []
        sudo_user = os.environ.get("SUDO_USER", "").strip()
        if sudo_user:
            try:
                import pwd
                sudo_home = pwd.getpwnam(sudo_user).pw_dir
                candidati.append(os.path.join(sudo_home, ".config", "lanvulnscan", "nvd_api_key"))
            except (ImportError, KeyError):
                pass
        home_path = os.path.join(os.path.expanduser("~"), ".config", "lanvulnscan", "nvd_api_key")
        if home_path not in candidati:
            candidati.append(home_path)
    else:
        candidati = list(key_paths)

    for path in candidati:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                for riga in f:
                    pulita = riga.strip()
                    if pulita and not pulita.startswith("#"):
                        return pulita
        except OSError as e:
            print(f"[!] Avviso: impossibile leggere file NVD API key '{path}' ({e}).", flush=True)
    return ""


def _richiesta_nvd_json(url, timeout=25, max_retries=2, cache_path=None, sleep_fn=time.sleep, max_age_sec=86400):
    """Esegue GET verso NVD API 2.0 con cache 24h, NVD_API_KEY opzionale, retry 429/503 ed errori espliciti."""
    if cache_path is None:
        cache_path = os.path.join(os.path.expanduser("~"), ".cache", "lanvulnscan_nvd_cache.json")
    cache_data = _carica_nvd_cache(cache_path)
    entry = cache_data.get(url)
    if isinstance(entry, dict) and (time.time() - float(entry.get("ts", 0))) < max_age_sec and "data" in entry:
        return {"stato": "OK", "data": entry["data"], "errore": "", "from_cache": True}

    if requests is None:
        msg = "libreria 'requests' non installata"
        print(f"[!] Errore API NVD: {msg}", flush=True)
        return {"stato": STATO_ERROR, "data": None, "errore": msg, "from_cache": False}

    api_key = carica_nvd_api_key()
    headers = {"User-Agent": "LANVulnscan/1.0"}
    if api_key:
        headers["apiKey"] = api_key

    ultimo_errore = ""
    for tentativo in range(max_retries + 1):
        try:
            r = requests.get(url, headers=headers, timeout=timeout)
        except Exception as e:
            if requests is not None and isinstance(e, requests.exceptions.Timeout):
                ultimo_errore = "timeout API NVD"
            elif requests is not None and isinstance(e, requests.exceptions.RequestException):
                ultimo_errore = f"errore rete NVD: {e}"
            else:
                ultimo_errore = f"errore chiamata NVD: {e}"
            print(f"[!] Errore API NVD ({ultimo_errore})", flush=True)
            return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore, "from_cache": False}

        if r.status_code in (429, 503):
            ultimo_errore = f"HTTP {r.status_code} rate limit NVD"
            if tentativo < max_retries:
                attesa = 2 ** (tentativo + 1)
                print(f"[!] NVD {r.status_code}: nuovo tentativo tra {attesa}s...", flush=True)
                sleep_fn(attesa)
                continue
            print(f"[!] Errore API NVD ({ultimo_errore})", flush=True)
            return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore, "from_cache": False}

        if r.status_code != 200:
            ultimo_errore = f"HTTP {r.status_code} API NVD"
            print(f"[!] Errore API NVD ({ultimo_errore})", flush=True)
            return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore, "from_cache": False}

        try:
            payload = r.json()
        except Exception:
            ultimo_errore = "JSON NVD non valido"
            print(f"[!] Errore API NVD ({ultimo_errore})", flush=True)
            return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore, "from_cache": False}

        if not isinstance(payload, dict):
            ultimo_errore = "JSON NVD non valido (atteso oggetto)"
            print(f"[!] Errore API NVD ({ultimo_errore})", flush=True)
            return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore, "from_cache": False}

        cache_data[url] = {"ts": time.time(), "data": payload}
        _salva_nvd_cache(cache_path, cache_data)
        return {"stato": "OK", "data": payload, "errore": "", "from_cache": False}

    return {"stato": STATO_ERROR, "data": None, "errore": ultimo_errore or "errore sconosciuto NVD", "from_cache": False}


def risolvi_cpe_nvd(prodotto, versione_num, cache_path=None, sleep_fn=time.sleep):
    """Tenta di risolvere il CPE 2.3 ufficiale su NVD CPE API 2.0 per servizi con versione nota."""
    ver_clean = (versione_num or "").split("/")[0].strip()
    if not prodotto or not ver_clean:
        return "", STATO_NOT_EXECUTED, "prodotto o versione mancante", False
    prod_clean = re.sub(r"\b(?:corp|inc|ltd|20\d\d)\b", "", prodotto, flags=re.I)
    prod_clean = re.sub(r"[^A-Za-z0-9._ -]+", " ", prod_clean)
    prod_clean = " ".join(prod_clean.split())
    if not prod_clean:
        return "", STATO_NOT_EXECUTED, "nome prodotto vuoto dopo pulizia", False
    url = f"https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch={quote(f'{prod_clean} {ver_clean}', safe='')}&resultsPerPage=10"
    resp = _richiesta_nvd_json(url, timeout=20, cache_path=cache_path, sleep_fn=sleep_fn)
    if resp["stato"] != "OK":
        return "", STATO_ERROR, resp["errore"], resp["from_cache"]
    for item in resp["data"].get("products", []):
        cpe_name = item.get("cpe", {}).get("cpeName", "")
        parts = cpe_name.split(":")
        if len(parts) > 5 and parts[5] == ver_clean:
            return cpe_name, STATO_FINDING, "", resp["from_cache"]
    return "", STATO_NO_FINDING, "", resp["from_cache"]


def cerca_cve_nvd(serv, modalita, max_r=5, cache_path=None, sleep_fn=time.sleep):
    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    if modalita == "reale":
        if not serv.get("cpe") or not serv.get("ha_versione"):
            return {"stato": STATO_NOT_EXECUTED, "cves": [], "errore": "CPE o versione non disponibile", "from_cache": False}
        url = f"{base_url}?cpeName={quote(serv['cpe'], safe=':*')}&isVulnerable&noRejected&resultsPerPage=50"
        metodo = "CPE esatto"
    else:
        url = f"{base_url}?keywordSearch={quote(serv['nome'], safe='')}&noRejected&resultsPerPage=30"
        metodo = "Keyword verificata"

    resp = _richiesta_nvd_json(url, timeout=25, cache_path=cache_path, sleep_fn=sleep_fn)
    if resp["stato"] != "OK":
        return {"stato": STATO_ERROR, "cves": [], "errore": resp["errore"], "from_cache": resp["from_cache"]}

    res = []
    for item in resp["data"].get("vulnerabilities", []):
        cve = item.get("cve", {})
        if not cve.get("id"):
            continue
        if modalita == "reale":
            if not _cve_valida_per_cpe(cve, serv["cpe"]):
                continue
        elif not _cve_valida_per_keyword(cve, serv["nome"]):
            continue

        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "N/D")
        if len(desc) > 500:
            desc = desc[:497].rsplit(" ", 1)[0] + "..."
        patch_urls, advisory_urls = [], []
        for ref in cve.get("references", []):
            u = ref.get("url", "").strip()
            tags = ref.get("tags", [])
            if not u:
                continue
            if "Patch" in tags and u not in patch_urls:
                patch_urls.append(u)
            elif "Vendor Advisory" in tags and u not in advisory_urls:
                advisory_urls.append(u)
        refs_scelti = (patch_urls + [u for u in advisory_urls if u not in patch_urls])[:2]
        cvss, sev = _estrai_cvss(cve)
        res.append({
            "CVE": cve["id"],
            "CVSS": float(cvss),
            "Severità": sev,
            "Metodo": metodo,
            "Descrizione": desc,
            "Patch_URL": " | ".join(refs_scelti),
            "In_CISA_KEV": "No",
            "CISA_Required_Action": "",
            "ExploitDB_Stato": STATO_NOT_EXECUTED,
            "ExploitDB_Disponibile": "No",
            "ExploitDB_Count": "N/D",
            "ExploitDB_ID": "",
            "ExploitDB_Titolo": "",
            "ExploitDB_URL": "",
        })
    res.sort(key=lambda x: (x["CVSS"], x["CVE"]), reverse=True)
    cves_out = res[:max_r]
    stato = STATO_FINDING if cves_out else STATO_NO_FINDING
    return {"stato": stato, "cves": cves_out, "errore": "", "from_cache": resp["from_cache"]}


# ==========================================
# 5B. THREAT CONTEXT (EXPLOIT-DB, CISA KEV, MITRE ATT&CK)
# ==========================================
def cerca_exploit_db(cve_id):
    """Cerca exploit pubblici su Exploit-DB tramite searchsploit locale (se disponibile)."""
    if not shutil.which("searchsploit"):
        return {"stato": STATO_NOT_EXECUTED, "disponibile": False, "count": None, "exploits": [], "errore": "searchsploit non installato"}
    try:
        proc = subprocess.run(
            ["searchsploit", "--cve", cve_id, "--json"],
            capture_output=True, text=True, timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            msg = f"searchsploit terminato con codice {proc.returncode}"
            print(f"[!] Errore searchsploit per {cve_id}: {msg}", flush=True)
            return {"stato": STATO_ERROR, "disponibile": False, "count": None, "exploits": [], "errore": msg}
        data = json.loads(proc.stdout)
        results = data.get("RESULTS_EXPLOIT", []) or []
        exploits = []
        for item in results[:5]:
            edb_id = str(item.get("EDB-ID", "")).strip()
            titolo = str(item.get("Title", "")).strip()
            url = f"https://www.exploit-db.com/exploits/{edb_id}" if edb_id else ""
            exploits.append({"edb_id": edb_id, "titolo": titolo, "url": url})
        stato = STATO_FINDING if results else STATO_NO_FINDING
        return {"stato": stato, "disponibile": True, "count": len(results), "exploits": exploits, "errore": ""}
    except Exception as e:
        print(f"[!] Errore searchsploit per {cve_id}: {e}", flush=True)
        return {"stato": STATO_ERROR, "disponibile": False, "count": None, "exploits": [], "errore": str(e)}


def carica_cisa_kev(cache_path=None, max_age_sec=86400):
    """Scarica e mette in cache per 24h il feed ufficiale CISA KEV."""
    if cache_path is None:
        cache_path = os.path.join(os.path.expanduser("~"), ".cache", "cisa_kev.json")
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    dati_json = None

    if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path)) < max_age_sec:
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                dati_json = json.load(f)
        except Exception:
            dati_json = None

    if dati_json is None and requests is not None:
        try:
            r = requests.get(url, headers={"User-Agent": "LANVulnscan/1.0"}, timeout=15)
            if r.status_code == 200:
                dati_json = r.json()
                os.makedirs(os.path.dirname(cache_path), exist_ok=True)
                with open(cache_path, "w", encoding="utf-8") as f:
                    json.dump(dati_json, f)
        except Exception:
            dati_json = None

    if dati_json is None and os.path.exists(cache_path):
        try:
            with open(cache_path, "r", encoding="utf-8") as f:
                dati_json = json.load(f)
        except Exception:
            dati_json = None

    if not dati_json:
        return {}
    mappa = {}
    for v in dati_json.get("vulnerabilities", []):
        cid = str(v.get("cveID", "")).strip().upper()
        if cid:
            mappa[cid] = {
                "requiredAction": str(v.get("requiredAction", "")).strip(),
                "shortDescription": str(v.get("shortDescription", "")).strip(),
                "dueDate": str(v.get("dueDate", "")).strip(),
            }
    return mappa


def mappa_mitre_attack(dispositivo, cve_list):
    """Mappa i segnali del dispositivo alle tecniche MITRE ATT&CK deduplicate (scenari ipotetici LAN al condizionale)."""
    tecniche_map, ordine = {}, []

    def aggiungi(tid, nome, segnale, scenario):
        if tid not in tecniche_map:
            tecniche_map[tid] = {"id": tid, "nome": nome, "segnali": [segnale], "scenario": scenario}
            ordine.append(tid)
        elif segnale not in tecniche_map[tid]["segnali"]:
            tecniche_map[tid]["segnali"].append(segnale)

    for c in cve_list:
        testo = f"{c.get('Descrizione', '')} {c.get('ExploitDB_Titolo', '')}".lower()
        if re.search(r"remote code|arbitrary code|buffer overflow|heap[- ]based|stack[- ]based|file write|arbitrary file|command injection|\brce\b|code execution", testo):
            aggiungi(
                "T1210",
                "Exploitation of Remote Services",
                c.get("CVE", "CVE"),
                "Qualora la vulnerabilità risultasse effettivamente presente sul firmware, un soggetto già in LAN potrebbe inviare richieste anomale al servizio esposto per tentare scrittura di file o esecuzione di codice.",
            )
        elif re.search(r"denial of service|\bdos\b|crash|null pointer|dereference|infinite loop|resource exhaustion", testo):
            aggiungi(
                "T1499",
                "Endpoint Denial of Service",
                c.get("CVE", "CVE"),
                "Qualora il servizio risultasse vulnerabile, richieste malformate in LAN potrebbero causare il blocco o il riavvio del dispositivo.",
            )

    if "porte" in dispositivo and isinstance(dispositivo["porte"], list):
        porte_set = {int(p) for p in dispositivo["porte"]}
    else:
        porte_set = {int(p.strip()) for p in str(dispositivo.get("Porte_Aperte", "")).split(",") if p.strip().isdigit()}

    if 21 in porte_set or 23 in porte_set:
        porte_chiaro = "/".join(str(p) for p in (21, 23) if p in porte_set)
        aggiungi("T1040", "Network Sniffing", f"Porta {porte_chiaro} in chiaro", "Se il protocollo in chiaro venisse utilizzato per sessioni amministrative in LAN, un osservatore sullo stesso segmento potrebbe intercettare credenziali o comandi.")
        aggiungi("T1078", "Valid Accounts", f"Porta {porte_chiaro} aperta", "Qualora fossero configurate credenziali di default, deboli o compromesse, un soggetto in LAN potrebbe autenticarsi senza sfruttare vulnerabilità software.")

    porte_rem = [str(p) for p in (22, 445, 3389) if p in porte_set]
    if porte_rem:
        ev_rem = f"Porta {porte_rem[0]}" if len(porte_rem) == 1 else f"Porte {', '.join(porte_rem)}"
        aggiungi("T1021", "Remote Services", ev_rem, "Il servizio remoto risulta raggiungibile in LAN: in presenza di credenziali compromesse o policy permissive, potrebbe consentire accesso remoto o spostamento laterale.")

    upnp_val = dispositivo.get("upnp") if "upnp" in dispositivo else dispositivo.get("UPnP", "")
    if upnp_val:
        aggiungi("T1046", "Network Service Discovery", "UPnP/SSDP", "Gli annunci locali o le risposte di servizio potrebbero consentire a un soggetto in LAN di individuare il dispositivo e raccogliere dettagli sui servizi esposti.")

    if "porte_udp" in dispositivo and isinstance(dispositivo["porte_udp"], list):
        udp_set = set(dispositivo["porte_udp"])
    else:
        udp_raw = dispositivo.get("Porte_UDP") or dispositivo.get("Porte_Aperte", "")
        udp_set = {x.strip() for x in str(udp_raw).split(",") if "/udp" in x}
    if "161/udp" in udp_set:
        aggiungi("T1046", "Network Service Discovery", "161/udp (SNMP)", "Gli annunci locali o le risposte di servizio potrebbero consentire a un soggetto in LAN di individuare il dispositivo e raccogliere dettagli sui servizi esposti.")
        aggiungi("T1082", "System Information Discovery", "161/udp (SNMP)", "Qualora SNMP rispondesse con community di default o non autenticate, un soggetto in LAN potrebbe ottenere informazioni su interfacce, configurazione e firmware.")

    return [{"id": tid, "nome": tecniche_map[tid]["nome"], "segnale": ", ".join(tecniche_map[tid]["segnali"]), "scenario": tecniche_map[tid]["scenario"]} for tid in ordine]

