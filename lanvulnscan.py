#!/usr/bin/env python3
"""
LANVulnscan — IoT & Network Scanner (V5)
Individua dispositivi PC e non-PC in una LAN (nmap + ARP/NetBIOS/mDNS/UPnP),
valuta rischio e copertura, cerca CVE potenzialmente applicabili su NIST NVD
ed esporta un report Word (.docx).
Usare SOLO su reti di proprietà o esplicitamente autorizzate.
"""

import argparse
import csv
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

try:
    import requests
except ImportError:
    requests = None

# ==========================================
# 1. REGOLE DI CLASSIFICAZIONE E RISCHIO
# ==========================================
STATO_FINDING = "FINDING"
STATO_NO_FINDING = "NO_FINDING"
STATO_NOT_EXECUTED = "NOT_EXECUTED"
STATO_ERROR = "ERROR"

PESO_MAC = 3
PESO_PORTA = 2
PESO_HOSTNAME = 1

PRODUTTORI_NON_PC = {
    "B4:A3:82": ("Telecamera IP", "MAC Hikvision"),
    "00:26:AB": ("Stampante", "MAC Epson"),
    "FC:65:DE": ("Audio / Microfono Smart", "MAC Amazon Echo"),
    "24:0A:C4": ("Dispositivo IoT", "MAC Espressif/ESP32"),
    "00:11:32": ("NAS / Storage", "MAC Synology"),
}

PORTE_NON_PC = {
    554: ("Telecamera IP", "Porta 554 (RTSP video)"),
    9100: ("Stampante", "Porta 9100 (stampa RAW)"),
    631: ("Stampante", "Porta 631 (stampa IPP)"),
    4070: ("Audio / Microfono Smart", "Porta 4070 (smart speaker)"),
    1883: ("Dispositivo IoT", "Porta 1883 (broker MQTT IoT)"),
    23: ("Dispositivo IoT", "Porta 23 (Telnet aperta)"),
    5000: ("NAS / Storage", "Porta 5000 (pannello NAS)"),
}

PAROLE_CHIAVE_HOSTNAME = {
    "cam": "Telecamera IP",
    "ipc": "Telecamera IP",
    "print": "Stampante",
    "epson": "Stampante",
    "echo": "Audio / Microfono Smart",
    "esp32": "Dispositivo IoT",
    "sensor": "Dispositivo IoT",
    "tv": "Smart TV",
    "nas": "NAS / Storage",
}

PORTE_VELOCI = "21,22,23,80,443,445,554,631,3389,4070,5000,8001,9100"
PORTE_UDP_MIRATE = "53,123,161"

PORTE_UDP_RISCHIO = {
    "161/udp": ("Medio", "SNMP (161/udp) esposto: può rivelare informazioni dettagliate su configurazione e stato dell'apparato se usa community di default (es. public)"),
}

PORTE_RISCHIO = {
    21: ("Alto", "FTP (21) trasmette credenziali in chiaro"),
    22: ("Basso", "SSH (22) esposto in rete locale"),
    23: ("Alto", "Telnet (23) trasmette dati e password in chiaro"),
    445: ("Alto", "SMB (445) condivisione file esposta in rete locale"),
    5900: ("Alto", "VNC (5900) accesso desktop remoto spesso non cifrato"),
    6379: ("Alto", "Redis (6379) database in-memory esposto in rete locale"),
    554: ("Medio", "Flusso video RTSP (554) spesso non cifrato"),
    1883: ("Medio", "MQTT (1883) broker IoT non cifrato"),
    3306: ("Medio", "MySQL/MariaDB (3306) database esposto in rete locale"),
    3389: ("Medio", "RDP (3389) Desktop Remoto esposto"),
    5000: ("Medio", "Pannello web NAS (5000) esposto in HTTP"),
    5432: ("Medio", "PostgreSQL (5432) database esposto in rete locale"),
    80: ("Basso", "Interfaccia web HTTP (80) non cifrata"),
    2222: ("Basso", "SSH alternativo (2222) esposto in rete locale"),
    8000: ("Basso", "Servizio web HTTP alternativo (8000) non cifrato"),
    8080: ("Basso", "Interfaccia web HTTP alternativa (8080) non cifrata"),
}


def costruisci_argomenti_porte(profilo_porte="veloce"):
    """Converte il profilo (--porte) negli argomenti nmap e nella descrizione leggibile."""
    p = (profilo_porte or "veloce").strip().lower()
    if p == "veloce":
        return ["-p", PORTE_VELOCI], "veloce (13 porte mirate)"
    if p == "top100":
        return ["--top-ports", "100"], "top100 (100 porte TCP più comuni)"
    if p == "top1000":
        return ["--top-ports", "1000"], "top1000 (1000 porte TCP più comuni)"
    if p == "tutte":
        return ["-p-"], "tutte (65.535 porte TCP)"
    if re.match(r"^[0-9]+(?:[,-][0-9]+)*$", p):
        return ["-p", p], f"personalizzato ({p})"
    raise ValueError(f"Profilo porte non valido: '{profilo_porte}'. Usa veloce, top100, top1000, tutte o una lista (es. 22,80,8080).")

ORDINE_RISCHIO = {"Nessuno": 0, "Basso": 1, "Medio": 2, "Alto": 3}

VENDOR_RETE = (
    "extreme networks", "cisco", "aruba", "ubiquiti", "mikrotik", "tp-link",
    "netgear", "avm", "fritz", "technicolor", "sercomm", "sagemcom", "zte",
    "d-link", "linksys", "zyxel", "huawei", "fortinet", "juniper", "ruckus", "fastweb",
)
VENDOR_CAM = ("hikvision", "dahua", "axis", "reolink", "foscam", "ezviz", "hanwha")
VENDOR_STAMPANTI = ("epson", "brother", "canon", "xerox", "kyocera", "ricoh", "lexmark")
VENDOR_NAS = ("synology", "qnap", "asustor", "buffalo", "western digital")
VENDOR_IOT = (
    "espressif", "tuya", "shelly", "allterco", "sonoff", "itead", "xiaomi",
    "aqara", "raspberry pi", "tasmota", "bticino", "philips lighting", "signify", "meross", "tapo",
)
VENDOR_AUDIO = ("sonos", "bose", "google", "echo")
VENDOR_MEDIA = (
    "samsung electronics", "lg electronics", "sony", "nintendo", "roku",
    "hisense", "tcl",
)
VENDOR_PC = (
    "apple", "dell", "lenovo", "intel", "hp ", "hewlett", "msi", "asustek",
    "acer", "microsoft", "realtek", "oneplus", "motorola", "honor", "oppo", "realme",
)

ALIAS_PRODOTTI_NVD = {
    "portable sdk for upnp devices": "libupnp",
    "miniupnpd": "miniupnpd",
    "dropbear sshd": "dropbear_ssh",
    "busybox httpd": "busybox",
    "apache httpd": "http_server",
    "microsoft iis httpd": "internet_information_services",
    "boa httpd": "boa",
    "goahead-webs": "goahead",
}


def normalizza_prodotto_nvd(prodotto):
    """Mappa banner nmap comuni al nome prodotto canonico usato su NIST NVD."""
    p = (prodotto or "").strip()
    p_low = p.lower()
    for prefisso, canonico in ALIAS_PRODOTTI_NVD.items():
        if p_low.startswith(prefisso):
            return canonico
    return p


# ==========================================
# 2. RETE LOCALE & DISCOVERY NOMI
# ==========================================
def rileva_info_rete_locale():
    """Restituisce (sottoreti_private, ip_locali_set, gateway_ip) da iproute2."""
    sottoreti, ip_locali, gateway_ip = [], set(), ""
    try:
        out_route = subprocess.check_output(["ip", "-4", "route"], text=True)
        for linea in out_route.splitlines():
            parti = linea.split()
            if not parti:
                continue
            if parti[0] == "default" and "via" in parti:
                idx = parti.index("via")
                if idx + 1 < len(parti):
                    gateway_ip = parti[idx + 1]
                continue
            try:
                rete = ipaddress.ip_network(parti[0], strict=False)
                if rete.is_private and not rete.is_loopback:
                    sottoreti.append(str(rete))
            except ValueError:
                pass
    except Exception as e:
        print(f"[!] Errore rilevamento route: {e}", flush=True)

    try:
        out_addr = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True)
        for linea in out_addr.splitlines():
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", linea)
            if m and not m.group(1).startswith("127."):
                ip_locali.add(m.group(1))
    except Exception:
        pass

    return sorted(set(sottoreti)), ip_locali, gateway_ip


def is_mac_randomizzato(mac):
    if not mac or mac == "00:00:00:00:00:00":
        return False
    try:
        return (int(mac.split(":")[0], 16) & 0x02) != 0
    except (ValueError, IndexError):
        return False


def scopri_ssdp_upnp(timeout=2.5, gateway_ip=""):
    """Invia M-SEARCH SSDP multicast (e unicast sul gateway) ascoltando per l'intero timeout."""
    risultati = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.3)
    try:
        sock.sendto(msg, ("239.255.255.250", 1900))
        if gateway_ip:
            sock.sendto(msg, (gateway_ip, 1900))
        inizio = time.time()
        fine = inizio + timeout
        riprovato = False
        while time.time() < fine:
            if not riprovato and (time.time() - inizio) >= 0.6:
                riprovato = True
                sock.sendto(msg, ("239.255.255.250", 1900))
                if gateway_ip and gateway_ip not in risultati:
                    sock.sendto(msg, (gateway_ip, 1900))
            try:
                data, addr = sock.recvfrom(2048)
                ip = addr[0]
                if ip in risultati:
                    continue
                testo = data.decode("utf-8", errors="ignore")
                srv = re.search(r"(?im)^SERVER:\s*(.+)$", testo)
                if srv:
                    risultati[ip] = srv.group(1).strip()[:120]
            except socket.timeout:
                continue
            except Exception:
                break
    except Exception:
        pass
    finally:
        sock.close()
    return risultati


def query_netbios_nome(ip, timeout=0.35):
    """Query UDP NetBIOS NBSTAT (porta 137) per ottenere il nome host Windows/NAS."""
    pkt = (
        b"\x81\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 137))
        data, _ = sock.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        pos = 57
        for _ in range(num_names):
            if pos + 18 > len(data):
                break
            nome = data[pos:pos + 15].decode("ascii", errors="ignore").strip()
            tipo = data[pos + 15]
            flags = struct.unpack("!H", data[pos + 16:pos + 18])[0]
            pos += 18
            if (flags & 0x8000) == 0 and tipo in (0x00, 0x20) and nome:
                return nome
    except Exception:
        pass
    finally:
        sock.close()
    return ""


def _leggi_nome_dns(data, offset):
    labels, saltato, orig_end = [], False, offset
    for _ in range(20):
        if offset >= len(data):
            break
        ln = data[offset]
        if ln == 0:
            if not saltato:
                orig_end = offset + 1
            break
        if (ln & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[offset + 1]
            if not saltato:
                orig_end = offset + 2
                saltato = True
            offset = ptr
            continue
        offset += 1
        labels.append(data[offset:offset + ln].decode("utf-8", errors="ignore"))
        offset += ln
    return ".".join(l for l in labels if l), orig_end


def query_mdns_ptr(ip, timeout=0.4):
    """Query unicast mDNS PTR (5353/UDP) per risolvere nomi .local (Apple/Linux/IoT)."""
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in rev.split(".")) + b"\x00"
    pkt = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x0c\x00\x01"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 5353))
        data, _ = sock.recvfrom(1024)
        if len(data) < 12:
            return ""
        qdcount, ancount = struct.unpack("!HH", data[4:8])
        pos = 12
        for _ in range(qdcount):
            _, pos = _leggi_nome_dns(data, pos)
            pos += 4
        for _ in range(ancount):
            _, pos = _leggi_nome_dns(data, pos)
            if pos + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[pos:pos + 10])
            pos += 10
            if rtype == 12:
                nome, _ = _leggi_nome_dns(data, pos)
                return nome.removesuffix(".local")
            pos += rdlen
    except Exception:
        pass
    finally:
        sock.close()
    return ""


# ==========================================
# 3. RACCOLTA DATI (SIMULAZIONE O NMAP REALE)
# ==========================================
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


def parsa_xml_udp(xml_text):
    """Estrae SOLO le porte UDP con state='open' (scarta open|filtered, closed, filtered)."""
    risultati = {}
    if not xml_text or not xml_text.strip():
        return risultati
    radice = ET.fromstring(xml_text)
    for host in radice.findall("host"):
        stato = host.find("status")
        if stato is not None and stato.attrib.get("state") != "up":
            continue
        ip = ""
        for addr in host.findall("address"):
            if addr.attrib.get("addrtype") == "ipv4":
                ip = addr.attrib.get("addr", "")
                break
        if not ip:
            continue
        porte_udp, servizi_udp, nomi_visti = [], [], set()
        for port in host.findall("ports/port"):
            if port.attrib.get("protocol") != "udp":
                continue
            stato_porta = port.find("state")
            if stato_porta is None or stato_porta.attrib.get("state") != "open":
                continue
            pid = port.attrib.get("portid", "")
            if pid:
                porte_udp.append(f"{pid}/udp")
            serv_elem = port.find("service")
            if serv_elem is not None:
                prodotto = serv_elem.attrib.get("product", "").strip()
                versione = serv_elem.attrib.get("version", "").strip()
                nome_serv = f"{prodotto} {versione}".strip()
                if nome_serv and re.search(r"[A-Za-z0-9]", nome_serv) and nome_serv not in nomi_visti:
                    nomi_visti.add(nome_serv)
                    cpes = [c.text.strip() for c in serv_elem.findall("cpe") if c.text]
                    cpe_scelto = next((c for c in cpes if c.startswith("cpe:/a:")), "")
                    cpe23, ha_versione = cpe22_to_23(cpe_scelto, versione)
                    prodotto = normalizza_prodotto_nvd(prodotto)
                    m_ver = re.search(r"(\d+(?:\.\d+)+)", versione or nome_serv)
                    servizi_udp.append({
                        "nome": nome_serv,
                        "prodotto": prodotto,
                        "versione_num": m_ver.group(1) if m_ver else "",
                        "cpe": cpe23,
                        "ha_versione": ha_versione,
                    })
        if porte_udp or servizi_udp:
            risultati[ip] = {"porte_udp": porte_udp, "servizi": servizi_udp}
    return risultati


def scansiona_udp_mirata(ip_vivi):
    """Esegue scansione UDP mirata (53,123,161) sugli host vivi solo se in esecuzione come root."""
    if not ip_vivi:
        return {}
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print("[*] Scansione UDP mirata (53,123,161) saltata: richiede privilegi di root (sudo).", flush=True)
        return {}
    print(f"[1b/4] Scansione UDP mirata ({PORTE_UDP_MIRATE}) su {len(ip_vivi)} host vivi...", flush=True)
    comando = [
        "nmap", "-sU", "-Pn",
        "-p", PORTE_UDP_MIRATE, "--max-retries", "1", "--host-timeout", "15s",
        "-oX", "-", *ip_vivi,
    ]
    try:
        ris = subprocess.run(comando, capture_output=True, text=True, check=True)
        return parsa_xml_udp(ris.stdout)
    except Exception as e:
        print(f"[!] Avviso: scansione UDP mirata non riuscita ({e}); proseguo con i soli dati TCP.", flush=True)
        return {}


def parsa_xml_nse(xml_text):
    """Estrae rilievi di sicurezza mirati dagli script NSE (ssl-cert, ssl-enum-ciphers, smb2-security-mode, snmp-info)."""
    risultati = {}
    if not xml_text or not xml_text.strip():
        return risultati
    radice = ET.fromstring(xml_text)
    oggi = datetime.now().date()

    def _estrai_kv_table(tbl_elem):
        if tbl_elem is None:
            return {}
        return {
            e.attrib.get("key", ""): (e.text or "").strip()
            for e in tbl_elem.findall("elem")
            if e.attrib.get("key")
        }

    def _analizza_script(sid, out_txt, script_elem, porta_label, out_list):
        out_l = (out_txt or "").lower()
        if sid == "ssl-cert":
            na_elem = script_elem.find(".//elem[@key='notAfter']")
            na_str = (na_elem.text or "").strip() if na_elem is not None and na_elem.text else ""
            if not na_str:
                m_na = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", out_txt or "")
                na_str = m_na.group(1) if m_na else ""
            if na_str:
                try:
                    dt_na = datetime.strptime(na_str[:10], "%Y-%m-%d").date()
                    if dt_na < oggi:
                        out_list.append({
                            "tipo": "tls_scaduto", "livello": "Medio", "porta": porta_label,
                            "dettaglio": f"Certificato TLS scaduto ({na_str[:10]})",
                            "azione": "Rinnovare il certificato TLS del servizio HTTPS.",
                        })
                except ValueError:
                    pass
            subj = _estrai_kv_table(script_elem.find("./table[@key='subject']"))
            iss = _estrai_kv_table(script_elem.find("./table[@key='issuer']"))
            is_self = bool(subj and iss and subj == iss)
            if not is_self and out_txt:
                m_s = re.search(r"Subject:\s*(.+)", out_txt)
                m_i = re.search(r"Issuer:\s*(.+)", out_txt)
                if m_s and m_i and m_s.group(1).strip() == m_i.group(1).strip():
                    is_self = True
            if is_self:
                out_list.append({
                    "tipo": "tls_autofirmato", "livello": "Basso", "porta": porta_label,
                    "dettaglio": "Certificato TLS autofirmato (non firmato da una CA fidata)",
                    "azione": "Verificare l'autenticità del certificato autofirmato o installare un certificato firmato da CA interna se supportato.",
                })
        elif sid == "ssl-enum-ciphers":
            obsoleti = []
            for proto in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                if script_elem.find(f"./table[@key='{proto}']") is not None or proto.lower() in out_l:
                    obsoleti.append(proto)
            if obsoleti:
                out_list.append({
                    "tipo": "tls_obsoleto", "livello": "Alto", "porta": porta_label,
                    "dettaglio": f"Protocolli crittografici obsoleti supportati ({', '.join(obsoleti)})",
                    "azione": "Disabilitare SSLv3, TLS 1.0 e TLS 1.1 mantenendo attivi solo TLS 1.2/1.3.",
                })
        elif sid == "smb2-security-mode":
            if any(k in out_l for k in ("enabled but not required", "not enabled", "disabled")):
                out_list.append({
                    "tipo": "smb_signing", "livello": "Alto", "porta": "445/tcp",
                    "dettaglio": "SMB signing non obbligatorio (rischio attacchi SMB relay in LAN)",
                    "azione": "Abilitare SMB signing obbligatorio nella configurazione Windows/Samba.",
                })
        elif sid == "snmp-info":
            if (out_txt or "").strip():
                out_list.append({
                    "tipo": "snmp_pubblico", "livello": "Alto", "porta": "161/udp",
                    "dettaglio": "SNMP risponde senza autenticazione (community di default es. public)",
                    "azione": "Disabilitare SNMP o migrare a SNMPv3 con autenticazione e cifratura.",
                })

    for host in radice.findall("host"):
        ip = ""
        for addr in host.findall("address"):
            if addr.attrib.get("addrtype") == "ipv4":
                ip = addr.attrib.get("addr", "")
                break
        if not ip:
            continue
        findings = []
        for port in host.findall("ports/port"):
            proto = port.attrib.get("protocol", "tcp")
            pid = port.attrib.get("portid", "")
            p_lbl = f"{pid}/{proto}" if pid else proto
            for sc in port.findall("script"):
                _analizza_script(sc.attrib.get("id", ""), sc.attrib.get("output", ""), sc, p_lbl, findings)
        for sc in host.findall("hostscript/script"):
            _analizza_script(sc.attrib.get("id", ""), sc.attrib.get("output", ""), sc, "host", findings)
        if findings:
            visti, dedup = set(), []
            for f in findings:
                k = (f["tipo"], f["porta"])
                if k not in visti:
                    visti.add(k)
                    dedup.append(f)
            risultati[ip] = dedup
    return risultati


def esegui_controlli_nse(dispositivi):
    """Esegue script NSE mirati (TLS, SMB, SNMP) tracciando sempre esito FINDING/NO_FINDING/NOT_EXECUTED/ERROR."""
    if not dispositivi:
        return
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    tls_ips, tls_ports = [], set()
    smb_ips, snmp_ips = [], []
    tls_ports_by_ip = {}
    for d in dispositivi:
        d["nse"] = []
        d["nse_stati"] = []
        ip = d.get("ip", "")
        if not ip or ip == "Sconosciuto":
            continue
        p_tls = sorted(p for p in d.get("porte", []) if p in (443, 8443))
        if p_tls:
            tls_ips.append(ip)
            tls_ports.update(str(p) for p in p_tls)
            tls_ports_by_ip[ip] = ", ".join(str(p) for p in p_tls)
        if 445 in d.get("porte", []):
            smb_ips.append(ip)
        if "161/udp" in d.get("porte_udp", []):
            snmp_ips.append(ip)
            if not is_root:
                print(f"[*] Controllo NSE SNMP (161/udp) su {ip} non eseguito: richiede privilegi root (sudo).", flush=True)
                d["nse_stati"].append({
                    "controllo": "SNMP (161/udp)",
                    "stato": STATO_NOT_EXECUTED,
                    "dettaglio": "non eseguito (richiede privilegi root)",
                })

    if not (tls_ips or smb_ips or (snmp_ips and is_root)):
        return

    print("[1c/4] Controlli NSE mirati (TLS / SMB / SNMP)...", flush=True)
    mappa_nse = {}
    stati_per_ip = {}

    def _registra_stato(ip, controllo, stato, dettaglio):
        stati_per_ip.setdefault(ip, []).append({
            "controllo": controllo,
            "stato": stato,
            "dettaglio": dettaglio,
        })

    def _run_nse(cmd, target_ips, nome_ctrl, ctrl_label_fn):
        try:
            ris = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
            stdout_xml = ris.stdout or ""
            radice = ET.fromstring(stdout_xml)
            host_completi = set()
            for host in radice.findall("host"):
                ip_h = ""
                for addr in host.findall("address"):
                    if addr.attrib.get("addrtype") == "ipv4":
                        ip_h = addr.attrib.get("addr", "")
                        break
                if ip_h and host.find("ports") is not None:
                    host_completi.add(ip_h)
            parsed = parsa_xml_nse(stdout_xml)
            for ip_t in target_ips:
                lbl = ctrl_label_fn(ip_t)
                if ip_t not in host_completi:
                    msg = "timeout o risposta NSE incompleta"
                    print(f"[!] Controllo NSE {lbl} su {ip_t}: {msg}", flush=True)
                    _registra_stato(ip_t, lbl, STATO_ERROR, msg)
                    continue
                flist = parsed.get(ip_t, [])
                if flist:
                    mappa_nse.setdefault(ip_t, []).extend(flist)
                    _registra_stato(ip_t, lbl, STATO_FINDING, f"{len(flist)} rilievo/i rilevato/i")
                else:
                    _registra_stato(ip_t, lbl, STATO_NO_FINDING, "eseguito — nessun problema rilevato")
        except Exception as e:
            print(f"[!] Errore controllo NSE {nome_ctrl}: {e}", flush=True)
            for ip_t in target_ips:
                _registra_stato(ip_t, ctrl_label_fn(ip_t), STATO_ERROR, f"errore NSE: {e}")

    if tls_ips:
        _run_nse(
            ["nmap", "-sT", "-Pn", "-p", ",".join(sorted(tls_ports)), "--script", "ssl-cert,ssl-enum-ciphers", "--host-timeout", "20s", "-oX", "-", *tls_ips],
            tls_ips,
            "TLS",
            lambda ip_t: f"TLS ({tls_ports_by_ip[ip_t]})",
        )
    if smb_ips:
        _run_nse(
            ["nmap", "-sT", "-Pn", "-p", "445", "--script", "smb2-security-mode", "--host-timeout", "20s", "-oX", "-", *smb_ips],
            smb_ips,
            "SMB",
            lambda _ip_t: "SMB (445)",
        )
    if snmp_ips and is_root:
        _run_nse(
            ["nmap", "-sU", "-Pn", "-p", "161", "--script", "snmp-info", "--max-retries", "1", "--host-timeout", "20s", "-oX", "-", *snmp_ips],
            snmp_ips,
            "SNMP",
            lambda _ip_t: "SNMP (161/udp)",
        )

    for d in dispositivi:
        ip = d.get("ip", "")
        d["nse"] = mappa_nse.get(ip, [])
        d["nse_stati"].extend(stati_per_ip.get(ip, []))


def scansiona_rete(sottorete="192.168.1.0/24", modalita="simulazione", rileva_servizi=False, profilo_porte="veloce", gateway_ip=""):
    porte_args, desc_porte = costruisci_argomenti_porte(profilo_porte)
    if modalita == "simulazione":
        print(f"[SIMULAZIONE] Scansione simulata su {sottorete} (porte: {desc_porte})...", flush=True)
        print("[SIMULAZIONE] Scansione UDP reale saltata (uso porte UDP simulate).", flush=True)
        return [
            {"ip": "192.168.1.1", "mac": "00:1A:2B:3C:4D:5E", "vendor": "Cisco", "hostname": "Router-Ufficio", "porte": [80, 443], "porte_identificate": [80, 443], "porte_udp": ["53/udp", "123/udp", "161/udp"], "servizi": [{"nome": "Net-SNMP", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [
                {"tipo": "tls_obsoleto", "livello": "Alto", "porta": "443/tcp", "dettaglio": "Protocolli crittografici obsoleti supportati (TLSv1.0, TLSv1.1)", "azione": "Disabilitare SSLv3, TLS 1.0 e TLS 1.1 mantenendo attivi solo TLS 1.2/1.3."},
                {"tipo": "snmp_pubblico", "livello": "Alto", "porta": "161/udp", "dettaglio": "SNMP risponde senza autenticazione (community di default es. public)", "azione": "Disabilitare SNMP o migrare a SNMPv3 con autenticazione e cifratura."},
            ], "nse_stati": [
                {"controllo": "TLS (443)", "stato": STATO_FINDING, "dettaglio": "1 rilievo/i rilevato/i"},
                {"controllo": "SNMP (161/udp)", "stato": STATO_FINDING, "dettaglio": "1 rilievo/i rilevato/i"},
            ]},
            {"ip": "192.168.1.10", "mac": "3C:22:FB:11:22:33", "vendor": "Apple", "hostname": "MacBook-Pro", "porte": [22, 443], "porte_identificate": [22, 443], "porte_udp": [], "servizi": [{"nome": "OpenSSH", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": [
                {"controllo": "TLS (443)", "stato": STATO_NO_FINDING, "dettaglio": "eseguito — nessun problema rilevato"},
            ]},
            {"ip": "192.168.1.15", "mac": "B4:A3:82:44:55:66", "vendor": "Hikvision", "hostname": "IPC-Ingresso", "porte": [80, 554], "porte_identificate": [80, 554], "porte_udp": [], "servizi": [{"nome": "Hikvision", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": []},
            {"ip": "192.168.1.20", "mac": "00:26:AB:77:88:99", "vendor": "Epson", "hostname": "EPSON-Ufficio", "porte": [80, 631, 9100], "porte_identificate": [80, 631, 9100], "porte_udp": [], "servizi": [{"nome": "CUPS", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": []},
            {"ip": "192.168.1.25", "mac": "D8:BB:C1:AA:BB:CC", "vendor": "Dell", "hostname": "DESKTOP-WIN11", "porte": [135, 445, 3389], "porte_identificate": [445, 3389], "porte_udp": [], "servizi": [], "upnp": "", "nse": [
                {"tipo": "smb_signing", "livello": "Alto", "porta": "445/tcp", "dettaglio": "SMB signing non obbligatorio (rischio attacchi SMB relay in LAN)", "azione": "Abilitare SMB signing obbligatorio nella configurazione Windows/Samba."},
            ], "nse_stati": [
                {"controllo": "SMB (445)", "stato": STATO_FINDING, "dettaglio": "1 rilievo/i rilevato/i"},
            ]},
            {"ip": "192.168.1.32", "mac": "FC:65:DE:12:34:56", "vendor": "Amazon", "hostname": "Echo-Dot-Cucina", "porte": [4070], "porte_identificate": [], "porte_udp": [], "servizi": [], "upnp": "", "nse": [], "nse_stati": []},
            {"ip": "192.168.1.40", "mac": "11:22:33:99:88:77", "vendor": "Sconosciuto", "hostname": "esp32-sensor", "porte": [23, 80], "porte_identificate": [23, 80], "porte_udp": [], "servizi": [{"nome": "BusyBox", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": []},
            {"ip": "192.168.1.70", "mac": "00:11:32:88:99:00", "vendor": "Synology", "hostname": "Synology-NAS", "porte": [21, 80, 5000], "porte_identificate": [21, 80, 5000], "porte_udp": [], "servizi": [{"nome": "Synology DSM", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": []},
            {"ip": "192.168.1.80", "mac": "F2:11:22:33:44:55", "vendor": "MAC randomizzato (LAA)", "hostname": "iPhone-Random", "porte": [5000], "porte_identificate": [5000], "porte_udp": [], "servizi": [{"nome": "airtunes", "cpe": "", "ha_versione": False}], "upnp": "", "nse": [], "nse_stati": []},
        ]

    if profilo_porte.strip().lower() == "tutte" and "/" in sottorete:
        print("[!] Avviso: profilo 'tutte' (-p-) su una sottorete CIDR può richiedere molto tempo; consigliato su un singolo IP.", flush=True)
    comando = ["nmap", "-sT", *porte_args, "-oX", "-"]
    if rileva_servizi:
        comando.insert(2, "-sV")
    comando.extend(sottorete.split())

    print(f"[1/4] Scansione nmap su {sottorete} (porte: {desc_porte})...", flush=True)
    try:
        risultato = subprocess.run(comando, capture_output=True, text=True, check=True)
    except FileNotFoundError:
        print("Errore: 'nmap' non trovato. Installalo prima di usare la modalità reale.")
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Errore durante l'esecuzione di nmap:\n{e.stderr}")
        sys.exit(1)

    dispositivi = []
    try:
        radice = ET.fromstring(risultato.stdout)
    except ET.ParseError as e:
        print(f"Errore: output XML di nmap non valido o incompleto: {e}")
        sys.exit(1)

    for host in radice.findall("host"):
        stato = host.find("status")
        if stato is None or stato.attrib.get("state") != "up":
            continue

        ip, mac, vendor, hostname = "Sconosciuto", "00:00:00:00:00:00", "Sconosciuto", "Sconosciuto"
        for addr in host.findall("address"):
            if addr.attrib.get("addrtype") == "ipv4":
                ip = addr.attrib.get("addr")
            elif addr.attrib.get("addrtype") == "mac":
                mac = addr.attrib.get("addr")
                vendor = addr.attrib.get("vendor", "").strip() or "Sconosciuto"
        if vendor == "Sconosciuto" and is_mac_randomizzato(mac):
            vendor = "MAC randomizzato (LAA)"

        host_elem = host.find("hostnames/hostname")
        if host_elem is not None:
            hostname = host_elem.attrib.get("name")

        porte_aperte, porte_identificate, servizi_trovati, nomi_visti = [], [], [], set()
        for port in host.findall("ports/port"):
            stato_porta = port.find("state")
            if stato_porta is not None and stato_porta.attrib.get("state") == "open":
                porta_num = int(port.attrib.get("portid"))
                porte_aperte.append(porta_num)
                serv_elem = port.find("service")
                if serv_elem is not None:
                    prodotto = serv_elem.attrib.get("product", "").strip()
                    versione = serv_elem.attrib.get("version", "").strip()
                    nome_serv = f"{prodotto} {versione}".strip()
                    if not nome_serv or not re.search(r"[A-Za-z0-9]", nome_serv):
                        continue
                    porte_identificate.append(porta_num)
                    if nome_serv in nomi_visti:
                        continue
                    nomi_visti.add(nome_serv)
                    cpes = [c.text.strip() for c in serv_elem.findall("cpe") if c.text]
                    cpe_scelto = next((c for c in cpes if c.startswith("cpe:/a:")), "")
                    cpe23, ha_versione = cpe22_to_23(cpe_scelto, versione)
                    prodotto = normalizza_prodotto_nvd(prodotto)
                    if porta_num == 4070 and ("amazon" in vendor.lower() or "echo" in hostname.lower()) and "nagios" in nome_serv.lower():
                        prodotto, versione, nome_serv = "Spotify Connect", "", "Spotify Connect (porta 4070)"
                        cpe23, ha_versione = "", False
                    m_ver = re.search(r"(\d+(?:\.\d+)+)", versione or nome_serv)
                    versione_num = m_ver.group(1) if m_ver else ""
                    servizi_trovati.append({
                        "nome": nome_serv,
                        "prodotto": prodotto,
                        "versione_num": versione_num,
                        "cpe": cpe23,
                        "ha_versione": ha_versione,
                    })

        dispositivi.append({
            "ip": ip,
            "mac": mac,
            "vendor": vendor,
            "hostname": hostname,
            "porte": porte_aperte,
            "porte_identificate": porte_identificate,
            "porte_udp": [],
            "servizi": servizi_trovati,
            "upnp": "",
            "nse": [],
            "nse_stati": [],
        })

    ip_vivi = [d["ip"] for d in dispositivi if d["ip"] != "Sconosciuto"]
    mappa_udp = scansiona_udp_mirata(ip_vivi)
    for dev in dispositivi:
        udp_info = mappa_udp.get(dev["ip"])
        if udp_info:
            dev["porte_udp"] = udp_info["porte_udp"]
            nomi_esistenti = {s["nome"] for s in dev["servizi"]}
            for su in udp_info["servizi"]:
                if su["nome"] not in nomi_esistenti:
                    dev["servizi"].append(su)
                    nomi_esistenti.add(su["nome"])

    esegui_controlli_nse(dispositivi)

    print(f"[2/4] Arricchimento nomi (UPnP / NetBIOS / mDNS) su {len(dispositivi)} host...", flush=True)
    mappa_upnp = scopri_ssdp_upnp(timeout=2.5, gateway_ip=gateway_ip)
    for dev in dispositivi:
        ip = dev["ip"]
        if ip in mappa_upnp:
            dev["upnp"] = mappa_upnp[ip]
            m_lib = re.search(r"(?:Portable SDK for UPnP devices|libupnp)[/ ](\d+(?:\.\d+)+)", dev["upnp"], re.I)
            if m_lib:
                ver = m_lib.group(1)
                if not any(s.get("prodotto", "").lower() == "libupnp" and s.get("versione_num") == ver for s in dev["servizi"]):
                    dev["servizi"].append({"nome": f"libupnp {ver} (UPnP)", "prodotto": "libupnp", "versione_num": ver, "cpe": "", "ha_versione": False})
            m_mini = re.search(r"MiniUPnPd[/ ](\d+(?:\.\d+)+)", dev["upnp"], re.I)
            if m_mini:
                ver = m_mini.group(1)
                if not any(s.get("prodotto", "").lower() == "miniupnpd" and s.get("versione_num") == ver for s in dev["servizi"]):
                    dev["servizi"].append({"nome": f"MiniUPnPd {ver} (UPnP)", "prodotto": "miniupnpd", "versione_num": ver, "cpe": "", "ha_versione": False})
        if (dev["hostname"] == "Sconosciuto" or re.match(r"(?i)^host-\d+(\.|$)", dev["hostname"])) and ip != "Sconosciuto":
            nome_nb = query_netbios_nome(ip)
            if nome_nb:
                dev["hostname"] = nome_nb
            else:
                nome_mdns = query_mdns_ptr(ip)
                if nome_mdns:
                    dev["hostname"] = nome_mdns

    return dispositivi


# ==========================================
# 4. MOTORE DI CLASSIFICAZIONE V2 + VENDOR
# ==========================================
def analizza_dispositivo(dev, includi_dubbi=False, gateway_ip=""):
    punteggi = {}
    indizi_per_cat = {}
    tipi_per_cat = {}

    def aggiungi_punti(cat, punti, motivo, tipo="altro"):
        punteggi[cat] = punteggi.get(cat, 0) + punti
        indizi_per_cat.setdefault(cat, []).append(f"{motivo} (+{punti})")
        tipi_per_cat.setdefault(cat, set()).add(tipo)

    oui = dev["mac"][:8].upper()
    match_oui = oui in PRODUTTORI_NON_PC
    if match_oui:
        cat, motivo = PRODUTTORI_NON_PC[oui]
        aggiungi_punti(cat, PESO_MAC, motivo, tipo="oui")

    serv_lower = " ".join(s["nome"].lower() for s in dev.get("servizi", []))
    has_apple_serv = any(k in serv_lower for k in ("airtunes", "airplay", "controlcenter"))
    vendor_l = dev.get("vendor", "").lower()
    host_l = dev.get("hostname", "").lower()
    upnp_l = dev.get("upnp", "").lower()

    porte_non_pc_trovate = set()
    for porta in dev["porte"]:
        if porta in PORTE_NON_PC:
            if porta == 5000 and has_apple_serv and not includi_dubbi:
                continue
            porte_non_pc_trovate.add(porta)
            cat, motivo = PORTE_NON_PC[porta]
            aggiungi_punti(cat, PESO_PORTA, motivo, tipo="porta")

    if 62078 in dev["porte"]:
        if "apple" in vendor_l or has_apple_serv or any(k in host_l for k in ("iphone", "ipad")):
            aggiungi_punti("Dispositivo Apple iOS/iPadOS", PESO_PORTA, "Porta 62078/tcp (lockdownd iOS/iPadOS)", tipo="porta")
            if "apple" in vendor_l:
                aggiungi_punti("Dispositivo Apple iOS/iPadOS", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
            if has_apple_serv or any(k in host_l for k in ("iphone", "ipad")):
                aggiungi_punti("Dispositivo Apple iOS/iPadOS", PESO_HOSTNAME, "Hostname/servizio Apple", tipo="hostname")
        else:
            aggiungi_punti("Possibile dispositivo Apple iOS/iPadOS", PESO_PORTA, "Porta 62078/tcp (euristica iOS/iPadOS)", tipo="euristica")

    match_hostname = False
    for parola, cat in PAROLE_CHIAVE_HOSTNAME.items():
        if parola in host_l:
            match_hostname = True
            aggiungi_punti(cat, PESO_HOSTNAME, f"Hostname '{parola}'", tipo="hostname")

    if gateway_ip and dev["ip"] == gateway_ip:
        aggiungi_punti("Router / Gateway", PESO_MAC, "Gateway predefinito di rete", tipo="gateway")
    elif not match_oui:
        if any(v in vendor_l for v in VENDOR_RETE):
            aggiungi_punti("Router / Apparato di rete", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_CAM):
            aggiungi_punti("Telecamera IP", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_STAMPANTI):
            aggiungi_punti("Stampante", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_NAS):
            aggiungi_punti("NAS / Storage", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_IOT):
            aggiungi_punti("Dispositivo IoT / Domotica", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif "amazon" in vendor_l:
            if 4070 in dev["porte"] or "echo" in host_l:
                aggiungi_punti("Audio / Microfono Smart", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
            else:
                aggiungi_punti("Dispositivo Amazon (IoT / Smart Home)", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_AUDIO):
            aggiungi_punti("Audio / Microfono Smart", PESO_MAC, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(v in vendor_l for v in VENDOR_MEDIA):
            aggiungi_punti("Smart TV / Media / Smart Home", PESO_PORTA, f"Vendor '{dev['vendor']}'", tipo="vendor")
        elif any(k in upnp_l for k in ("webos", "tizen", "bravia", "chromecast", "sonos", "playstation", "xbox", "dlna", "mediarenderer")):
            aggiungi_punti("Smart TV / Media / Smart Home", PESO_PORTA, "UPnP multimediale", tipo="upnp")

    if not punteggi:
        if is_mac_randomizzato(dev.get("mac", "")):
            cat_v, score, indizi, confidenza = "Smartphone / PC (MAC privato)", 0, [], "Bassa"
        else:
            cat_v, score, indizi, confidenza = "PC / Dispositivo standard", 0, [], "Bassa"
    else:
        cat_v = max(punteggi, key=punteggi.get)
        score = punteggi[cat_v]
        indizi = indizi_per_cat.get(cat_v, [])
        tipi = tipi_per_cat.get(cat_v, set())
        if cat_v == "Possibile dispositivo Apple iOS/iPadOS" and tipi <= {"euristica"}:
            confidenza = "Bassa"
        elif tipi <= {"oui", "vendor"}:
            confidenza = "Bassa"
        elif len(tipi) >= 2 and (tipi & {"gateway", "oui", "vendor"}):
            confidenza = "Alta"
        else:
            confidenza = "Media"

    if (
        not includi_dubbi
        and is_mac_randomizzato(dev.get("mac", ""))
        and porte_non_pc_trovate == {5000}
        and not match_oui
        and not match_hostname
        and score <= PESO_PORTA
        and 62078 not in dev["porte"]
    ):
        cat_v, score, indizi, confidenza = "Smartphone / PC (MAC privato)", 0, [], "Bassa"

    rischio_max = "Nessuno"
    note_r = []
    for porta in dev["porte"]:
        if porta in PORTE_RISCHIO:
            livello, desc = PORTE_RISCHIO[porta]
            note_r.append(desc)
            if ORDINE_RISCHIO[livello] > ORDINE_RISCHIO[rischio_max]:
                rischio_max = livello

    for porta in dev.get("porte_udp", []):
        if porta in PORTE_UDP_RISCHIO:
            livello, desc = PORTE_UDP_RISCHIO[porta]
            note_r.append(desc)
            if ORDINE_RISCHIO[livello] > ORDINE_RISCHIO[rischio_max]:
                rischio_max = livello

    return cat_v, score, confidenza, rischio_max, indizi, note_r


def valuta_copertura_dispositivo(dev, cve_richiesto, nvd_info=None, nse_stati=None):
    """Calcola la copertura dell'analisi rispetto ai soli controlli previsti per scansione e dispositivo."""
    motivi = []
    ha_errori = False
    porte_tcp = list(dev.get("porte", []))
    tutte_non_id = False

    if cve_richiesto:
        ident_set = set(dev.get("porte_identificate", []))
        porte_non_id = [p for p in porte_tcp if p not in ident_set]
        if porte_non_id:
            if porte_tcp and len(porte_non_id) == len(porte_tcp):
                tutte_non_id = True
            etic = "servizio non identificato" if len(porte_non_id) == 1 else "servizi non identificati"
            p_lbl = "porta" if len(porte_non_id) == 1 else "porte"
            motivi.append(f"{len(porte_non_id)} {etic} su {p_lbl} {', '.join(str(p) for p in porte_non_id)}")

        if nvd_info:
            errori_nvd = nvd_info.get("errori", [])
            if errori_nvd:
                ha_errori = True
                motivi.append(f"errore API NVD ({'; '.join(errori_nvd[:2])})")
            saltati_nvd = nvd_info.get("saltati", [])
            if saltati_nvd:
                s_lbl = "servizio" if len(saltati_nvd) == 1 else "servizi"
                motivi.append(f"{len(saltati_nvd)} {s_lbl} senza CPE/versione NVD ({', '.join(saltati_nvd[:3])})")

    for st in (nse_stati if nse_stati is not None else dev.get("nse_stati", [])):
        if st.get("stato") == STATO_ERROR:
            ha_errori = True
            motivi.append(f"errore NSE {st.get('controllo', '')} ({st.get('dettaglio', '')})")
        elif st.get("stato") == STATO_NOT_EXECUTED:
            motivi.append(f"NSE {st.get('controllo', '')} non eseguito ({st.get('dettaglio', '')})")

    if dev.get("mac") == "00:00:00:00:00:00":
        motivi.append("MAC assente (possibile NAT/L3)")

    if not motivi:
        return "Completa", "Completa (tutti i controlli previsti eseguiti)"
    if ha_errori or len(motivi) >= 2 or tutte_non_id:
        return "Limitata", f"Limitata: {'; '.join(motivi)}"
    return "Parziale", f"Parziale: {'; '.join(motivi)}"


def valuta_rischio_complessivo(dev, cat, note_porte, cve_dev):
    """Calcola l'indice di rischio composito (0-100) combinando porte, CVE/CVSS e contesto."""
    punteggio_livello = {"Nessuno": 0, "Basso": 20, "Medio": 45, "Alto": 85}
    livelli_porte = [PORTE_RISCHIO[p][0] for p in dev.get("porte", []) if p in PORTE_RISCHIO]
    livelli_porte.extend(PORTE_UDP_RISCHIO[p][0] for p in dev.get("porte_udp", []) if p in PORTE_UDP_RISCHIO)
    if not livelli_porte:
        p_porte = 0
    else:
        max_liv = max(livelli_porte, key=lambda x: ORDINE_RISCHIO[x])
        p_porte = min(100, punteggio_livello[max_liv] + 10 * (len(livelli_porte) - 1))

    if not cve_dev:
        p_cve, max_cvss, max_sev = 0, 0.0, ""
        ha_kev, ha_edb = False, False
    else:
        best_cve = max(cve_dev, key=lambda c: float(c.get("CVSS", 0.0)))
        max_cvss = float(best_cve.get("CVSS", 0.0))
        max_sev = best_cve.get("Severità", "")
        n_high = sum(1 for c in cve_dev if float(c.get("CVSS", 0.0)) >= 7.0)
        bonus_multi = 5 * max(0, n_high - 1)
        ha_kev = any(c.get("In_CISA_KEV") == "Sì" for c in cve_dev)
        ha_edb = any(isinstance(c.get("ExploitDB_Count"), int) and c.get("ExploitDB_Count") > 0 for c in cve_dev)
        bonus_tc = (15 if ha_kev else 0) + (10 if ha_edb else 0)
        p_cve = min(100, int(round(max_cvss * 10)) + bonus_multi + bonus_tc)

    if cat in ("Router / Gateway", "Router / Apparato di rete", "NAS / Storage"):
        p_contesto = 45
    elif cat in ("PC / Dispositivo standard", "Smartphone / PC (MAC privato)"):
        p_contesto = 15
    else:
        p_contesto = 30
    if dev.get("upnp"):
        p_contesto += 25
    n_serv = len(dev.get("servizi", []))
    if n_serv >= 2:
        p_contesto += 15
    elif n_serv == 1:
        p_contesto += 10
    p_contesto = min(100, p_contesto)

    nse_list = dev.get("nse", [])
    nse_critici = [x for x in nse_list if x.get("livello") == "Alto"]
    nse_medi = [x for x in nse_list if x.get("livello") == "Medio"]
    if nse_critici:
        p_porte = min(100, max(p_porte, 55) + 15)
        p_contesto = min(100, p_contesto + 10)
    elif nse_medi:
        p_porte = min(100, max(p_porte, 35) + 5)
        p_contesto = min(100, p_contesto + 5)

    if p_porte == 0 and p_cve == 0:
        return "Nessuno", 0, "0/100 (nessuna porta critica né CVE)", list(note_porte)

    if p_cve > 0:
        indice = int(round(0.50 * p_cve + 0.30 * p_porte + 0.20 * p_contesto))
        if max_cvss >= 9.0:
            indice = max(indice, 70)
        elif max_cvss >= 7.0:
            indice = max(indice, 40)
        if ha_kev:
            indice = max(indice, 80)
        elif ha_edb:
            indice = max(indice, 70 if max_cvss >= 7.0 else 50)
    else:
        indice = int(round(0.70 * p_porte + 0.30 * p_contesto))

    if 21 in dev.get("porte", []) or 23 in dev.get("porte", []):
        indice = max(indice, 70)

    if indice >= 70:
        livello = "Alto"
    elif indice >= 40:
        livello = "Medio"
    elif indice >= 1:
        livello = "Basso"
    else:
        livello = "Nessuno"

    if p_cve > 0:
        tag_tc = []
        if ha_kev:
            tag_tc.append("CISA KEV")
        if ha_edb:
            tag_tc.append("Exploit-DB")
        if nse_critici or nse_medi:
            tag_tc.append("NSE")
        extra_tc = f" [{'+'.join(tag_tc)}]" if tag_tc else ""
        dettaglio = f"{indice}/100 (CVE {p_cve}{extra_tc}, Porte {p_porte}, Contesto {p_contesto})"
    else:
        extra_nse = " [NSE]" if (nse_critici or nse_medi) else ""
        dettaglio = f"{indice}/100 (Porte {p_porte}{extra_nse}, Contesto {p_contesto}, CVE 0)"

    note_finali = list(note_porte)
    if cve_dev:
        note_finali.append(f"{len(cve_dev)} CVE potenzialmente applicabili (max CVSS {max_cvss:.1f} {max_sev})")
    if ha_kev:
        note_finali.append("Presente in CISA KEV (sfruttamento attivo noto)")
    if ha_edb:
        note_finali.append("Exploit pubblico disponibile su Exploit-DB")
    for nf in (nse_critici + nse_medi):
        note_finali.append(nf.get("dettaglio", ""))
    if dev.get("upnp"):
        note_finali.append("UPnP/SSDP attivo in rete locale")

    return livello, indice, dettaglio, note_finali


# ==========================================
# 5. RICERCA CVE SU NIST NVD (ANTI-FALSI POSITIVI)
# ==========================================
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
    if not prodotto or not versione_num:
        return "", STATO_NOT_EXECUTED, "prodotto o versione mancante", False
    prod_clean = re.sub(r"\b(?:corp|inc|ltd|20\d\d)\b", "", prodotto, flags=re.I)
    prod_clean = re.sub(r"[^A-Za-z0-9._/ -]+", " ", prod_clean)
    prod_clean = " ".join(prod_clean.split())
    if not prod_clean:
        return "", STATO_NOT_EXECUTED, "nome prodotto vuoto dopo pulizia", False
    url = f"https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch={quote(f'{prod_clean} {versione_num}', safe='')}&resultsPerPage=10"
    resp = _richiesta_nvd_json(url, timeout=20, cache_path=cache_path, sleep_fn=sleep_fn)
    if resp["stato"] != "OK":
        return "", STATO_ERROR, resp["errore"], resp["from_cache"]
    for item in resp["data"].get("products", []):
        cpe_name = item.get("cpe", {}).get("cpeName", "")
        parts = cpe_name.split(":")
        if len(parts) > 5 and parts[5] == versione_num:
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


# ==========================================
# 5C. STORICO & DIFF TRA SCANSIONI
# ==========================================
def _chiave_dispositivo_snapshot(mac, ip):
    """Restituisce la chiave primaria stabile per lo snapshot: MAC se valido e non randomizzato, altrimenti IP."""
    mac_norm = (mac or "").strip().upper()
    if (
        re.match(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$", mac_norm)
        and mac_norm != "00:00:00:00:00:00"
        and not is_mac_randomizzato(mac_norm)
    ):
        return f"mac:{mac_norm}"
    ip_norm = (ip or "").strip()
    if ip_norm:
        return f"ip:{ip_norm}"
    return ""


def costruisci_snapshot(rete_label, devs, cves, profilo_porte=""):
    """Crea uno snapshot JSON compatto (v2) indicizzato per MAC (fallback IP se assente/LAA)."""
    cve_per_ip = {}
    for c in cves:
        ip_c = (c.get("IP", "") or "").strip()
        cid = (c.get("CVE", "") or "").strip()
        if ip_c and cid:
            cve_per_ip.setdefault(ip_c, set()).add(cid)
    disp = {}
    for r in devs:
        ip = (r.get("IP", "") or "").strip()
        mac = (r.get("MAC", "") or "").strip().upper()
        chiave = _chiave_dispositivo_snapshot(mac, ip)
        if not chiave:
            continue
        porte = sorted({p.strip() for p in str(r.get("Porte_Aperte", "")).split(",") if p.strip()})
        disp[chiave] = {
            "ip": ip,
            "mac": mac,
            "nome": r.get("Hostname") if r.get("Hostname") not in ("", "Sconosciuto", None) else r.get("Vendor", "Sconosciuto"),
            "porte": porte,
            "cve": sorted(cve_per_ip.get(ip, set())),
        }
    return {
        "schema_version": 2,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "rete": rete_label,
        "profilo_porte": (profilo_porte or "").strip(),
        "dispositivi": disp,
    }


def _normalizza_mappa_snapshot(prev_snap, curr_d):
    """Normalizza snapshot legacy v1 (chiavi IP nude) verso lo schema v2 senza falsi nuovi/scomparsi."""
    raw_d = prev_snap.get("dispositivi", {}) if isinstance(prev_snap, dict) else {}
    if not isinstance(raw_d, dict):
        return {}
    if prev_snap.get("schema_version", 1) >= 2:
        norm = {}
        for k, v in raw_d.items():
            if not isinstance(v, dict):
                continue
            entry = dict(v)
            if "ip" not in entry and k.startswith("ip:"):
                entry["ip"] = k[3:]
            if "mac" not in entry and k.startswith("mac:"):
                entry["mac"] = k[4:]
            norm[k] = entry
        return norm

    ip_to_curr_key = {}
    for ck, cv in curr_d.items():
        if isinstance(cv, dict) and cv.get("ip"):
            ip_to_curr_key[cv["ip"]] = ck

    norm = {}
    for legacy_ip, v in raw_d.items():
        if not isinstance(v, dict):
            continue
        target_key = ip_to_curr_key.get(legacy_ip, f"ip:{legacy_ip}")
        entry = dict(v)
        entry.setdefault("ip", legacy_ip)
        entry.setdefault("mac", curr_d[target_key].get("mac", "") if target_key in curr_d else "")
        norm[target_key] = entry
    return norm


def _etichetta_snapshot(chiave, entry):
    ip = entry.get("ip", "") or (chiave[3:] if chiave.startswith("ip:") else "")
    mac = entry.get("mac", "") or (chiave[4:] if chiave.startswith("mac:") else "")
    nome = entry.get("nome", "Sconosciuto")
    id_lbl = ip or mac or chiave
    return f"{id_lbl} ({nome})"


def calcola_diff_scansioni(prev_snap, curr_snap):
    """Confronta due snapshot (chiave MAC con fallback IP) e restituisce le differenze sintetiche."""
    if not prev_snap or "dispositivi" not in prev_snap:
        return ["Prima scansione registrata per questa rete: nessuno storico precedente disponibile."]
    curr_d = curr_snap.get("dispositivi", {})
    prev_d = _normalizza_mappa_snapshot(prev_snap, curr_d)
    prev_keys, curr_keys = set(prev_d.keys()), set(curr_d.keys())
    diff = []
    prof_prev = (prev_snap.get("profilo_porte") or "").strip()
    prof_curr = (curr_snap.get("profilo_porte") or "").strip()
    nota_profilo = ""
    if prof_prev and prof_curr and prof_prev.lower() != prof_curr.lower():
        nota_profilo = (
            f"Nota: profilo porte cambiato rispetto allo snapshot precedente "
            f"({prof_prev} -> {prof_curr}); eventuali differenze sulle porte "
            f"possono dipendere dal diverso set scansionato."
        )

    nuovi = sorted(curr_keys - prev_keys)
    scomparsi = sorted(prev_keys - curr_keys)
    if nuovi:
        etichette = [_etichetta_snapshot(k, curr_d[k]) for k in nuovi[:6]]
        extra = f" (+{len(nuovi) - 6})" if len(nuovi) > 6 else ""
        diff.append(f"Nuovi dispositivi ({len(nuovi)}): {', '.join(etichette)}{extra}.")
    if scomparsi:
        etichette = [_etichetta_snapshot(k, prev_d[k]) for k in scomparsi[:6]]
        extra = f" (+{len(scomparsi) - 6})" if len(scomparsi) > 6 else ""
        diff.append(f"Dispositivi non più rilevati ({len(scomparsi)}): {', '.join(etichette)}{extra}.")

    for k in sorted(prev_keys & curr_keys):
        old_e, new_e = prev_d[k], curr_d[k]
        ip_old, ip_new = old_e.get("ip", ""), new_e.get("ip", "")
        nome = new_e.get("nome") or old_e.get("nome") or "Sconosciuto"
        mac = new_e.get("mac") or old_e.get("mac") or (k[4:] if k.startswith("mac:") else "")
        if k.startswith("mac:") and ip_old and ip_new and ip_old != ip_new:
            diff.append(f"{nome} (MAC {mac}): cambio IP DHCP {ip_old} -> {ip_new}.")
        lbl = ip_new or ip_old or k
        p_old, p_new = set(old_e.get("porte", [])), set(new_e.get("porte", []))
        c_old, c_new = set(old_e.get("cve", [])), set(new_e.get("cve", []))
        if p_new - p_old:
            diff.append(f"{lbl}: nuove porte aperte ({', '.join(sorted(p_new - p_old))}).")
        if p_old - p_new:
            diff.append(f"{lbl}: porte chiuse ({', '.join(sorted(p_old - p_new))}).")
        if c_new - c_old:
            diff.append(f"{lbl}: nuove CVE rilevate ({', '.join(sorted(c_new - c_old))}).")
        if c_old - c_new:
            diff.append(f"{lbl}: CVE non più presenti ({', '.join(sorted(c_old - c_new))}).")

    if not diff:
        ts_prev = prev_snap.get("timestamp", "precedente")
        diff.append(f"Nessuna variazione rispetto all'ultima scansione ({ts_prev}).")
    if nota_profilo:
        diff.insert(0, nota_profilo)
    return diff


def aggiorna_storico_e_diff(rete_label, devs, cves, modalita, history_dir=None, scansione_valida=True, motivo_invalida="", profilo_porte=""):
    """Legge lo snapshot precedente, calcola il diff e aggiorna lo snapshot solo se la scansione è valida e non vuota."""
    if modalita != "reale":
        return ["Modalità simulazione: confronto storico attivo solo in modalità reale."]
    if not devs:
        return ["Nessun dispositivo rilevato: storico precedente preservato senza sovrascrittura."]
    if not scansione_valida:
        motivo = motivo_invalida or "errore rilevato"
        return [f"Scansione incompleta o fallita ({motivo}): confronto storico sospeso e snapshot precedente preservato senza sovrascrittura."]

    if history_dir is None:
        history_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".lanvulnscan_history")
    rete_safe = re.sub(r"[^A-Za-z0-9._-]+", "_", rete_label or "lan").strip("_") or "lan"
    snap_path = os.path.join(history_dir, f"last_{rete_safe}.json")

    prev_snap = None
    if os.path.exists(snap_path):
        try:
            with open(snap_path, "r", encoding="utf-8") as f:
                prev_snap = json.load(f)
        except Exception as e:
            print(f"[!] Avviso storico: impossibile leggere snapshot precedente '{snap_path}': {e}", flush=True)
            prev_snap = None

    curr_snap = costruisci_snapshot(rete_label, devs, cves, profilo_porte=profilo_porte)
    diff_righe = calcola_diff_scansioni(prev_snap, curr_snap)

    tmp_path = snap_path + ".tmp"
    try:
        os.makedirs(history_dir, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(curr_snap, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, snap_path)
    except Exception as e:
        print(f"[!] Avviso storico: impossibile salvare snapshot '{snap_path}': {e}", flush=True)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass

    return diff_righe


# ==========================================
# 6. EXPORT WORD (.DOCX) FORMATTATO A TABELLE
# ==========================================
def salva_word(percorso_docx, risultati, risultati_cve, rete_target="", modalita="simulazione", ip_esclusi=None, profilo_porte="veloce (13 porte mirate)", nse_per_ip=None, nse_stati_per_ip=None, nvd_stato_per_ip=None, diff_righe=None, cve_richiesto=False):
    def clean(val):
        s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(val if val is not None else ""))
        return xml_escape(s)

    def p(testo="", bold=False, color="222222", size=21, space_before=0, space_after=90, border_bottom=False):
        bdr = '<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="4" w:color="1F4E78"/></w:pBdr>' if border_bottom else ""
        b_xml = "<w:b/>" if bold else ""
        r_pr = f'<w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:color w:val="{color}"/><w:sz w:val="{size}"/><w:szCs w:val="{size}"/>{b_xml}</w:rPr>'
        p_pr = f'<w:pPr><w:spacing w:before="{space_before}" w:after="{space_after}"/>{bdr}</w:pPr>'
        return f'<w:p>{p_pr}<w:r>{r_pr}<w:t xml:space="preserve">{clean(testo)}</w:t></w:r></w:p>'

    def tabella(headers, righe, col_widths=None, col_livello_idx=None):
        colori = {
            "Alto": ("FFC7CE", "9C0006"), "CRITICAL": ("FFC7CE", "9C0006"), "HIGH": ("FFC7CE", "9C0006"),
            "Medio": ("FFEB9C", "9C6500"), "MEDIUM": ("FFEB9C", "9C6500"),
            "Basso": ("C6EFCE", "006100"), "LOW": ("C6EFCE", "006100"),
            "Nessuno": ("F2F2F2", "595959"),
            "Sì": ("FFC7CE", "9C0006"),
        }
        grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in (col_widths or [int(9600 / len(headers))] * len(headers)))
        tbl_pr = (
            '<w:tblPr><w:tblW w:w="5000" w:type="pct"/>'
            '<w:tblBorders>'
            '<w:top w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '<w:left w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '<w:right w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="D9D9D9"/>'
            '</w:tblBorders>'
            '<w:tblCellMar><w:top w:w="80" w:type="dxa"/><w:left w:w="110" w:type="dxa"/>'
            '<w:bottom w:w="80" w:type="dxa"/><w:right w:w="110" w:type="dxa"/></w:tblCellMar>'
            '</w:tblPr>'
        )
        rows_xml = [
            "<w:tr><w:trPr><w:tblHeader/></w:trPr>" + "".join(
                f'<w:tc><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="1F4E78"/></w:tcPr>'
                f'{p(h, bold=True, color="FFFFFF", size=20, space_after=40)}</w:tc>' for h in headers
            ) + "</w:tr>"
        ]
        livello_cols = {col_livello_idx} if isinstance(col_livello_idx, int) else set(col_livello_idx or ())
        for r in righe:
            cells = []
            for idx, val in enumerate(r):
                s_val = str(val)
                colore_key = "Sì" if s_val.startswith("Sì (") else s_val
                for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                    if f"({k})" in s_val:
                        colore_key = k
                        break
                if idx in livello_cols and colore_key in colori:
                    bg, fg = colori[colore_key]
                    shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{bg}"/>'
                    cp = p(s_val, bold=True, color=fg, size=19, space_after=40)
                else:
                    shd = ""
                    cp = p(s_val, bold=(idx == 0 and len(headers) == 2), color="222222", size=19, space_after=40)
                cells.append(f"<w:tc><w:tcPr>{shd}</w:tcPr>{cp}</w:tc>")
            rows_xml.append(f"<w:tr>{''.join(cells)}</w:tr>")
        return f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>{''.join(rows_xml)}</w:tbl>"

    body = [
        p("LANVulnscan — Report Sicurezza Rete & Vulnerabilità", bold=True, color="1F4E78", size=34, space_after=60),
        p(f"Data: {datetime.now().strftime('%d/%m/%Y %H:%M')}   |   Modalità: {'Reale' if modalita == 'reale' else 'Simulazione'}   |   Rete: {rete_target or 'N/D'}   |   Porte: {profilo_porte}", color="595959", size=19, space_after=60),
    ]
    if ip_esclusi:
        body.append(p(f"Nota: esclusa automaticamente la VM scanner ({', '.join(sorted(ip_esclusi))}).", color="595959", size=18, space_after=160))

    rilevanti, silenziosi = [], []
    for r in risultati:
        ha_cve = any(c.get("IP") == r.get("IP") for c in risultati_cve)
        e_std = r.get("Categoria") in ("PC / Dispositivo standard", "Smartphone / PC (MAC privato)")
        ha_esposizione = bool(r.get("Porte_Aperte")) or bool(r.get("Servizi")) or r.get("Rischio") != "Nessuno" or ha_cve
        if not e_std or ha_esposizione:
            rilevanti.append(r)
        else:
            silenziosi.append(r)

    n_dev = len(risultati)
    n_alto = sum(1 for r in rilevanti if r.get("Rischio") == "Alto")
    n_medio = sum(1 for r in rilevanti if r.get("Rischio") == "Medio")
    n_basso = sum(1 for r in rilevanti if r.get("Rischio") == "Basso")
    n_nessuno = sum(1 for r in rilevanti if r.get("Rischio") == "Nessuno")

    body.append(p("1. Riepilogo in parole semplici", bold=True, color="1F4E78", size=26, space_before=100, space_after=100, border_bottom=True))
    body.append(p(
        f"Sono stati analizzati {n_dev} dispositivi in rete: {len(rilevanti)} rilevanti nel report "
        f"({n_alto} a rischio Alto, {n_medio} Medio, {n_basso} Basso, {n_nessuno} Nessuno) "
        f"e {len(risultati_cve)} CVE potenzialmente applicabili (da banner/CPE — da verificare sul firmware).",
        space_after=80,
    ))
    if silenziosi:
        if rilevanti:
            msg_sil = f"Inoltre sono stati rilevati altri {len(silenziosi)} PC/smartphone standard, nessuno con porte aperte o servizi in ascolto (omessi dal dettaglio)."
        else:
            msg_sil = f"Trovati {len(silenziosi)} PC/smartphone sulla rete, nessuno con porte aperte o servizi in ascolto."
        body.append(p(msg_sil, color="595959", size=20, space_after=100))

    if rilevanti:
        pan_rows = []
        for r in rilevanti:
            c_ip = sum(1 for c in risultati_cve if c.get("IP") == r.get("IP"))
            h_raw = r.get("Hostname", "")
            v_raw = r.get("Vendor", "Sconosciuto")
            if h_raw in ("", "Sconosciuto", None):
                nome = v_raw
            elif re.match(r"(?i)^host-\d+(\.|$)", str(h_raw)) and v_raw not in ("", "Sconosciuto", None):
                v_clean = "MAC privato LAA" if v_raw == "MAC randomizzato (LAA)" else v_raw
                nome = f"{str(h_raw).split('.')[0]} ({v_clean})"
            else:
                nome = h_raw
            pan_rows.append([r.get("IP", ""), nome, r.get("Categoria", ""), r.get("Rischio", ""), r.get("Porte_Aperte", "-") or "-", str(c_ip)])
        body.append(tabella(["IP", "Nome / Produttore", "Categoria", "Rischio", "Porte", "CVE"], pan_rows, [1600, 2400, 2200, 1200, 1300, 900], col_livello_idx=3))
        body.append(p("", space_after=80))

    if diff_righe:
        body.append(p("Novità rispetto all'ultima scansione (Diff):", bold=True, color="1F4E78", size=21, space_before=60, space_after=40))
        for dr in diff_righe:
            body.append(p(f"• {dr}", color="333333", size=19, space_after=35))

    body.append(p("2. Dettaglio dei dispositivi rilevanti", bold=True, color="1F4E78", size=26, space_before=140, space_after=100, border_bottom=True))
    if not rilevanti:
        body.append(p("Nessun dispositivo con porte aperte, servizi in ascolto o criticità da segnalare.", space_after=80))
    for idx, r in enumerate(rilevanti, start=1):
        ip = r.get("IP", "")
        vendor = r.get("Vendor", "Sconosciuto")
        hostname = r.get("Hostname", "Sconosciuto")
        etichetta = hostname if hostname not in ("", "Sconosciuto", None) else vendor
        etichetta_breve = etichetta.split(".")[0] if "." in etichetta and not re.match(r"^\d+\.", etichetta) else etichetta
        body.append(p(f"Dispositivo #{idx} — {etichetta_breve} ({ip})", bold=True, color="2E75B6", size=24, space_before=140, space_after=80))

        scheda = [
            ["Indirizzo IP", ip],
            ["Hostname / Nome rilevato", hostname],
            ["Indirizzo MAC", r.get("MAC", "")],
            ["Produttore (Vendor)", vendor],
            ["Categoria", f"{r.get('Categoria', '')} (Confidenza: {r.get('Confidenza', 'N/D')}, Score: {r.get('Score', '')})"],
            ["Livello di rischio", r.get("Rischio", "")],
        ]
        if r.get("Dettaglio_Rischio"):
            scheda.append(["Indice di rischio (0–100)", r["Dettaglio_Rischio"]])
        if r.get("Copertura"):
            scheda.append(["Copertura analisi", r["Copertura"]])
        nse_stati_dev = (nse_stati_per_ip or {}).get(ip, [])
        if nse_stati_dev:
            sintesi_nse = "; ".join(f"{st['controllo']}: {st['stato']} — {st['dettaglio']}" for st in nse_stati_dev)
            scheda.append(["Controlli NSE previsti", sintesi_nse])
        scheda.extend([
            ["Porte TCP aperte", r.get("Porte_TCP", r.get("Porte_Aperte")) or "Nessuna tra le porte controllate"],
        ])
        if r.get("Porte_UDP"):
            scheda.append(["Porte UDP aperte", r["Porte_UDP"]])
        scheda.extend([
            ["Servizi software rilevati", r.get("Servizi") or "Nessuno rilevato"],
        ])
        if r.get("UPnP"):
            scheda.append(["Dettagli UPnP / SSDP", r["UPnP"]])
        if r.get("Indizi"):
            scheda.append(["Indizi classificazione", r["Indizi"]])
        body.append(tabella(["Campo", "Dettaglio"], scheda, [3000, 6600], col_livello_idx=1))

        porte_str = str(r.get("Porte_Aperte", ""))
        porte_tcp_set = {x.strip() for x in str(r.get("Porte_TCP", r.get("Porte_Aperte", ""))).split(",") if x.strip() and "/udp" not in x}
        serv_str = str(r.get("Servizi", ""))
        spiegazioni = []
        if "21" in porte_tcp_set:
            spiegazioni.append("• FTP (porta 21) aperto: trasferisce file e credenziali senza cifratura.")
        if "23" in porte_tcp_set:
            spiegazioni.append("• Telnet (porta 23) aperto: accesso remoto non cifrato che espone password e comandi in chiaro.")
        if "445" in porte_tcp_set:
            spiegazioni.append("• SMB (porta 445) esposto: condivisione file di rete (Windows/NAS) accessibile in LAN.")
        if "3389" in porte_tcp_set:
            spiegazioni.append("• RDP (porta 3389) esposto: Desktop Remoto attivo sul dispositivo.")
        if "554" in porte_tcp_set:
            spiegazioni.append("• RTSP (porta 554): flusso video tipico di telecamere IP, spesso non cifrato.")
        if "5000" in porte_tcp_set:
            spiegazioni.append("• Porta 5000 esposta: pannello web tipico di NAS o servizio HTTP locale.")
        if "80" in porte_tcp_set:
            spiegazioni.append("• Pannello web HTTP (porta 80) non cifrato.")
        if "22" in porte_tcp_set:
            spiegazioni.append("• SSH (porta 22) esposto: accesso remoto cifrato da terminale attivo in LAN.")
        if "4070" in porte_tcp_set:
            spiegazioni.append("• Porta 4070 (Spotify Connect / Smart Speaker): porta di controllo tipica degli speaker smart come Amazon Echo.")
        if "5900" in porte_tcp_set:
            spiegazioni.append("• VNC (porta 5900) aperto: accesso desktop remoto spesso non cifrato.")
        if "6379" in porte_tcp_set:
            spiegazioni.append("• Redis (porta 6379) esposto: database in-memory accessibile in rete locale.")
        if "1883" in porte_tcp_set:
            spiegazioni.append("• MQTT (porta 1883) esposto: broker IoT di messaggistica non cifrato.")
        if "3306" in porte_tcp_set:
            spiegazioni.append("• Database MySQL/MariaDB (porta 3306) esposto in rete locale.")
        if "5432" in porte_tcp_set:
            spiegazioni.append("• Database PostgreSQL (porta 5432) esposto in rete locale.")
        if "8080" in porte_tcp_set:
            spiegazioni.append("• Servizio web HTTP alternativo (porta 8080) non cifrato.")
        if "8000" in porte_tcp_set:
            spiegazioni.append("• Servizio web HTTP alternativo (porta 8000) non cifrato.")
        if "62078" in porte_tcp_set:
            spiegazioni.append("• Porta 62078/tcp aperta: segnale euristico spesso associato a dispositivi Apple iOS/iPadOS (non costituisce identificazione certa da sola).")
        porte_udp_set = {x.strip() for x in str(r.get("Porte_UDP") or r.get("Porte_Aperte", "")).split(",") if "/udp" in x}
        if "161/udp" in porte_udp_set:
            spiegazioni.append("• SNMP (161/udp) esposto: può rivelare informazioni dettagliate su configurazione e stato dell'apparato se usa community di default (es. public).")
        if "53/udp" in porte_udp_set:
            spiegazioni.append("• DNS (53/udp) attivo: servizio di risoluzione nomi locale (informativo, tipico di router/gateway o server DNS).")
        if "123/udp" in porte_udp_set:
            spiegazioni.append("• NTP (123/udp) attivo: servizio di sincronizzazione oraria di rete (informativo, tipico di router/server locali).")
        if "OpenSSH" in serv_str:
            spiegazioni.append(f"• OpenSSH integrato: servizio di accesso amministrativo da terminale (porta 22) in esecuzione su {ip}.")
        if "cherrypy" in serv_str.lower() or "wsgiserver" in serv_str.lower():
            spiegazioni.append("• CherryPy wsgiserver: piccolo server web Python integrato nel firmware dell'apparato (non un Raspberry Pi né un PC; senza versione nota la ricerca CVE è saltata).")
        if any(v in vendor.lower() for v in VENDOR_RETE):
            spiegazioni.append(f"• Apparato di rete ({vendor}): dal MAC si riconosce il produttore (switch/router/AP), non il modello esatto.")

        cve_dev = [c for c in risultati_cve if c.get("IP") == ip]
        if cve_dev:
            max_cvss_dev = max(float(c.get("CVSS", 0.0)) for c in cve_dev)
            if max_cvss_dev >= 7.0:
                spiegazioni.append(f"• Vulnerabilità CVE critiche/alte ({len(cve_dev)} CVE, CVSS max {max_cvss_dev:.1f}): incidono direttamente sul livello di rischio complessivo.")
            else:
                spiegazioni.append(f"• Vulnerabilità CVE moderate/basse ({len(cve_dev)} CVE, CVSS max {max_cvss_dev:.1f}): contribuiscono all'indice di rischio complessivo.")
        if r.get("UPnP"):
            spiegazioni.append("• UPnP/SSDP attivo: il dispositivo annuncia i propri servizi in rete locale (può aumentare la superficie esposta se il firmware non è aggiornato).")
        nse_dev = (nse_per_ip or {}).get(ip, [])
        for nf in nse_dev:
            spiegazioni.append(f"• Controllo NSE ({nf.get('porta', '')}): {nf.get('dettaglio', '')}.")

        if spiegazioni:
            body.append(p("Cosa significano questi risultati (in parole semplici):", bold=True, color="1F4E78", size=21, space_before=110, space_after=50))
            for s in spiegazioni:
                body.append(p(s, space_after=40))

        body.append(p(f"Vulnerabilità software (CVE potenzialmente applicabili da banner/CPE) — {ip}:", bold=True, color="1F4E78", size=21, space_before=100, space_after=50))
        nvd_info_dev = (nvd_stato_per_ip or {}).get(ip, {})
        if cve_dev:
            cve_rows = []
            for c in cve_dev:
                edb_st = c.get("ExploitDB_Stato", "")
                if edb_st in (STATO_NOT_EXECUTED, STATO_ERROR) or c.get("ExploitDB_Disponibile") == "No":
                    edb_str = "N/D"
                elif isinstance(c.get("ExploitDB_Count"), int) and c["ExploitDB_Count"] > 0:
                    edb_id = c.get("ExploitDB_ID") or (c.get("ExploitDB_URL", "").rstrip("/").split("/")[-1] if c.get("ExploitDB_URL") else "")
                    edb_str = f"Sì ({c['ExploitDB_Count']}) - EDB-{edb_id}" if edb_id else f"Sì ({c['ExploitDB_Count']})"
                else:
                    edb_str = "No"
                cve_rows.append([c.get("Servizio", ""), c.get("CVE", ""), f"{c.get('CVSS', '')} ({c.get('Severità', '')})", edb_str, c.get("In_CISA_KEV", "No"), c.get("Descrizione", "")])
            body.append(tabella(["Servizio", "Codice CVE", "CVSS / Gravità", "Exploit-DB", "CISA KEV", "Descrizione"], cve_rows, [1250, 1400, 1200, 1300, 800, 3650], col_livello_idx=(2, 3, 4)))
            if nvd_info_dev.get("errori"):
                body.append(p(f"Nota: ricerca NVD parzialmente incompleta (ERROR): {'; '.join(nvd_info_dev['errori'])}.", color="9C0006", size=19, space_before=40, space_after=40))
        elif nvd_info_dev.get("errori"):
            body.append(p(f"Ricerca NVD non completata (ERROR): {'; '.join(nvd_info_dev['errori'])}. L'assenza di CVE in tabella non indica assenza di vulnerabilità.", color="9C0006", size=19, space_after=50))
        elif not cve_richiesto:
            body.append(p("Ricerca CVE non eseguita (flag --cve non attivo).", color="595959", size=19, space_after=50))
        else:
            body.append(p("Nessuna CVE potenzialmente applicabile individuata su NIST NVD per i servizi con versione nota (da verificare comunque sul firmware).", space_after=50))

        azioni = []
        if "21" in porte_tcp_set:
            azioni.append("Disattivare FTP (21) e usare SFTP/HTTPS.")
        if "23" in porte_tcp_set:
            azioni.append("Disattivare Telnet (23) e usare esclusivamente SSH.")
        if "445" in porte_tcp_set:
            azioni.append("Limitare l'accesso SMB (445) agli host autorizzati e verificare le condivisioni.")
        if "3389" in porte_tcp_set:
            azioni.append("Proteggere RDP (3389) con firewall/VPN o disabilitarlo se non necessario.")
        if "80" in porte_tcp_set and "443" in porte_tcp_set:
            azioni.append("Se supportato dal firmware, disabilitare HTTP (80) o forzare HTTPS (443); altrimenti verificare che l'accesso sia limitato alla sola rete locale.")
        elif "80" in porte_tcp_set:
            azioni.append("Abilitare HTTPS per il pannello web di amministrazione.")
        if "5900" in porte_tcp_set:
            azioni.append("Disabilitare VNC (5900) o proteggerlo tramite tunnel SSH/VPN.")
        db_aperte = [lbl for p_num, lbl in (("6379", "Redis"), ("3306", "MySQL/MariaDB"), ("5432", "PostgreSQL")) if p_num in porte_tcp_set]
        if db_aperte:
            azioni.append(f"Limitare l'accesso ai database ({', '.join(db_aperte)}) al solo localhost o host autorizzati.")
        if "1883" in porte_tcp_set:
            azioni.append("Abilitare autenticazione e TLS (porta 8883) sul broker MQTT.")
        if "161/udp" in porte_udp_set:
            azioni.append("Disabilitare SNMP se non necessario o migrare a SNMPv3 con autenticazione e accesso limitato alla sola rete di gestione.")
        if cve_dev:
            cisa_azioni = [f"CISA KEV ({c['CVE']}): {c['CISA_Required_Action']}" for c in cve_dev if c.get("CISA_Required_Action")]
            serv_azioni = []
            serv_l = serv_str.lower()
            if any(k in serv_l for k in ("libupnp", "miniupnpd", "upnp")):
                serv_azioni.append("Disabilitare UPnP/SSDP se non necessario e aggiornare il firmware del dispositivo.")
            if any(k in serv_l for k in ("ssh", "openssh", "ipsshd")):
                serv_azioni.append("Limitare l'accesso SSH alla sola VLAN/host di gestione e aggiornare il demone SSH.")
            if any(k in serv_l for k in ("smb", "samba")):
                serv_azioni.append("Disabilitare SMBv1, limitare SMB (445) agli host autorizzati e applicare gli aggiornamenti.")
            if any(k in serv_l for k in ("http", "apache", "nginx", "cherrypy", "zte web")):
                serv_azioni.append("Limitare il pannello web alla sola LAN amministrativa e applicare le patch del server web/firmware.")
            if not cisa_azioni and not serv_azioni:
                azioni.append("Verificare con l'amministratore gli aggiornamenti firmware/software per le CVE elencate.")
            azioni.extend(cisa_azioni)
            azioni.extend(serv_azioni)
            for c in cve_dev:
                if c.get("Patch_URL"):
                    azioni.append(f"Patch / Advisory ({c['CVE']}): {c['Patch_URL']}")
        for nf in nse_dev:
            az_nse = nf.get("azione", "")
            if az_nse and az_nse not in azioni:
                azioni.append(az_nse)
        if azioni:
            body.append(p("Azioni consigliate:", bold=True, color="1F4E78", size=21, space_before=100, space_after=50))
            for az in azioni:
                body.append(p(f"• {az}", space_after=40))

    body.append(p("3. Prospettiva dell'attaccante — MITRE ATT&CK", bold=True, color="1F4E78", size=26, space_before=140, space_after=80, border_bottom=True))
    body.append(p("Sintesi di come un attaccante già presente in LAN potrebbe sfruttare o combinare i segnali rilevati (le azioni di mitigazione sono già riportate per ciascun dispositivo nella Sezione 2).", color="595959", size=19, space_after=80))

    mitre_rows, visti_mitre = [], set()
    for r in rilevanti:
        ip_r = r.get("IP", "")
        h_r = r.get("Hostname", "")
        v_r = r.get("Vendor", "Sconosciuto")
        lbl_base = h_r.split(".")[0] if h_r not in ("", "Sconosciuto", None) else v_r
        dev_lbl = f"{lbl_base} ({ip_r})"
        c_r = [c for c in risultati_cve if c.get("IP") == ip_r]
        for t in mappa_mitre_attack(r, c_r):
            chiave = (ip_r, t["id"])
            if chiave in visti_mitre:
                continue
            visti_mitre.add(chiave)
            mitre_rows.append([dev_lbl, f"{t['id']} ({t['nome']})", t["segnale"], t["scenario"]])
    if mitre_rows:
        body.append(tabella(
            ["Dispositivo", "Tecnica MITRE", "Evidenza osservata", "Scenario ipotetico (LAN)"],
            mitre_rows,
            [1550, 2250, 1850, 3950],
        ))
        body.append(p("", space_after=60))
    else:
        body.append(p("Nessuna tecnica MITRE ATT&CK rilevata sulla rete analizzata.", space_after=60))

    body.append(p("4. Guida rapida alla lettura e limiti del controllo", bold=True, color="1F4E78", size=26, space_before=140, space_after=80, border_bottom=True))
    body.append(p("• Livelli di rischio (Alto / Medio / Basso / Nessuno): calcolati tramite Indice di Rischio Composito (0–100) che combina porte/protocolli esposti, CVE potenzialmente applicabili da banner/CPE (con escalation per CISA KEV / Exploit-DB) e ruolo/UPnP/servizi del dispositivo.", space_after=40))
    body.append(p("• Threat Context (Exploit-DB / CISA KEV / MITRE ATT&CK): searchsploit restituisce N/D se non installato o in errore; CISA KEV usa cache locale aggiornata ogni 24h; la mappatura MITRE separa evidenze osservate e scenari ipotetici in LAN.", space_after=40))
    body.append(p("• CVE e punteggio CVSS (0–10): vulnerabilità software note; valori >= 7.0 sono High/Critical e vanno verificati con l'amministratore per eventuali patch del produttore.", space_after=40))
    body.append(p("• MAC privati e nomi mancanti: smartphone e PC moderni usano MAC randomizzati LAA; i nomi vengono risolti dove possibile via DNS, NetBIOS, mDNS e UPnP.", space_after=40))
    body.append(p("• Ambito d'uso e limiti: LANVulnscan è uno strumento leggero di discovery e triage non autenticato in LAN (non sostituisce Nessus, OpenVAS o Qualys). Host con firewall chiuso non sono ispezionabili internamente e le CVE da banner/CPE vanno sempre verificate rispetto a eventuali patch backportate.", space_after=40))

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body>{"".join(body)}'
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr>'
        '</w:body></w:document>'
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '</Types>'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>'
    )
    with zipfile.ZipFile(percorso_docx, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc_xml)


# ==========================================
# 7. FLUSSO PRINCIPALE (CLI)
# ==========================================
def main():
    p = argparse.ArgumentParser(description="Scanner di rete IoT/PC con discovery locale, CVE NVD e report Word.")
    p.add_argument("--modalita", choices=["simulazione", "reale"], default="simulazione")
    p.add_argument("--rete", default="", help="Sottorete o IP target (vuoto = auto-rilevamento)")
    p.add_argument("--porte", default="veloce", help="Profilo porte: veloce (13 mirate), top100, top1000, tutte (-p-) oppure lista/range es. 22,80,8080")
    p.add_argument("--cve", action="store_true", help="Attiva -sV e ricerca CVE su NVD")
    p.add_argument("--max-cve", type=int, default=5)
    p.add_argument("--solo-non-pc", action="store_true", help="Esclude PC e smartphone standard")
    p.add_argument("--includi-dubbi", action="store_true", help="Include dispositivi dubbi (MAC LAA + porta 5000)")
    p.add_argument("--includi-me", action="store_true", help="Include anche l'IP locale della VM scanner")
    p.add_argument("--out", default="", help="Percorso CSV dispositivi (opzionale)")
    p.add_argument("--out-cve", default="", help="Percorso CSV CVE (opzionale)")
    p.add_argument("--out-docx", default="", help="Percorso report Word .docx")
    args = p.parse_args()

    try:
        _, desc_porte = costruisci_argomenti_porte(args.porte)
    except ValueError as e:
        print(f"Errore: {e}")
        sys.exit(1)

    sottoreti_auto, ip_locali, gateway_ip = rileva_info_rete_locale() if args.modalita == "reale" else ([], set(), "")
    retes = args.rete.replace(",", " ").split() if args.rete else (sottoreti_auto or ["192.168.1.0/24"])
    if args.modalita == "reale" and not args.rete:
        print(f"[*] Sottoreti rilevate automaticamente: {', '.join(retes)}", flush=True)

    devs, cves, ip_esclusi, nse_per_ip, nse_stati_per_ip, nvd_stato_per_ip = [], [], [], {}, {}, {}
    cisa_kev = carica_cisa_kev() if args.cve else {}
    cache_edb = {}
    ha_nvd_key = bool(carica_nvd_api_key())
    nvd_delay = 1.0 if ha_nvd_key else 6.0
    if args.cve:
        if ha_nvd_key:
            print("[*] NVD API key configurata (delay 1.0s).", flush=True)
        else:
            print("[*] Nessuna NVD API key configurata (delay 6.0s).", flush=True)
    for r in retes:
        for d in scansiona_rete(r, args.modalita, args.cve, profilo_porte=args.porte, gateway_ip=gateway_ip):
            if args.modalita == "reale" and not args.includi_me and d["ip"] in ip_locali:
                ip_esclusi.append(d["ip"])
                print(f"[*] Escluso IP locale della VM scanner: {d['ip']}", flush=True)
                continue
            cat, score, confidenza, risk, ind, not_r = analizza_dispositivo(d, args.includi_dubbi, gateway_ip=gateway_ip)
            if args.solo_non_pc and cat in ("PC / Dispositivo standard", "Smartphone / PC (MAC privato)"):
                continue
            cve_dev = []
            nvd_info_dev = {"errori": [], "saltati": []}
            if args.cve and d["servizi"]:
                for s in d["servizi"]:
                    if args.modalita == "reale" and not (s.get("cpe") and s.get("ha_versione")):
                        if s.get("versione_num") and s.get("prodotto"):
                            print(f"[3/4] {d['ip']} -> '{s['nome']}': risolvo CPE ufficiale su NVD...", flush=True)
                            cpe_risolto, st_cpe, err_cpe, from_cache_cpe = risolvi_cpe_nvd(s["prodotto"], s["versione_num"])
                            if not from_cache_cpe:
                                time.sleep(nvd_delay)
                            if st_cpe == STATO_ERROR:
                                nvd_info_dev["errori"].append(f"{s['nome']}: {err_cpe}")
                                continue
                            if cpe_risolto:
                                s["cpe"], s["ha_versione"] = cpe_risolto, True
                            else:
                                print(f"[3/4] {d['ip']} -> '{s['nome']}': nessun CPE ufficiale su NVD, saltato (anti-falsi positivi).", flush=True)
                                nvd_info_dev["saltati"].append(s["nome"])
                                continue
                        else:
                            print(f"[3/4] {d['ip']} -> '{s['nome']}': senza versione/CPE, lookup NVD saltato.", flush=True)
                            nvd_info_dev["saltati"].append(s["nome"])
                            continue
                    print(f"[3/4] {d['ip']} -> Ricerca CVE NVD per '{s['nome']}'...", flush=True)
                    ris_nvd = cerca_cve_nvd(s, args.modalita, args.max_cve)
                    if ris_nvd["stato"] == STATO_ERROR:
                        nvd_info_dev["errori"].append(f"{s['nome']}: {ris_nvd['errore']}")
                    else:
                        cve_viste_ip = {c["CVE"].upper() for c in cve_dev}
                        for c in ris_nvd["cves"]:
                            cid = c["CVE"].upper()
                            if cid in cve_viste_ip:
                                continue
                            cve_viste_ip.add(cid)
                            if cid in cisa_kev:
                                c["In_CISA_KEV"] = "Sì"
                                c["CISA_Required_Action"] = cisa_kev[cid].get("requiredAction", "")
                            if cid not in cache_edb:
                                cache_edb[cid] = cerca_exploit_db(cid)
                            edb = cache_edb[cid]
                            c["ExploitDB_Stato"] = edb["stato"]
                            c["ExploitDB_Disponibile"] = "Sì" if edb["disponibile"] else "No"
                            c["ExploitDB_Count"] = edb["count"] if edb["count"] is not None else "N/D"
                            if edb["exploits"]:
                                c["ExploitDB_ID"] = edb["exploits"][0]["edb_id"]
                                c["ExploitDB_Titolo"] = edb["exploits"][0]["titolo"]
                                c["ExploitDB_URL"] = edb["exploits"][0]["url"]
                            c["IP"], c["Hostname"], c["Servizio"] = d["ip"], d["hostname"], s["nome"]
                            cves.append(c)
                            cve_dev.append(c)
                    if not ris_nvd.get("from_cache"):
                        time.sleep(nvd_delay)

            nvd_stato_per_ip[d["ip"]] = nvd_info_dev
            risk_fin, indice_r, dett_r, note_fin = valuta_rischio_complessivo(d, cat, not_r, cve_dev)
            nse_dev = d.get("nse", [])
            nse_stati_dev = d.get("nse_stati", [])
            if nse_dev:
                nse_per_ip[d["ip"]] = nse_dev
            if nse_stati_dev:
                nse_stati_per_ip[d["ip"]] = nse_stati_dev
            cop_liv, cop_dett = valuta_copertura_dispositivo(d, args.cve, nvd_info=nvd_info_dev, nse_stati=nse_stati_dev)
            porte_tcp_str = ", ".join(str(x) for x in d["porte"])
            porte_udp_str = ", ".join(d.get("porte_udp", []))
            riga = {
                "IP": d["ip"],
                "Hostname": d["hostname"],
                "MAC": d["mac"],
                "Vendor": d["vendor"],
                "Categoria": cat,
                "Confidenza": confidenza,
                "Score": score,
                "Rischio": risk_fin,
                "Indice_Rischio": indice_r,
                "Dettaglio_Rischio": dett_r,
                "Copertura": cop_dett,
                "Copertura_Livello": cop_liv,
                "Porte_Aperte": ", ".join(x for x in (porte_tcp_str, porte_udp_str) if x),
                "Porte_TCP": porte_tcp_str,
                "Porte_UDP": porte_udp_str,
                "Servizi": ", ".join(s["nome"] for s in d["servizi"]),
                "UPnP": d.get("upnp", ""),
                "Controlli_NSE": "; ".join(f"{x['porta']}: {x['dettaglio']}" for x in nse_dev),
                "Indizi": ", ".join(ind),
                "Note_Rischio": "; ".join(note_fin) if note_fin else "Nessuna criticità evidente",
            }
            devs.append(riga)

    def ip_key(ip_str):
        try:
            return tuple(int(x) for x in ip_str.split("."))
        except ValueError:
            return (999, 999, 999, 999)

    devs.sort(key=lambda x: (-ORDINE_RISCHIO.get(x["Rischio"], 0), -int(x.get("Indice_Rischio", 0)), -int(x["Score"]), ip_key(x["IP"])))
    cves.sort(key=lambda x: (ip_key(x["IP"]), -float(x["CVSS"]), x["CVE"]))

    if args.out and devs:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=devs[0].keys())
            w.writeheader()
            w.writerows(devs)
    if args.out_cve and cves:
        with open(args.out_cve, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cves[0].keys())
            w.writeheader()
            w.writerows(cves)

    motivi_incompleta = []
    if any(v.get("errori") for v in nvd_stato_per_ip.values()):
        motivi_incompleta.append("errori API NVD")
    if any(st.get("stato") == STATO_ERROR for stati in nse_stati_per_ip.values() for st in stati):
        motivi_incompleta.append("errori/timeout controlli NSE")
    diff_righe = aggiorna_storico_e_diff(
        ", ".join(retes),
        devs,
        cves,
        args.modalita,
        scansione_valida=(len(motivi_incompleta) == 0),
        motivo_invalida=", ".join(motivi_incompleta),
        profilo_porte=args.porte,
    )
    docx = args.out_docx or f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx"
    if devs:
        print(f"[4/4] Generazione report Word: {docx}...", flush=True)
        salva_word(
            docx, devs, cves, ", ".join(retes), args.modalita,
            ip_esclusi=ip_esclusi, profilo_porte=desc_porte,
            nse_per_ip=nse_per_ip, nse_stati_per_ip=nse_stati_per_ip,
            nvd_stato_per_ip=nvd_stato_per_ip, diff_righe=diff_righe,
            cve_richiesto=args.cve,
        )
    print(f"Completato. DOCX salvato in {docx}", flush=True)


if __name__ == "__main__":
    main()
