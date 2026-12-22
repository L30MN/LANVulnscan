"""Discovery rete locale, scansioni Nmap TCP/UDP, controlli NSE e parsing XML."""

import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime

from lanvulnscan.config import (
    PORTE_UDP_MIRATE,
    STATO_ERROR,
    STATO_FINDING,
    STATO_NOT_EXECUTED,
    STATO_NO_FINDING,
    costruisci_argomenti_porte,
    is_mac_randomizzato,
    normalizza_prodotto_nvd,
)
from lanvulnscan.intelligence import cpe22_to_23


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
            raw_out = (out_txt or "").strip()
            if raw_out:
                kv = {
                    e.attrib.get("key", "").lower(): (e.text or "").strip()
                    for e in script_elem.findall(".//elem")
                    if e.attrib.get("key")
                }
                is_v3_discovery = (
                    any(k in kv for k in ("engineiddata", "engineidformat", "snmpengineboots", "snmpenginetime"))
                    or any(k in out_l for k in ("engineiddata", "engineidformat", "snmpengineboots", "snmpenginetime"))
                )
                has_community_data = any(k in kv for k in ("community", "sysdescr", "sysname"))
                if is_v3_discovery and not has_community_data:
                    uptime_val = kv.get("snmpenginetime", "")
                    if not uptime_val:
                        m_up = re.search(r"snmpEngineTime:\s*([^\r\n]+)", raw_out)
                        uptime_val = m_up.group(1).strip() if m_up else ""
                    uptime_txt = f", uptime: {uptime_val}" if uptime_val else ""
                    out_list.append({
                        "tipo": "snmp_v3_discovery", "livello": "Basso", "porta": "161/udp",
                        "dettaglio": f"SNMPv3 engine discovery attivo (espone metadati vendor/MAC{uptime_txt}; non conferma accesso 'public')",
                        "azione": "Limitare l'accesso SNMP (161/udp) con ACL/VLAN alla sola rete di gestione o monitoraggio.",
                    })
                else:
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


def _pulisci_banner(raw, max_len=140):
    """Normalizza e tronca una stringa di banner NSE eliminando newline e caratteri di controllo."""
    testo = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(raw or ""))
    testo = " ".join(testo.split())
    if not testo:
        return ""
    if len(testo) > max_len:
        return testo[: max_len - 3].rstrip() + "..."
    return testo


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
            {"ip": "192.168.1.10", "mac": "3C:22:FB:11:22:33", "vendor": "Apple", "hostname": "MacBook-Pro", "porte": [22, 443], "porte_identificate": [22, 443], "porte_udp": [], "servizi": [{"nome": "OpenSSH", "cpe": "", "ha_versione": False}], "banner": ["22/tcp: SSH-2.0-OpenSSH_9.6"], "upnp": "", "nse": [], "nse_stati": [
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
        comando[2:2] = ["-sV", "--script=banner", "--script-timeout", "5s"]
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
        if mac.upper().startswith("00:00:5E:00:01:"):
            vendor = "MAC virtuale VRRP (gateway ridondato)"
        elif vendor == "Sconosciuto" and is_mac_randomizzato(mac):
            vendor = "MAC randomizzato (LAA)"

        host_elem = host.find("hostnames/hostname")
        if host_elem is not None:
            hostname = host_elem.attrib.get("name")

        porte_aperte, porte_identificate, servizi_trovati, nomi_visti = [], [], [], set()
        banner_trovati = []
        for port in host.findall("ports/port"):
            stato_porta = port.find("state")
            if stato_porta is not None and stato_porta.attrib.get("state") == "open":
                porta_num = int(port.attrib.get("portid"))
                porte_aperte.append(porta_num)
                for sc in port.findall("script"):
                    if sc.attrib.get("id") == "banner":
                        b_pulito = _pulisci_banner(sc.attrib.get("output", ""))
                        if b_pulito:
                            banner_trovati.append(f"{porta_num}/tcp: {b_pulito}")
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
            "banner": banner_trovati,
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

