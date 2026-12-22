"""Generazione report Word (.docx OOXML senza dipendenze esterne) ed export CSV."""

import csv
import re
import zipfile
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape

from lanvulnscan.config import (
    STATO_ERROR,
    STATO_NOT_EXECUTED,
    VENDOR_RETE,
)
from lanvulnscan.intelligence import mappa_mitre_attack


def salva_csv(percorso_csv, righe):
    """Esporta una lista di dizionari in CSV UTF-8."""
    if not percorso_csv or not righe:
        return
    with open(percorso_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=righe[0].keys())
        w.writeheader()
        w.writerows(righe)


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
        if r.get("Banner"):
            scheda.append(["Banner grezzi (NSE)", r["Banner"]])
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
            if any(k in serv_str.lower() for k in ("airtunes", "airplay", "controlcenter")):
                spiegazioni.append("• Porta 5000 (AirPlay / AirTunes): servizio multimediale Apple locale (non un pannello NAS).")
            else:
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

