#!/usr/bin/env python3
"""
LANVulnscan — IoT & Network Scanner (V5)
Entry point CLI snello che orchestra i moduli del package lanvulnscan/.
Usare SOLO su reti di proprietà o esplicitamente autorizzate.
"""

import argparse
import sys
import time
from datetime import datetime

from lanvulnscan.classification import analizza_dispositivo, valuta_copertura_dispositivo
from lanvulnscan.config import (
    ORDINE_RISCHIO,
    STATO_ERROR,
    costruisci_argomenti_porte,
)
from lanvulnscan.history import aggiorna_storico_e_diff
from lanvulnscan.intelligence import (
    carica_cisa_kev,
    carica_nvd_api_key,
    cerca_cve_nvd,
    cerca_exploit_db,
    risolvi_cpe_nvd,
)
from lanvulnscan.reporting import salva_csv, salva_word
from lanvulnscan.scanner import rileva_info_rete_locale, scansiona_rete
from lanvulnscan.scoring import valuta_rischio_complessivo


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
                "Banner": "; ".join(d.get("banner", [])),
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

    salva_csv(args.out, devs)
    salva_csv(args.out_cve, cves)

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
    docx = args.out_docx or f"report_{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.docx"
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
