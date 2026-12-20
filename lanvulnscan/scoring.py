"""Calcolo Indice di Rischio composito (0-100) e classificazione del livello di rischio."""

from lanvulnscan.config import (
    ORDINE_RISCHIO,
    PORTE_RISCHIO,
    PORTE_UDP_RISCHIO,
)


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

