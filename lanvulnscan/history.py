"""Snapshot storici schema v2 (chiave MAC/DHCP), migrazione v1->v2 e Diff sicuro."""

import json
import os
import re
from datetime import datetime

from lanvulnscan.config import is_mac_randomizzato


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
        history_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".lanvulnscan_history")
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

