"""Classificazione euristica dispositivi (OUI/vendor/porte/hostname), confidenza e copertura."""

from lanvulnscan.config import (
    ORDINE_RISCHIO,
    PAROLE_CHIAVE_HOSTNAME,
    PESO_HOSTNAME,
    PESO_MAC,
    PESO_PORTA,
    PORTE_NON_PC,
    PORTE_RISCHIO,
    PORTE_UDP_RISCHIO,
    PRODUTTORI_NON_PC,
    STATO_ERROR,
    STATO_NOT_EXECUTED,
    VENDOR_AUDIO,
    VENDOR_CAM,
    VENDOR_IOT,
    VENDOR_MEDIA,
    VENDOR_NAS,
    VENDOR_RETE,
    VENDOR_STAMPANTI,
    is_mac_randomizzato,
)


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

