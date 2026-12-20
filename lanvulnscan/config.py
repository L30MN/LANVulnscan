"""Configurazione, costanti, regole di classificazione/rischio ed helper condivisi."""

import re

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


def is_mac_randomizzato(mac):
    if not mac or mac == "00:00:00:00:00:00":
        return False
    try:
        return (int(mac.split(":")[0], 16) & 0x02) != 0
    except (ValueError, IndexError):
        return False

