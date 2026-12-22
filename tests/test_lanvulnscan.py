#!/usr/bin/env python3
"""Unit test suite for LANVulnscan (stdlib only; safe to run on Windows and Linux)."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
import zipfile
from unittest import mock

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from lanvulnscan import (
    classification,
    config,
    history,
    intelligence,
    reporting,
    scanner,
)


def _make_fake_requests(get_side_effect):
    class FakeTimeout(Exception):
        pass

    class FakeRequestException(Exception):
        pass

    mod = types.SimpleNamespace(
        exceptions=types.SimpleNamespace(
            Timeout=FakeTimeout,
            RequestException=FakeRequestException,
        ),
        get=mock.Mock(side_effect=get_side_effect),
    )
    return mod


def _make_response(status_code=200, json_data=None, json_error=None):
    def _json():
        if json_error is not None:
            raise json_error
        return json_data

    return types.SimpleNamespace(status_code=status_code, json=_json)


def _read_docx_text(docx_path):
    with zipfile.ZipFile(docx_path, "r") as zf:
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    return " ".join(t.text for t in root.iter() if t.tag.endswith("}t") and t.text)


class TestStep1ReliabilityAndRigor(unittest.TestCase):
    def test_nvd_timeout_returns_error_and_limits_coverage(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            fake_req = _make_fake_requests(lambda *a, **kw: (_ for _ in ()).throw(fake_req.exceptions.Timeout("timed out")))
            with mock.patch.object(intelligence, "requests", fake_req):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    ris = intelligence.cerca_cve_nvd(
                        {"nome": "libupnp 1.6.18", "cpe": "cpe:2.3:a:libupnp_project:libupnp:1.6.18:*:*:*:*:*:*:*", "ha_versione": True},
                        "reale",
                        cache_path=cache_path,
                    )
            self.assertEqual(ris["stato"], config.STATO_ERROR)
            self.assertEqual(ris["cves"], [])
            self.assertIn("timeout", ris["errore"].lower())
            self.assertIn("timeout", buf.getvalue().lower())

            dev = {"porte": [80], "porte_identificate": [80], "mac": "00:1A:2B:3C:4D:5E", "nse_stati": []}
            liv, dett = classification.valuta_copertura_dispositivo(
                dev, cve_richiesto=True, nvd_info={"errori": [f"libupnp 1.6.18: {ris['errore']}"], "saltati": []}
            )
            self.assertEqual(liv, "Limitata")
            self.assertIn("errore API NVD", dett)

    def test_nvd_http_429_retries_then_error(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            fake_req = _make_fake_requests(lambda *a, **kw: _make_response(status_code=429))
            sleeps = []
            with mock.patch.object(intelligence, "requests", fake_req):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    ris = intelligence._richiesta_nvd_json(
                        "https://services.nvd.nist.gov/rest/json/cves/2.0?test=429",
                        max_retries=2,
                        cache_path=cache_path,
                        sleep_fn=sleeps.append,
                    )
            self.assertEqual(ris["stato"], config.STATO_ERROR)
            self.assertEqual(fake_req.get.call_count, 3)
            self.assertEqual(sleeps, [2, 4])
            self.assertIn("429", ris["errore"])

    def test_nvd_http_500_and_invalid_json_return_error(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            fake_500 = _make_fake_requests(lambda *a, **kw: _make_response(status_code=500))
            with mock.patch.object(intelligence, "requests", fake_500):
                with contextlib.redirect_stdout(io.StringIO()):
                    ris_500 = intelligence._richiesta_nvd_json("https://example.invalid/500", cache_path=cache_path)
            self.assertEqual(ris_500["stato"], config.STATO_ERROR)
            self.assertIn("500", ris_500["errore"])

            fake_bad_json = _make_fake_requests(
                lambda *a, **kw: _make_response(status_code=200, json_error=ValueError("invalid json"))
            )
            with mock.patch.object(intelligence, "requests", fake_bad_json):
                with contextlib.redirect_stdout(io.StringIO()):
                    ris_json = intelligence._richiesta_nvd_json("https://example.invalid/badjson", cache_path=cache_path)
            self.assertEqual(ris_json["stato"], config.STATO_ERROR)
            self.assertIn("JSON", ris_json["errore"])

    def test_nvd_api_key_header_and_local_cache_hit(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            captured_headers = []

            def _fake_get(url, headers=None, timeout=None):
                captured_headers.append(dict(headers or {}))
                return _make_response(status_code=200, json_data={"vulnerabilities": []})

            fake_req = _make_fake_requests(_fake_get)
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0?test=cache"
            with mock.patch.dict(os.environ, {"NVD_API_KEY": "test-secret-key"}), mock.patch.object(intelligence, "requests", fake_req):
                ris1 = intelligence._richiesta_nvd_json(url, cache_path=cache_path)
                ris2 = intelligence._richiesta_nvd_json(url, cache_path=cache_path)
            self.assertEqual(ris1["stato"], "OK")
            self.assertFalse(ris1["from_cache"])
            self.assertEqual(captured_headers[0].get("apiKey"), "test-secret-key")
            self.assertEqual(ris2["stato"], "OK")
            self.assertTrue(ris2["from_cache"])
            self.assertEqual(fake_req.get.call_count, 1)

    def test_nvd_api_key_file_fallback_and_env_priority(self):
        with tempfile.TemporaryDirectory() as td:
            key_file = os.path.join(td, "nvd_api_key")
            with open(key_file, "w", encoding="utf-8") as f:
                f.write("# commento\n\n  file-secret-key  \n")

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NVD_API_KEY", None)
                self.assertEqual(intelligence.carica_nvd_api_key(key_paths=[key_file]), "file-secret-key")

            with mock.patch.dict(os.environ, {"NVD_API_KEY": "env-secret-key"}):
                self.assertEqual(intelligence.carica_nvd_api_key(key_paths=[key_file]), "env-secret-key")

            cache_path = os.path.join(td, "nvd_cache.json")
            captured_headers = []

            def _fake_get(url, headers=None, timeout=None):
                captured_headers.append(dict(headers or {}))
                return _make_response(status_code=200, json_data={"vulnerabilities": []})

            fake_req = _make_fake_requests(_fake_get)
            with mock.patch.dict(os.environ, {}, clear=False), \
                 mock.patch.object(intelligence, "carica_nvd_api_key", return_value="file-secret-key"), \
                 mock.patch.object(intelligence, "requests", fake_req):
                os.environ.pop("NVD_API_KEY", None)
                ris = intelligence._richiesta_nvd_json("https://services.nvd.nist.gov/rest/json/cves/2.0?test=filekey", cache_path=cache_path)
            self.assertEqual(ris["stato"], "OK")
            self.assertEqual(captured_headers[0].get("apiKey"), "file-secret-key")

    def test_nse_exception_is_logged_as_error_and_limits_coverage(self):
        dispositivi = [
            {
                "ip": "192.168.1.50",
                "mac": "00:1A:2B:3C:4D:5E",
                "porte": [443],
                "porte_identificate": [443],
                "porte_udp": [],
                "nse": [],
                "nse_stati": [],
            }
        ]
        buf = io.StringIO()
        with mock.patch.object(scanner.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="nmap", timeout=60)):
            with contextlib.redirect_stdout(buf):
                scanner.esegui_controlli_nse(dispositivi)
        self.assertIn("Errore controllo NSE TLS", buf.getvalue())
        stati = dispositivi[0]["nse_stati"]
        self.assertEqual(len(stati), 1)
        self.assertEqual(stati[0]["stato"], config.STATO_ERROR)
        self.assertNotEqual(stati[0]["stato"], config.STATO_NO_FINDING)

        liv, dett = classification.valuta_copertura_dispositivo(dispositivi[0], cve_richiesto=False, nse_stati=stati)
        self.assertEqual(liv, "Limitata")
        self.assertIn("errore NSE", dett)

    def test_parsa_xml_nse_ssl_cert_expiration(self):
        xml_nse = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="192.168.1.1" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="443">
                <script id="ssl-cert" output="Subject: commonName=router.local">
                  <table key="validity">
                    <elem key="notAfter">2020-01-01T00:00:00</elem>
                  </table>
                </script>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        parsed = scanner.parsa_xml_nse(xml_nse)
        findings = parsed.get("192.168.1.1", [])
        self.assertTrue(any(f.get("tipo") == "tls_scaduto" for f in findings), f"Unexpected findings: {findings}")

    def test_exploit_db_missing_or_error_reports_nd(self):
        with mock.patch.object(intelligence.shutil, "which", return_value=None):
            edb_missing = intelligence.cerca_exploit_db("CVE-2024-0001")
        self.assertEqual(edb_missing["stato"], config.STATO_NOT_EXECUTED)
        self.assertIsNone(edb_missing["count"])

        with mock.patch.object(intelligence.shutil, "which", return_value="/usr/bin/searchsploit"), mock.patch.object(
            intelligence.subprocess, "run", side_effect=RuntimeError("searchsploit crashed")
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                edb_err = intelligence.cerca_exploit_db("CVE-2024-0002")
        self.assertEqual(edb_err["stato"], config.STATO_ERROR)
        self.assertIsNone(edb_err["count"])
        self.assertIn("searchsploit", buf.getvalue().lower())

        with tempfile.TemporaryDirectory() as td:
            docx_path = os.path.join(td, "edb_nd.docx")
            devs = [{
                "IP": "192.168.1.50", "Hostname": "TestHost", "MAC": "00:1A:2B:3C:4D:5E", "Vendor": "TestVendor",
                "Categoria": "Router / Gateway", "Confidenza": "Media", "Score": 5, "Rischio": "Alto",
                "Indice_Rischio": 70, "Dettaglio_Rischio": "Porte: 20 | CVE: 50",
                "Copertura": "Completa (tutti i controlli previsti eseguiti)", "Copertura_Livello": "Completa",
                "Porte_Aperte": "8000", "Porte_TCP": "8000", "Porte_UDP": "", "Servizi": "TestHTTP 1.0",
                "UPnP": "", "Controlli_NSE": "", "Indizi": "Porta 8000 (+2)", "Note_Rischio": "Test",
            }]
            cves = [{
                "IP": "192.168.1.50", "Hostname": "TestHost", "Servizio": "TestHTTP 1.0",
                "CVE": "CVE-2024-0001", "CVSS": 8.0, "Severità": "HIGH", "Metodo": "CPE esatto",
                "Descrizione": "Remote code execution vulnerability in test service.",
                "Patch_URL": "", "In_CISA_KEV": "No", "CISA_Required_Action": "",
                "ExploitDB_Stato": config.STATO_NOT_EXECUTED, "ExploitDB_Disponibile": "No",
                "ExploitDB_Count": "N/D", "ExploitDB_ID": "", "ExploitDB_Titolo": "", "ExploitDB_URL": "",
            }]
            reporting.salva_word(docx_path, devs, cves, "192.168.1.0/24", "reale", cve_richiesto=True)
            txt = _read_docx_text(docx_path)
            self.assertIn("N/D", txt)
            self.assertNotIn("CVE verificate", txt)

    def test_coverage_planned_vs_incomplete(self):
        dev_no_cve = {
            "porte": [1080, 8888],
            "porte_identificate": [],
            "mac": "00:1A:2B:3C:4D:5E",
            "nse_stati": [],
        }
        liv, _ = classification.valuta_copertura_dispositivo(dev_no_cve, cve_richiesto=False)
        self.assertEqual(liv, "Completa")

        liv_cve, dett_cve = classification.valuta_copertura_dispositivo(dev_no_cve, cve_richiesto=True, nvd_info={"errori": [], "saltati": []})
        self.assertEqual(liv_cve, "Limitata")
        self.assertIn("1080", dett_cve)
        self.assertIn("8888", dett_cve)

    def test_confidence_and_docx_rigor(self):
        dev_amz = {
            "ip": "192.168.1.32", "mac": "AA:BB:CC:12:34:56", "vendor": "Amazon Technologies",
            "hostname": "Host-001", "porte": [], "porte_udp": [], "servizi": [], "upnp": "",
        }
        cat, _, conf, _, _, _ = classification.analizza_dispositivo(dev_amz)
        self.assertEqual(cat, "Dispositivo Amazon (IoT / Smart Home)")
        self.assertEqual(conf, "Bassa")

        dev_ios_only = {
            "ip": "192.168.1.98", "mac": "F2:11:22:33:44:55", "vendor": "MAC randomizzato (LAA)",
            "hostname": "Host-009", "porte": [62078], "porte_udp": [], "servizi": [], "upnp": "",
        }
        cat_iso, _, conf_iso, _, _, _ = classification.analizza_dispositivo(dev_ios_only)
        self.assertEqual(cat_iso, "Possibile dispositivo Apple iOS/iPadOS")
        self.assertEqual(conf_iso, "Bassa")

        dev_ios_combo = {
            "ip": "192.168.1.99", "mac": "3C:22:FB:11:22:33", "vendor": "Apple",
            "hostname": "iPhone-Lab", "porte": [62078], "porte_udp": [], "servizi": [], "upnp": "",
        }
        _, _, conf_combo, _, _, _ = classification.analizza_dispositivo(dev_ios_combo)
        self.assertIn(conf_combo, ("Media", "Alta"))

        # MITRE: T1210 instead of T1190 in LAN context
        mitre = intelligence.mappa_mitre_attack(
            {"Porte_Aperte": "8000", "Servizi": "TestHTTP 1.0"},
            [{"CVE": "CVE-2024-9999", "Descrizione": "Remote code execution via HTTP"}],
        )
        tids = {m["id"] for m in mitre}
        self.assertIn("T1210", tids)
        self.assertNotIn("T1190", tids)

        # DOCX: exact port 8000 (not 8080 / 8000), conditional MITRE headers, no "CVE verificate"
        with tempfile.TemporaryDirectory() as td:
            docx_path = os.path.join(td, "rigor.docx")
            devs = [{
                "IP": "192.168.1.40", "Hostname": "CamTest", "MAC": "00:1A:2B:3C:4D:5E", "Vendor": "TestVendor",
                "Categoria": "Router / Gateway", "Confidenza": "Media", "Score": 4, "Rischio": "Medio",
                "Indice_Rischio": 45, "Dettaglio_Rischio": "Porte: 20 | CVE: 25",
                "Copertura": "Completa (tutti i controlli previsti eseguiti)", "Copertura_Livello": "Completa",
                "Porte_Aperte": "8000", "Porte_TCP": "8000", "Porte_UDP": "", "Servizi": "TestHTTP 1.0",
                "UPnP": "", "Controlli_NSE": "", "Indizi": "Porta 8000", "Note_Rischio": "Servizio web su porta 8000",
            }]
            cves = [{
                "IP": "192.168.1.40", "Hostname": "CamTest", "Servizio": "TestHTTP 1.0",
                "CVE": "CVE-2024-9999", "CVSS": 9.1, "Severità": "CRITICAL", "Metodo": "CPE esatto",
                "Descrizione": "Remote code execution vulnerability.",
                "Patch_URL": "", "In_CISA_KEV": "No", "CISA_Required_Action": "",
                "ExploitDB_Stato": config.STATO_NOT_EXECUTED, "ExploitDB_Disponibile": "No",
                "ExploitDB_Count": "N/D", "ExploitDB_ID": "", "ExploitDB_Titolo": "", "ExploitDB_URL": "",
            }]
            reporting.salva_word(docx_path, devs, cves, "192.168.1.0/24", "reale", cve_richiesto=True)
            txt = _read_docx_text(docx_path)
            self.assertNotIn("CVE verificate", txt)
            self.assertIn("CVE potenzialmente applicabili", txt)
            self.assertNotIn("8080 / 8000", txt)
            self.assertIn("porta 8000", txt)
            self.assertIn("Evidenza osservata", txt)
            self.assertIn("Scenario ipotetico", txt)
            self.assertIn("T1210", txt)
            self.assertNotIn("T1190", txt)


class TestStep2HistoryAndDiff(unittest.TestCase):
    def test_dhcp_ip_change_same_mac_has_no_false_new_or_disappeared(self):
        prev_devs = [{
            "IP": "192.168.1.50",
            "MAC": "00:1A:2B:3C:4D:5E",
            "Hostname": "Stampante-Ufficio",
            "Vendor": "TestVendor",
            "Porte_Aperte": "80, 631",
        }]
        prev_cves = [{"IP": "192.168.1.50", "CVE": "CVE-2024-1111"}]
        curr_devs = [{
            "IP": "192.168.1.77",
            "MAC": "00:1a:2b:3c:4d:5e",
            "Hostname": "Stampante-Ufficio",
            "Vendor": "TestVendor",
            "Porte_Aperte": "80, 631, 9100",
        }]
        curr_cves = [
            {"IP": "192.168.1.77", "CVE": "CVE-2024-1111"},
            {"IP": "192.168.1.77", "CVE": "CVE-2024-2222"},
        ]

        prev_snap = history.costruisci_snapshot("192.168.1.0/24", prev_devs, prev_cves)
        curr_snap = history.costruisci_snapshot("192.168.1.0/24", curr_devs, curr_cves)
        self.assertEqual(prev_snap["schema_version"], 2)
        self.assertIn("mac:00:1A:2B:3C:4D:5E", prev_snap["dispositivi"])
        self.assertIn("mac:00:1A:2B:3C:4D:5E", curr_snap["dispositivi"])

        diff = history.calcola_diff_scansioni(prev_snap, curr_snap)
        joined = "\n".join(diff)
        self.assertNotIn("Nuovi dispositivi", joined)
        self.assertNotIn("Dispositivi non più rilevati", joined)
        self.assertIn("cambio IP DHCP 192.168.1.50 -> 192.168.1.77", joined)
        self.assertIn("nuove porte aperte (9100)", joined)
        self.assertIn("nuove CVE rilevate (CVE-2024-2222)", joined)

    def test_randomized_and_missing_mac_fallback_to_ip_key(self):
        devs = [
            {"IP": "192.168.1.80", "MAC": "F2:11:22:33:44:55", "Hostname": "Phone-LAA", "Vendor": "MAC randomizzato (LAA)", "Porte_Aperte": "62078"},
            {"IP": "192.168.1.81", "MAC": "00:00:00:00:00:00", "Hostname": "Host-NoMac", "Vendor": "Sconosciuto", "Porte_Aperte": "80"},
        ]
        snap = history.costruisci_snapshot("192.168.1.0/24", devs, [])
        self.assertIn("ip:192.168.1.80", snap["dispositivi"])
        self.assertIn("ip:192.168.1.81", snap["dispositivi"])
        self.assertNotIn("mac:F2:11:22:33:44:55", snap["dispositivi"])

    def test_legacy_v1_snapshot_migrates_without_false_diff(self):
        legacy_v1 = {
            "timestamp": "2026-12-01 10:00:00",
            "rete": "192.168.1.0/24",
            "dispositivi": {
                "192.168.1.1": {"nome": "Router-Test", "porte": ["443", "80"], "cve": ["CVE-2024-0001"]},
            },
        }
        curr_snap = history.costruisci_snapshot(
            "192.168.1.0/24",
            [{"IP": "192.168.1.1", "MAC": "00:1A:2B:3C:4D:5E", "Hostname": "Router-Test", "Vendor": "Test", "Porte_Aperte": "80, 443"}],
            [{"IP": "192.168.1.1", "CVE": "CVE-2024-0001"}],
        )
        diff = history.calcola_diff_scansioni(legacy_v1, curr_snap)
        self.assertEqual(len(diff), 1)
        self.assertIn("Nessuna variazione", diff[0])

    def test_failed_or_empty_scan_preserves_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            initial_devs = [{
                "IP": "192.168.1.10",
                "MAC": "00:1A:2B:3C:4D:5E",
                "Hostname": "Device-A",
                "Vendor": "Test",
                "Porte_Aperte": "80, 443",
            }]
            initial_cves = [{"IP": "192.168.1.10", "CVE": "CVE-2024-1234"}]

            history.aggiorna_storico_e_diff("192.168.1.0/24", initial_devs, initial_cves, "reale", history_dir=td)
            snap_path = os.path.join(td, "last_192.168.1.0_24.json")
            self.assertTrue(os.path.exists(snap_path))
            with open(snap_path, "rb") as f:
                original_bytes = f.read()

            # Failed / incomplete scan must NOT overwrite previous snapshot
            diff_failed = history.aggiorna_storico_e_diff(
                "192.168.1.0/24",
                initial_devs,
                [],
                "reale",
                history_dir=td,
                scansione_valida=False,
                motivo_invalida="errori API NVD",
            )
            self.assertIn("preservato", " ".join(diff_failed).lower())
            with open(snap_path, "rb") as f:
                self.assertEqual(f.read(), original_bytes)

            # Empty scan (0 devices) must NOT overwrite previous snapshot
            diff_empty = history.aggiorna_storico_e_diff("192.168.1.0/24", [], [], "reale", history_dir=td)
            self.assertIn("preservato", " ".join(diff_empty).lower())
            with open(snap_path, "rb") as f:
                self.assertEqual(f.read(), original_bytes)

    def test_port_profile_change_adds_diff_note(self):
        devs = [{
            "IP": "192.168.1.1",
            "MAC": "00:1A:2B:3C:4D:5E",
            "Hostname": "Router-Test",
            "Vendor": "TestVendor",
            "Porte_Aperte": "80, 443",
        }]
        snap_1000 = history.costruisci_snapshot("192.168.1.0/24", devs, [], profilo_porte="top1000")
        snap_100 = history.costruisci_snapshot("192.168.1.0/24", devs, [], profilo_porte="top100")

        diff_changed = history.calcola_diff_scansioni(snap_1000, snap_100)
        self.assertIn("profilo porte cambiato", diff_changed[0].lower())
        self.assertIn("top1000 -> top100", diff_changed[0])

        diff_same = history.calcola_diff_scansioni(snap_100, history.costruisci_snapshot("192.168.1.0/24", devs, [], profilo_porte="top100"))
        self.assertFalse(any("profilo porte cambiato" in r.lower() for r in diff_same))


class TestSchoolAuditFixes(unittest.TestCase):
    def test_snmp_v3_discovery_not_labeled_as_public(self):
        xml_v3 = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <address addr="192.0.2.22" addrtype="ipv4"/>
            <ports>
              <port protocol="udp" portid="161">
                <script id="snmp-info" output="enterprise: TestVendor&#10;engineIDData: 00:1a:2b:3c:4d:99&#10;snmpEngineTime: 836d21h41m53s">
                  <elem key="enterprise">TestVendor</elem>
                  <elem key="engineIDData">00:1a:2b:3c:4d:99</elem>
                  <elem key="snmpEngineTime">836d21h41m53s</elem>
                </script>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        findings = scanner.parsa_xml_nse(xml_v3).get("192.0.2.22", [])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["tipo"], "snmp_v3_discovery")
        self.assertEqual(findings[0]["livello"], "Basso")
        self.assertIn("836d21h41m53s", findings[0]["dettaglio"])
        self.assertIn("non conferma accesso 'public'", findings[0]["dettaglio"])

    def test_risolvi_cpe_nvd_sanitizes_slash_in_version_and_product(self):
        seen_urls = []

        def _fake_get(url, headers=None, timeout=None):
            seen_urls.append(url)
            return _make_response(status_code=200, json_data={"products": []})

        fake_req = _make_fake_requests(_fake_get)
        with tempfile.TemporaryDirectory() as td, mock.patch.object(intelligence, "requests", fake_req):
            cache_path = os.path.join(td, "nvd_cache.json")
            _, st, _, _ = intelligence.risolvi_cpe_nvd("Sendmail smtpd/local", "8.14.3/8.14.3", cache_path=cache_path)
        self.assertEqual(st, config.STATO_NO_FINDING)
        self.assertTrue(seen_urls)
        self.assertNotIn("%2F", seen_urls[0])
        self.assertIn("8.14.3", seen_urls[0])

    def test_port_5000_airtunes_description_and_vrrp_vendor(self):
        with tempfile.TemporaryDirectory() as td:
            docx_path = os.path.join(td, "airtunes.docx")
            devs = [{
                "IP": "192.0.2.62", "Hostname": "MACBOOKPRO-TEST", "MAC": "00:1A:2B:00:11:22", "Vendor": "Apple",
                "Categoria": "PC / Dispositivo standard", "Confidenza": "Bassa", "Score": 0, "Rischio": "Basso",
                "Indice_Rischio": 39, "Dettaglio_Rischio": "Porte: 45",
                "Copertura": "Completa (tutti i controlli previsti eseguiti)", "Copertura_Livello": "Completa",
                "Porte_Aperte": "5000", "Porte_TCP": "5000", "Porte_UDP": "", "Servizi": "AirTunes rtspd 710.79.1",
                "UPnP": "", "Controlli_NSE": "", "Indizi": "", "Note_Rischio": "",
            }]
            reporting.salva_word(docx_path, devs, [], "192.0.2.0/24", "reale", cve_richiesto=True)
            txt = _read_docx_text(docx_path)
            self.assertIn("AirPlay / AirTunes", txt)
            self.assertNotIn("pannello web tipico di NAS", txt)

        xml_vrrp = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="192.0.2.1" addrtype="ipv4"/>
            <address addr="00:00:5E:00:01:01" addrtype="mac" vendor="Icann, Iana Department"/>
            <ports/>
          </host>
        </nmaprun>
        """
        fake_proc = types.SimpleNamespace(stdout=xml_vrrp, stderr="", returncode=0)
        with mock.patch.object(scanner.subprocess, "run", return_value=fake_proc), \
             mock.patch.object(scanner, "scansiona_udp_mirata", return_value={}), \
             mock.patch.object(scanner, "esegui_controlli_nse"), \
             mock.patch.object(scanner, "scopri_ssdp_upnp", return_value={}), \
             mock.patch.object(scanner, "query_netbios_nome", return_value=""), \
             mock.patch.object(scanner, "query_mdns_ptr", return_value=""):
            devs_out = scanner.scansiona_rete("192.0.2.1", modalita="reale", rileva_servizi=False)
        self.assertEqual(devs_out[0]["vendor"], "MAC virtuale VRRP (gateway ridondato)")

    def test_nmap_banner_script_extracted_and_rendered(self):
        long_banner = "220 " + ("A" * 200)
        xml_banner = f"""<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="192.0.2.23" addrtype="ipv4"/>
            <address addr="00:1A:2B:3C:4D:23" addrtype="mac" vendor="TestVendor"/>
            <ports>
              <port protocol="tcp" portid="22">
                <state state="open"/>
                <service name="ssh" product="OpenSSH" version="9.3"/>
                <script id="banner" output="SSH-2.0-OpenSSH_9.3p1&#10;"/>
              </port>
              <port protocol="tcp" portid="21">
                <state state="open"/>
                <service name="ftp" product="vsftpd" version="2.2.2"/>
                <script id="banner" output="{long_banner}"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        cmds_seen = []

        def _fake_run(cmd, **kw):
            cmds_seen.append(list(cmd))
            return types.SimpleNamespace(stdout=xml_banner, stderr="", returncode=0)

        with mock.patch.object(scanner.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(scanner, "scansiona_udp_mirata", return_value={}), \
             mock.patch.object(scanner, "esegui_controlli_nse"), \
             mock.patch.object(scanner, "scopri_ssdp_upnp", return_value={}), \
             mock.patch.object(scanner, "query_netbios_nome", return_value=""), \
             mock.patch.object(scanner, "query_mdns_ptr", return_value=""):
            devs_sv = scanner.scansiona_rete("192.0.2.23", modalita="reale", rileva_servizi=True)
            scanner.scansiona_rete("192.0.2.23", modalita="reale", rileva_servizi=False)

        self.assertIn("--script=banner", cmds_seen[0])
        self.assertIn("--script-timeout", cmds_seen[0])
        self.assertNotIn("--script=banner", cmds_seen[1])

        banners = devs_sv[0]["banner"]
        self.assertEqual(len(banners), 2)
        self.assertEqual(banners[0], "22/tcp: SSH-2.0-OpenSSH_9.3p1")
        self.assertTrue(banners[1].startswith("21/tcp: 220 ") and banners[1].endswith("..."))
        # Raw banner must NOT pollute NVD service list
        self.assertEqual({s["nome"] for s in devs_sv[0]["servizi"]}, {"OpenSSH 9.3", "vsftpd 2.2.2"})

        with tempfile.TemporaryDirectory() as td:
            docx_path = os.path.join(td, "banner.docx")
            devs = [{
                "IP": "192.0.2.23", "Hostname": "Switch-Test", "MAC": "00:1A:2B:3C:4D:23", "Vendor": "TestVendor",
                "Categoria": "Router / Apparato di rete", "Confidenza": "Bassa", "Score": 3, "Rischio": "Basso",
                "Indice_Rischio": 30, "Dettaglio_Rischio": "Porte: 20",
                "Copertura": "Completa", "Copertura_Livello": "Completa",
                "Porte_Aperte": "21, 22", "Porte_TCP": "21, 22", "Porte_UDP": "", "Servizi": "OpenSSH 9.3, vsftpd 2.2.2",
                "Banner": "; ".join(banners), "UPnP": "", "Controlli_NSE": "", "Indizi": "", "Note_Rischio": "",
            }]
            reporting.salva_word(docx_path, devs, [], "192.0.2.0/24", "reale", cve_richiesto=True)
            txt = _read_docx_text(docx_path)
            self.assertIn("Banner grezzi (NSE)", txt)
            self.assertIn("SSH-2.0-OpenSSH_9.3p1", txt)


if __name__ == "__main__":
    unittest.main()
