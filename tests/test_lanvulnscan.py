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

import lanvulnscan as lvs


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
            with mock.patch.object(lvs, "requests", fake_req):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    ris = lvs.cerca_cve_nvd(
                        {"nome": "libupnp 1.6.18", "cpe": "cpe:2.3:a:libupnp_project:libupnp:1.6.18:*:*:*:*:*:*:*", "ha_versione": True},
                        "reale",
                        cache_path=cache_path,
                    )
            self.assertEqual(ris["stato"], lvs.STATO_ERROR)
            self.assertEqual(ris["cves"], [])
            self.assertIn("timeout", ris["errore"].lower())
            self.assertIn("timeout", buf.getvalue().lower())

            dev = {"porte": [80], "porte_identificate": [80], "mac": "00:1A:2B:3C:4D:5E", "nse_stati": []}
            liv, dett = lvs.valuta_copertura_dispositivo(
                dev, cve_richiesto=True, nvd_info={"errori": [f"libupnp 1.6.18: {ris['errore']}"], "saltati": []}
            )
            self.assertEqual(liv, "Limitata")
            self.assertIn("errore API NVD", dett)

    def test_nvd_http_429_retries_then_error(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            fake_req = _make_fake_requests(lambda *a, **kw: _make_response(status_code=429))
            sleeps = []
            with mock.patch.object(lvs, "requests", fake_req):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    ris = lvs._richiesta_nvd_json(
                        "https://services.nvd.nist.gov/rest/json/cves/2.0?test=429",
                        max_retries=2,
                        cache_path=cache_path,
                        sleep_fn=sleeps.append,
                    )
            self.assertEqual(ris["stato"], lvs.STATO_ERROR)
            self.assertEqual(fake_req.get.call_count, 3)
            self.assertEqual(sleeps, [2, 4])
            self.assertIn("429", ris["errore"])

    def test_nvd_http_500_and_invalid_json_return_error(self):
        with tempfile.TemporaryDirectory() as td:
            cache_path = os.path.join(td, "nvd_cache.json")
            fake_500 = _make_fake_requests(lambda *a, **kw: _make_response(status_code=500))
            with mock.patch.object(lvs, "requests", fake_500):
                with contextlib.redirect_stdout(io.StringIO()):
                    ris_500 = lvs._richiesta_nvd_json("https://example.invalid/500", cache_path=cache_path)
            self.assertEqual(ris_500["stato"], lvs.STATO_ERROR)
            self.assertIn("500", ris_500["errore"])

            fake_bad_json = _make_fake_requests(
                lambda *a, **kw: _make_response(status_code=200, json_error=ValueError("invalid json"))
            )
            with mock.patch.object(lvs, "requests", fake_bad_json):
                with contextlib.redirect_stdout(io.StringIO()):
                    ris_json = lvs._richiesta_nvd_json("https://example.invalid/badjson", cache_path=cache_path)
            self.assertEqual(ris_json["stato"], lvs.STATO_ERROR)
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
            with mock.patch.dict(os.environ, {"NVD_API_KEY": "test-secret-key"}), mock.patch.object(lvs, "requests", fake_req):
                ris1 = lvs._richiesta_nvd_json(url, cache_path=cache_path)
                ris2 = lvs._richiesta_nvd_json(url, cache_path=cache_path)
            self.assertEqual(ris1["stato"], "OK")
            self.assertFalse(ris1["from_cache"])
            self.assertEqual(captured_headers[0].get("apiKey"), "test-secret-key")
            self.assertEqual(ris2["stato"], "OK")
            self.assertTrue(ris2["from_cache"])
            self.assertEqual(fake_req.get.call_count, 1)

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
        with mock.patch.object(lvs.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd="nmap", timeout=60)):
            with contextlib.redirect_stdout(buf):
                lvs.esegui_controlli_nse(dispositivi)
        self.assertIn("Errore controllo NSE TLS", buf.getvalue())
        stati = dispositivi[0]["nse_stati"]
        self.assertEqual(len(stati), 1)
        self.assertEqual(stati[0]["stato"], lvs.STATO_ERROR)
        self.assertNotEqual(stati[0]["stato"], lvs.STATO_NO_FINDING)

        liv, dett = lvs.valuta_copertura_dispositivo(dispositivi[0], cve_richiesto=False, nse_stati=stati)
        self.assertEqual(liv, "Limitata")
        self.assertIn("errore NSE", dett)

    def test_exploit_db_missing_or_error_reports_nd(self):
        with mock.patch.object(lvs.shutil, "which", return_value=None):
            edb_missing = lvs.cerca_exploit_db("CVE-2024-0001")
        self.assertEqual(edb_missing["stato"], lvs.STATO_NOT_EXECUTED)
        self.assertIsNone(edb_missing["count"])

        with mock.patch.object(lvs.shutil, "which", return_value="/usr/bin/searchsploit"), mock.patch.object(
            lvs.subprocess, "run", side_effect=RuntimeError("searchsploit crashed")
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                edb_err = lvs.cerca_exploit_db("CVE-2024-0002")
        self.assertEqual(edb_err["stato"], lvs.STATO_ERROR)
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
                "ExploitDB_Stato": lvs.STATO_NOT_EXECUTED, "ExploitDB_Disponibile": "No",
                "ExploitDB_Count": "N/D", "ExploitDB_ID": "", "ExploitDB_Titolo": "", "ExploitDB_URL": "",
            }]
            lvs.salva_word(docx_path, devs, cves, "192.168.1.0/24", "reale", cve_richiesto=True)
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
        liv, _ = lvs.valuta_copertura_dispositivo(dev_no_cve, cve_richiesto=False)
        self.assertEqual(liv, "Completa")

        liv_cve, dett_cve = lvs.valuta_copertura_dispositivo(dev_no_cve, cve_richiesto=True, nvd_info={"errori": [], "saltati": []})
        self.assertEqual(liv_cve, "Limitata")
        self.assertIn("1080", dett_cve)
        self.assertIn("8888", dett_cve)

    def test_confidence_and_docx_rigor(self):
        dev_amz = {
            "ip": "192.168.1.32", "mac": "AA:BB:CC:12:34:56", "vendor": "Amazon Technologies",
            "hostname": "Host-001", "porte": [], "porte_udp": [], "servizi": [], "upnp": "",
        }
        cat, _, conf, _, _, _ = lvs.analizza_dispositivo(dev_amz)
        self.assertEqual(cat, "Dispositivo Amazon (IoT / Smart Home)")
        self.assertEqual(conf, "Bassa")

        dev_ios_only = {
            "ip": "192.168.1.98", "mac": "F2:11:22:33:44:55", "vendor": "MAC randomizzato (LAA)",
            "hostname": "Host-009", "porte": [62078], "porte_udp": [], "servizi": [], "upnp": "",
        }
        cat_iso, _, conf_iso, _, _, _ = lvs.analizza_dispositivo(dev_ios_only)
        self.assertEqual(cat_iso, "Possibile dispositivo Apple iOS/iPadOS")
        self.assertEqual(conf_iso, "Bassa")

        dev_ios_combo = {
            "ip": "192.168.1.99", "mac": "3C:22:FB:11:22:33", "vendor": "Apple",
            "hostname": "iPhone-Lab", "porte": [62078], "porte_udp": [], "servizi": [], "upnp": "",
        }
        _, _, conf_combo, _, _, _ = lvs.analizza_dispositivo(dev_ios_combo)
        self.assertIn(conf_combo, ("Media", "Alta"))

        # MITRE: T1210 instead of T1190 in LAN context
        mitre = lvs.mappa_mitre_attack(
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
                "ExploitDB_Stato": lvs.STATO_NOT_EXECUTED, "ExploitDB_Disponibile": "No",
                "ExploitDB_Count": "N/D", "ExploitDB_ID": "", "ExploitDB_Titolo": "", "ExploitDB_URL": "",
            }]
            lvs.salva_word(docx_path, devs, cves, "192.168.1.0/24", "reale", cve_richiesto=True)
            txt = _read_docx_text(docx_path)
            self.assertNotIn("CVE verificate", txt)
            self.assertIn("CVE potenzialmente applicabili", txt)
            self.assertNotIn("8080 / 8000", txt)
            self.assertIn("porta 8000", txt)
            self.assertIn("Evidenza osservata", txt)
            self.assertIn("Scenario ipotetico", txt)
            self.assertIn("T1210", txt)
            self.assertNotIn("T1190", txt)


if __name__ == "__main__":
    unittest.main()
