"""Verejna stavova stranka: jen necitlive udaje.

Driv volala neexistujici state.get_agents_health (vzdy 0 agentu), scitala
vsechna issue do jednoho cisla, ukazovala verzi a vypisovala hostnames.
"""
import os
import sqlite3
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state, status_page  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestStatusPage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        for key, ch, sev, host, msg in (
                ("AGENT|tajny-host-01|scan", "security", "high", "tajny-host-01", "Utok z 203.0.113.9"),
                ("DISK|tajny-host-02", "infra", "low", "tajny-host-02", "Disk /data 91%"),
                ("ROOT|tajny-host-03", "root", "high", "tajny-host-03", "root z 198.51.100.7")):
            state.save_problem(key, {"channel_type": ch, "host": host, "last_line": msg, "plugin_name": "x"})
            c = sqlite3.connect(cls._tmp)
            c.execute("UPDATE problems SET severity=? WHERE key=?", (sev, key)); c.commit(); c.close()
        c = sqlite3.connect(cls._tmp)
        c.execute("INSERT INTO agents (hostname, token, status, last_seen) VALUES ('tajny-host-01','t','ONLINE',datetime('now'))")
        c.execute("INSERT INTO agents (hostname, token, status, last_seen) VALUES ('tajny-host-02','t','OFFLINE',datetime('now','-2 hours'))")
        c.commit(); c.close()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def test_verejne_bez_prihlaseni(self):
        self.assertEqual(self.client.get('/status').status_code, 200)
        self.assertEqual(self.client.get('/status.json').status_code, 200)

    def test_zadne_citlive_udaje(self):
        for url in ('/status', '/status?lang=en', '/status.json'):
            t = self.client.get(url).get_data(as_text=True)
            for zakazane in ("tajny-host", "203.0.113.9", "198.51.100.7", "Disk /data", config.VERSION):
                self.assertNotIn(zakazane, t, f"{url}: {zakazane}")

    def test_spravne_pocty_a_stav(self):
        d = self.client.get('/status.json').get_json()
        self.assertEqual(d["agents"]["online"], 1)
        self.assertEqual(d["agents"]["offline"], 1)
        self.assertEqual(d["categories"]["security"]["severity"]["high"], 1)
        self.assertEqual(d["categories"]["infra"]["severity"]["low"], 1)
        self.assertNotIn("root", d["categories"], "kanal ROOT neni verejny")
        self.assertEqual(d["state"], "degraded")

    def test_jazyk(self):
        self.assertIn('lang="en"', self.client.get('/status?lang=en').get_data(as_text=True))
        self.assertIn("Stav služeb", self.client.get('/status?lang=cs').get_data(as_text=True))

    def test_stav_ze_zavaznosti(self):
        self.assertEqual(status_page._stav_z({"critical": 1}), "major")
        self.assertEqual(status_page._stav_z({"low": 3}), "minor")
        self.assertEqual(status_page._stav_z({}), "ok")


if __name__ == "__main__":
    unittest.main()
