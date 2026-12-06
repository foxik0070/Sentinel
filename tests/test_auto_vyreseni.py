"""Rucne se potvrzuji jen critical; low/medium/high se vyresi samo a jdou
do jedne souhrnne zpravy za vsechny servery.

Driv cekal kazdy pominuly bezpecnostni nalez na rucni potvrzeni a kazde
"uz neprobiha" byla samostatna notifikace — noční aktualizace na deseti
serverech = deset zprav a deset zaznamu k odklikani.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import notifier, state  # noqa: E402


class TestSouhrn(unittest.TestCase):
    def setUp(self):
        notifier._souhrn.clear()
        notifier._souhrn_timer = None

    def test_jedna_zprava_za_vsechny(self):
        with patch.object(notifier.threading, "Timer") as T:
            notifier.pridej_do_souhrnu("rpi", "agent_security_vulnerability_scan")
            notifier.pridej_do_souhrnu("proxmox02", "agent_security_vulnerability_scan")
            self.assertEqual(T.call_count, 1, "okno se spousti jen jednou")
        zpravy = []
        with patch.object(notifier, "notify", side_effect=lambda *a, **k: zpravy.append((a, k))):
            self.assertEqual(notifier.odesli_souhrn(), 2)
        self.assertEqual(len(zpravy), 1)
        a, k = zpravy[0]
        self.assertIn("rpi", a[3]); self.assertIn("proxmox02", a[3])
        self.assertIn("2 serverech", k["title"])
        self.assertEqual(notifier.odesli_souhrn(), 0, "po odeslani je souhrn prazdny")


class TestPravidlo(unittest.TestCase):
    def test_ingest_rucne_jen_critical(self):
        with open(os.path.join(_ROOT, "sentinel", "routes", "agents.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("state.issue_severity(unique_key) == 'critical'", src)
        self.assertIn("pridej_do_souhrnu(hostname, p_check)", src)
        self.assertNotIn("✅ VYŘEŠENO [auto]", src, "auto-vyreseni nema chodit po jednom")


class TestUklidPominulych(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        # save_problem u noveho nalezu posila notifikaci ve vlakne; ta zapisuje
        # do DB testu soucasne s uklidem a test obcas padal. Notifikace s
        # uklidem nesouvisi.
        self._notify = patch("sentinel.notifier.notify")
        self._notify.start()
        self.addCleanup(self._notify.stop)

    def tearDown(self):
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)

    def test_vyresi_jen_nekriticke(self):
        for key, sev in (("AGENT|a|scan", "high"), ("AGENT|b|scan", "critical"), ("AGENT|c|scan", "")):
            state.save_problem(key, {"channel_type": "security", "host": key.split("|")[1],
                                     "last_line": "x", "plugin_name": "scan"})
            c = sqlite3.connect(self._tmp.name)
            c.execute("UPDATE problems SET severity=?, cleared_at='2026-12-03T00:00:00' WHERE key=?", (sev, key))
            c.commit(); c.close()
        hotovo = state.resolve_cleared_noncritical()
        self.assertEqual(sorted(k for k, _ in hotovo), ["AGENT|a|scan", "AGENT|c|scan"])
        c = sqlite3.connect(self._tmp.name)
        zbyva = [r[0] for r in c.execute("SELECT key FROM problems")]
        c.close()
        self.assertEqual(zbyva, ["AGENT|b|scan"], "critical ceka na cloveka")


if __name__ == "__main__":
    unittest.main()


class TestKanalZHistorie(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()

    def tearDown(self):
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)

    def _hist(self, key, ch, od, do):
        c = sqlite3.connect(self._tmp.name)
        c.execute("INSERT INTO issue_history (key, channel_type, first_seen, resolved_at) VALUES (?,?,?,?)",
                  (key, ch, od, do)); c.commit(); c.close()

    def test_kanal_z_historie_ne_z_klice(self):
        """AGENT|host|plugin — treti cast je plugin; driv se souhrn neposlal nikdy."""
        self._hist("AGENT|h|agent_security_vulnerability_scan", "SECURITY",
                   "2026-12-03T00:00:00+00:00", "2026-12-03T02:00:00+00:00")
        self.assertTrue(state.resolved_security_long_enough("AGENT|h|agent_security_vulnerability_scan"))

    def test_blikajici_do_souhrnu_nejde(self):
        self._hist("AGENT|h|fail2ban_honeypot", "security",
                   "2026-12-03T00:00:00+00:00", "2026-12-03T00:06:00+00:00")
        self.assertFalse(state.resolved_security_long_enough("AGENT|h|fail2ban_honeypot"))

    def test_jiny_kanal_ne(self):
        self._hist("AGENT|h|disk", "infra", "2026-12-03T00:00:00+00:00", "2026-12-03T05:00:00+00:00")
        self.assertFalse(state.resolved_security_long_enough("AGENT|h|disk"))
