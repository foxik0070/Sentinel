"""Autonomni reakce: bez zapnuti v configu se nic nespousti a neni v menu;
hlaseni o aktualizacich -> davka aktualizaci, jedna zprava za vsechny servery
v kategorii notifikaci "autonomy"."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import autonomy, config, notifier, state, user_notify  # noqa: E402


class _DB(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False); self._tmp.close()
        self._orig = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        autonomy._fronta.clear(); autonomy._davka_timer = None
        self._p = [patch.object(config, "AUTONOMY_ENABLED", True),
                   patch.object(config, "AUTONOMY_UPDATES", {"enabled": True, "exclude_hosts": ["proxmox*"],
                                                             "cooldown_hours": 6, "max_hosts_per_run": 10})]
        for p in self._p: p.start()

    def tearDown(self):
        for p in self._p: p.stop()
        state.DB_FILE = self._orig
        os.unlink(self._tmp.name)


class TestZapnuti(unittest.TestCase):
    def test_vypnuto_nic_neplanuje(self):
        with patch.object(config, "AUTONOMY_ENABLED", False), \
             patch.object(config, "AUTONOMY_UPDATES", {"enabled": True}):
            self.assertFalse(autonomy.naplanuj_aktualizaci("pihole"))

    def test_rozpoznani_hlaseni(self):
        self.assertTrue(autonomy.je_hlaseni_o_aktualizacich("SEC_UPDATE|pihole", "audit_detector"))
        self.assertTrue(autonomy.je_hlaseni_o_aktualizacich("AGENT|rpi|x", "agent_security_vulnerability_scan"))
        self.assertFalse(autonomy.je_hlaseni_o_aktualizacich("PORTS|rpi", "port_detector"))

    def test_menu_jen_se_zapnutim(self):
        with open(os.path.join(_ROOT, "sentinel", "templates", "index.html"), encoding="utf-8") as f:
            src = f.read()
        i = src.index('id="autonomy-btn"')
        self.assertIn("{% if autonomy_enabled", src[i - 200:i])
        j = src.index('id="pending-actions-btn"')
        self.assertIn("{% if ai_proposals_enabled %}", src[j - 120:j])

    def test_jednorazova_oprava_jen_s_autonomii(self):
        with open(os.path.join(_ROOT, "sentinel", "state_issues.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("if not getattr(config, 'AUTONOMY_ENABLED', False):\n            _plugin_name = ''", src)

    def test_parsovani_souhrnu(self):
        r = autonomy._parsuj("...\n12 upgraded, 0 newly installed\nSENTINEL_UPDATE status=ok upgraded=12 reboot=yes pm=apt\n")
        self.assertEqual((r["status"], r["upgraded"], r["reboot"], r["pm"]), ("ok", 12, True, "apt"))
        self.assertEqual(autonomy._parsuj("SSH Timeout")["status"], "unknown")

    def test_kategorie_autonomy(self):
        self.assertIn("autonomy", user_notify.KATEGORIE)
        s = user_notify._normalizuj({"categories": ["autonomy"]})
        self.assertTrue(user_notify.chce_incident(s, "admin", "autonomy", "medium", "rpi"))


class TestDavka(_DB):
    def test_vyjimky_a_cooldown(self):
        with patch.object(autonomy.threading, "Timer"):
            self.assertFalse(autonomy.naplanuj_aktualizaci("proxmox02"))
            self.assertTrue(autonomy.naplanuj_aktualizaci("pihole"))
        autonomy.zapis("update", "gitea", autonomy.UPDATE_CMD, True)
        with patch.object(autonomy.threading, "Timer"):
            self.assertFalse(autonomy.naplanuj_aktualizaci("gitea"), "cerstve aktualizovany host ceka na cooldown")

    def test_jedna_zprava_za_vsechny(self):
        with patch.object(autonomy.threading, "Timer"):
            autonomy.naplanuj_aktualizaci("pihole", "SEC_UPDATE|pihole")
            autonomy.naplanuj_aktualizaci("komga", "SEC_UPDATE|komga")
        vystupy = {"pihole": (True, "SENTINEL_UPDATE status=ok upgraded=3 reboot=no pm=apt"),
                   "komga": (False, "STDERR: E: lock\nSENTINEL_UPDATE status=failed upgraded=0 reboot=no pm=apt")}
        zpravy = []
        with patch("sentinel.actions.run_ssh_command_real",
                   side_effect=lambda h, c, **k: vystupy[h]) as ssh, \
             patch.object(notifier, "notify", side_effect=lambda *a, **k: zpravy.append((a, k))):
            vys = autonomy.spust_davku()
        self.assertEqual(sorted(r["host"] for r in vys), ["komga", "pihole"])
        for call in ssh.call_args_list:
            self.assertEqual(call.args[1], autonomy.UPDATE_CMD)
            self.assertTrue(call.kwargs.get("internal"))
        self.assertEqual(len(zpravy), 1, "jedna zprava za celou davku")
        a, k = zpravy[0]
        self.assertEqual(a[1], "autonomy")
        self.assertIn("1/2", k["title"])
        self.assertIn("pihole: 3", a[3]); self.assertIn("✗ komga", a[3])
        self.assertEqual(k["severity"], "high", "selhani zvysi zavaznost")
        h = autonomy.historie()
        self.assertEqual(len(h), 2)


class TestDavkaStropACooldown(_DB):
    def test_odlozene_se_vrati_do_fronty(self):
        with patch.object(config, "AUTONOMY_UPDATES", {"enabled": True, "max_hosts_per_run": 2, "cooldown_hours": 6}):
            with patch.object(autonomy.threading, "Timer"):
                for h in ("a1", "a2", "a3"):
                    autonomy.naplanuj_aktualizaci(h)
            with patch("sentinel.actions.run_ssh_command_real",
                       return_value=(True, "SENTINEL_UPDATE status=ok upgraded=1 reboot=no pm=apt")), \
                 patch.object(notifier, "notify"), patch.object(autonomy.threading, "Timer"):
                vys = autonomy.spust_davku()
            self.assertEqual(len(vys), 2)
            self.assertEqual({h for h, _ in autonomy._fronta}, {"a3"}, "odlozeny host se vrati do fronty")

    def test_dvakrat_zarazeny_host_jen_jednou(self):
        autonomy._fronta.update({("dl", "SEC_UPDATE|dl"), ("dl", "AGENT|dl|scan")})
        volani = []
        with patch("sentinel.actions.run_ssh_command_real",
                   side_effect=lambda h, c, **k: (volani.append(h), (True, "SENTINEL_UPDATE status=ok upgraded=1 reboot=no pm=apt"))[1]), \
             patch.object(notifier, "notify"):
            autonomy.spust_davku()
            autonomy._fronta.add(("dl", "x"))
            autonomy.spust_davku()
        self.assertEqual(volani, ["dl"], "podruhe uz cooldown")


if __name__ == "__main__":
    unittest.main()
