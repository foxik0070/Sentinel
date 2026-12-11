"""Notifikace per uzivatel.

Driv byl jeden Home Assistant pro celou instanci a globalni prepinace
kategorii — kdo je prepnul, prepnul je vsem. Bezpecnostni incident od agenta
navic prisel do HA dvakrat (dve cesty odesilani) a polovina kanalu
v nastaveni nikdy nic neodeslala (notifier se nevolal).
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, notifier, state, user_notify  # noqa: E402


class _DB(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state.init_db()
        notifier._throttle.clear()

    def tearDown(self):
        state.DB_FILE = self._orig_db
        try:
            os.unlink(self._tmp.name)
        except OSError:
            pass


def _s(**kw):
    s = dict(user_notify.VYCHOZI)
    s.update(kw)
    return user_notify._normalizuj(s)


class TestFiltry(unittest.TestCase):
    def test_kategorie(self):
        s = _s(categories=["security"])
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "high", "h"))
        self.assertFalse(user_notify.chce_incident(s, "admin", "agent", "high", "h"))

    def test_clusters_a_info_jsou_infra(self):
        s = _s(categories=["infra"])
        for ch in ("clusters", "info", "general", "INFRA"):
            self.assertTrue(user_notify.chce_incident(s, "admin", ch, "medium", "h"), ch)

    def test_root_admin_i_superadmin(self):
        s = _s(categories=["root"])
        self.assertTrue(user_notify.chce_incident(s, "superadmin", "root", "high", "h"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "root", "high", "h"))

    def test_viewer_nedostane_nic(self):
        s = _s(categories=list(user_notify.KATEGORIE))
        self.assertFalse(user_notify.chce_incident(s, "viewer", "security", "critical", "h"))

    def test_minimalni_zavaznost(self):
        s = _s(categories=["security"], min_severity="high")
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "medium", "h"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "critical", "h"))

    def test_hosty_a_clustery(self):
        s = _s(categories=["agent"], hosts=["login*", "CLUSTER-A"])
        self.assertTrue(user_notify.chce_incident(s, "admin", "agent", "high", "login1"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "agent", "high", "node7", "cluster-a"))
        self.assertFalse(user_notify.chce_incident(s, "admin", "agent", "high", "node7", "other"))

    def test_tiche_hodiny_pres_pulnoc(self):
        s = _s(categories=["security"], quiet_from="22:00", quiet_to="07:00", quiet_allow_critical=True)
        noc, den = datetime(2026, 12, 3, 23, 30), datetime(2026, 12, 3, 12, 0)
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "high", "h", ted=noc))
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "critical", "h", ted=noc))
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "high", "h", ted=den))
        s2 = _s(categories=["security"], quiet_from="22:00", quiet_to="07:00", quiet_allow_critical=False)
        self.assertTrue(user_notify.chce_incident(s2, "admin", "security", "critical", "h", ted=noc),
                        "critical nesmi zapadnout ani v tichych hodinach")

    def test_ztlumeny_detektor(self):
        s = _s(categories=["security"], mute=["security:agent_root_session_monitor"])
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "high", "h",
                                                   plugin="agent_root_session_monitor"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "high", "h",
                                                  plugin="agent_ssh_keys"))

    def test_critical_projde_vzdy(self):
        """Ztlumeny detektor ani vypnuta kategorie nesmi spolknout critical."""
        s = _s(categories=[], mute=["security:agent_root_session_monitor"])
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "critical", "h",
                                                  plugin="agent_root_session_monitor"))

    def test_critical_respektuje_rozsah_a_viditelnost(self):
        s = _s(categories=["root"], hosts=["login*"])
        self.assertTrue(user_notify.chce_incident(s, "admin", "root", "critical", "login1"), "ROOT vidi i admin")
        self.assertFalse(user_notify.chce_incident(s, "superadmin", "security", "critical", "db1"), "mimo rozsah hostu")

    def test_mute_normalizace(self):
        self.assertEqual(_s(mute=["SECURITY:X", "neznama:y", "bez-dvojtecky"])["mute"], ["security:x"])

    def test_odvozeni_zavaznosti(self):
        self.assertEqual(user_notify.odvod_zavaznost("infra", "low"), "low")
        self.assertEqual(user_notify.odvod_zavaznost("infra", None, "CRITICAL"), "critical")
        self.assertEqual(user_notify.odvod_zavaznost("security"), "high")
        self.assertEqual(user_notify.odvod_zavaznost("infra"), "medium")


WH = "sentinel_abcdefgh12345678"


class TestUlozeni(_DB):
    def test_webhook_je_sifrovany_a_nevraci_se(self):
        out = user_notify.uloz("alice", "admin", {"ha_on": True, "ha_url": "https://ha.example.org",
                                                    "ha_webhook": WH})
        self.assertTrue(out["ha_webhook_set"])
        self.assertNotIn("ha_webhook", out)
        c = sqlite3.connect(self._tmp.name)
        raw = c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username='alice'").fetchone()
        c.close()
        self.assertNotIn(WH, raw[0] + raw[1], "ID webhooku lezi v DB citelne")
        self.assertEqual(user_notify._desifruj(raw[1]), WH)
        self.assertNotIn("ha_webhook", user_notify.nacti("alice"))

    def test_prazdne_id_ponecha_stavajici(self):
        base = {"ha_on": True, "ha_url": "https://ha.example.org", "ha_webhook": WH}
        user_notify.uloz("bob", "admin", base)
        user_notify.uloz("bob", "admin", {**base, "ha_webhook": ""})
        self.assertTrue(user_notify.nacti("bob")["ha_webhook_set"])
        user_notify.uloz("bob", "admin", {**base, "ha_on": False, "ha_webhook_clear": True})
        self.assertFalse(user_notify.nacti("bob")["ha_webhook_set"])

    def test_ha_bez_webhooku_neprojde(self):
        with self.assertRaises(ValueError):
            user_notify.uloz("c", "admin", {"ha_on": True, "ha_url": "https://x"})

    def test_spatne_id_neprojde(self):
        for spatne in ("kratke", "s mezerou 1234567890", "../../api/services/x"):
            with self.assertRaises(ValueError):
                user_notify.uloz("c", "admin", {"ha_on": True, "ha_url": "https://x", "ha_webhook": spatne})

    def test_validace(self):
        self.assertTrue(user_notify.chyby({"ha_on": True, "ha_url": "ftp://x"}))
        self.assertTrue(user_notify.chyby({"email_on": True, "email": "bez-zavinace"}))
        self.assertEqual(user_notify.chyby({"email_on": True, "email": "a@example.org"}), [])

    def test_posila_na_webhook_bez_tokenu_a_bez_presmerovani(self):
        with patch.object(user_notify.requests, "post") as post:
            post.return_value.status_code = 200
            user_notify.posli_ha("https://ha.example.org/", WH, "T", "B")
        url = post.call_args[0][0]
        kw = post.call_args[1]
        self.assertEqual(url, f"https://ha.example.org/api/webhook/{WH}")
        self.assertNotIn("Authorization", kw["headers"])
        self.assertFalse(kw["allow_redirects"])


class TestDoruceni(_DB):
    def _uzivatel(self, jmeno, role, **kw):
        base = {"ha_on": True, "ha_url": "https://ha.example.org/" + jmeno,
                "ha_webhook": WH, "categories": ["security"]}
        base.update(kw)
        user_notify.uloz(jmeno, role, base)

    def test_incident_dojde_kazdemu_jen_jednou(self):
        self._uzivatel("alice", "admin")
        self._uzivatel("bob", "admin", categories=["agent"])
        odeslano = []
        with patch.object(user_notify, "posli_ha", side_effect=lambda u, w, ti, bo: odeslano.append(u)), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("SEC|h|x", "security", "h", "utok")
            notifier.notify("SEC|h|x", "security", "h", "utok")   # throttle
        self.assertEqual(odeslano, ["https://ha.example.org/alice"], "bob security nechce, alice jen jednou")

    def test_report_jen_odberatelum_a_mailem(self):
        self._uzivatel("alice", "admin", reports=["daily"], email_on=True, email="a@example.org")
        self._uzivatel("bob", "admin", reports=[])
        maily, ha = [], []
        with patch.object(user_notify, "posli_email", side_effect=lambda a, ti, bo: maily.append(a)), \
             patch.object(user_notify, "posli_ha", side_effect=lambda *a: ha.append(a)), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("daily_report", "report", "sentinel", "text", kind="report:daily")
        self.assertEqual(maily, ["a@example.org"])
        self.assertEqual(ha, [], "report jde e-mailem, ne do HA, kdyz je e-mail zapnuty")

    def test_role_se_overuje_pri_odeslani(self):
        """Kdo uz neni admin, nedostava nic, i kdyz ma ulozene nastaveni."""
        self._uzivatel("alice", "admin")
        odeslano = []
        with patch.object(user_notify, "posli_ha", side_effect=lambda *a: odeslano.append(a)), \
             patch.object(user_notify, "_aktualni_role", return_value="viewer"), \
             patch.object(notifier, "_send_teams"):
            notifier.notify("SEC|h|y", "security", "h", "utok")
        self.assertEqual(odeslano, [])


class TestZahozeniTokenu(_DB):
    def test_stary_token_se_smaze_a_ha_vypne_jednou(self):
        c = sqlite3.connect(self._tmp.name)
        c.execute("INSERT INTO user_notify (username, role, settings, ha_token_enc, updated_at) "
                  "VALUES ('lukas','superadmin',?,?,datetime('now'))",
                  ('{"ha_on": true, "ha_url": "https://ha.example.org", "ha_service": "m"}',
                   user_notify._sifruj("STARY-LONG-LIVED-TOKEN")))
        c.commit(); c.close()
        self.assertEqual(user_notify.zahod_tokeny(), 1)
        s = user_notify.nacti("lukas")
        self.assertFalse(s["ha_on"])
        self.assertFalse(s["ha_webhook_set"])
        self.assertEqual(user_notify.prijemci("incident", "security", "critical", "h"), [])
        # podruhe uz nic — nove zadany webhook se nesmi smazat
        user_notify.uloz("lukas", "superadmin", {**s, "ha_on": True, "ha_webhook": WH})
        self.assertEqual(user_notify.zahod_tokeny(), 0)
        self.assertTrue(user_notify.nacti("lukas")["ha_webhook_set"])


class TestOdstraneneKanaly(unittest.TestCase):
    def test_v_kodu_nezustaly(self):
        src_dir = os.path.join(_ROOT, "sentinel")
        zakazane = ("_send_slack", "_send_pagerduty", "_send_ntfy", "_send_gotify", "_send_matrix",
                    "_send_discord", "_send_telegram", "_send_opsgenie", "_send_grafana_annotation",
                    "send_ha_alert", "send_ha_action", "SLACK_ENABLED", "PAGERDUTY_ENABLED",
                    "WEBHOOK_ENABLED", "HA_ENABLED", "/api/channels/notify")
        nalezy = []
        for koren, _, soubory in os.walk(src_dir):
            for f in soubory:
                if not f.endswith((".py", ".js", ".html")) or f.endswith(".min.js"):
                    continue
                with open(os.path.join(koren, f), encoding="utf-8", errors="ignore") as fh:
                    obsah = fh.read()
                nalezy += [f"{f}: {z}" for z in zakazane if z in obsah]
        self.assertEqual(nalezy, [])

    def test_jedna_cesta_odesilani(self):
        with open(os.path.join(_ROOT, "sentinel", "chat_service.py"), encoding="utf-8") as f:
            src = f.read()
        usek = src[src.index("def _send_notification"):]
        usek = usek[:usek.index("\n    def ", 10)]
        self.assertIn("notifier.notify", usek)
        self.assertNotIn("requests.post", usek)


if __name__ == "__main__":
    unittest.main()


class TestTriStavy(unittest.TestCase):
    """Zapnuto / jen critical / vypnuto — pro kategorii i detektor."""

    def _s(self, **kw):
        return user_notify._normalizuj({"categories": ["security"], **kw})

    def test_vypnuta_kategorie_neposle_ani_critical(self):
        s = self._s(categories_off=["infra"])
        self.assertFalse(user_notify.chce_incident(s, "admin", "icinga", "critical", "h"))

    def test_nezvolena_kategorie_posle_jen_critical(self):
        s = self._s()
        self.assertTrue(user_notify.chce_incident(s, "admin", "icinga", "critical", "h"))
        self.assertFalse(user_notify.chce_incident(s, "admin", "icinga", "high", "h"))

    def test_vypnuty_detektor_neposle_ani_critical(self):
        s = self._s(off=["infra:detector_icinga"])
        self.assertFalse(user_notify.chce_incident(s, "admin", "icinga", "critical", "h", plugin="detector_icinga"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "infra", "critical", "h", plugin="system_detector"),
                        "jiny detektor teze kategorie critical posila dal")

    def test_vypnuto_ma_prednost_pred_jen_critical(self):
        s = self._s(mute=["infra:x"], off=["infra:x"])
        self.assertEqual(s["mute"], [])
        self.assertEqual(s["off"], ["infra:x"])

    def test_kategorie_nemuze_byt_zapnuta_i_vypnuta(self):
        self.assertEqual(self._s(categories_off=["security", "infra"])["categories_off"], ["infra"])


class TestDenniSouhrn(_DB):
    def setUp(self):
        super().setUp()
        notifier._skupiny.clear()
        user_notify.uloz("alice", "admin", {"ha_on": True, "ha_url": "https://ha.example.org",
                                            "ha_webhook": WH, "categories": ["security"],
                                            "digest": ["security:fail2ban_honeypot"]})

    def _notify(self, sev, n=1):
        for i in range(n):
            notifier.notify(f"HP|{sev}|{i}", "security", "sentinel-alert", f"SSH hit {i}",
                            severity=sev, plugin="fail2ban_honeypot")

    def test_bezne_jde_do_souhrnu_ne_hned(self):
        hned = []
        with patch.object(user_notify, "posli_ha", side_effect=lambda *a: hned.append(a)), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 5)
        self.assertEqual(hned, [])
        c = sqlite3.connect(self._tmp.name)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM notify_digest").fetchone()[0], 5)
        c.close()

    def test_critical_jde_hned_i_v_souhrnu(self):
        hned = []
        with patch.object(user_notify, "posli_ha", side_effect=lambda *a: hned.append(a)), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("critical")
        self.assertEqual(len(hned), 1)

    def test_souhrn_odejde_jednou_zpravou_a_fronta_se_vyprazdni(self):
        with patch.object(user_notify, "posli_ha"), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 7)
        poslano = []
        with patch.object(user_notify, "posli_ha", side_effect=lambda u, w, ti, bo: poslano.append((ti, bo))):
            self.assertEqual(user_notify.odesli_souhrny(), 1)
        self.assertEqual(len(poslano), 1)
        self.assertIn("7 hlášení", poslano[0][0])
        self.assertIn("Honeypot ×7", poslano[0][1])
        self.assertEqual(user_notify.odesli_souhrny(), 0, "fronta se vyprazdnila")

    def test_selhane_odeslani_zustane_ve_fronte(self):
        with patch.object(user_notify, "posli_ha"), \
             patch.object(user_notify, "_aktualni_role", side_effect=lambda u, r: r), \
             patch.object(notifier, "_send_teams"):
            self._notify("high", 2)
        with patch.object(user_notify, "posli_ha", side_effect=RuntimeError("HA nedostupny")):
            self.assertEqual(user_notify.odesli_souhrny(), 0)
        c = sqlite3.connect(self._tmp.name)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM notify_digest").fetchone()[0], 2)
        c.close()

    def test_jeden_stav_na_detektor(self):
        s = user_notify._normalizuj({"digest": ["security:x", "security:y"], "mute": ["security:x"]})
        self.assertEqual(s["digest"], ["security:y"])


class TestMojeServery(unittest.TestCase):
    """Pravidla pro vlastni servery maji prednost; ostatni lze omezit zavaznosti."""

    def _s(self, **kw):
        base = {"categories": ["security"], "min_severity": "low"}
        base.update(kw)
        return user_notify._normalizuj(base)

    def test_muj_server_vlastni_kategorie(self):
        s = self._s(servers=[{"pattern": "web-*", "categories": ["infra"], "min_severity": "medium"}])
        self.assertTrue(user_notify.chce_incident(s, "admin", "infra", "medium", "web-01"))
        self.assertFalse(user_notify.chce_incident(s, "admin", "infra", "low", "web-01"), "pod min. zavaznosti")
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "high", "web-01"), "jine kategorie")
        self.assertFalse(user_notify.chce_incident(s, "admin", "infra", "medium", "db-01"), "ostatni: vychozi")

    def test_ostatni_jen_od_high(self):
        s = self._s(others_min_severity="high")
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "medium", "db-01"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "high", "db-01"))
        self.assertTrue(user_notify.chce_incident(s, "admin", "infra", "critical", "db-01"), "critical vzdy")

    def test_prazdne_kategorie_pravidla_jako_vychozi(self):
        s = self._s(servers=[{"pattern": "web-01", "categories": [], "min_severity": "low"}],
                    others_min_severity="critical")
        self.assertTrue(user_notify.chce_incident(s, "admin", "security", "low", "web-01"))
        self.assertFalse(user_notify.chce_incident(s, "admin", "security", "high", "db-01"))

    def test_udrzba_na_mem_serveru_hned(self):
        s = self._s(servers=[{"pattern": "web-*", "categories": ["maintenance"]}])
        self.assertTrue(user_notify.chce_incident(s, "admin", "maintenance", "low", "web-02"))
        self.assertFalse(user_notify.chce_do_souhrnu(s, "admin", "maintenance", "low", "web-02", plugin="x"))

    def test_normalizace(self):
        s = self._s(servers=[{"pattern": "  ", "categories": ["x"]}, {"pattern": "a", "categories": ["nesmysl", "infra"],
                    "min_severity": "neco"}], others_min_severity="zle")
        self.assertEqual(s["servers"], [{"pattern": "a", "categories": ["infra"], "min_severity": "low"}])
        self.assertEqual(s["others_min_severity"], "")
