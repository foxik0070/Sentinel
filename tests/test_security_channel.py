"""Bezpecnostni kanal: nezavira se sam a ma trvalou historii.

Duvod: "utok prestal" neni "utok nebyl". Driv staci, aby zdroj poslal OK,
a issue se SMAZALA (mark_resolved maze radek po archivaci). Stopa pak zustala
jen v issue_history, ktera je v teze databazi a proreza se po 90 dnech.
"""
import json
import os
import tempfile
import threading
import unittest

from sentinel import config, state, state_issues


class TestNezavirtSeSam(unittest.TestCase):
    def setUp(self):
        # Vlastni databaze na kazdy test. Bez toho zalozeni issue zavisi na
        # tom, kam DB_FILE nasmerovaly predchozi testy — v plne sade pak
        # radek nevznikl a test padal na chybejicim logu misto na veci.
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state._local = threading.local()
        state.init_db()

        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        state.DB_FILE = self._orig_db
        state._local = threading.local()
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        for cesta in (self._tmp.name, self._log):
            try:
                os.unlink(cesta)
            except OSError:
                pass

    def _zaloz(self, key, channel):
        ok = state.save_problem(key, {
            "status": "WARNING",
            "channel_type": channel,
            "host": "pokusny-host",
            "last_line": "neco podezreleho",
            "plugin_name": "test_check",
            "details": {},
        })
        self.assertTrue(ok, f"issue {key} se nezalozila, test by meril neco jineho")

    def test_security_zustava_aktivni(self):
        key = "AGENT|pokusny-host|security_check"
        self._zaloz(key, "security")
        self.assertTrue(state.mark_security_cleared(key, message="uz to neni videt"))

        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT status, cleared_at FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row, "bezpecnostni issue se smazala, nemela")
        self.assertIsNotNone(row[1], "cleared_at se nenastavil")

    def test_bezny_kanal_se_zavira_jako_driv(self):
        key = "AGENT|pokusny-host|obycejny_check"
        self._zaloz(key, "agent")
        state.mark_resolved(key, reason="agent_report_ok")
        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT 1 FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        self.assertIsNone(row, "bezny kanal se ma dal zavirat automaticky")

    def test_opakovane_oznaceni_nepise_duplikat(self):
        key = "AGENT|pokusny-host|security_opak"
        self._zaloz(key, "security")
        state.mark_security_cleared(key)
        state.mark_security_cleared(key)
        radky = [json.loads(r) for r in open(self._log, encoding="utf-8")
                 if r.strip()]
        cleared = [r for r in radky if r["event"] == "cleared" and r["key"] == key]
        self.assertEqual(len(cleared), 1, f"cleared se zapsal vicekrat: {cleared}")


class TestTrvalaHistorie(unittest.TestCase):
    def setUp(self):
        # Vlastni databaze na kazdy test. Bez toho zalozeni issue zavisi na
        # tom, kam DB_FILE nasmerovaly predchozi testy — v plne sade pak
        # radek nevznikl a test padal na chybejicim logu misto na veci.
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        state._local = threading.local()
        state.init_db()

        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        state.DB_FILE = self._orig_db
        state._local = threading.local()
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        for cesta in (self._tmp.name, self._log):
            try:
                os.unlink(cesta)
            except OSError:
                pass

    def test_zapise_jeden_json_radek(self):
        self.assertTrue(state.log_security_event(
            "KLIC|1", "new", host="h1", message="zprava", channel="security"))
        radky = [r for r in open(self._log, encoding="utf-8") if r.strip()]
        self.assertEqual(len(radky), 1)
        z = json.loads(radky[0])
        self.assertEqual(z["event"], "new")
        self.assertEqual(z["host"], "h1")
        self.assertIn("ts", z)

    def test_historie_prezije_smazani_issue(self):
        """Jadro pozadavku: stopa nesmi zmizet s issue."""
        key = "AGENT|pokusny-host|security_mazani"
        state.save_problem(key, {
            "status": "CRITICAL", "channel_type": "security",
            "host": "pokusny-host", "last_line": "zavazny nalez",
            "plugin_name": "test_check", "details": {},
        })
        state.mark_resolved(key, reason="manual", resolved_by="clovek")

        conn = state._get_conn()
        try:
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM problems WHERE key=?", (key,)).fetchone())
        finally:
            conn.close()

        radky = [json.loads(r) for r in open(self._log, encoding="utf-8")
                 if r.strip()]
        resolved = [r for r in radky if r["key"] == key and r["event"] == "resolved"]
        self.assertEqual(len(resolved), 1,
                         "zavreni bezpecnostniho nalezu se nezapsalo do historie")
        self.assertEqual(resolved[0].get("actor"), "clovek")

    def test_nezapisovatelna_cesta_nespadne(self):
        """Selhani zapisu nesmi shodit ingest — vraci se False."""
        config.SECURITY_LOG_FILE = "/proc/nelze/zapsat/security.log"
        self.assertFalse(state.log_security_event("KLIC|2", "new"))


class TestZapisAutomatickehoZasahu(unittest.TestCase):
    """Zasah playbooku musi byt dohledatelny i mimo issue.

    Uzamceny uzivatel zavola supportu a ten potrebuje vedet, co se stalo
    a cim to vratit. Issue muze byt mezitim zavrena nebo smazana, takze
    zasah jde do trvale historie zvlast, s odkazem na undo skript.

    Je to kontrola ZDROJE, ne chovani za behu: cela cesta ingestu vyzaduje
    registrovaneho agenta a autentizaci, coz je na tohle tvrzeni neumerne.
    """

    def setUp(self):
        import os
        self.src = open(os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "sentinel", "routes", "agents.py"), encoding="utf-8").read()

    def test_zasah_se_zapisuje_vlastni_udalosti(self):
        self.assertIn("'auto_response'", self.src)
        usek = self.src[self.src.index("_ar = alert.get(\"auto_response\")"):]
        usek = usek[:usek.index("state.log_security_event(\n                            unique_key, 'new'")]
        self.assertIn("log_security_event", usek,
                      "provedeny zasah se nezapisuje do trvale historie")
        for pole in ('"playbook"', '"trigger"', '"user"', '"steps"', '"undo"'):
            self.assertIn(pole, usek, f"v zapisu chybi {pole}")

    def test_odmitnuty_zasah_se_zaznamena_taky(self):
        """Proc se NEzasahlo je pri vysetrovani stejne dulezite."""
        self.assertIn("auto_response_refused", self.src)


class TestUtlumeniOpakovani(unittest.TestCase):
    """Opakovane potvrzeni tehoz nalezu nesmi zaplavit trvalou historii.

    Bez utlumeni zapisoval kazdy cyklus zdroje dalsi radek o temze nalezu:
    na jedne instanci to bylo 6 354 z 6 373 zaznamu, takze vznik, utichnuti
    a zavreni se v tom utopily.
    """

    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log
        state_issues._SECURITY_REPEAT_LAST.clear()

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        state_issues._SECURITY_REPEAT_LAST.clear()
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _radky(self):
        try:
            return [json.loads(r) for r in open(self._log, encoding="utf-8") if r.strip()]
        except FileNotFoundError:
            return []

    def test_stejne_opakovani_se_zapise_jen_raz(self):
        for _ in range(50):
            state.log_security_event("K|1", "repeat", message="stale totez")
        self.assertEqual(len(self._radky()), 1,
                         "opakovani se zapsalo vicekrat nez jednou")

    def test_zmena_textu_se_zapise(self):
        state.log_security_event("K|1", "repeat", message="prvni")
        state.log_security_event("K|1", "repeat", message="druhy")
        self.assertEqual(len(self._radky()), 2)

    def test_po_uplynuti_intervalu_se_zapise(self):
        state.log_security_event("K|1", "repeat", message="totez")
        # posuneme cas posledniho zapisu do minulosti
        txt, _ = state_issues._SECURITY_REPEAT_LAST["K|1"]
        state_issues._SECURITY_REPEAT_LAST["K|1"] = (txt, 0)
        state.log_security_event("K|1", "repeat", message="totez")
        self.assertEqual(len(self._radky()), 2)

    def test_ostatni_udalosti_se_netlumi(self):
        """Vznik, utichnuti a zavreni musi projit vzdy."""
        for ev in ("new", "cleared", "resolved", "auto_response"):
            state.log_security_event("K|1", ev, message="totez")
            state.log_security_event("K|1", ev, message="totez")
        self.assertEqual(len(self._radky()), 8)

    def test_rozdilne_klice_se_netlumi_navzajem(self):
        state.log_security_event("K|1", "repeat", message="totez")
        state.log_security_event("K|2", "repeat", message="totez")
        self.assertEqual(len(self._radky()), 2)


if __name__ == "__main__":
    unittest.main()
