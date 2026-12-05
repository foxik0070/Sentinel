"""Forenzni casova osa a cteni trvale bezpecnostni historie."""
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from sentinel import config, state, state_base, state_forensics

# Unikatni jmeno stroje: databazi sdilime s ostatnimi testy, takze presne
# pocty nad celou tabulkou by zavisely na poradi testu. Tvrdime proto jen
# o vlastnich radcich.
HOST = "forensic-test-host"


def _reset_conn_cache():
    state_base._local = threading.local()


def _ted(minus_hodin=0):
    return (datetime.now(timezone.utc) - timedelta(hours=minus_hodin)).isoformat()


class TestCasovaOsa(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self._tmp.close()
        self._orig_db = state.DB_FILE
        state.DB_FILE = self._tmp.name
        _reset_conn_cache()
        state.init_db()
        conn = state._get_conn()
        try:
            conn.execute(
                "INSERT INTO root_audit (server, ip, connected_at, is_active, tty, origin)"
                " VALUES (?,?,?,?,?,?)",
                (HOST, "10.0.0.9", _ted(1), 1, "pts/0", "ssh"))
            conn.execute(
                "INSERT INTO issue_history (key, channel_type, host, plugin_name,"
                " last_line, first_seen, last_seen, resolved_at, resolve_reason, resolved_by)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (f"AGENT|{HOST}|sec", "security", HOST, "sec_check",
                 "podezrela aktivita", _ted(3), _ted(2), _ted(2), "manual", "clovek"))
            conn.execute(
                "INSERT INTO user_audit (username, auth_source, first_seen, last_login,"
                " last_ip, login_count, online_seconds) VALUES (?,?,?,?,?,?,?)",
                ("nekdo", "ldap", _ted(50), _ted(2), "10.0.0.5", 3, 100))
            conn.commit()
        finally:
            conn.close()

    def tearDown(self):
        state.DB_FILE = self._orig_db
        _reset_conn_cache()
        os.unlink(self._tmp.name)

    def test_slouci_vice_zdroju_chronologicky(self):
        osa = state_forensics.forensic_timeline(hours=24)
        osa = [u for u in osa if u["host"] in (HOST, "")]
        zdroje = {u["source"] for u in osa}
        self.assertIn("root", zdroje)
        self.assertIn("issues", zdroje)
        self.assertIn("logins", zdroje)
        casy = [u["ts"] for u in osa]
        self.assertEqual(casy, sorted(casy, reverse=True),
                         "osa neni serazena od nejnovejsiho")

    def test_filtr_podle_hosta(self):
        osa = state_forensics.forensic_timeline(host=HOST, hours=24)
        for u in osa:
            if u["source"] in ("root", "issues"):
                self.assertEqual(u["host"], HOST)
        self.assertEqual(state_forensics.forensic_timeline(host="jiny", hours=24,
                                                           sources=("root",)), [])

    def test_okno_vyradi_stare(self):
        """Udalost 2 h stara nesmi byt v jednohodinovem okne."""
        osa = state_forensics.forensic_timeline(host=HOST, hours=1,
                                                sources=("issues",))
        self.assertEqual(osa, [])

    def test_vyber_zdroju(self):
        osa = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("root",))
        self.assertTrue(osa)
        self.assertEqual({u["source"] for u in osa}, {"root"})

    def test_bezpecnostni_issue_ma_vyssi_zavaznost(self):
        osa = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("issues",))
        self.assertEqual(osa[0]["severity"], "warning",
                         "zavrena bezpecnostni issue ma byt odlisena")

    def test_trvajici_root_relace_je_oznacena(self):
        osa = state_forensics.forensic_timeline(host=HOST, hours=24,
                                                sources=("root",))
        self.assertIn("TRVA", osa[0]["detail"])

    def test_souhrn_pocita_po_zdrojich(self):
        s = state_forensics.forensic_summary(host=HOST, hours=24)
        self.assertEqual(s["counts"].get("root"), 1)
        self.assertEqual(s["counts"].get("issues"), 1)


class TestCteniBezpecnostniHistorie(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _zapis(self, polozky):
        with open(self._log, "w", encoding="utf-8") as f:
            for p in polozky:
                f.write(json.dumps(p) + "\n")

    def test_chybejici_soubor_nepadne(self):
        v = state_forensics.read_security_log()
        self.assertFalse(v["exists"])
        self.assertEqual(v["events"], [])

    def test_cte_od_konce(self):
        self._zapis([{"event": "new", "key": f"K{i}", "host": "h"} for i in range(5)])
        v = state_forensics.read_security_log(limit=2)
        self.assertEqual([e["key"] for e in v["events"]], ["K4", "K3"])
        self.assertEqual(v["total_lines"], 5)

    def test_filtry(self):
        self._zapis([
            {"event": "new", "key": "A", "host": "h1"},
            {"event": "cleared", "key": "B", "host": "h2"},
            {"event": "new", "key": "C", "host": "h2"},
        ])
        self.assertEqual(
            [e["key"] for e in state_forensics.read_security_log(host="h2")["events"]],
            ["C", "B"])
        self.assertEqual(
            [e["key"] for e in state_forensics.read_security_log(event="new")["events"]],
            ["C", "A"])

    def test_poskozeny_radek_se_preskoci(self):
        with open(self._log, "w", encoding="utf-8") as f:
            f.write('{"event":"new","key":"A"}\n')
            f.write('tohle neni json\n')
            f.write('{"event":"new","key":"B"}\n')
        v = state_forensics.read_security_log()
        self.assertEqual([e["key"] for e in v["events"]], ["B", "A"])


if __name__ == "__main__":
    unittest.main()


class TestAutomatickeReakce(unittest.TestCase):
    """Zasahy playbooku, provedene i odmitnute.

    V rezimu dry_run je odmitnuty zasah JEDINY zaznam o tom, co by se bylo
    stalo — kdyby ho pohled zahazoval, dry_run by nebyl k nicemu.
    """

    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def _zapis(self, polozky):
        with open(self._log, "w", encoding="utf-8") as f:
            for p in polozky:
                f.write(json.dumps(p) + "\n")

    def test_provedeny_zasah(self):
        self._zapis([{"ts": _ted(), "event": "auto_response", "key": "K1",
                      "host": "h1", "user": "pokusny", "playbook": "compromised_account",
                      "trigger": "persistence:authorized_keys",
                      "steps": ["lock_shell"], "undo": "/var/lib/sentinel/odemkni.sh",
                      "message": "zasah"}])
        v = state_forensics.auto_responses()
        self.assertEqual(v['count'], 1)
        z = v['items'][0]
        self.assertTrue(z['executed'])
        self.assertEqual(z['user'], 'pokusny')
        self.assertIn('odemkni', z['undo'])

    def test_odmitnuty_zasah_se_zobrazi(self):
        self._zapis([{"ts": _ted(), "event": "repeat", "key": "K1", "host": "h1",
                      "message": "nalez", "auto_response_refused": "rezim dry_run"}])
        v = state_forensics.auto_responses()
        self.assertEqual(v['count'], 1)
        self.assertFalse(v['items'][0]['executed'])
        self.assertIn('dry_run', v['items'][0]['refused'])

    def test_u_odmitnuteho_je_videt_co_by_se_stalo(self):
        """V dry_run je to jediny zaznam o tom, co by zasah udelal.

        Bez uctu a kroku by z pohledu slo vycist jen "nic se nestalo",
        coz je presne ta informace, ktera k nicemu neni.
        """
        self._zapis([{
            "ts": _ted(), "event": "repeat", "key": "K1", "host": "h1",
            "message": "zmenily se klice uctu pokusny",
            "auto_response_refused": "rezim dry_run, nic se nespousti",
            "auto_response_plan": {
                "playbook": "compromised_account",
                "trigger": "persistence:authorized_keys",
                "user": "pokusny",
                "steps": ["lock_shell", "kill_user_processes"],
                "would": ["lock_shell", "kill_user_processes"],
                "skipped": ["zadne aktivni sezeni, neni co zablokovat"],
            }}])
        z = state_forensics.auto_responses()['items'][0]
        self.assertEqual(z['user'], 'pokusny')
        self.assertEqual(z['trigger'], 'persistence:authorized_keys')
        self.assertIn('lock_shell', z['steps'])
        self.assertTrue(z['skipped'])
        self.assertIn('klice uctu', z['detail'], 'nalez samotny chybi')

    def test_odmitnuty_bez_planu_nespadne(self):
        """Starsi zaznamy plan neobsahuji."""
        self._zapis([{"ts": _ted(), "event": "repeat", "key": "K1", "host": "h1",
                      "auto_response_refused": "rezim dry_run"}])
        z = state_forensics.auto_responses()['items'][0]
        self.assertIsNone(z['user'])
        self.assertEqual(z['steps'], [])

    def test_bezne_zaznamy_se_nepletou(self):
        self._zapis([{"ts": _ted(), "event": "new", "key": "K1", "host": "h1",
                      "message": "nalez"}])
        self.assertEqual(state_forensics.auto_responses()['count'], 0)

    def test_filtr_podle_hosta(self):
        self._zapis([
            {"ts": _ted(), "event": "auto_response", "key": "K1", "host": "h1"},
            {"ts": _ted(), "event": "auto_response", "key": "K2", "host": "h2"},
        ])
        self.assertEqual(state_forensics.auto_responses(host='h2')['count'], 1)


class TestHledaniNapric(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log
        with open(self._log, "w", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _ted(), "event": "new", "key": "K1",
                                "host": "hledany-host", "message": "nalez"}) + "\n")

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def test_najde_v_bezpecnostni_historii(self):
        v = state_forensics.search_all('hledany-host')
        self.assertGreaterEqual(v['total'], 1)
        self.assertIn('seclog', v['sources'])

    def test_prazdny_vyraz_nehleda(self):
        v = state_forensics.search_all('')
        self.assertEqual(v['total'], 0)
        self.assertEqual(v['sources'], {})

    def test_nenalezeno(self):
        self.assertEqual(state_forensics.search_all('necoco-neexistuje')['total'], 0)

    def test_nerozlisuje_velikost(self):
        self.assertGreaterEqual(state_forensics.search_all('HLEDANY-HOST')['total'], 1)


class TestExportIncidentu(unittest.TestCase):
    def setUp(self):
        self._log = tempfile.mktemp(suffix=".log")
        self._orig = getattr(config, "SECURITY_LOG_FILE", None)
        config.SECURITY_LOG_FILE = self._log

    def tearDown(self):
        if self._orig is not None:
            config.SECURITY_LOG_FILE = self._orig
        try:
            os.unlink(self._log)
        except OSError:
            pass

    def test_obsahuje_vsechny_casti(self):
        b = state_forensics.incident_bundle(hours=24)
        for k in ('generated', 'window_hours', 'host', 'summary',
                  'timeline', 'security_log', 'auto_responses'):
            self.assertIn(k, b, f"v exportu chybi {k}")

    def test_souhrn_pocita(self):
        b = state_forensics.incident_bundle(hours=24)
        self.assertIn('timeline_events', b['summary'])
        self.assertIn('by_source', b['summary'])

    def test_je_serializovatelny(self):
        """Export jde primo do souboru, takze musi jit prevest na JSON."""
        json.dumps(state_forensics.incident_bundle(hours=1), ensure_ascii=False)
