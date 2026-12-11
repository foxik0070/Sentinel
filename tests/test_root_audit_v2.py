"""Root audit: udaje o prihlaseni od agenta 041, osoba, skok, historie s filtry."""
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, root_audit, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

MSG = "🟢 [ACTIVE] pts/0 from 10.0.131.27 (since 2026-12-09 06:10) | 🟢 [ACTIVE] pts/1 from 203.0.113.9 (since 2026-12-09 07:00)"
SESSIONS = [{"tty": "pts/0", "ip": "10.0.131.27", "since": "2026-12-09 06:10", "auth": "publickey",
             "key_type": "RSA", "key_fp": "SHA256:bbbb", "key_owner": "Jan Novak (laptop)", "key_account": "root"},
            {"tty": "pts/1", "ip": "203.0.113.9", "since": "2026-12-09 07:00", "auth": "password"}]


def _info(ip, cekat=False):
    return {"10.0.131.27": {"type": "internal", "ptr": "mgmt1.example.com"},
            "203.0.113.9": {"type": "public", "country": "DE"}}.get(ip)


class TestRootAudit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        cls.k_admin = state.create_api_key('ra-admin', 'write', None, 'tester')
        cls.k_read = state.create_api_key('ra-read', 'read', None, 'tester')
        now = datetime.now(timezone.utc).isoformat()
        with state.db_lock:
            conn = state._get_conn()
            try:
                s = state.merge_root_sessions(state.parse_root_sessions(MSG), SESSIONS)
                state.reconcile_root_sessions(conn, "login1.example.com", s, now)
                conn.commit()
            finally:
                conn.close()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        os.unlink(cls._tmp)

    def setUp(self):
        self._p = mock.patch("sentinel.adresy.info", side_effect=_info)
        self._p.start()
        self._j = mock.patch.object(config, "ROOT_AUDIT_JUMP_HOSTS", ["mgmt*.example.com"])
        self._j.start()

    def tearDown(self):
        self._p.stop()
        self._j.stop()

    def _h(self, k):
        return {"X-API-Key": k}

    def test_viewer_nesmi(self):
        self.assertEqual(self.client.get('/api/root_audit/history', headers=self._h(self.k_read)).status_code, 403)

    def test_prehled_nese_osobu_klic_skok(self):
        d = self.client.get('/api/root_audit?format=v2', headers=self._h(self.k_admin)).get_json()
        podle = {r["tty"]: r for r in d["rows"]}
        a, b = podle["pts/0"], podle["pts/1"]
        self.assertEqual(a["osoba"], {"kind": "key", "label": "Jan Novak (laptop)"})
        self.assertEqual(a["key_fp"], "SHA256:bbbb")
        self.assertEqual(a["jump"], "mgmt1.example.com")
        self.assertFalse(a["external"])
        self.assertEqual(b["osoba"]["kind"], "password")
        self.assertTrue(b["external"])

    def test_stary_tvar_odpovedi(self):
        d = self.client.get('/api/root_audit', headers=self._h(self.k_admin)).get_json()
        self.assertIsInstance(d, list)
        self.assertIn("auth_method", d[0])

    def test_historie_filtry_a_strankovani(self):
        g = lambda q: self.client.get('/api/root_audit/history?' + q, headers=self._h(self.k_admin)).get_json()
        self.assertEqual(g("externi=1")["total"], 1)
        self.assertEqual(g("osoba=novak")["rows"][0]["tty"], "pts/0")
        self.assertEqual(g("q=mgmt1")["total"], 1)
        d = g("limit=1&offset=1")
        self.assertEqual((d["total"], len(d["rows"])), (2, 1))

    def test_bez_dat_od_noveho_agenta(self):
        r = root_audit.obohat({"ip": "10.9.9.9", "key_owner": None, "key_fp": None, "auth_method": None})
        self.assertEqual(r["osoba"]["kind"], "unknown")


if __name__ == '__main__':
    unittest.main()


class TestCasBezRoku(unittest.TestCase):
    def test_debian13_who(self):
        from sentinel.state_agents import _normalize_since
        from datetime import datetime as _d
        r = _normalize_since("Dec  9 17:18", "FALLBACK")
        self.assertTrue(r.endswith("-12-09T17:18:00"))
        self.assertEqual(_normalize_since("nesmysl", "FALLBACK"), "FALLBACK")


class TestOverwatchHlasice(unittest.TestCase):
    def test_odvozeni_z_uzlu(self):
        import tempfile, threading
        from sentinel import state_overwatch
        tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False); tmp.close()
        orig = state.DB_FILE; state.DB_FILE = tmp.name
        try:
            state._local = threading.local(); state.init_db()
            state_overwatch.save_nodes("c1", [{"uzel": "n1", "stav": "idle"}, {"uzel": "n2", "stav": "down", "duvod": "x"}],
                                       reported_by="mgmt1")
            r = state_overwatch.reporters()
            self.assertEqual(len(r), 1)
            self.assertEqual((r[0]["host"], r[0]["cluster"], r[0]["uzlu"], r[0]["online"]), ("mgmt1", "c1", 2, True))
            # A reporter without a node inventory (agent ingest, kind overwatch) is listed too.
            state.register_new_agent("srv-hlasic", "t" * 64, category="overwatch")
            state.update_agent_heartbeat("srv-hlasic")
            hosts = {x["host"]: x for x in state_overwatch.reporters()}
            self.assertTrue(hosts["srv-hlasic"]["online"])
            self.assertEqual(hosts["srv-hlasic"]["uzlu"], 0)
        finally:
            state.DB_FILE = orig; os.unlink(tmp.name)
