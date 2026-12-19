"""Root audit: login details from agent 041, person, jump host, history with filters."""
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


def _info(ip, wait=False):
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
        self._p = mock.patch("sentinel.address_info.info", side_effect=_info)
        self._p.start()
        self._j = mock.patch.object(config, "ROOT_AUDIT_JUMP_HOSTS", ["mgmt*.example.com"])
        self._j.start()

    def tearDown(self):
        self._p.stop()
        self._j.stop()

    def _h(self, k):
        return {"X-API-Key": k}

    def test_viewer_forbidden(self):
        self.assertEqual(self.client.get('/api/root_audit/history', headers=self._h(self.k_read)).status_code, 403)

    def test_overview_carries_person_key_jump(self):
        d = self.client.get('/api/root_audit?format=v2', headers=self._h(self.k_admin)).get_json()
        by_tty = {r["tty"]: r for r in d["rows"]}
        a, b = by_tty["pts/0"], by_tty["pts/1"]
        self.assertEqual(a["osoba"], {"kind": "key", "label": "Jan Novak (laptop)"})
        self.assertEqual(a["key_fp"], "SHA256:bbbb")
        self.assertEqual(a["jump"], "mgmt1.example.com")
        self.assertFalse(a["external"])
        self.assertEqual(b["osoba"]["kind"], "password")
        self.assertTrue(b["external"])

    def test_v2_carries_real_session_count_per_machine(self):
        # The list is capped per machine, the machine view needs the real count.
        d = self.client.get('/api/root_audit?format=v2', headers=self._h(self.k_admin)).get_json()
        totals = d["server_totals"]
        for server, n in totals.items():
            self.assertGreaterEqual(n, sum(1 for r in d["rows"] if r["server"] == server))
        self.assertEqual(sum(totals.values()), d["total"])

    def test_old_response_shape(self):
        d = self.client.get('/api/root_audit', headers=self._h(self.k_admin)).get_json()
        self.assertIsInstance(d, list)
        self.assertIn("auth_method", d[0])

    def test_history_filters_and_paging(self):
        g = lambda q: self.client.get('/api/root_audit/history?' + q, headers=self._h(self.k_admin)).get_json()
        self.assertEqual(g("externi=1")["total"], 1)
        self.assertEqual(g("osoba=novak")["rows"][0]["tty"], "pts/0")
        self.assertEqual(g("q=mgmt1")["total"], 1)
        d = g("limit=1&offset=1")
        self.assertEqual((d["total"], len(d["rows"])), (2, 1))

    def test_without_data_from_new_agent(self):
        r = root_audit.enrich({"ip": "10.9.9.9", "key_owner": None, "key_fp": None, "auth_method": None})
        self.assertEqual(r["osoba"]["kind"], "unknown")


    def test_people_groups_recent_and_rest(self):
        # One person: 1 active + 5 ended sessions -> active + the last 3 ended shown, 2 hidden.
        with state.db_lock:
            conn = state._get_conn()
            try:
                conn.execute("INSERT INTO root_audit (server, ip, tty, connected_at, is_active, origin, key_fp, key_owner) "
                             "VALUES ('p.example.com', '10.0.0.9', 'pts/9', '2026-12-10T08:00:00', 1, 'agent', 'SHA256:pp', 'Eva (pc)')")
                for i in range(5):
                    conn.execute("INSERT INTO root_audit (server, ip, tty, connected_at, disconnected_at, is_active, origin, "
                                 "key_fp, key_owner) VALUES ('p.example.com', '10.0.0.9', 'pts/9', ?, ?, 0, 'agent', "
                                 "'SHA256:pp', 'Eva (pc)')", (f"2026-12-0{i + 1}T08:00:00", f"2026-12-0{i + 1}T09:00:00"))
                conn.commit()
            finally:
                conn.close()
        try:
            d = self.client.get("/api/root_audit/people", headers=self._h(self.k_admin)).get_json()
            eva = [p for p in d["people"] if p["osoba"]["label"] == "Eva (pc)"][0]
            self.assertEqual((eva["total"], eva["active"], len(eva["rows"]), eva["hidden"]), (6, 1, 4, 2))
            self.assertEqual([r["connected_at"][:10] for r in eva["rows"]],
                             ["2026-12-10", "2026-12-05", "2026-12-04", "2026-12-03"])
            self.assertEqual(eva["key"], "key|Eva (pc)")
            # Full history of exactly this person.
            h = self.client.get("/api/root_audit/history?person=key|Eva%20(pc)&limit=50",
                                headers=self._h(self.k_admin)).get_json()
            self.assertEqual(h["total"], 6)
            self.assertEqual(self.client.get("/api/root_audit/people", headers=self._h(self.k_read)).status_code, 403)
        finally:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    conn.execute("DELETE FROM root_audit WHERE server = 'p.example.com'")
                    conn.commit()
                finally:
                    conn.close()

    def test_address_note_keeps_login_time(self):
        # The agent puts "(no PTR)" / "(name)" between the IP and "(since ...)". The login
        # time used to be lost there, so every report closed the session and opened a new one.
        msg = ("🟢 [ACTIVE] pts/7 from 10.0.131.28 (no PTR) (since 2026-12-14 11:50) | "
               "🟢 [ACTIVE] pts/8 from 10.0.0.5 (h.example, PTR mismatch) (since 2026-12-14 12:00)")
        s = state.parse_root_sessions(msg)
        self.assertEqual([x["since"] for x in s], ["2026-12-14 11:50", "2026-12-14 12:00"])
        with state.db_lock:
            conn = state._get_conn()
            try:
                for t in ("2026-12-14T11:00:00+00:00", "2026-12-14T11:01:10+00:00", "2026-12-14T11:02:20+00:00"):
                    state.reconcile_root_sessions(conn, "poll.example.com", s, t)
                conn.commit()
                n = conn.execute("SELECT COUNT(*) FROM root_audit WHERE server = 'poll.example.com'").fetchone()[0]
                start = conn.execute("SELECT connected_at FROM root_audit WHERE server = 'poll.example.com' "
                                     "AND tty = 'pts/7'").fetchone()[0]
                conn.execute("DELETE FROM root_audit WHERE server = 'poll.example.com'")
                conn.commit()
            finally:
                conn.close()
        self.assertEqual(n, 2)
        self.assertEqual(start, "2026-12-14T11:50:00")

    def test_finding_text_names_the_person(self):
        from sentinel import finding_text
        key = "AGENT|login1.example.com|agent_security_root_monitor"
        cs = finding_text.text(MSG, "cs", key=key)
        en = finding_text.text(MSG, "en", key=key)
        self.assertIn("Klíč: Jan Novak (laptop)", cs)
        self.assertIn("Přihlášení heslem", cs)
        self.assertIn("Key: Jan Novak (laptop)", en)
        # A single session (no " | ") is named as well.
        one = finding_text.text(MSG.split(" | ")[0], "en", key=key)
        self.assertIn("Key: Jan Novak (laptop)", one)
        # Without the root monitor key nothing is looked up.
        self.assertNotIn("Key:", finding_text.text(MSG.split(" | ")[0], "en"))


class TestTimeWithoutYear(unittest.TestCase):
    def test_debian13_who(self):
        from sentinel.state_agents import _normalize_since
        from datetime import datetime as _d
        r = _normalize_since("Dec  9 17:18", "FALLBACK")
        self.assertTrue(r.endswith("-12-09T17:18:00"))
        self.assertEqual(_normalize_since("nonsense", "FALLBACK"), "FALLBACK")


class TestOverwatchReporters(unittest.TestCase):
    def test_derived_from_nodes(self):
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
            state.register_new_agent("srv-reporter", "t" * 64, category="overwatch")
            state.update_agent_heartbeat("srv-reporter")
            hosts = {x["host"]: x for x in state_overwatch.reporters()}
            self.assertTrue(hosts["srv-reporter"]["online"])
            self.assertEqual(hosts["srv-reporter"]["uzlu"], 0)
        finally:
            state.DB_FILE = orig; os.unlink(tmp.name)


if __name__ == '__main__':
    unittest.main()


def test_machine_view_is_capped_like_person_view():
    """Machine view: active + last 3 ended, the rest behind a machine sub-window (source view stays complete)."""
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "sentinel", "static", "script-modals.js"), encoding="utf-8").read()
    cap = src[src.index("function _raCapped("):src.index("function _raMore(")]
    assert "_raBy !== 'osoba' && _raBy !== 'server'" in cap
    assert "function openRootServer(" in src
    # the history API already filters by exact server, the window only has to send it
    assert "p.set(_rpMode === 'server' ? 'server' : 'person', _rpKey)" in src
    # one i18n key must not carry both the footer label and the "{n}" button text
    i18n = open(os.path.join(root, "sentinel", "static", "i18n.js"), encoding="utf-8").read()
    assert i18n.count("    ra_all_sessions:") == 2 and i18n.count("    ra_open_history:") == 2
    assert 'data-i18n="ra_open_history"' in open(os.path.join(root, "sentinel", "templates", "index.html"), encoding="utf-8").read()


def test_root_window_lists_all_active_sessions_above_reports():
    # The ROOT window used to show only the reports (one per finding), so it missed sessions that
    # were open. It now draws the active sessions from the session audit, in both languages.
    import pathlib, re
    root = pathlib.Path(__file__).resolve().parent.parent / "sentinel"
    tpl = (root / "templates" / "index.html").read_text(encoding="utf-8")
    js = (root / "static" / "script-modals.js").read_text(encoding="utf-8")
    i18n = (root / "static" / "i18n.js").read_text(encoding="utf-8")
    assert 'id="dedicated-root-live"' in tpl
    assert "async function refreshRootLive" in js and "/api/root_audit?format=v2" in js
    assert "r.is_active" in js.split("async function refreshRootLive")[1].split("async function refreshModalIssuesContent")[0]
    for key in ("root_live_title", "root_live_all", "root_live_none", "root_live_reports"):
        assert len(re.findall(rf"^\s*{key}:", i18n, re.M)) == 2, key
