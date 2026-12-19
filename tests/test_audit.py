"""Tamper-evident audit log: the chain, what it catches, what is recorded, who may read it."""
import base64
import os
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import audit, config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


def fresh():
    base = os.path.splitext(state.DB_FILE)[0] + "_audit.db"
    for suf in ("", "-wal", "-shm"):
        try:
            os.unlink(base + suf)
        except OSError:
            pass


class TestChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        fresh()
        for i in range(5):
            audit.record("config", "config_update", "target%d" % i, "detail %d" % i, actor="alice", role="superadmin", ip="192.0.2.1")

    def raw(self, sql, *a):
        c = sqlite3.connect(audit.path()); c.execute(sql, a); c.commit(); c.close()

    def test_an_untouched_chain_verifies(self):
        r = audit.verify()
        self.assertEqual((r["ok"], r["n"], r["bad_id"]), (True, 5, None))

    def test_an_edited_record_is_found(self):
        self.raw("UPDATE audit SET actor='mallory' WHERE id=3")
        r = audit.verify()
        self.assertEqual((r["ok"], r["bad_id"]), (False, 3)); self.assertIn("changed", r["reason"])

    def test_a_deleted_record_is_found(self):
        self.raw("DELETE FROM audit WHERE id=2")
        r = audit.verify()
        self.assertEqual((r["ok"], r["bad_id"]), (False, 3)); self.assertIn("link", r["reason"])

    def test_an_inserted_record_is_found(self):
        self.raw("INSERT INTO audit (id, ts, actor, role, ip, kind, action, target, detail, prev, hash) VALUES (99,'t','x','','','config','a','','', 'deadbeef', 'cafe')")
        self.assertFalse(audit.verify()["ok"])

    def test_rows_cut_off_the_end_are_found_against_a_checkpoint(self):
        audit.checkpoint()
        self.raw("DELETE FROM audit WHERE id IN (4,5)")
        r = audit.verify()
        self.assertFalse(r["ok"]); self.assertIn("shorter", r["reason"])
        audit.record("config", "x")                              # a new record on the shortened chain does not hide it
        self.assertFalse(audit.verify()["ok"])

    def test_a_checkpoint_of_an_intact_log_passes_and_new_records_extend_it(self):
        audit.checkpoint()
        audit.record("login", "auth_login", actor="bob")
        self.assertTrue(audit.verify()["ok"])

    def test_it_never_raises_and_clips_fields(self):
        with mock.patch.object(audit, "path", return_value="/nonexistent-dir/x.db"):
            self.assertFalse(audit.record("config", "x"))
        audit.record("nonsense-kind", "a" * 500, "t" * 500, "d" * 2000, actor="u" * 200)
        total, rows = audit.query(limit=1)
        self.assertEqual(rows[0]["kind"], "config"); self.assertLessEqual(len(rows[0]["action"]), 80); self.assertLessEqual(len(rows[0]["detail"]), 500)

    def test_log_event_types_are_recorded_and_others_are_not(self):
        self.assertTrue(audit.from_event("issue_resolve", "resolved x", "carol"))
        self.assertTrue(audit.from_event("reaction_approve", "approved", "carol"))
        self.assertFalse(audit.from_event("chat_message", "hello", "carol"))
        total, rows = audit.query(kind="finding")
        self.assertEqual(total, 2); self.assertEqual(rows[0]["actor"], "carol")

    def test_query_filters_and_the_csv_cannot_run_as_a_formula(self):
        audit.record("login", "auth_fail", "=HYPERLINK(\"x\")", "wrong password", actor="eve", ip="198.51.100.4")
        self.assertEqual(audit.query(kind="login")[0], 1)
        self.assertEqual(audit.query(actor="eve")[0], 1)
        self.assertEqual(audit.query(q="198.51.100")[0], 1)
        self.assertEqual(audit.query(q="no-such-thing")[0], 0)
        self.assertIn("'=HYPERLINK", audit.export_csv(actor="eve"))
        self.assertEqual(audit.query(q="%")[0], 0)              # a wildcard typed by a person is text, not a pattern
        self.assertEqual(audit.query(q="c_nfig")[0], 0)            # _ is not "any one character" either


class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        fresh()

    def _h(self):
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def test_superadmin_reads_verifies_exports_and_the_reading_is_recorded(self):
        audit.record("config", "config_update", "x", "y", actor="alice")
        r = self.client.get("/api/audit", headers=self._h()).get_json()
        self.assertGreaterEqual(r["total"], 1); self.assertIn("login", r["kinds"])
        self.assertTrue(self.client.get("/api/audit/verify", headers=self._h()).get_json()["ok"])
        self.assertEqual(self.client.get("/api/audit/export.csv", headers=self._h()).status_code, 200)
        actions = [x["action"] for x in audit.query(kind="read")[1]]
        self.assertIn("audit_verify", actions); self.assertIn("audit_export", actions)

    def test_only_superadmin(self):
        self.assertIn(self.client.get("/api/audit").status_code, (401, 302))
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            for u in ("/api/audit", "/api/audit/verify", "/api/audit/export.csv"):
                self.assertEqual(self.client.get(u, headers=h).status_code, 403, u)

    def test_session_bulk_revoke_is_superadmin_only_and_recorded(self):
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            self.assertEqual(self.client.post("/api/sessions/revoke_others", headers=h).status_code, 403)
        r = self.client.post("/api/sessions/revoke_user", json={"username": "someone"}, headers=self._h())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.post("/api/sessions/revoke_user", json={}, headers=self._h()).status_code, 400)
        self.assertIn("session_revoke_user", [x["action"] for x in audit.query(kind="session")[1]])


if __name__ == "__main__":
    unittest.main()
