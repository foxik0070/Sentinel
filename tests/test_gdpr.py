"""GDPR: export masks secrets, erase deletes personal records and pseudonymizes the rest, guards, access."""
import base64
import os
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import audit, config, gdpr, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class Base(unittest.TestCase):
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

    def q(self, sql, *a):
        c = sqlite3.connect(state.DB_FILE); r = c.execute(sql, a).fetchall(); c.commit(); c.close(); return r

    def setUp(self):
        for t in ("user_roles", "user_audit", "issue_comments", "user_notify", "active_sessions"):
            self.q("DELETE FROM " + t)
        self.q("INSERT INTO user_roles (username, role) VALUES ('alice','admin'), ('root1','superadmin'), ('root2','superadmin')")
        self.q("INSERT INTO user_audit (username, last_ip, login_count) VALUES ('alice','192.0.2.5',3)")
        self.q("INSERT INTO issue_comments (problem_key, author, text) VALUES ('k1','Alice','looked at it'), ('k1','bob','other')")
        self.q("INSERT INTO local_users (username, password_hash, created_by) VALUES ('alice','$2b$12$secrethash','root1') ON CONFLICT DO NOTHING")


class TestGdpr(Base):
    def test_export_holds_the_persons_rows_and_masks_secrets(self):
        d = gdpr.export("alice")["tables"]
        self.assertIn("user_roles", d); self.assertIn("issue_comments", d)
        self.assertEqual(len(d["issue_comments"]), 1)                      # case-insensitive, and only hers
        self.assertEqual(d["local_users"][0]["password_hash"], "<redacted>")
        self.assertNotIn("secrethash", str(d))

    def test_erase_deletes_personal_records_and_pseudonymizes_the_rest(self):
        r = gdpr.erase("alice", by="root1")
        self.assertTrue(r["pseudonym"].startswith("deleted-"))
        self.assertEqual(self.q("SELECT COUNT(*) FROM user_roles WHERE username='alice'")[0][0], 0)
        self.assertEqual(self.q("SELECT COUNT(*) FROM user_audit WHERE username='alice'")[0][0], 0)
        self.assertEqual(self.q("SELECT COUNT(*) FROM local_users WHERE username='alice'")[0][0], 0)
        self.assertEqual({a[0] for a in self.q("SELECT author FROM issue_comments")}, {r["pseudonym"], "bob"})
        self.assertEqual(self.q("SELECT text FROM issue_comments WHERE author=?", r["pseudonym"])[0][0], "looked at it")   # history stays readable
        self.assertEqual(gdpr.export("alice")["tables"], {})

    def test_guards(self):
        with self.assertRaises(gdpr.Refused): gdpr.erase("root1", by="root1")                    # yourself
        with self.assertRaises(gdpr.Refused): gdpr.erase(config.WEB_USER, by="root1")             # the config account
        self.q("DELETE FROM user_roles WHERE username='root2'")
        with self.assertRaises(gdpr.Refused): gdpr.erase("root1", by="someone-else")              # last superadmin
        with self.assertRaises(gdpr.Refused): gdpr.erase("", by="root1")

    def test_monitored_servers_users_are_not_touched(self):
        self.q("INSERT INTO ai_sessions (host, pid, username, started_at) VALUES ('h1', 1, 'alice', 't') ON CONFLICT DO NOTHING")
        gdpr.erase("alice", by="root1")
        self.assertEqual(self.q("SELECT username FROM ai_sessions WHERE host='h1'")[0][0], "alice")


class TestApi(Base):
    def _h(self, u=None, pw=None):
        return {"Authorization": "Basic " + base64.b64encode(f"{u or config.WEB_USER}:{pw or config.WEB_PASS}".encode()).decode()}

    def test_export_and_erase_are_audited_and_confirmed(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/api/gdpr/export?username=alice", headers=self._h()).status_code, 200)
        self.assertEqual(c.post("/api/gdpr/erase", json={"username": "alice", "confirm": "alic"}, headers=self._h()).status_code, 400)
        self.assertEqual(c.post("/api/gdpr/erase", json={"username": config.WEB_USER, "confirm": config.WEB_USER}, headers=self._h()).status_code, 409)
        r = c.post("/api/gdpr/erase", json={"username": "alice", "confirm": "alice"}, headers=self._h()).get_json()
        self.assertEqual(r["status"], "ok")
        acts = audit.query(limit=50)[1]
        self.assertIn("gdpr_export", [x["action"] for x in acts]); self.assertIn("user_erase", [x["action"] for x in acts])
        self.assertNotIn("alice", str([x for x in acts if x["action"] == "user_erase"]))          # the audit keeps the pseudonym only

    def test_only_superadmin(self):
        c = self.app.test_client()
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            h = self._h("viewer", "a-real-viewer-password-1")
            self.assertEqual(c.get("/api/gdpr/users", headers=h).status_code, 403)
            self.assertEqual(c.get("/api/gdpr/export?username=alice", headers=h).status_code, 403)
            self.assertEqual(c.post("/api/gdpr/erase", json={"username": "alice", "confirm": "alice"}, headers=h).status_code, 403)
            r = c.post("/api/config/update", json={"db_retention_days": 5}, headers=h)
            self.assertIn(r.status_code, (400, 403))

    def test_retention_is_changed_from_the_window_by_superadmin(self):
        c = self.app.test_client()
        old = config.PROBLEM_RETENTION_DAYS
        import tempfile
        import yaml
        cfg = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False); cfg.write("instance_name: x\n"); cfg.close()
        p = mock.patch.object(config, "CONFIG_PATH", cfg.name); p.start()
        try:
            self.assertEqual(c.post("/api/config/update", json={"problem_retention_days": 0}, headers=self._h()).status_code, 400)    # below 1 days
            self.assertIn(c.post("/api/config/update", json={"problem_retention_days": 45}, headers=self._h()).status_code, (200,))
            self.assertEqual(config.PROBLEM_RETENTION_DAYS, 45)
            self.assertEqual(yaml.safe_load(open(cfg.name))["problem_retention_days"], 45)            # written to the file, not only memory
        finally:
            p.stop(); os.unlink(cfg.name)
            config.PROBLEM_RETENTION_DAYS = old


if __name__ == "__main__":
    unittest.main()
