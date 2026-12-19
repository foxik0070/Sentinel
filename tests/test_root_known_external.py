"""Known external access (a supplier): recorded and announced once, no finding unless somebody else is also on the machine."""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, root_audit, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

RULE = {"owner": "j.dodavatel@vendor.example", "source": ["10.0.17.0/24"], "note": "supplier"}
SUP = {"tty": "pts/3", "ip": "10.0.17.14", "since": "2026-12-16 14:25", "auth": "publickey", "key_fp": "SHA256:s", "key_owner": "j.dodavatel@vendor.example"}
OTHER = {"tty": "pts/9", "ip": "203.0.113.9", "since": "2026-12-16 15:00", "auth": "password"}


class TestRules(unittest.TestCase):
    def setUp(self):
        self._o = config.ROOT_KNOWN_EXTERNAL
        config.ROOT_KNOWN_EXTERNAL = config._clean_known_external([RULE])
        root_audit._ANNOUNCED.clear()

    def tearDown(self):
        config.ROOT_KNOWN_EXTERNAL = self._o

    def test_owner_and_source_must_both_match(self):
        self.assertIsNotNone(root_audit.match_known_external(SUP))
        self.assertIsNone(root_audit.match_known_external(dict(SUP, ip="198.51.100.4")))                 # right key, wrong place
        self.assertIsNone(root_audit.match_known_external(dict(SUP, key_owner="someone.else@vendor.example")))
        self.assertIsNone(root_audit.match_known_external(dict(SUP, key_owner="")))
        self.assertIsNone(root_audit.match_known_external(dict(SUP, ip="not an ip")))
        self.assertIsNone(root_audit.match_known_external(OTHER))

    def test_every_session_must_be_known(self):
        self.assertTrue(root_audit.all_known_external([SUP]))
        self.assertFalse(root_audit.all_known_external([SUP, OTHER]))
        self.assertFalse(root_audit.all_known_external([]))

    def test_announced_once_per_session(self):
        first = root_audit.new_announcements("mgmt1", [SUP, OTHER])
        self.assertEqual(len(first), 1)
        self.assertIn("j.dodavatel@vendor.example", first[0][1]); self.assertIn("10.0.17.14", first[0][1]); self.assertIn("supplier", first[0][1])
        self.assertEqual(root_audit.new_announcements("mgmt1", [SUP]), [])
        self.assertEqual(len(root_audit.new_announcements("mgmt1", [dict(SUP, tty="pts/4")])), 1)         # a new session

    def test_config_rules_that_would_match_everybody_are_dropped(self):
        clean = config._clean_known_external
        self.assertEqual(clean([{"owner": "*", "source": ["10.0.0.0/8"]}]), [])
        self.assertEqual(clean([{"owner": "  ", "source": ["10.0.0.0/8"]}]), [])
        self.assertEqual(clean([{"owner": "a@b", "source": []}]), [])                                       # no source: not enough
        self.assertEqual(clean([{"owner": "a@b", "source": ["nonsense"]}]), [])
        self.assertEqual(clean("x"), []) ; self.assertEqual(clean(None), []) ; self.assertEqual(clean([1, None]), [])
        ok = clean([{"owner": "a@b", "source": "10.1.2.3"}])
        self.assertEqual(ok[0]["source"], ["10.1.2.3/32"])


class TestIngest(unittest.TestCase):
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
        self.host, self.token = "supplier-host", "k" * 64
        c = state._get_conn()
        try:
            c.execute("DELETE FROM agents WHERE hostname=?", (self.host,)); c.execute("DELETE FROM root_audit WHERE server=?", (self.host,)); c.commit()
        finally:
            c.close()
        state.register_new_agent(self.host, self.token)
        self._o = config.ROOT_KNOWN_EXTERNAL
        config.ROOT_KNOWN_EXTERNAL = config._clean_known_external([RULE])
        root_audit._ANNOUNCED.clear()
        self.key = f"AGENT|{self.host}|agent_security_root_monitor"
        if state.get_problem(self.key):
            state.mark_resolved(self.key)

    def tearDown(self):
        config.ROOT_KNOWN_EXTERNAL = self._o

    def _report(self, sessions):
        msg = " | ".join(f"🟢 [ACTIVE] {s['tty']} from {s['ip']} (since {s['since']})" for s in sessions)
        ev = {"plugin": "agent_security_root_monitor", "target": "root_users", "status": "WARNING", "message": msg, "sessions": sessions}
        with patch("threading.Thread") as th:
            r = self.client.post("/api/v1/agent/ingest", json={"hostname": self.host, "events": [ev]}, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return th

    def _active(self):
        p = state.get_problem(self.key)
        return bool(p and p.get("status") == "active")

    def test_supplier_alone_opens_no_finding_but_is_in_the_audit_and_announced_once(self):
        th = self._report([SUP])
        self.assertFalse(self._active())
        c = state._get_conn()
        try:
            n = c.execute("SELECT COUNT(*) FROM root_audit WHERE server=? AND is_active=1", (self.host,)).fetchone()[0]
        finally:
            c.close()
        self.assertEqual(n, 1)                                                      # the session is still recorded
        self.assertTrue(th.called)                                                  # the one announcement
        th2 = self._report([SUP])
        self.assertFalse(th2.called)                                                # not announced again
        self.assertFalse(self._active())

    def test_somebody_else_on_the_machine_keeps_the_finding_open(self):
        self._report([SUP, OTHER])
        self.assertTrue(self._active())

    def test_a_finding_opened_before_closes_when_only_the_supplier_remains(self):
        self._report([SUP, OTHER])
        self.assertTrue(self._active())
        self._report([SUP])
        self.assertFalse(self._active())

    def test_unknown_key_from_the_same_address_is_still_a_finding(self):
        self._report([dict(SUP, key_owner="", key_fp="SHA256:other")])
        self.assertTrue(self._active())


if __name__ == "__main__":
    unittest.main()
