"""What changed since yesterday: findings opened and closed, machines that joined or went quiet. No AI, only the data."""
import base64
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, digest_changes, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestDigestChanges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        c = state._get_conn()
        P = ("INSERT INTO problems (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, status, severity) "
             "VALUES (?, 'INFRA', ?, 'p', ?, datetime('now', ?), datetime('now'), 'active', ?)")
        c.execute(P, ("D|new|1", "web-1", "disk almost full", "-2 hours", "high"))
        c.execute(P, ("D|old|2", "web-2", "long standing", "-5 days", "low"))
        H = ("INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at, "
             "resolve_reason, resolved_by) VALUES (?, 'INFRA', ?, 'p', 'x', datetime('now', ?), datetime('now', ?), datetime('now', ?), ?, ?)")
        c.execute(H, ("D|done|3", "web-1", "-6 hours", "-3 hours", "-3 hours", "manual:fixed", "alice"))
        c.execute(H, ("D|done|4", "web-3", "-9 days", "-8 days", "-8 days", "agent_report_ok", ""))
        c.execute(H, ("D|fast|5", "web-4", "-5 hours", "-4 hours", "-4 hours", "agent_report_ok", ""))
        c.execute("INSERT INTO agents (hostname, token, registered_at, last_seen, status, approved) VALUES "
                  "('fresh-host', 't1', datetime('now', '-3 hours'), datetime('now'), 'ONLINE', 1)")
        c.execute("INSERT INTO agents (hostname, token, registered_at, last_seen, status, approved) VALUES "
                  "('quiet-host', 't2', datetime('now', '-40 days'), datetime('now', '-2 hours'), 'OFFLINE', 1)")
        c.execute("INSERT INTO agents (hostname, token, registered_at, last_seen, status, approved) VALUES "
                  "('gone-host', 't3', datetime('now', '-40 days'), datetime('now', '-20 days'), 'OFFLINE', 1)")
        c.commit()
        c.close()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def test_opened_include_active_and_already_closed_ones_from_the_window(self):
        d = digest_changes.changes(24)
        keys = {i["key"] for i in d["opened"]}
        self.assertEqual(keys, {"D|new|1", "D|done|3", "D|fast|5"})          # "old" and "done|4" are outside
        self.assertEqual(d["counts"]["opened"], 3)

    def test_resolved_carry_reason_and_author(self):
        d = digest_changes.changes(24)
        by_key = {i["key"]: i for i in d["resolved"]}
        self.assertEqual(set(by_key), {"D|done|3", "D|fast|5"})
        self.assertEqual((by_key["D|done|3"]["reason"], by_key["D|done|3"]["by"]), ("manual", "alice"))
        self.assertEqual(by_key["D|done|3"]["note"], "fixed")

    def test_machines_that_joined_or_went_quiet(self):
        d = digest_changes.changes(24)
        self.assertEqual([a["hostname"] for a in d["agents_new"]], ["fresh-host"])
        self.assertEqual([a["hostname"] for a in d["agents_quiet"]], ["quiet-host"])       # gone-host was quiet for weeks already

    def test_the_window_is_taken_from_the_argument_and_limited(self):
        self.assertEqual(digest_changes.changes(24 * 7)["counts"]["opened"], 4)
        self.assertEqual(digest_changes.changes(24 * 30)["counts"]["opened"], 5)
        self.assertEqual(digest_changes.changes(100000)["hours"], 24 * 30)
        self.assertEqual(digest_changes.changes(0)["hours"], 1)

    def test_endpoint(self):
        c = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        r = self.client.get("/api/digest/changes?hours=24", headers={"Authorization": "Basic " + c})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["counts"]["resolved"], 2)
        bad = self.client.get("/api/digest/changes?hours=abc", headers={"Authorization": "Basic " + c})
        self.assertEqual(bad.status_code, 200)               # a bad number falls back to 24 hours
        self.assertEqual(bad.get_json()["hours"], 24)


if __name__ == "__main__":
    unittest.main()
