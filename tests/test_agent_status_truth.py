"""Agent status must reflect reality, not be hard-coded.

Previously a thread ran that periodically set selected agents ONLINE by
NAME, even when nothing came from them. A sender could thus be completely
unreachable while shining as alive in the UI.

Second part: the branch for a missing hostname or token in ingest did not log,
so there was not a single line in the application about rejected reports.
"""
import os
import re
import unittest

from tests.test_routes import _create_test_app

from sentinel import state

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "sentinel")


def _read(rel):
    with open(os.path.join(_SRC, rel), encoding="utf-8") as f:
        return f.read()


class TestNoHardcodedOnline(unittest.TestCase):
    def test_heartbeat_maintenance_thread_is_gone(self):
        """We guard the code, not a mention — the file keeps a note on why it is gone."""
        src = _read("state_agents.py")
        self.assertNotIn("def agent_heartbeat_maintenance_loop", src,
                         "the thread that kept sentinel-alert ONLINE is back")
        self.assertNotIn("Agent-Heartbeat-Maintenance", src,
                         "the thread is started again")

    def test_online_is_never_set_by_host_name(self):
        """The status must not depend on what the agent is called."""
        for rel in ("state_agents.py", "state_base.py"):
            src = _read(rel)
            for m in re.finditer(r"UPDATE agents SET[^\"']*status\s*=\s*'ONLINE'",
                                 src):
                window = src[max(0, m.start() - 400):m.start()]
                self.assertNotIn("sentinel-alert", window,
                                 f"{rel}: ONLINE is set by host name")


class TestIngestLogsRejection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except Exception:
            pass

    def test_empty_token_returns_401_and_logs(self):
        with self.assertLogs(level="WARNING") as logs:
            r = self.client.post("/api/v1/agent/ingest",
                                 json={"hostname": "sentinel-alert"},
                                 headers={"Authorization": "Bearer "})
        self.assertEqual(r.status_code, 401)
        self.assertTrue(
            any("sentinel-alert" in z for z in logs.output),
            f"rejection was not logged: {logs.output}")

    def test_empty_hostname_returns_401_and_logs(self):
        with self.assertLogs(level="WARNING") as logs:
            r = self.client.post("/api/v1/agent/ingest",
                                 json={"hostname": ""},
                                 headers={"Authorization": "Bearer some-token"})
        self.assertEqual(r.status_code, 401)
        self.assertTrue(logs.output, "rejection was not logged")

    def test_rejected_ingest_does_not_bump_last_seen(self):
        """The core of the problem: a rejected report must not mark the agent as alive."""
        state.register_new_agent("test-agent", "right-token")
        conn = state._get_conn()
        try:
            conn.execute(
                "UPDATE agents SET last_seen='2020-01-01T00:00:00+00:00',"
                " status='OFFLINE' WHERE hostname='test-agent'")
            conn.commit()
        finally:
            conn.close()

        self.client.post("/api/v1/agent/ingest",
                         json={"hostname": "test-agent"},
                         headers={"Authorization": "Bearer wrong-token"})

        conn = state._get_conn()
        try:
            row = conn.execute(
                "SELECT last_seen, status FROM agents WHERE hostname=?",
                ("test-agent",)).fetchone()
        finally:
            conn.close()
        self.assertTrue(str(row[0]).startswith("2020-01-01"),
                        f"last_seen changed after a rejected ingest: {row[0]}")
        self.assertEqual(row[1], "OFFLINE")


if __name__ == "__main__":
    unittest.main()
