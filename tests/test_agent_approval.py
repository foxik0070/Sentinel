"""A machine that registers itself with the shared token waits for a person: its data are not accepted until approval."""
import base64
import json
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
SHARED = "shared-" + "a" * 40


class TestAgentApproval(unittest.TestCase):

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
        agent_protocol.reset()
        self._saved = config.AUTO_REGISTER_TOKEN
        config.AUTO_REGISTER_TOKEN = SHARED
        self.host = "new-box"
        self._clean()

    def tearDown(self):
        config.AUTO_REGISTER_TOKEN = self._saved
        self._clean()

    def _clean(self):
        c = state._get_conn()
        try:
            c.execute("DELETE FROM agents WHERE hostname=?", (self.host,)); c.commit()
        finally:
            c.close()

    def _admin(self):
        creds = base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()
        return {"Authorization": f"Basic {creds}", "Content-Type": "application/json"}

    def _report(self, token, events=None):
        body = json.dumps({"hostname": self.host, "events": events or []}).encode()
        with patch("threading.Thread"):
            return self.client.post(PATH, data=body, headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})

    def _problem_keys(self):
        return {p.get("key") for p in (state.get_active_problems() if hasattr(state, "get_active_problems") else [])}

    def test_self_registered_machine_waits_and_gets_its_own_token(self):
        r = self._report(SHARED)
        self.assertEqual(r.status_code, 200)
        a = r.get_json()
        self.assertEqual(a.get("status"), "pending_approval")
        self.assertTrue(a.get("issued_token") and a["issued_token"] != SHARED)
        self.assertFalse(state.is_agent_approved(self.host))
        self.assertEqual(state.pending_agents(), [self.host])

    def test_pending_machine_reports_are_not_stored(self):
        own = self._report(SHARED).get_json()["issued_token"]
        ev = [{"plugin": "agent_test_pending", "target": "x", "status": "CRITICAL", "message": "must not be stored"}]
        r = self._report(own, ev)
        self.assertEqual(r.get_json().get("status"), "pending_approval")
        self.assertNotIn("issued_token", r.get_json())
        c = state._get_conn()
        try:
            n = c.execute("SELECT COUNT(*) FROM problems WHERE plugin_name='agent_test_pending'").fetchone()[0]
        finally:
            c.close()
        self.assertEqual(n, 0)

    def test_approval_by_a_superadmin_lets_the_reports_in(self):
        own = self._report(SHARED).get_json()["issued_token"]
        r = self.client.post("/api/agents/approve", headers=self._admin(), data=json.dumps({"hostname": self.host}))
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(state.is_agent_approved(self.host))
        self.assertEqual(state.pending_agents(), [])
        self.assertNotEqual(self._report(own).get_json().get("status"), "pending_approval")

    def test_approval_needs_a_logged_in_superadmin_and_a_valid_known_host(self):
        self._report(SHARED)
        self.assertIn(self.client.post("/api/agents/approve", data=json.dumps({"hostname": self.host}),
                                       headers={"Content-Type": "application/json"}).status_code, (302, 401, 403))
        self.assertFalse(state.is_agent_approved(self.host))
        self.assertEqual(self.client.post("/api/agents/approve", headers=self._admin(),
                                          data=json.dumps({"hostname": "../x"})).status_code, 400)
        self.assertEqual(self.client.post("/api/agents/approve", headers=self._admin(),
                                          data=json.dumps({"hostname": "no-such-box"})).status_code, 404)

    def test_machines_registered_by_an_administrator_or_before_are_approved(self):
        state.register_new_agent(self.host, "t" * 64)
        self.assertTrue(state.is_agent_approved(self.host))
        self.assertEqual(state.pending_agents(), [])
        self.assertTrue(state.is_agent_approved("never-seen"))

    def test_the_finding_opens_with_the_machine_and_closes_on_approval(self):
        from sentinel import selfcheck
        self._report(SHARED)
        found = selfcheck.check()
        self.assertIn("agent_pending", found)
        self.assertIn(self.host, found["agent_pending"][1])
        state.set_agent_approved(self.host, True)
        self.assertNotIn("agent_pending", selfcheck.check())

    def test_the_agents_list_says_which_machine_waits(self):
        self._report(SHARED)
        r = self.client.get("/api/agents/list", headers=self._admin())
        self.assertEqual(r.status_code, 200)
        row = [a for a in r.get_json()["agents"] if a["hostname"] == self.host][0]
        self.assertEqual(row["approved"], 0)


if __name__ == "__main__":
    unittest.main()
