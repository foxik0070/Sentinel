"""Reactions an agent proposes: received, decided by an administrator, answered back, finding opened and closed."""
import json
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_proposals, agent_protocol, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"
PID = "0123456789abcdef"


class TestProposals(unittest.TestCase):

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
        self.host, self.token = "prop-01", "p" * 64
        c = state._get_conn()
        try:
            c.execute("DELETE FROM agents WHERE hostname=?", (self.host,))
            c.execute("DELETE FROM agent_proposals WHERE host=?", (self.host,)); c.commit()
        finally:
            c.close()
        state.register_new_agent(self.host, self.token)

    def _report(self, **extra):
        body = {"hostname": self.host, "events": [], "capabilities": ["approvals"], **extra}
        with patch("threading.Thread"):
            r = self.client.post(PATH, json=body, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    @staticmethod
    def _prop(pid=PID, **k):
        return {"id": pid, "kind": "ai", "trigger": "ai_processes", "steps": [{"step": "terminate", "user": "bob", "tool": "x"}], **k}

    def _status(self, pid=PID):
        r = agent_proposals._rows("SELECT status FROM agent_proposals WHERE host=? AND id=?", (self.host, pid))
        return r[0]["status"] if r else None

    # ── agent -> server ───────────────────────────────────────────────────────
    def test_proposal_is_stored_once_and_opens_one_finding(self):
        for _ in range(3):
            a = self._report(proposals=[self._prop()])
        self.assertTrue(a["approvals"] and "approved_proposals" not in a)
        self.assertEqual(len(agent_proposals.listing("pending")), 1)
        p = state.get_problem(agent_proposals.KEY.format(host=self.host))
        self.assertIsNotNone(p)
        self.assertIn("1 reaction(s) waiting for approval", p["last_line"])
        self.assertIn("bob", p["last_line"])

    def test_junk_proposals_are_ignored(self):
        self._report(proposals=[{"id": "x"}, {"id": PID, "kind": "rm -rf"}, "str", None, {"id": "g" * 16, "kind": "ai"},
                                self._prop("ab" * 8, steps="not a list")])
        got = agent_proposals.listing()
        self.assertEqual([r["id"] for r in got], ["ab" * 8])
        self.assertEqual(got[0]["steps"], [])

    def test_at_most_20_per_report_and_steps_are_bounded(self):
        self._report(proposals=[self._prop(f"{i:016x}") for i in range(40)])
        self.assertEqual(len(agent_proposals.listing(limit=500)), agent_proposals.MAX_PER_REPORT)
        self._report(proposals=[self._prop("ff" * 8, steps=[{"step": "x" * 9000}])])
        self.assertEqual(agent_proposals.listing(limit=500)[0]["steps"], [])

    def test_not_asked_without_the_capability(self):
        body = {"hostname": self.host, "events": [], "proposals": [self._prop()]}
        with patch("threading.Thread"):
            r = self.client.post(PATH, json=body, headers={"Authorization": "Bearer " + self.token}).get_json()
        self.assertNotIn("approvals", r)
        self.assertEqual(agent_proposals.listing(), [])

    # ── decisions ─────────────────────────────────────────────────────────────
    def test_approve_is_answered_until_the_result_arrives(self):
        self._report(proposals=[self._prop()])
        self.assertTrue(agent_proposals.decide(self.host, PID, "approve", "alice"))
        a = self._report(proposals=[self._prop()])
        self.assertEqual(a["approved_proposals"], [PID])
        a = self._report()                                            # asked again until it answers
        self.assertEqual(a["approved_proposals"], [PID])
        a = self._report(proposal_results=[{"id": PID, "executed": True}])
        self.assertEqual(a["results_received"], [PID])
        self.assertNotIn("approved_proposals", a)
        self.assertEqual(self._status(), "executed")

    def test_reject_is_answered_and_closed_when_the_agent_confirms(self):
        self._report(proposals=[self._prop()])
        agent_proposals.decide(self.host, PID, "reject", "alice")
        self.assertEqual(self._report()["rejected_proposals"], [PID])
        self._report(proposal_results=[{"id": PID, "executed": False, "refused": "rejected by an administrator"}])
        self.assertEqual(self._status(), "closed")

    def test_decision_is_final_and_a_second_click_changes_nothing(self):
        self._report(proposals=[self._prop()])
        self.assertTrue(agent_proposals.decide(self.host, PID, "approve", "alice"))
        self.assertFalse(agent_proposals.decide(self.host, PID, "reject", "bob"))
        self.assertEqual(self._status(), "approved")
        self.assertFalse(agent_proposals.decide(self.host, "ff" * 8, "approve", "x"))
        self.assertFalse(agent_proposals.decide(self.host, "not-an-id", "approve", "x"))
        self.assertFalse(agent_proposals.decide(self.host, PID, "delete", "x"))

    def test_finding_closes_when_nothing_waits(self):
        key = agent_proposals.KEY.format(host=self.host)
        self._report(proposals=[self._prop()])
        self.assertEqual(state.get_problem(key)["status"], "active")
        agent_proposals.decide(self.host, PID, "approve", "alice")
        p = state.get_problem(key)
        self.assertTrue(p is None or p.get("status") != "active")

    def test_a_proposal_the_agent_dropped_is_not_left_waiting(self):
        self._report(proposals=[self._prop()])
        self._report(proposals=[])                                    # the agent no longer lists it
        self.assertEqual(self._status(), "expired")

    def test_old_pending_proposals_expire(self):
        self._report(proposals=[self._prop()])
        agent_proposals._run("UPDATE agent_proposals SET created_at='2020-01-01T00:00:00+00:00' WHERE host=?", (self.host,))
        self._report(proposals=[self._prop("ab" * 8)])
        self.assertEqual(self._status(), "expired")

    def test_results_for_an_unknown_or_undecided_proposal_change_nothing(self):
        self._report(proposals=[self._prop()])
        a = self._report(proposals=[self._prop()], proposal_results=[{"id": PID, "executed": True}])
        self.assertEqual(self._status(), "pending")                  # an agent cannot mark an undecided proposal as done
        self.assertIn(PID, a["results_received"])

    def test_one_host_cannot_touch_the_proposals_of_another(self):
        state.register_new_agent("prop-02", "q" * 64)
        self._report(proposals=[self._prop()])
        body = {"hostname": "prop-02", "events": [], "capabilities": ["approvals"], "proposal_results": [{"id": PID, "executed": True}]}
        with patch("threading.Thread"):
            self.client.post(PATH, json=body, headers={"Authorization": "Bearer " + "q" * 64})
        self.assertEqual(self._status(), "pending")

    # ── the API ───────────────────────────────────────────────────────────────
    def _admin(self):
        import base64
        from sentinel import config
        return {"Authorization": "Basic " + base64.b64encode(f"{config.WEB_USER}:{config.WEB_PASS}".encode()).decode()}

    def test_admin_lists_and_decides_through_the_api(self):
        self._report(proposals=[self._prop()])
        r = self.client.get("/api/agent_proposals?status=pending", headers=self._admin())
        self.assertEqual(r.status_code, 200)
        got = [p for p in r.get_json()["proposals"] if p["host"] == self.host]
        self.assertEqual(got[0]["steps"][0]["user"], "bob")
        r = self.client.post(f"/api/agent_proposals/{self.host}/{PID}/approve", headers=self._admin())
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._status(), "approved")
        self.assertEqual(self.client.post(f"/api/agent_proposals/{self.host}/{PID}/reject", headers=self._admin()).status_code, 409)
        self.assertEqual(self.client.post(f"/api/agent_proposals/{self.host}/{PID}/explode", headers=self._admin()).status_code, 400)
        self.assertEqual(self.client.post(f"/api/agent_proposals/..%2Fx/{PID}/approve", headers=self._admin()).status_code, 404)
        self.assertEqual(self.client.get("/api/agent_proposals?status=bogus", headers=self._admin()).status_code, 400)

    def test_api_requires_authentication(self):
        r = self.client.get("/api/agent_proposals")
        self.assertIn(r.status_code, (401, 302))
        r = self.client.post(f"/api/agent_proposals/{self.host}/{PID}/approve")
        self.assertIn(r.status_code, (401, 302, 403))
        self.assertIsNone(self._status())

    def test_api_viewer_cannot_decide(self):
        import base64
        from sentinel import config
        from unittest import mock
        with mock.patch.object(config, 'WEB_VIEWER_USER', 'viewer'), mock.patch.object(config, 'WEB_VIEWER_PASS', 'a-real-viewer-password-1'):
            self._report(proposals=[self._prop()])
            h = {"Authorization": "Basic " + base64.b64encode(b"viewer:a-real-viewer-password-1").decode()}
            self.assertEqual(self.client.post(f"/api/agent_proposals/{self.host}/{PID}/approve", headers=h).status_code, 403)
            self.assertEqual(self.client.get("/api/agent_proposals", headers=h).status_code, 403)
        self.assertEqual(self._status(), "pending")


if __name__ == "__main__":
    unittest.main()
