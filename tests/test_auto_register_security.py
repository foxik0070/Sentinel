"""A shared registration token must not allow impersonating another host.

Previously: for an already registered hostname its stored token was substituted and
verification passed — anyone who knew AUTO_REGISTER_TOKEN could send data as any host.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

SHARED = "s" * 48


class TestAutoRegistration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.c = cls.app.test_client()
        cls._p = patch.object(config, "AUTO_REGISTER_TOKEN", SHARED)
        cls._p.start()

    @classmethod
    def tearDownClass(cls):
        cls._p.stop()
        state.DB_FILE = cls._orig
        os.unlink(cls._tmp)

    def _ingest(self, host, token):
        with patch("sentinel.utils.security.check_rate_limit", return_value=True):
            return self.c.post("/api/v1/agent/ingest", json={"hostname": host, "events": []},
                               headers={"Authorization": "Bearer " + token})

    def test_new_host_gets_own_token(self):
        r = self._ingest("new-host", SHARED)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        own = r.get_json().get("issued_token")
        self.assertTrue(own and own != SHARED)
        # after reporting with its own token, the shared one is no longer valid for this host
        self.assertEqual(self._ingest("new-host", own).status_code, 200)
        self.assertEqual(self._ingest("new-host", SHARED).status_code, 401,
                         "the shared token must not pass after the own token was taken over")

    def test_stored_token_never_handed_out(self):
        # registered (e.g. by ansible) but its own token not used yet: the shared
        # token gets a fresh one, never the stored token
        from sentinel import state
        state.register_new_agent("pre-registered", "stored-token-" + "x" * 20)
        r = self._ingest("pre-registered", SHARED)
        own = r.get_json()["issued_token"]
        self.assertNotEqual(own, "stored-token-" + "x" * 20)
        self.assertEqual(self._ingest("pre-registered", "stored-token-" + "x" * 20).status_code, 401)
        self.assertEqual(self._ingest("pre-registered", own).status_code, 200)

    def test_own_token_does_not_return_issued(self):
        r = self._ingest("second-host", SHARED)
        own = r.get_json()["issued_token"]
        r2 = self._ingest("second-host", own)
        self.assertNotIn("issued_token", r2.get_json())

    def test_invalid_hostname(self):
        self.assertEqual(self._ingest("../etc/passwd", SHARED).status_code, 401)

    def test_foreign_token_rejected(self):
        self._ingest("third-host", SHARED)
        self.assertEqual(self._ingest("third-host", "x" * 64).status_code, 401)


    def _category(self, host):
        conn = state._get_conn()
        try:
            return conn.execute("SELECT category FROM agents WHERE hostname=?", (host,)).fetchone()[0]
        finally:
            conn.close()

    def test_kind_overwatch_sets_category(self):
        """A reporter built on the agent code sends kind=overwatch and is listed outside agents."""
        tok = self._ingest("reporter-1", SHARED).get_json()["issued_token"]
        state.set_agent_approved("reporter-1", True)    # a machine that registered itself waits for approval first
        with patch("sentinel.utils.security.check_rate_limit", return_value=True):
            r = self.c.post("/api/v1/agent/ingest", json={"hostname": "reporter-1", "events": [], "kind": "overwatch"},
                            headers={"Authorization": "Bearer " + tok})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._category("reporter-1"), "overwatch")

    def test_kind_cannot_set_other_categories(self):
        tok = self._ingest("host-kind", SHARED).get_json()["issued_token"]
        state.set_agent_approved("host-kind", True)
        with patch("sentinel.utils.security.check_rate_limit", return_value=True):
            self.c.post("/api/v1/agent/ingest", json={"hostname": "host-kind", "events": [], "kind": "hw"},
                        headers={"Authorization": "Bearer " + tok})
        self.assertNotIn(self._category("host-kind"), ("hw", "alert", "overwatch"))


if __name__ == "__main__":
    unittest.main()
