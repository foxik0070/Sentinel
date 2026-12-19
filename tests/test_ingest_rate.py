"""Ingest rate limits: the flood guard is per source address and generous (many agents may share one address behind
a NAT); the tight limit is per authenticated machine, so one chatty or broken agent cannot flood Sentinel."""
import json
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, config, state, utils  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"


class TestIngestRate(unittest.TestCase):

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
        utils.security.request_history.clear()
        self._sec = dict(config.SECURITY)
        config.SECURITY.update({"rate_limit_ingest": 600, "rate_limit_ingest_host": 5, "whitelist": []})
        for h, t in (("rate-a", "tok-a" + "x" * 30), ("rate-b", "tok-b" + "x" * 30)):
            state.register_new_agent(h, t)
        self.tok = {"rate-a": "tok-a" + "x" * 30, "rate-b": "tok-b" + "x" * 30}

    def tearDown(self):
        config.SECURITY.clear()
        config.SECURITY.update(self._sec)
        c = state._get_conn()
        try:
            c.execute("DELETE FROM agents WHERE hostname IN ('rate-a','rate-b')"); c.commit()
        finally:
            c.close()

    def _post(self, host, token=None):
        body = json.dumps({"hostname": host, "events": []}).encode()
        with patch("threading.Thread"):
            return self.client.post(PATH, data=body, content_type="application/json",
                                    headers={"Authorization": "Bearer " + (token or self.tok.get(host, "wrong"))},
                                    environ_base={"REMOTE_ADDR": "192.0.2.10"}).status_code

    def test_one_chatty_agent_is_limited_others_behind_the_same_address_are_not(self):
        codes = [self._post("rate-a") for _ in range(8)]
        self.assertEqual(codes[:5], [200] * 5)
        self.assertEqual(codes[5:], [429] * 3)
        self.assertEqual(self._post("rate-b"), 200)          # same source address, its own allowance

    def test_failed_authentication_does_not_use_up_the_allowance_of_the_real_agent(self):
        for _ in range(20):
            self.assertEqual(self._post("rate-a", token="wrong-token"), 401)
        self.assertEqual(self._post("rate-a"), 200)

    def test_the_address_limit_still_stops_a_flood(self):
        config.SECURITY["rate_limit_ingest"] = 10
        codes = [self._post("nobody", token="x") for _ in range(14)]
        self.assertEqual(codes[:10], [401] * 10)
        self.assertEqual(set(codes[10:]), {429})

    def test_an_unsigned_report_is_remembered_as_unsigned(self):
        self.assertEqual(self._post("rate-a"), 200)
        self.assertIn("rate-a", agent_protocol.unsigned_hosts())

    def test_defaults(self):
        config.SECURITY.pop("rate_limit_ingest", None)
        config.SECURITY.pop("rate_limit_ingest_host", None)
        self.assertEqual(utils.security._get_limit("ingest"), 600)
        self.assertEqual(utils.security._get_limit("ingest_host"), 30)


if __name__ == "__main__":
    unittest.main()
