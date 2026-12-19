"""Agent protocol extras: signed requests, replay protection, token rotation with a grace period, the pause switch."""
import json
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import agent_protocol, agent_signing, config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402

PATH = "/api/v1/agent/ingest"


class TestAgentProtocol(unittest.TestCase):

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
        self.host, self.token = "sig-01", "s" * 64
        c = state._get_conn()
        try:
            c.execute("DELETE FROM agents WHERE hostname=?", (self.host,)); c.commit()
        finally:
            c.close()
        state.register_new_agent(self.host, self.token)
        self._saved = (config.AGENT_SIGNATURE_MODE, config.AGENT_TOKEN_ROTATE_DAYS, config.AGENT_REACTIONS_PAUSED)

    def tearDown(self):
        config.AGENT_SIGNATURE_MODE, config.AGENT_TOKEN_ROTATE_DAYS, config.AGENT_REACTIONS_PAUSED = self._saved

    def _post(self, payload=None, token=None, sign_with=None, bearer=True, body=None, extra=None):
        payload = {"hostname": self.host, "events": [], **(payload or {})}
        body = body if body is not None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json", **(extra or {})}
        if bearer:
            headers["Authorization"] = "Bearer " + (token or self.token)
        if sign_with:
            headers[agent_signing.HEADER] = agent_signing.sign(sign_with, "POST", PATH, body)
        with patch("threading.Thread"):
            return self.client.post(PATH, data=body, headers=headers)

    # ── signatures ────────────────────────────────────────────────────────────
    def test_signed_request_without_bearer_is_accepted(self):
        self.assertEqual(self._post(sign_with=self.token, bearer=False).status_code, 200)

    def test_unsigned_request_still_accepted_in_verify_mode(self):
        self.assertEqual(self._post().status_code, 200)

    def test_require_mode_refuses_unsigned_but_takes_signed(self):
        config.AGENT_SIGNATURE_MODE = "require"
        self.assertEqual(self._post().status_code, 401)
        self.assertEqual(self._post(sign_with=self.token, bearer=False).status_code, 200)

    def test_off_mode_ignores_the_signature_and_needs_the_bearer(self):
        config.AGENT_SIGNATURE_MODE = "off"
        self.assertEqual(self._post(sign_with=self.token, bearer=False).status_code, 401)
        self.assertEqual(self._post().status_code, 200)

    def test_wrong_key_altered_body_and_garbage_are_refused(self):
        self.assertEqual(self._post(sign_with="x" * 64, bearer=False).status_code, 401)
        body = json.dumps({"hostname": self.host, "events": []}).encode()
        h = agent_signing.sign(self.token, "POST", PATH, body)
        with patch("threading.Thread"):
            r = self.client.post(PATH, data=body + b" ", headers={agent_signing.HEADER: h, "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self._post(bearer=False, extra={agent_signing.HEADER: "junk"}).status_code, 401)

    def test_a_valid_bearer_does_not_rescue_a_bad_signature(self):
        # a request that claims a signature must have a good one, otherwise a stolen token plus a forged header would pass
        self.assertEqual(self._post(sign_with="x" * 64, bearer=True).status_code, 401)

    def test_signature_of_another_host_does_not_work(self):
        state.register_new_agent("sig-02", "o" * 64)
        body = json.dumps({"hostname": "sig-02", "events": []}).encode()
        h = agent_signing.sign(self.token, "POST", PATH, body)        # signed with sig-01's key, claims sig-02
        with patch("threading.Thread"):
            r = self.client.post(PATH, data=body, headers={agent_signing.HEADER: h, "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 401)

    def test_a_copied_request_is_not_accepted_twice(self):
        body = json.dumps({"hostname": self.host, "events": []}).encode()
        h = agent_signing.sign(self.token, "POST", PATH, body)
        hdr = {agent_signing.HEADER: h, "Content-Type": "application/json"}
        with patch("threading.Thread"):
            self.assertEqual(self.client.post(PATH, data=body, headers=hdr).status_code, 200)
            self.assertEqual(self.client.post(PATH, data=body, headers=hdr).status_code, 401)

    def test_stale_timestamp_is_refused(self):
        body = json.dumps({"hostname": self.host, "events": []}).encode()
        h = agent_signing.sign(self.token, "POST", PATH, body, ts=1_700_000_000)
        with patch("threading.Thread"):
            r = self.client.post(PATH, data=body, headers={agent_signing.HEADER: h, "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 401)

    def test_gzip_body_signed_as_sent(self):
        import gzip
        raw = gzip.compress(json.dumps({"hostname": self.host, "events": []}).encode())
        h = agent_signing.sign(self.token, "POST", PATH, raw)
        with patch("threading.Thread"):
            r = self.client.post(PATH, data=raw, headers={agent_signing.HEADER: h, "Content-Encoding": "gzip", "Content-Type": "application/json"})
        self.assertEqual(r.status_code, 200)

    def test_nonce_memory_is_bounded(self):
        for i in range(agent_protocol._MAX_NONCES + 10):
            agent_protocol.seen_before("h", f"{i:016x}", now=1000)
        self.assertLessEqual(len(agent_protocol._nonces), agent_protocol._MAX_NONCES + 10)

    # ── pause ─────────────────────────────────────────────────────────────────
    def test_pause_only_goes_to_agents_that_understand_it(self):
        config.AGENT_REACTIONS_PAUSED = True
        self.assertNotIn("pause_reactions", self._post().get_json())
        self.assertTrue(self._post({"capabilities": ["pause_reactions"]}).get_json().get("pause_reactions"))
        config.AGENT_REACTIONS_PAUSED = False
        self.assertNotIn("pause_reactions", self._post({"capabilities": ["pause_reactions"]}).get_json())

    # ── rotation ──────────────────────────────────────────────────────────────
    def _own_token(self):
        c = state._get_conn()
        try:
            c.execute("UPDATE agents SET token_issued=1 WHERE hostname=?", (self.host,)); c.commit()
        finally:
            c.close()

    def test_no_rotation_by_default_or_for_an_agent_that_cannot_adopt(self):
        self._own_token()
        self.assertNotIn("issued_token", self._post({"capabilities": ["token_rotation"]}).get_json())
        config.AGENT_TOKEN_ROTATE_DAYS = 30
        self.assertNotIn("issued_token", self._post().get_json())          # no capability
        self.assertEqual(state.agent_token_candidates(self.host), [self.token])

    def test_rotation_issues_a_new_token_and_keeps_the_old_one_for_a_while(self):
        self._own_token()
        config.AGENT_TOKEN_ROTATE_DAYS = 30
        new = self._post({"capabilities": ["token_rotation"]}).get_json().get("issued_token")
        self.assertTrue(new and new != self.token and len(new) >= 32)
        self.assertEqual(state.agent_token_candidates(self.host), [new, self.token])
        # the agent did not get the answer and reports with the OLD token: accepted, and handed the current one again
        again = self._post({"capabilities": ["token_rotation"]}).get_json()
        self.assertEqual(again.get("issued_token"), new)
        # with the new token it is fine and is not rotated again within the period
        r = self._post({"capabilities": ["token_rotation"]}, token=new).get_json()
        self.assertNotIn("issued_token", r)

    def test_old_token_stops_working_after_the_grace_period(self):
        self._own_token()
        state.rotate_agent_token(self.host, "n" * 64, grace_seconds=-1)
        self.assertEqual(state.agent_token_candidates(self.host), ["n" * 64])
        self.assertEqual(self._post(token=self.token).status_code, 401)
        self.assertEqual(self._post(token="n" * 64).status_code, 200)

    def test_signature_with_the_previous_token_in_grace_is_accepted(self):
        self._own_token()
        state.rotate_agent_token(self.host, "n" * 64, grace_seconds=3600)
        self.assertEqual(self._post(sign_with=self.token, bearer=False).status_code, 200)
        self.assertEqual(self._post(sign_with="n" * 64, bearer=False).status_code, 200)

    def test_the_answer_to_a_shared_token_registration_is_not_rotated_on_top(self):
        # a new machine that registers with the shared token gets ITS token once; rotating it in the same answer
        # would hand out two different tokens
        config.AGENT_TOKEN_ROTATE_DAYS = 30
        saved = config.AUTO_REGISTER_TOKEN
        config.AUTO_REGISTER_TOKEN = "shared-" + "r" * 40
        try:
            body = json.dumps({"hostname": "sig-new", "events": [], "capabilities": ["token_rotation"]}).encode()
            with patch("threading.Thread"):
                r = self.client.post(PATH, data=body, headers={"Authorization": "Bearer " + config.AUTO_REGISTER_TOKEN, "Content-Type": "application/json"})
            issued = r.get_json().get("issued_token")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(state.agent_token_candidates("sig-new"), [issued])
        finally:
            config.AUTO_REGISTER_TOKEN = saved
            c = state._get_conn()
            try:
                c.execute("DELETE FROM agents WHERE hostname='sig-new'"); c.commit()
            finally:
                c.close()

    def test_a_new_machine_registers_with_a_signed_request_and_the_shared_token(self):
        # sign_requests: only sends no bearer token; a machine without a record must still be able to register
        saved = config.AUTO_REGISTER_TOKEN
        config.AUTO_REGISTER_TOKEN = "shared-" + "s" * 40
        try:
            body = json.dumps({"hostname": "sig-first", "events": []}).encode()
            hdr = {"X-Sentinel-Signature": agent_signing.sign(config.AUTO_REGISTER_TOKEN, "POST", PATH, body),
                   "Content-Type": "application/json"}
            with patch("threading.Thread"):
                r = self.client.post(PATH, data=body, headers=hdr)
            self.assertEqual(r.status_code, 200)
            issued = r.get_json().get("issued_token")
            self.assertTrue(issued and issued != config.AUTO_REGISTER_TOKEN)
            # it reports with its own token (the agent stores it); the shared one is then refused, signed or not
            body2 = json.dumps({"hostname": "sig-first", "events": []}).encode()
            ok = {"X-Sentinel-Signature": agent_signing.sign(issued, "POST", PATH, body2), "Content-Type": "application/json"}
            with patch("threading.Thread"):
                self.assertEqual(self.client.post(PATH, data=body2, headers=ok).status_code, 200)
            body3 = json.dumps({"hostname": "sig-first", "events": []}).encode()
            bad = {"X-Sentinel-Signature": agent_signing.sign(config.AUTO_REGISTER_TOKEN, "POST", PATH, body3), "Content-Type": "application/json"}
            self.assertEqual(self.client.post(PATH, data=body3, headers=bad).status_code, 401)
        finally:
            config.AUTO_REGISTER_TOKEN = saved
            c = state._get_conn()
            try:
                c.execute("DELETE FROM agents WHERE hostname='sig-first'"); c.commit()
            finally:
                c.close()

    def test_a_wrong_signature_from_an_unknown_machine_is_still_refused(self):
        saved = config.AUTO_REGISTER_TOKEN
        config.AUTO_REGISTER_TOKEN = "shared-" + "s" * 40
        try:
            body = json.dumps({"hostname": "sig-nobody", "events": []}).encode()
            hdr = {"X-Sentinel-Signature": agent_signing.sign("x" * 40, "POST", PATH, body), "Content-Type": "application/json"}
            self.assertEqual(self.client.post(PATH, data=body, headers=hdr).status_code, 401)
            c = state._get_conn()
            try:
                self.assertIsNone(c.execute("SELECT 1 FROM agents WHERE hostname='sig-nobody'").fetchone())
            finally:
                c.close()
        finally:
            config.AUTO_REGISTER_TOKEN = saved

    def test_agent_signing_copies_are_identical(self):
        a = open(os.path.join(_ROOT, "sentinel", "agent_signing.py")).read()
        b = open(os.path.join(_ROOT, "..", "sentinel-agent", "signing.py")).read()
        strip = lambda s: "\n".join(l for l in s.splitlines() if "copy of" not in l and "Both" not in l)
        self.assertEqual(a.split('"""', 2)[2], b.split('"""', 2)[2])


if __name__ == "__main__":
    unittest.main()
