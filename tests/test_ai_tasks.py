"""AI tasks from the queue (ollama_service.process_single_task) via the OpenAI API.

JSON tasks (remediation proposal) get a system message and response_format,
severity classification gets a one-word system message. Backends that
ignore response_format (Hailo) are handled by the AI gateway.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config  # noqa: E402


class TestTasks(unittest.TestCase):

    def setUp(self):
        self._orig = (config.OLLAMA_URL, config.OLLAMA_API_KEY, config.OLLAMA_EXTRA_BODY)
        config.OLLAMA_URL = "http://127.0.0.1:5057/v1/chat/completions"
        config.OLLAMA_API_KEY = ""
        config.OLLAMA_EXTRA_BODY = {}

    def tearDown(self):
        config.OLLAMA_URL, config.OLLAMA_API_KEY, config.OLLAMA_EXTRA_BODY = self._orig

    def _run(self, context, content="{}"):
        from sentinel import ollama_service, utils, actions
        sent = {}
        forwarded = []

        def fake_post(url, **kw):
            sent["url"] = url
            sent.update(kw.get("json") or {})
            resp = MagicMock()
            resp.json.return_value = {"choices": [{"message": {"content": content}}]}
            resp.raise_for_status = lambda: None
            return resp

        with patch("requests.post", side_effect=fake_post), \
             patch.object(actions, "process_ai_proposal", side_effect=lambda ctx, t: forwarded.append(t)), \
             patch.object(ollama_service, "_apply_auto_severity", side_effect=lambda ctx, t: forwarded.append(t)), \
             patch.object(utils, "send_to_teams", side_effect=lambda t, ch: forwarded.append(t)), \
             patch.object(utils, "ollama_logger"):
            ollama_service.process_single_task({"text": "disk 91 %", "channel": "general", "context": context})
        return sent, forwarded

    def test_remediation_proposal_json(self):
        sent, forwarded = self._run({"source": "remediation_request"}, content='{"cmd": "ls"}')
        self.assertEqual(sent["url"], config.OLLAMA_URL)
        self.assertEqual([m["role"] for m in sent["messages"]], ["system", "user"])
        self.assertIn("JSON", sent["messages"][0]["content"])
        self.assertEqual(sent["response_format"], {"type": "json_object"})
        self.assertEqual(forwarded, ['{"cmd": "ls"}'])

    def test_severity_one_word(self):
        sent, _ = self._run({"source": "severity_classify"}, content="high")
        self.assertIn("one word", sent["messages"][0]["content"])
        self.assertNotIn("response_format", sent)

    def test_ordinary_analysis(self):
        sent, forwarded = self._run(None, content="  all fine ")
        self.assertNotIn("response_format", sent)
        self.assertEqual(forwarded, ["all fine"])


if __name__ == "__main__":
    unittest.main()


class TestIngestBulk(unittest.TestCase):
    """/api/v1/ingest/bulk crashed with NameError (missing import of get_real_ip)."""

    def test_does_not_crash(self):
        from sentinel import state
        from tests.test_routes import _create_test_app
        orig = state.DB_FILE
        app, tmp = _create_test_app()
        try:
            r = app.test_client().post('/api/v1/ingest/bulk', json={"alerts": []})
            self.assertNotEqual(r.status_code, 500)
        finally:
            state.DB_FILE = orig
            os.unlink(tmp)


class TestListInIssues(unittest.TestCase):
    """/api/v1/issues carries `seznam` from the single classifier — the hover preview
    of the counts in the top bar classifies by it. An RT ticket has channel_type 'infra', but
    belongs to the 'rt' list (previously it was in the Log records preview)."""

    def test_rt_ticket_has_list_rt(self):
        from sentinel import state
        from tests.test_routes import _create_test_app
        orig = state.DB_FILE
        app, tmp = _create_test_app()
        try:
            with patch("sentinel.notifier.notify"):
                state.save_problem("RT|123|queue", {"status": "active", "channel_type": "infra", "host": "rt",
                                                     "last_line": "ticket", "plugin_name": "rt_detector"})
                state.save_problem("SYS|x", {"status": "active", "channel_type": "infra", "host": "web01",
                                             "last_line": "disk", "plugin_name": "system_detector"})
            key = state.create_api_key('list', 'read', None, 'tester')
            r = app.test_client().get('/api/v1/issues', headers={'X-API-Key': key})
            by_key = {i["key"]: i.get("seznam") for i in (r.get_json().get("issues") or r.get_json())}
            self.assertEqual(by_key.get("RT|123|queue"), "rt")
            self.assertEqual(by_key.get("SYS|x"), "infra")
        finally:
            state.DB_FILE = orig
            os.unlink(tmp)


class TestPortsText(unittest.TestCase):
    """Agent 040 adds who holds new ports (Owners: …)."""

    def test_with_owners(self):
        from sentinel import finding_text as n
        m = ("Security Alert! Unregistered listening ports identified after initialization: ['tcp:5053']. "
             "Owners: tcp:5053 app (user app, app.service, packaged service)")
        self.assertEqual(n.text(m, "cs"), "Nové naslouchající porty: tcp/5053. Drží je: tcp/5053 app "
                         "(uživatel app, app.service, služba z balíčku). Pokud jsou očekávané, povolte je v allowed_ports (číslo portu) nebo allowed_port_owners (proces / user:účet).")

    def test_old_shape(self):
        from sentinel import finding_text as n
        m = "Security Alert! Unregistered listening ports identified after initialization: ['tcp:5902']"
        self.assertEqual(n.text(m, "en"), "New listening ports: tcp/5902. If expected, add them to allowed_ports (port number) or allowed_port_owners (process / user:account).")
