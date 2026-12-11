"""Ulohy AI z fronty (ollama_service.process_single_task) pres OpenAI API.

JSON ulohy (navrh opravy) dostanou systemovou zpravu i response_format,
klasifikace zavaznosti systemovou zpravu na jedno slovo. Backendy, ktere
response_format ignoruji (Hailo), resi AI brana.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config  # noqa: E402


class TestUlohy(unittest.TestCase):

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

    def test_navrh_opravy_json(self):
        sent, forwarded = self._run({"source": "remediation_request"}, content='{"cmd": "ls"}')
        self.assertEqual(sent["url"], config.OLLAMA_URL)
        self.assertEqual([m["role"] for m in sent["messages"]], ["system", "user"])
        self.assertIn("JSON", sent["messages"][0]["content"])
        self.assertEqual(sent["response_format"], {"type": "json_object"})
        self.assertEqual(forwarded, ['{"cmd": "ls"}'])

    def test_zavaznost_jedno_slovo(self):
        sent, _ = self._run({"source": "severity_classify"}, content="high")
        self.assertIn("one word", sent["messages"][0]["content"])
        self.assertNotIn("response_format", sent)

    def test_bezna_analyza(self):
        sent, forwarded = self._run(None, content="  vse v poradku ")
        self.assertNotIn("response_format", sent)
        self.assertEqual(forwarded, ["vse v poradku"])


if __name__ == "__main__":
    unittest.main()


class TestIngestBulk(unittest.TestCase):
    """/api/v1/ingest/bulk padal na NameError (chybel import get_real_ip)."""

    def test_nepada(self):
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


class TestSeznamVIssues(unittest.TestCase):
    """/api/v1/issues nese `seznam` z jedineho tridice — nahled po najeti mysi
    na pocty v liste podle nej tridi. RT tiket ma channel_type 'infra', ale
    patri do seznamu 'rt' (driv byl v nahledu Zaznamu z logu)."""

    def test_rt_tiket_ma_seznam_rt(self):
        from sentinel import state
        from tests.test_routes import _create_test_app
        orig = state.DB_FILE
        app, tmp = _create_test_app()
        try:
            with patch("sentinel.notifier.notify"):
                state.save_problem("RT|123|fronta", {"status": "active", "channel_type": "infra", "host": "rt",
                                                     "last_line": "tiket", "plugin_name": "rt_detector"})
                state.save_problem("SYS|x", {"status": "active", "channel_type": "infra", "host": "web01",
                                             "last_line": "disk", "plugin_name": "system_detector"})
            key = state.create_api_key('seznam', 'read', None, 'tester')
            r = app.test_client().get('/api/v1/issues', headers={'X-API-Key': key})
            podle = {i["key"]: i.get("seznam") for i in (r.get_json().get("issues") or r.get_json())}
            self.assertEqual(podle.get("RT|123|fronta"), "rt")
            self.assertEqual(podle.get("SYS|x"), "infra")
        finally:
            state.DB_FILE = orig
            os.unlink(tmp)


class TestPortyText(unittest.TestCase):
    """Agent 040 pridava k novym portum, kdo je drzi (Owners: …)."""

    def test_s_vlastniky(self):
        from sentinel import nalezy_text as n
        m = ("Security Alert! Unregistered listening ports identified after initialization: ['tcp:5053']. "
             "Owners: tcp:5053 app (user app, app.service, packaged service)")
        self.assertEqual(n.text(m, "cs"), "Nové naslouchající porty: tcp/5053. Drží je: tcp/5053 app "
                         "(uživatel app, app.service, služba z balíčku). Pokud jsou očekávané, povolte je v allowed_ports (číslo portu) nebo allowed_port_owners (proces / user:účet).")

    def test_stary_tvar(self):
        from sentinel import nalezy_text as n
        m = "Security Alert! Unregistered listening ports identified after initialization: ['tcp:5902']"
        self.assertEqual(n.text(m, "en"), "New listening ports: tcp/5902. If expected, add them to allowed_ports (port number) or allowed_port_owners (process / user:account).")
