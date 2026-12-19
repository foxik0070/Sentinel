"""AI gateway: the ai_gateway switch in the config and the AI window API.

An enabled gateway takes over all model calls (chat, embeddings); a disabled
one restores the original setting (ollama_url). The key is write-only.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config, state  # noqa: E402
from tests.test_routes import _create_test_app  # noqa: E402


class TestSwitch(unittest.TestCase):

    def setUp(self):
        self._original = {k: getattr(config, k) for k in (
            'OLLAMA_URL', 'OLLAMA_API_KEY', 'EMBEDDING_OLLAMA_URL',
            'AI_GATEWAY_ENABLED', 'AI_GATEWAY_URL', 'AI_GATEWAY_API_KEY')}

    def tearDown(self):
        for k, v in self._original.items():
            setattr(config, k, v)

    def test_enabled_gateway_takes_over_calls(self):
        config._apply_ai_gateway({"enabled": True, "url": "http://127.0.0.1:5057/v1/", "api_key": "k"})
        self.assertEqual(config.OLLAMA_URL, "http://127.0.0.1:5057/v1/chat/completions")
        self.assertEqual(config.OLLAMA_API_KEY, "k")
        self.assertEqual(config.EMBEDDING_OLLAMA_URL, "http://127.0.0.1:5057")

    def test_disabled_or_without_url_changes_nothing(self):
        config.OLLAMA_URL = "http://x/v1/chat/completions"
        config._apply_ai_gateway({"enabled": False, "url": "http://127.0.0.1:5057"})
        config._apply_ai_gateway({"enabled": True, "url": ""})
        self.assertEqual(config.OLLAMA_URL, "http://x/v1/chat/completions")
        self.assertFalse(config.AI_GATEWAY_ENABLED)


class TestApi(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._orig_db = state.DB_FILE
        cls.app, cls._tmp = _create_test_app()
        cls.client = cls.app.test_client()
        cls.k_super = state.create_api_key('ai-super', 'admin', None, 'tester')
        cls.k_admin = state.create_api_key('ai-admin', 'write', None, 'tester')
        cls.k_read = state.create_api_key('ai-read', 'read', None, 'tester')

    @classmethod
    def tearDownClass(cls):
        state.DB_FILE = cls._orig_db
        try:
            os.unlink(cls._tmp)
        except OSError:
            pass

    def setUp(self):
        fd, self.cfg = tempfile.mkstemp(suffix='.yaml')
        with os.fdopen(fd, 'w') as f:
            yaml.dump({"ollama_url": "http://localhost:11434/v1/chat/completions", "ollama_model": "m"}, f)
        self._p = mock.patch.object(config, 'CONFIG_PATH', self.cfg)
        self._p.start()
        self._load = mock.patch.object(config, 'load_config', lambda: config._apply_ai_gateway(
            (yaml.safe_load(open(self.cfg)) or {}).get('ai_gateway') or {}))
        self._load.start()
        self._original = {k: getattr(config, k) for k in (
            'OLLAMA_URL', 'OLLAMA_API_KEY', 'EMBEDDING_OLLAMA_URL',
            'AI_GATEWAY_ENABLED', 'AI_GATEWAY_URL', 'AI_GATEWAY_API_KEY')}

    def tearDown(self):
        self._load.stop()
        self._p.stop()
        os.unlink(self.cfg)
        for k, v in self._original.items():
            setattr(config, k, v)

    def _h(self, k):
        return {'X-API-Key': k}

    def test_overview_admin_only(self):
        self.assertEqual(self.client.get('/api/ai/overview', headers=self._h(self.k_read)).status_code, 403)
        r = self.client.get('/api/ai/overview', headers=self._h(self.k_admin))
        self.assertEqual(r.status_code, 200)
        self.assertIn(r.get_json()["mode"], ("gateway", "direct"))
        self.assertNotIn("api_key", r.get_json()["gateway"])

    def test_save_superadmin_only_and_key_write_only(self):
        body = {"enabled": True, "url": "http://127.0.0.1:5057", "api_key": "secret-key"}
        self.assertEqual(self.client.post('/api/ai/gateway', json=body, headers=self._h(self.k_admin)).status_code, 403)
        r = self.client.post('/api/ai/gateway', json=body, headers=self._h(self.k_super))
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertTrue(d["enabled"] and d["api_key_set"])
        self.assertNotIn("secret-key", r.get_data(as_text=True))
        saved = yaml.safe_load(open(self.cfg))
        self.assertEqual(saved["ai_gateway"]["api_key"], "secret-key")
        self.assertEqual(saved["ollama_url"], "http://localhost:11434/v1/chat/completions")
        self.assertEqual(config.OLLAMA_URL, "http://127.0.0.1:5057/v1/chat/completions")
        # empty key = keep
        self.client.post('/api/ai/gateway', json={"enabled": True, "url": "http://127.0.0.1:5057"},
                         headers=self._h(self.k_super))
        self.assertEqual(yaml.safe_load(open(self.cfg))["ai_gateway"]["api_key"], "secret-key")
        overview = self.client.get('/api/ai/overview', headers=self._h(self.k_super)).get_data(as_text=True)
        self.assertNotIn("secret-key", overview)

    def test_bad_url_refused(self):
        r = self.client.post('/api/ai/gateway', json={"enabled": True, "url": "file:///etc/passwd"},
                             headers=self._h(self.k_super))
        self.assertEqual(r.status_code, 400)
        r = self.client.post('/api/ai/gateway/test', json={"url": "gopher://x"}, headers=self._h(self.k_super))
        self.assertEqual(r.status_code, 400)

    def test_gateway_test(self):
        responses = {"/health": (200, {"status": "ok"}), "/v1/models": (200, {"data": [{"id": "llama3.2"}]})}
        with mock.patch('requests.get') as g:
            def fake(url, headers=None, timeout=None):
                code, data = responses["/health" if url.endswith("/health") else "/v1/models"]
                return mock.Mock(status_code=code, json=lambda: data)
            g.side_effect = fake
            r = self.client.post('/api/ai/gateway/test', json={"url": "http://127.0.0.1:5057/v1"},
                                 headers=self._h(self.k_super))
        self.assertEqual(r.get_json(), {"status": "ok", "health": {"status": "ok"}, "models": ["llama3.2"]})


if __name__ == '__main__':
    unittest.main()
