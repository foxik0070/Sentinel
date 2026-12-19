"""
Tests for the AI engine — execute_ollama() in chat_service, monitor URL, embeddings.

Sentinel calls the model through a single interface: OpenAI /v1/chat/completions
at OLLAMA_URL (typically the AI gateway, which picks the backend and handles its
quirks).

Run:
    python -m pytest tests/test_ai_engine.py -v
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import config


def _fake_response(content="test", status=200):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = {"choices": [{"message": {"content": content}}],
                              "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
    resp.text = content
    return resp


class TestExecuteOllama(unittest.TestCase):
    """execute_ollama() — the single OpenAI API call."""

    def _make_service(self):
        """Creates a ChatService instance without starting the Flask server."""
        from sentinel import chat_service
        svc = chat_service.ChatService.__new__(chat_service.ChatService)
        import threading, collections
        svc.metrics = {
            "ai_requests": 0,
            "ai_errors": 0,
            "ai_latency_history": collections.deque(maxlen=50),
            "active_users": set(),
        }
        svc.chat_queue_depth = 0
        svc.active_ai_requests = {}
        svc._ai_req_lock = threading.Lock()
        svc._ai_req_seq = 0
        svc.llm_semaphore = threading.Semaphore(1)
        return svc

    def setUp(self):
        self._orig = {k: getattr(config, k) for k in
                      ('OLLAMA_MODEL', 'OLLAMA_URL', 'OLLAMA_API_KEY', 'OLLAMA_EXTRA_BODY')}
        config.OLLAMA_URL = "http://127.0.0.1:5057/v1/chat/completions"
        config.OLLAMA_MODEL = "llama3.2"
        config.OLLAMA_API_KEY = ""
        config.OLLAMA_EXTRA_BODY = {}

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(config, k, v)

    def _call(self, *args, **kw):
        svc = self._make_service()
        calls = []

        def fake_post(url, json=None, headers=None, **_):
            calls.append((url, json or {}, headers or {}))
            return _fake_response("answer")

        with patch("requests.post", side_effect=fake_post):
            result = svc.execute_ollama(*args, **kw)
        return svc, result, calls

    def test_post_goes_to_ollama_url(self):
        _, result, calls = self._call("test prompt")
        self.assertEqual(calls[0][0], "http://127.0.0.1:5057/v1/chat/completions")
        self.assertEqual(result, "answer")

    def test_payload_openai_with_model(self):
        _, _, calls = self._call("test")
        p = calls[0][1]
        self.assertEqual(p["model"], "llama3.2")
        self.assertEqual(p["messages"], [{"role": "user", "content": "test"}])
        self.assertFalse(p["stream"])
        self.assertNotIn("prompt", p)

    def test_messages_sent_unchanged(self):
        """Neither multi-line content nor the system message changes (the gateway handles backend quirks)."""
        msgs = [{"role": "system", "content": "Role.\nRules."}, {"role": "user", "content": "A\nB"}]
        _, _, calls = self._call(None, messages=msgs)
        self.assertEqual(calls[0][1]["messages"], msgs)

    def test_key_in_header(self):
        config.OLLAMA_API_KEY = "k"
        _, _, calls = self._call("x")
        self.assertEqual(calls[0][2].get("Authorization"), "Bearer k")

    def test_max_tokens_always_capped(self):
        """Without a limit the model would generate endlessly — the default cap is num_ctx."""
        _, _, calls = self._call("x")
        self.assertEqual(calls[0][1]["max_tokens"], 2048)
        _, _, calls = self._call("x", max_tokens=200)
        self.assertEqual(calls[0][1]["max_tokens"], 200)

    def test_extra_body(self):
        config.OLLAMA_EXTRA_BODY = {"chat_template_kwargs": {"enable_thinking": False}}
        _, _, calls = self._call("x")
        self.assertEqual(calls[0][1]["chat_template_kwargs"], {"enable_thinking": False})

    def test_error_returns_error_result(self):
        svc = self._make_service()
        with patch("requests.post", side_effect=ConnectionError("down")):
            result = svc.execute_ollama("test")
        self.assertIn("Chyba", result)

    def test_http_error_returns_error_result(self):
        svc = self._make_service()
        with patch("requests.post", return_value=_fake_response("x", status=503)):
            result = svc.execute_ollama("test")
        self.assertIn("Chyba", result)

    def test_latency_recorded(self):
        svc, _, _ = self._call("test")
        self.assertEqual(len(svc.metrics["ai_latency_history"]), 1)

    def test_request_counter_incremented(self):
        svc = self._make_service()
        with patch("requests.post", return_value=_fake_response("ok")):
            svc.execute_ollama("one")
            svc.execute_ollama("two")
        self.assertEqual(svc.metrics["ai_requests"], 2)


class TestMonitorUrl(unittest.TestCase):
    """ollama_monitor() checks /v1/models at OLLAMA_URL."""

    def setUp(self):
        self._orig = {k: getattr(config, k) for k in ('OLLAMA_URL', 'OLLAMA_API_KEY')}

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(config, k, v)

    def test_monitor_calls_v1_models(self):
        config.OLLAMA_URL = "http://127.0.0.1:5057/v1/chat/completions"
        config.OLLAMA_API_KEY = "k"
        from sentinel import ollama_service, state, utils
        calls = []

        def fake_get(url, headers=None, **kw):
            calls.append((url, headers or {}))
            r = MagicMock()
            r.status_code = 200
            return r

        with patch("requests.get", side_effect=fake_get), \
             patch.object(state.shutdown_event, "is_set", side_effect=[False, True]), \
             patch.object(utils, "log_message"):
            try:
                ollama_service.ollama_monitor(interval=1)
            except StopIteration:
                pass

        self.assertEqual(calls[0][0], "http://127.0.0.1:5057/v1/models")
        self.assertEqual(calls[0][1].get("Authorization"), "Bearer k")


class TestEmbeddingUrl(unittest.TestCase):
    """Embeddings go to /v1/embeddings: EMBEDDING_OLLAMA_URL, otherwise the base of OLLAMA_URL."""

    def setUp(self):
        self._orig = {k: getattr(config, k) for k in
                      ('EMBEDDING_OLLAMA_URL', 'OLLAMA_URL', 'OLLAMA_API_KEY')}

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(config, k, v)

    def _url(self):
        from sentinel import rag
        r = rag.RAGEngine.__new__(rag.RAGEngine)
        import collections
        r.stats = {"total_embeddings": 0, "last_latency": 0.0, "latencies": collections.deque(maxlen=5)}
        r.client = object()
        calls = []

        def fake_post(url, json=None, **kw):
            calls.append((url, json))
            m = MagicMock()
            m.status_code = 200
            m.json.return_value = {"data": [{"embedding": [0.1, 0.2]}]}
            return m

        with patch("requests.post", side_effect=fake_post):
            emb = r._get_embedding_ollama("text")
        self.assertEqual(emb, [0.1, 0.2])
        return calls[0]

    def test_embedding_url_used_when_set(self):
        config.EMBEDDING_OLLAMA_URL = "http://127.0.0.1:5057"
        config.OLLAMA_URL = "http://elsewhere:11434/v1/chat/completions"
        url, payload = self._url()
        self.assertEqual(url, "http://127.0.0.1:5057/v1/embeddings")
        self.assertEqual(payload, {"model": "nomic-embed-text", "input": "text"})

    def test_embedding_url_falls_back_to_ollama_url(self):
        config.EMBEDDING_OLLAMA_URL = ""
        config.OLLAMA_URL = "http://localhost:11434/v1/chat/completions"
        url, _ = self._url()
        self.assertEqual(url, "http://localhost:11434/v1/embeddings")


if __name__ == "__main__":
    unittest.main(verbosity=2)
