"""AI answers in the language of the UI that asked (cookie / ?lang / JSON), background
jobs keep the language of their prompt."""
import unittest
from unittest import mock

from flask import Flask

from sentinel import ai_runtime


class RequestLang(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def test_outside_request_returns_default(self):
        self.assertIsNone(ai_runtime.request_lang())
        self.assertEqual(ai_runtime.request_lang('cs'), 'cs')

    def test_sources_in_order(self):
        with self.app.test_request_context('/x'):
            self.assertEqual(ai_runtime.request_lang(), 'cs')
        with self.app.test_request_context('/x', headers={'Cookie': 'sentinel_lang=en'}):
            self.assertEqual(ai_runtime.request_lang(), 'en')
        with self.app.test_request_context('/x?lang=cs', headers={'Cookie': 'sentinel_lang=en'}):
            self.assertEqual(ai_runtime.request_lang(), 'cs')
        with self.app.test_request_context('/x', method='POST', json={'lang': 'en'}):
            self.assertEqual(ai_runtime.request_lang(), 'en')

    def test_with_language(self):
        p, m = ai_runtime.with_language("Q", None, 'en')
        self.assertTrue(p.endswith("Answer in English."))
        msgs = [{"role": "system", "content": "You are Sentinel."}, {"role": "user", "content": "x"}]
        _, m = ai_runtime.with_language(None, msgs, 'cs')
        self.assertEqual(m[0]["content"], "You are Sentinel. Odpověz česky.")
        self.assertEqual(msgs[0]["content"], "You are Sentinel.", "the caller's list is not modified")
        _, m = ai_runtime.with_language(None, [{"role": "user", "content": "x"}], 'en')
        self.assertEqual(m[0], {"role": "system", "content": "Answer in English."})


class ExecuteOllama(unittest.TestCase):
    def _run(self, **kw):
        from sentinel.chat_service import ChatService
        svc = ChatService.__new__(ChatService)
        import threading
        svc.chat_queue_depth = 0
        svc.llm_semaphore = threading.Semaphore(1)
        svc.metrics = {"ai_requests": 0, "ai_errors": 0, "ai_latency_history": []}
        svc._ai_req_begin = lambda *a, **k: 1
        svc._ai_req_running = svc._ai_req_end = lambda *a: None
        svc.log_event = lambda *a, **k: None
        svc._add_token_usage = lambda *a: None
        sent = {}

        class R:
            status_code = 200
            text = ""
            @staticmethod
            def json():
                return {"choices": [{"message": {"content": "ok"}}]}

        def post(url, json=None, **k):
            sent.update(json)
            return R()
        with mock.patch("sentinel.chat_service.requests.post", post):
            svc.execute_ollama("Question", **kw)
        return sent["messages"][-1]["content"]

    def test_background_prompt_unchanged(self):
        self.assertEqual(self._run(), "Question")

    def test_request_language_appended(self):
        app = Flask(__name__)
        with app.test_request_context('/x', headers={'Cookie': 'sentinel_lang=en'}):
            self.assertTrue(self._run().endswith("Answer in English."))

    def test_explicit_language_wins(self):
        app = Flask(__name__)
        with app.test_request_context('/x', headers={'Cookie': 'sentinel_lang=en'}):
            self.assertTrue(self._run(lang='cs').endswith("Odpověz česky."))


if __name__ == '__main__':
    unittest.main()
