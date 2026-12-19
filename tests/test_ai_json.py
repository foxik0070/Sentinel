"""506: Structured output from AI — robust JSON extraction + ask_json().

The project had three different regex implementations, each broken differently:
  routes/chat.py  `\\{[^{}]+\\}`  → cut the JSON in half on a nested object
  actions.py      `\\{.*\\}` DOTALL → greedy, also took the text after the JSON
  system.py       `\\[.*\\]` DOTALL → the same for arrays
Autofix (the most common AI action) silently fell back to the text fallback because of it.
"""
import os
import sys
import unittest
from unittest.mock import patch

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel.chat_service import ChatService, AIResult

_extract = ChatService.extract_json


class TestExtractJson(unittest.TestCase):
    def test_plain_json(self):
        self.assertEqual(_extract('{"command":"df -h"}'), {"command": "df -h"})

    def test_markdown_fence(self):
        self.assertEqual(_extract('```json\n{"a":1}\n```'), {"a": 1})
        self.assertEqual(_extract('```\n{"a":1}\n```'), {"a": 1})

    def test_text_around_json(self):
        self.assertEqual(
            _extract('Here is the answer:\n{"a":1}\nHope it helps.'), {"a": 1})

    def test_nested_object(self):
        """The core of the bug: `\\{[^{}]+\\}` cut the JSON here at the first nesting."""
        raw = '{"fix":{"cmd":"systemctl restart x","risk":{"score":20}},"ok":true}'
        out = _extract(raw)
        self.assertEqual(out["fix"]["risk"]["score"], 20)
        self.assertTrue(out["ok"])

    def test_braces_inside_string_do_not_break_parsing(self):
        out = _extract('{"cmd":"echo {not json}","n":1}')
        self.assertEqual(out["cmd"], "echo {not json}")
        self.assertEqual(out["n"], 1)

    def test_escaped_quote_inside_string(self):
        out = _extract(r'{"msg":"said \"hello\"","n":2}')
        self.assertEqual(out["n"], 2)

    def test_trailing_prose_is_ignored(self):
        """A greedy `\\{.*\\}` would take the second object as well and break parsing."""
        self.assertEqual(_extract('{"a":1}\n\nExplanation: {this is not JSON'), {"a": 1})

    def test_array_mode(self):
        out = _extract('[{"name":"a"},{"name":"b"}]', expect='array')
        self.assertEqual([x["name"] for x in out], ["a", "b"])

    def test_returns_none_when_no_json(self):
        for bad in ["", None, "there is no JSON here", "{unfinished"]:
            self.assertIsNone(_extract(bad), f"{bad!r} should return None")

    def test_invalid_json_returns_none_not_raises(self):
        self.assertIsNone(_extract('{"a": missing quotes}'))


class _Svc(ChatService):
    """Instance without __init__ — only ask_json over execute_ollama is tested."""
    def __init__(self, replies):
        self._replies = list(replies)

    def execute_ollama(self, prompt, **kw):
        return self._replies.pop(0)


class TestAskJson(unittest.TestCase):
    def test_success_first_try(self):
        svc = _Svc([AIResult('{"command":"df -h","confidence":80}')])
        ok, data, _ = svc.ask_json("p", required_keys=["command"])
        self.assertTrue(ok)
        self.assertEqual(data["confidence"], 80)

    def test_retries_once_on_garbage_then_succeeds(self):
        svc = _Svc([AIResult("I do not know, let me try differently."), AIResult('{"command":"ls"}')])
        ok, data, _ = svc.ask_json("p", required_keys=["command"])
        self.assertTrue(ok, "the second attempt with a correction must pass")
        self.assertEqual(data["command"], "ls")

    def test_retry_prompt_contains_correction(self):
        svc = _Svc([AIResult("blabla"), AIResult('{"a":1}')])
        seen = []
        orig = svc.execute_ollama
        def spy(prompt, **kw):
            seen.append(prompt)
            return orig(prompt, **kw)
        svc.execute_ollama = spy
        svc.ask_json("original question")
        self.assertEqual(len(seen), 2)
        self.assertIn("POUZE JSON", seen[1])

    def test_gives_up_after_second_failure(self):
        svc = _Svc([AIResult("nothing"), AIResult("nothing again")])
        ok, data, raw = svc.ask_json("p")
        self.assertFalse(ok)
        self.assertIsNone(data)
        self.assertEqual(raw, "nothing again")

    def test_missing_required_key_triggers_retry(self):
        svc = _Svc([AIResult('{"description":"description only"}'), AIResult('{"command":"ls"}')])
        ok, data, _ = svc.ask_json("p", required_keys=["command"])
        self.assertTrue(ok)
        self.assertEqual(data["command"], "ls")

    def test_ai_error_does_not_retry(self):
        """When the AI is unavailable, retrying makes no sense — spare the NPU."""
        svc = _Svc([AIResult.failure("AI connection error: timeout")])
        ok, data, _ = svc.ask_json("p")
        self.assertFalse(ok)
        self.assertIsNone(data)
        self.assertEqual(len(svc._replies), 0, "must not be called a second time")

    def test_array_expectation(self):
        svc = _Svc([AIResult('[{"name":"x","pattern":"y"}]')])
        ok, data, _ = svc.ask_json("p", expect='array')
        self.assertTrue(ok)
        self.assertEqual(data[0]["name"], "x")


class TestInvalidEscapeRepair(unittest.TestCase):
    """The model writes a shell regex into a string and thereby breaks the JSON.

    `"grep -i 'a\\|b'"` — `\\|` is not a valid JSON escape sequence, json.loads
    fails on it and the autofix proposal is shown to the user as raw text with
    command "N/A". A lone backslash is therefore doubled and parsed again.
    """
    def _x(self, raw):
        from sentinel.chat_service import ChatService
        return ChatService.extract_json(raw)

    def test_shell_regex_in_command_survives(self):
        raw = ('```json {"description": "Kernel is tainted.", '
               '"command": "dmesg | grep -i \'taint\\|error\\|driver\'", '
               '"confidence": 60} ```')
        d = self._x(raw)
        self.assertIsNotNone(d, "an invalid escape must not break the whole proposal")
        self.assertEqual(d["confidence"], 60)
        self.assertIn("dmesg", d["command"])
        self.assertIn("taint", d["command"])

    def test_valid_escapes_are_not_mangled(self):
        d = self._x(r'{"a":"line\nnew","b":"path\\folder","c":"quote\""}')
        self.assertEqual(d["a"], "line\nnew")
        self.assertEqual(d["b"], "path\\folder")
        self.assertEqual(d["c"], 'quote"')

    def test_plain_json_still_parses(self):
        d = self._x('{"description":"ok","command":"ls -la","confidence":90}')
        self.assertEqual(d["command"], "ls -la")

    def test_non_json_is_still_none(self):
        self.assertIsNone(self._x("just a sentence without json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
