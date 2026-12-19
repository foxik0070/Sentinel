"""507: AIResult — the result of an AI call with a machine-readable success flag.

execute_ollama() returned errors as ordinary text ("Chyba spojení s AI: …"),
so callers had to guess by the prefix. When the wording changed, the error
message was stored as content (digest, runbook, postmortem).
AIResult inherits from str → all ~19 callers work unchanged.
The Czech prefix below is the legacy error prefix the guard still recognises.
"""
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel.chat_service import AIResult, ChatService


class TestAIResultIsString(unittest.TestCase):
    """Backward compatibility — existing callers work with it as with str."""

    def test_is_str_instance(self):
        self.assertIsInstance(AIResult("answer"), str)

    def test_string_operations_work(self):
        r = AIResult("  Disk is full.  ")
        self.assertEqual(r.strip(), "Disk is full.")
        self.assertEqual(len(AIResult("abc")), 3)
        self.assertTrue(AIResult("abc").startswith("a"))
        self.assertEqual(AIResult("a") + "b", "ab")
        self.assertEqual(f"{AIResult('x')}!", "x!")
        self.assertEqual(AIResult("a,b").split(","), ["a", "b"])

    def test_equality_with_plain_str(self):
        self.assertEqual(AIResult("text"), "text")

    def test_none_becomes_empty(self):
        self.assertEqual(AIResult(None), "")

    def test_falsy_when_empty(self):
        self.assertFalse(AIResult(""))
        self.assertTrue(AIResult("x"))


class TestAIResultFlags(unittest.TestCase):
    def test_success_defaults_to_ok(self):
        r = AIResult("answer")
        self.assertTrue(r.ok)
        self.assertEqual(r.error, "")

    def test_failure_marks_not_ok(self):
        r = AIResult.failure("Chyba spojení s AI: timeout")
        self.assertFalse(r.ok)
        self.assertEqual(r.error, "Chyba spojení s AI: timeout")
        self.assertEqual(str(r), "Chyba spojení s AI: timeout")

    def test_explicit_ok_false(self):
        self.assertFalse(AIResult("anything", ok=False).ok)


class TestAiReplyOk(unittest.TestCase):
    """Guard that prevents storing an error message as content."""

    def test_accepts_valid_reply(self):
        self.assertTrue(ChatService._ai_reply_ok(AIResult("Restart the service.")))
        self.assertTrue(ChatService._ai_reply_ok("plain answer text"))

    def test_rejects_failure_flag(self):
        self.assertFalse(ChatService._ai_reply_ok(AIResult.failure("anything")))

    def test_rejects_failure_even_with_innocent_text(self):
        """Core of 507: an error without a known prefix used to look like an answer."""
        self.assertFalse(ChatService._ai_reply_ok(
            AIResult("The model did not answer", ok=False)))

    def test_prefix_fallback_still_works(self):
        for bad in ["Chyba spojení s AI: x", "AI Error: y"]:
            self.assertFalse(ChatService._ai_reply_ok(bad))

    def test_rejects_empty(self):
        for empty in ["", "   ", None, AIResult("")]:
            self.assertFalse(ChatService._ai_reply_ok(empty))


if __name__ == "__main__":
    unittest.main(verbosity=2)
