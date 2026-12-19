"""A prominent alert for an AI finding: server event, badge and a chat entry.

The tests read the sources. They do not check the look, but the things that
break silently: a missing translation and unescaped text from the agent.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC = os.path.join(_ROOT, "sentinel", "static")


def _read(*c):
    with open(os.path.join(*c), encoding="utf-8") as f:
        return f.read()


class TestServer(unittest.TestCase):
    def test_ingest_emits_own_event(self):
        """Via new_alert the finding would blend in with an ordinary report."""
        src = _read(_ROOT, "sentinel", "routes", "agents.py")
        self.assertIn("'ai_alert'", src)

    def test_emitted_for_both_plugins(self):
        src = _read(_ROOT, "sentinel", "routes", "agents.py")
        self.assertIn("agent_ai_session_monitor", src)
        self.assertIn("agent_ai_response", src)

    def test_not_emitted_for_ok(self):
        src = _read(_ROOT, "sentinel", "routes", "agents.py")
        section = src[src.index("'ai_alert'") - 500:src.index("'ai_alert'")]
        self.assertIn('status.lower() not in ("ok", "resolved")', section)

    def test_acted_only_on_real_action(self):
        """A dry run ("would be terminated") must not read in the UI as "processes
        were terminated" — it used to be enough that the report came from the
        response plugin."""
        src = _read(_ROOT, "sentinel", "routes", "agents.py")
        section = src[src.index('"acted"'):src.index('"acted"') + 300]
        self.assertIn('startswith("AI processes terminated")', section)
        agent = _read(_ROOT, "..", "sentinel-agent", "checks", "ai.py") \
            if os.path.exists(os.path.join(_ROOT, "..", "sentinel-agent", "checks", "ai.py")) else None
        if agent:
            self.assertIn('"AI processes terminated by automatic response', agent)
            self.assertIn('"AI processes would be terminated', agent)

    def test_message_is_capped(self):
        """A message from the agent can be long; it goes to the UI truncated."""
        src = _read(_ROOT, "sentinel", "routes", "agents.py")
        section = src[src.index("'ai_alert'"):src.index("'ai_alert'") + 700]
        self.assertRegex(section, r"\[:\d+\]")


class TestUI(unittest.TestCase):
    def setUp(self):
        self.js = _read(_STATIC, "script-core.js")

    def test_listens_to_event(self):
        self.assertIn("socket.on('ai_alert'", self.js)

    def test_writes_to_chat(self):
        self.assertIn("_aiAlertToChat", self.js)
        self.assertIn("chatHistory.appendChild", self.js)

    def test_shows_prominent_banner(self):
        self.assertIn("ai-alert-banner", self.js)

    def test_banner_can_be_closed(self):
        self.assertIn("_aiAlertClose", self.js)

    def test_repeats_are_damped(self):
        """The same finding must not pop up on every agent report."""
        self.assertIn("_aiAlertSeen", self.js)
        self.assertIn("_AI_ALERT_REPEAT_MS", self.js)


class TestEscaping(unittest.TestCase):
    """A message from the agent is UNTRUSTED text.

    It is deliberately NOT inserted into the chat via markdown: the text comes
    from a machine where a user can influence it (tool name, command line).
    """

    def setUp(self):
        self.js = _read(_STATIC, "script-core.js")
        i = self.js.index("function _aiAlertBanner")
        self.section = self.js[i:]

    def test_escaping_exists(self):
        self.assertIn("function _aiEsc", self.js)

    def test_escapes_brackets_and_quotes(self):
        i = self.js.index("function _aiEsc")
        f = self.js[i:i + 400]
        for char in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;"):
            self.assertIn(char, f)

    def test_all_agent_fields_escaped(self):
        for field in ("data.host", "data.message", "data.ts", "when"):
            for m in re.finditer(r"\$\{([^}]*%s[^}]*)\}" % re.escape(field), self.section):
                expr = m.group(1)
                self.assertIn("_aiEsc", expr,
                              "%s goes into HTML unescaped: %s" % (field, expr.strip()))

    def test_no_markdown_into_chat(self):
        """_mdRender would let HTML through."""
        i = self.js.index("function _aiAlertToChat")
        f = self.js[i:i + 1400]
        self.assertNotIn("_mdRender", f)
        self.assertNotIn("appendMessage(", f)


class TestTranslations(unittest.TestCase):
    def test_keys_in_both_languages(self):
        i18n = _read(_STATIC, "i18n.js")
        js = _read(_STATIC, "script-core.js")
        used = set(re.findall(r"t\('(ai_alert_[a-z_]+)'\)", js))
        self.assertTrue(used, "no keys found, the test would be empty")
        for key in sorted(used):
            count = len(re.findall(r"^\s*%s:" % re.escape(key), i18n, re.M))
            self.assertEqual(count, 2, "%s is defined %dx, expected 2" % (key, count))

    def test_distinguishes_action_from_finding(self):
        """A finding and an action taken are not the same."""
        i18n = _read(_STATIC, "i18n.js")
        self.assertIn("ai_alert_acted_title", i18n)
        self.assertIn("ai_alert_title", i18n)


if __name__ == "__main__":
    unittest.main()
