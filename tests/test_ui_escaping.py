"""Free text from a monitored host must not be inserted into HTML unescaped.

Fields such as last_line, message or cmdline carry content FROM THE MONITORED host:
file paths, command lines, log lines. A user on that host can influence
them — it is enough to name a file so that the name contains HTML.

The test deliberately guards ONLY free-text fields. A naive scan of all fields gives
hundreds of false findings (hostname is validated on the server, URLs go through
encodeURIComponent, i18n texts are static), so a real finding would get lost
among them — exactly that happened, and one unescaped output of last_line
was drowned out in that list.
"""
import os
import re
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "sentinel", "static")
_FILES = ("script-core.js", "script-agents.js", "script-modals.js", "script-ui.js")

# Free-text fields from the monitored host.
# `duvod` comes from overwatch: it is text from SLURM that cluster
# administrators write into it (`scontrol update ... reason=...`), so its content
# is decided by a person on the other side.
_FREE_TEXT = ("last_line", "cmdline", "subject", "duvod")

# Interpolation of such a field that does NOT go through escaping.
_PATTERN = re.compile(
    r'\$\{(?P<expr>[^}]*\b(?:' + '|'.join(_FREE_TEXT) + r')\b[^}]*)\}')


def _lines(name):
    with open(os.path.join(_STATIC, name), encoding="utf-8") as f:
        return f.readlines()


class TestFreeTextEscaping(unittest.TestCase):
    def test_files_exist(self):
        """Safeguard so the test does not pass vacuously after a rename."""
        for j in _FILES:
            self.assertTrue(os.path.isfile(os.path.join(_STATIC, j)), j)

    def test_free_text_is_escaped(self):
        findings = []
        for name in _FILES:
            for i, line in enumerate(_lines(name), 1):
                if line.lstrip().startswith("//"):
                    continue
                # A line without an HTML tag is not insertion into HTML.
                if "<" not in line:
                    continue
                for m in _PATTERN.finditer(line):
                    expr = m.group("expr")
                    if "_escape" in expr or "_esc(" in expr:
                        continue
                    # With NESTED template literals the ${...} capture stops
                    # at the first }, so it does not see escaping further on the line.
                    # The field is therefore considered handled when it appears
                    # anywhere on the line inside _escape(...).
                    field = next((f for f in _FREE_TEXT if f in expr), None)
                    if field and re.search(r'_esc(?:ape)?\([^)]*\b' + field, line):
                        continue
                    findings.append(f"{name}:{i}: {expr.strip()[:90]}")
        self.assertEqual(findings, [],
                         "free text from the monitored host goes into HTML "
                         "unescaped:\n" + "\n".join(findings))

    def test_escape_helper_exists(self):
        src = "".join(_lines("script-modals.js"))
        self.assertIn("function _escape", src)

    def test_escape_helper_really_escapes(self):
        """The mere existence of the function is not enough."""
        src = "".join(_lines("script-modals.js"))
        chunk = src[src.index("function _escape"):]
        chunk = chunk[:chunk.index("\n}") + 2]
        self.assertTrue(
            any(z in chunk for z in ("&lt;", "replace", "textContent", "createTextNode")),
            f"_escape replaces nothing: {chunk[:200]}")


if __name__ == "__main__":
    unittest.main()
