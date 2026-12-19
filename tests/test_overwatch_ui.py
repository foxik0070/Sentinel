"""UI for cluster nodes: translations, matching numbers and group state.

The tests read the sources. They do not check appearance, but things that broke
silently in the past: a missing translation, a badge showing a different number than the modal,
and group state that did not survive a refresh.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC = os.path.join(_ROOT, "sentinel", "static")
_TEMPLATES = os.path.join(_ROOT, "sentinel", "templates")


def _read(*path):
    with open(os.path.join(*path), encoding="utf-8") as f:
        return f.read()


class TestTranslations(unittest.TestCase):
    def test_every_ow_key_exists_in_both_languages(self):
        i18n = _read(_STATIC, "i18n.js")
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        html = _read(_TEMPLATES, "index.html")

        used = set(re.findall(r"t\(['\"](ow_[a-z_]+)['\"]", js))
        used |= set(re.findall(r'data-i18n(?:-title|-placeholder)?="(ow_[a-z_]+)"', html))
        self.assertTrue(used, "no ow_ keys found — the test would be vacuous")

        for key in sorted(used):
            # The key must be defined twice: in the Czech and the English section.
            count = len(re.findall(r"^\s*%s:" % re.escape(key), i18n, re.M))
            self.assertEqual(count, 2,
                             "%s is defined %dx, expected 2 (CS + EN)" % (key, count))

    def test_no_ow_key_is_unused(self):
        i18n = _read(_STATIC, "i18n.js")
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        html = _read(_TEMPLATES, "index.html")
        defined = set(re.findall(r"^\s*(ow_[a-z_]+):", i18n, re.M))
        used = set(re.findall(r"t\(['\"](ow_[a-z_]+)['\"]", js))
        used |= set(re.findall(r'data-i18n(?:-title|-placeholder)?="(ow_[a-z_]+)"', html))
        self.assertEqual(defined - used, set())


class TestMatchingNumbers(unittest.TestCase):
    """The badge and the modal must read the same numbers.

    In the past they diverged: the badge counted from the full table, the modal from a capped
    selection that did not distinguish state. The header showed a different number than
    the modal (item 40).
    """

    def test_modal_takes_numbers_from_summary(self):
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        chunk = js[js.index("function openOverwatch"):]
        self.assertIn("/api/overwatch/summary", chunk,
                      "the modal must take numbers from the summary, not sum downloaded rows")

    def test_modal_header_does_not_count_downloaded_rows(self):
        """Cards and the header take counts from server aggregates (reporters/summary),
        never from downloaded node rows."""
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        chunk = js[js.index("function _owRender"):]
        chunk = chunk[:chunk.index("\n}")]
        self.assertIn("_owReporters", chunk)
        self.assertNotIn("_owNodes", chunk,
                         "numbers in the header and cards must not be counted from downloaded rows")

    def test_badge_reads_same_fields(self):
        core = _read(_STATIC, "script-core.js")
        self.assertIn("overwatch_bad", core)
        self.assertIn("overwatch_nodes", core)

    def test_server_sends_both_fields(self):
        import glob
        system = "".join(_read(f) for f in sorted(glob.glob(os.path.join(_ROOT, "sentinel", "routes", "system*.py"))))
        self.assertIn('"overwatch_bad"', system)
        self.assertIn('"overwatch_nodes"', system)


class TestSubwindowState(unittest.TestCase):
    """A refresh (openOverwatch on every click on refresh) redraws the sub-window.
    The open tab and a half-typed node filter must survive it (lesson from 42h)."""

    def test_tab_is_remembered(self):
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        self.assertIn("_owCurTab", js[js.index("function _owSubRender"):])

    def test_filter_is_read_before_redraw(self):
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        chunk = js[js.index("function _owSubRender"):]
        chunk = chunk[:chunk.index("\n}")]
        self.assertLess(chunk.index("getElementById('ow-n-q')"), chunk.index("m.innerHTML"))
        self.assertIn("document.getElementById('ow-n-q').value = q", chunk)


class TestEscaping(unittest.TestCase):
    """State and reason come from the cluster, so they go into HTML only escaped."""

    def test_reason_and_node_are_escaped(self):
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core
        chunk = js[js.index("function _owRender"):]
        for field in ("u.duvod", "u.uzel", "u.stav"):
            # The field may reach HTML only inside _escape(...).
            for match in re.finditer(r"\$\{([^}]*%s[^}]*)\}" % re.escape(field), chunk):
                expr = match.group(1)
                self.assertIn("_escape", expr,
                              "%s goes into HTML unescaped: %s" % (field, expr.strip()))


class TestControls(unittest.TestCase):
    def test_all_onclick_functions_exist(self):
        """Duplicates the general guard, but keeps it next to this screen.

        Two buttons on issue cards once did nothing, because the functions
        did not exist in JS at all and a click ended in a ReferenceError without a message.
        """
        html = _read(_TEMPLATES, "index.html")
        js = _read(_STATIC, "script-modals.js") + _read(_STATIC, "script-core.js")  # badge is in script-core + _cti(_STATIC, "script-core.js")
        funcs = set(re.findall(r'on\w+="(_?ow[A-Za-z_]*|openOverwatch|closeOverwatch\w*|exportOverwatchCSV)\(', html))
        self.assertTrue(funcs, "no controls found")
        for f in sorted(funcs):
            self.assertRegex(js, r"function %s\s*\(" % re.escape(f),
                             "function %s() does not exist in JS" % f)


if __name__ == "__main__":
    unittest.main()
