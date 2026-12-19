"""The modal and its script must match.

When editing the modal it is easy to rename an ID in one file and not in the
other. The consequence is silent: the element is not found, the view does not
render and there is no error anywhere — exactly what happened when the new
tabs were first wired up.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HTML = os.path.join(_ROOT, "sentinel", "templates", "index.html")
_JS = os.path.join(_ROOT, "sentinel", "static", "script-modals.js")


def _read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


class TestModalAndForensicScript(unittest.TestCase):
    def setUp(self):
        self.html = _read(_HTML)
        self.js = _read(_JS)

    def test_all_expected_ids_exist_in_html(self):
        expected = set(re.findall(r"getElementById\('(forensics-[a-z-]+)'\)", self.js))
        self.assertTrue(expected, "the test found no IDs, the regex broke")
        missing = [i for i in sorted(expected) if f'id="{i}"' not in self.html]
        self.assertEqual(missing, [], f"the script expects IDs that are not in the modal: {missing}")

    def test_all_modal_handlers_exist(self):
        fns = set(re.findall(r'on(?:click|change|input|keydown)="([_a-zA-Z0-9]+)\(',
                             self.html))
        fns = {f for f in fns if 'orensic' in f}
        self.assertTrue(fns, "there are no forensic handlers in the modal")
        missing = [f for f in sorted(fns) if f"function {f}(" not in self.js]
        self.assertEqual(missing, [], f"the modal calls undefined functions: {missing}")

    def test_tabs_have_control_wrapper(self):
        """Every view must have an entry in _FORENSIC_CONTROLS, otherwise all
        its controls are hidden."""
        views = re.search(r"_FORENSIC_VIEWS = \[([^\]]+)\]", self.js).group(1)
        views = re.findall(r"'([a-z]+)'", views)
        controls = re.search(r"_FORENSIC_CONTROLS = \{(.+?)\n\};", self.js, re.S).group(1)
        for p in views:
            with self.subTest(p):
                self.assertIn(f"{p}:", controls, f"view {p} has no entry in the controls")

    def test_control_wrappers_exist_in_html(self):
        wrappers = set(re.findall(r"getElementById\((?:'|\")(forensics-ctl-[a-z]+)", self.js))
        wrappers |= set(re.findall(r"'(forensics-ctl-[a-z]+)'", self.js))
        for o in sorted(wrappers):
            with self.subTest(o):
                self.assertIn(f'id="{o}"', self.html)


class TestLiveRefresh(unittest.TestCase):
    def setUp(self):
        self.js = _read(_JS)
        self.html = _read(_HTML)

    def test_interval_cancelled_on_close(self):
        """Without cancelling, polling would continue after the modal is closed."""
        section = self.js[self.js.index("function closeForensics"):]
        section = section[:section.index("function closeForensicsOutside")]
        self.assertIn("_forensicsStopLive", section)

    def test_two_intervals_never_start(self):
        section = self.js[self.js.index("function _forensicsStartLive"):]
        section = section[:section.index("function _forensicsStopLive")]
        self.assertIn("_forensicsStopLive()", section,
                      "start does not stop the previous interval")

    def test_can_be_paused(self):
        self.assertIn("function toggleForensicsLive", self.js)
        self.assertIn("toggleForensicsLive()", self.html,
                      "pausing is not reachable from the modal")

    def test_state_is_visible(self):
        self.assertIn('id="forensics-live"', self.html)
        self.assertIn("function _forensicsRenderLive", self.js)

    def test_refresh_does_not_replace_content_with_spinner(self):
        """A list flickering under your hand is worse than slightly older data."""
        section = self.js[self.js.index("function loadForensics(quiet)"):]
        section = section[:section.index("function runForensicsSearch")]
        self.assertIn("!quiet", section)

    def test_search_does_not_redraw_itself(self):
        """The user runs the query and it must not change by itself."""
        self.assertIn("_forensicsView !== 'search'", self.js)


if __name__ == "__main__":
    unittest.main()
