"""A long comment in a card is collapsed and its expanded state survives a list refresh.

The incident list is redrawn every 3 s. The refresh remembers the state of
`details[data-group-key]` elements — an element WITHOUT that key therefore
closes after three seconds, even if the user has just expanded it. This
already happened with a half-written comment and with the actions menu, so a test guards it.
"""
import glob
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SOURCE = os.path.join(_ROOT, "sentinel", "routes", "issues.py")
_SOURCES = sorted(glob.glob(os.path.join(_ROOT, "sentinel", "routes", "issues*.py")))  # the route modules were split


def _read_sources():
    return "".join(open(f, encoding="utf-8").read() for f in _SOURCES)
_JS = os.path.join(_ROOT, "sentinel", "static", "script-modals.js")


class TestCommentCollapse(unittest.TestCase):

    def setUp(self):
        self.src = _read_sources()

    def test_long_comment_collapses(self):
        self.assertIn("len(text) > 160", self.src,
                      "a long comment must collapse, otherwise it covers the card")

    def test_collapsed_comment_has_refresh_key(self):
        self.assertRegex(self.src, r"details data-group-key='cmt:\{kb64\}:",
                         "without data-group-key the refresh closes the expanded element")

    def test_record_list_has_refresh_key(self):
        self.assertRegex(self.src, r"details data-group-key='rec:\{kb64\}'")

    def test_short_comment_stays_inline(self):
        # A short comment should not be hidden behind expanding.
        self.assertIn("if not is_long:", self.src)


class TestRefreshKeepsState(unittest.TestCase):
    """The other side of the same thing: the refresh must actually restore the state."""

    def setUp(self):
        with open(_JS, encoding="utf-8") as f:
            self.js = f.read()

    def test_refresh_reads_and_writes_group_state(self):
        self.assertIn("details[data-group-key]", self.js)
        self.assertIn("openGroups.has(key)", self.js)

    def test_all_details_in_card_have_key(self):
        """Every <details> the server renders into a card must have a key."""
        src = _read_sources()
        missing_key = []
        for m in re.finditer(r"<details(?![^>]*data-group-key)[^>]*>", src):
            # Line of the definition, so it is clear where it is.
            line_no = src[:m.start()].count("\n") + 1
            missing_key.append("%s:%d" % (os.path.basename(_SOURCE), line_no))
        self.assertEqual(missing_key, [],
                         "<details> without data-group-key closes after refresh: %s"
                         % missing_key)


if __name__ == "__main__":
    unittest.main()
