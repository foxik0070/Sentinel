"""Displayed times must not be built by slicing the ISO string.

The server sends ISO 8601 in UTC with the +00:00 suffix. `iso.slice(0,16)` drops
that suffix and the result is displayed as LOCAL time — an hour behind in winter,
two in summer. That is why fmtTs/fmtDate/fmtClock, which convert via Date,
are used everywhere.

The test reads the source, so a new occurrence is caught at commit time, not only
when the user notices that times do not match the logs.
"""
import os
import re
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "sentinel", "static")

_FILES = ("script-core.js", "script-agents.js", "script-modals.js", "script-ui.js")

# Slicing that is NOT a displayed time and may stay:
#  - toISOString() ... file names and keys for chart axes
#  - hash?.slice   ... shortening a hash
#  - catch { return isoStr.slice ... unreachable fallback in _relTime
_ALLOWED = ("toISOString", "hash?.slice", "catch { return isoStr.slice")

_SLICE = re.compile(r"\.slice\(\s*(?:0\s*,\s*(?:10|16|19)|11\s*,\s*16)\s*\)")


def _lines(name):
    with open(os.path.join(_STATIC, name), encoding="utf-8") as f:
        return f.readlines()


class TestNoTimeSlicing(unittest.TestCase):
    def test_source_files_exist(self):
        """Safeguard so the test does not pass vacuously after a rename."""
        for name in _FILES:
            self.assertTrue(os.path.isfile(os.path.join(_STATIC, name)), name)

    def test_time_is_never_sliced(self):
        findings = []
        for name in _FILES:
            for i, line in enumerate(_lines(name), 1):
                if line.lstrip().startswith("//"):
                    continue
                if not _SLICE.search(line):
                    continue
                if any(p in line for p in _ALLOWED):
                    continue
                findings.append(f"{name}:{i}: {line.strip()[:110]}")
        self.assertEqual(findings, [], "displayed time is sliced from an ISO string:\n"
                                     + "\n".join(findings))

    def test_formatters_exist(self):
        core = "".join(_lines("script-core.js"))
        for fn in ("function fmtTs", "function fmtDate", "function fmtClock"):
            self.assertIn(fn, core, f"{fn} missing in script-core.js")

    def test_formatters_convert_via_Date(self):
        """Mere existence is not enough — they must actually convert, not slice."""
        core = "".join(_lines("script-core.js"))
        chunk = core[core.index("function fmtTs"):]
        chunk = chunk[:chunk.index("function _tickHeaderClock")]
        self.assertIn("new Date(", chunk)
        self.assertIn("toLocaleString", chunk)
        self.assertNotIn(".slice(", chunk)


class TestHeaderClock(unittest.TestCase):
    def setUp(self):
        self._template = os.path.join(
            os.path.dirname(_STATIC), "templates", "index.html")

    def test_header_has_clock(self):
        with open(self._template, encoding="utf-8") as f:
            html = f.read()
        self.assertIn('id="header-clock"', html)

    def test_clock_updates(self):
        core = "".join(_lines("script-core.js"))
        self.assertIn("_tickHeaderClock", core)
        self.assertIn("setInterval(_tickHeaderClock", core)

    def test_clock_shows_zone(self):
        """When the time does not match the logs, it must be clear why."""
        core = "".join(_lines("script-core.js"))
        self.assertIn("resolvedOptions().timeZone", core)
        self.assertIn("getTimezoneOffset", core)


if __name__ == "__main__":
    unittest.main()
