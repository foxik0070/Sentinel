"""The forensic view must read ROTATED security logs too.

Without it the whole history was lost on every rotation: after midnight it
showed zero automatic responses even though there were dozens the day before.
Rotation is normal operation, not an exception — found in use.
"""
import gzip
import json
import os
import tempfile
import time
import unittest
from unittest import mock

import sys
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from sentinel import state_forensics as sf  # noqa: E402


def _write(path, events, compress=False):
    lines = "".join(json.dumps(u) + "\n" for u in events)
    if compress:
        with gzip.open(path, "wt", encoding="utf-8") as f:
            f.write(lines)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(lines)


def _event(ts, host="h", event="new", **kw):
    z = {"ts": ts, "host": host, "event": event}
    z.update(kw)
    return z


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "security.log")
        self.p = mock.patch.object(sf.config, "SECURITY_LOG_FILE", self.log,
                                   create=True)
        self.p.start()
        self.addCleanup(self.p.stop)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for f in os.listdir(self.dir):
            try:
                os.unlink(os.path.join(self.dir, f))
            except OSError:
                pass
        os.rmdir(self.dir)


class TestRotation(Base):
    def test_reads_current_file(self):
        _write(self.log, [_event("2026-12-01T10:00:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_reads_rotated_file_too(self):
        """The core of the whole file."""
        _write(self.log, [_event("2026-12-01T10:00:00")])
        _write(self.log + "-20261201",
               [_event("2026-11-30T14:19:00"), _event("2026-11-30T12:56:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 3)
        self.assertEqual(v["total_lines"], 3)
        self.assertEqual(len(v["files"]), 2)

    def test_empty_current_and_full_rotated(self):
        """Exactly the state after rotation: the current file is empty."""
        open(self.log, "w").close()
        _write(self.log + "-20261201", [_event("2026-11-30T14:19:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_reads_compressed_too(self):
        _write(self.log, [_event("2026-12-01T10:00:00")])
        _write(self.log + ".2.gz", [_event("2026-11-29T10:00:00")], compress=True)
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 2)

    def test_order_newest_first(self):
        """The newest events must come first, even if the file is older."""
        _write(self.log + "-20261201", [_event("2026-11-30T12:00:00", host="old")])
        time.sleep(0.02)
        _write(self.log, [_event("2026-12-01T10:00:00", host="new")])
        v = sf.read_security_log()
        self.assertEqual(v["events"][0]["host"], "new")

    def test_limit_holds_across_files(self):
        _write(self.log, [_event("2026-12-01T10:00:%02d" % i) for i in range(5)])
        _write(self.log + "-20261201",
               [_event("2026-11-30T10:00:%02d" % i) for i in range(50)])
        v = sf.read_security_log(limit=7)
        self.assertEqual(len(v["events"]), 7)

    def test_host_filter_works_in_rotated_too(self):
        _write(self.log, [_event("2026-12-01T10:00:00", host="a")])
        _write(self.log + "-20261201", [_event("2026-11-30T10:00:00", host="b")])
        v = sf.read_security_log(host="b")
        self.assertEqual(len(v["events"]), 1)
        self.assertEqual(v["events"][0]["host"], "b")

    def test_nothing_exists(self):
        v = sf.read_security_log()
        self.assertFalse(v["exists"])
        self.assertEqual(v["events"], [])

    def test_foreign_files_in_directory_ignored(self):
        _write(self.log, [_event("2026-12-01T10:00:00")])
        _write(os.path.join(self.dir, "other.log"), [_event("2026-01-01T00:00:00")])
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)

    def test_broken_line_is_skipped(self):
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("{not json\n")
            f.write(json.dumps(_event("2026-12-01T10:00:00")) + "\n")
        v = sf.read_security_log()
        self.assertEqual(len(v["events"]), 1)


class TestAutomaticResponses(Base):
    def test_responses_from_rotated_file_are_found(self):
        """Exactly what stopped working: after rotation the view showed 0."""
        open(self.log, "w").close()
        _write(self.log + "-20261201", [
            _event("2026-11-30T14:19:56", host="h1",
                     auto_response_refused="dry_run mode, nothing is executed",
                     auto_response_plan={"playbook": "x", "would": ["a"]}),
            _event("2026-11-30T12:56:33", host="h2", event="auto_response",
                     playbook="x", steps=["a"]),
        ])
        v = sf.auto_responses()
        self.assertEqual(v["count"], 2)
        self.assertEqual(len([x for x in v["items"] if not x["executed"]]), 1)
        self.assertEqual(len([x for x in v["items"] if x["executed"]]), 1)


if __name__ == "__main__":
    unittest.main()
