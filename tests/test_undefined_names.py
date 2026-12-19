"""No undefined names in the server code (pyflakes).

A name that does not exist only fails when that line runs — often inside a
try/except that logs at debug level, so the feature silently never works.
"""
import glob
import os
import unittest

try:
    from pyflakes import api as _pyflakes, reporter as _reporter
except ImportError:          # pragma: no cover
    _pyflakes = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Collect(_reporter.Reporter if _pyflakes else object):
    def __init__(self):
        self.found = []

    def flake(self, message):
        if type(message).__name__ == "UndefinedName":
            self.found.append(str(message))

    def unexpectedError(self, filename, msg):
        self.found.append("%s: %s" % (filename, msg))

    def syntaxError(self, filename, msg, lineno, offset, text):
        self.found.append("%s:%s: %s" % (filename, lineno, msg))


@unittest.skipUnless(_pyflakes, "pyflakes is not installed")
class UndefinedNames(unittest.TestCase):
    def test_server_code_has_no_undefined_names(self):
        rep = _Collect()
        files = glob.glob(os.path.join(ROOT, "sentinel", "**", "*.py"), recursive=True)
        for path in files:
            with open(path, encoding="utf-8") as fh:
                _pyflakes.check(fh.read(), path, rep)
        self.assertEqual(rep.found, [])


if __name__ == "__main__":
    unittest.main()
