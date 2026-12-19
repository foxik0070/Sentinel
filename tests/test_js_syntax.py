"""Syntax of all UI scripts (node --check).

A syntax error in one file disables the WHOLE file — all its functions are then
undefined in the browser, without any Python test catching it.
"""
import glob
import os
import shutil
import subprocess
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class TestJsSyntax(unittest.TestCase):

    def test_all_scripts_parse(self):
        errors = []
        for f in sorted(glob.glob(os.path.join(_STATIC, "*.js"))):
            if f.endswith(".min.js"):
                continue
            r = subprocess.run(["node", "--check", f], capture_output=True, text=True)
            if r.returncode != 0:
                errors.append(f"{os.path.basename(f)}: {r.stderr.strip().splitlines()[-1] if r.stderr else '?'}")
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
