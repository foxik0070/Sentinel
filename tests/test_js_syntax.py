"""Syntaxe vsech skriptu UI (node --check).

Syntakticka chyba v jednom souboru vyradi CELY soubor — vsechny jeho funkce
jsou pak v prohlizeci nedefinovane, aniz by to zachytil jakykoli Python test.
"""
import glob
import os
import shutil
import subprocess
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


@unittest.skipUnless(shutil.which("node"), "node neni nainstalovany")
class TestJsSyntax(unittest.TestCase):

    def test_vsechny_skripty_jdou_naparsovat(self):
        chyby = []
        for f in sorted(glob.glob(os.path.join(_STATIC, "*.js"))):
            if f.endswith(".min.js"):
                continue
            r = subprocess.run(["node", "--check", f], capture_output=True, text=True)
            if r.returncode != 0:
                chyby.append(f"{os.path.basename(f)}: {r.stderr.strip().splitlines()[-1] if r.stderr else '?'}")
        self.assertEqual(chyby, [])


if __name__ == "__main__":
    unittest.main()
