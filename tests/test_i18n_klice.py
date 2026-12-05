"""Preklady CS/EN: kazdy pouzity klic existuje v obou jazycich, sady klicu
se shoduji a promenne {x} sedi. Jinak se v anglictine ukaze holy klic."""
import glob
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel")


def _bloky():
    s = open(os.path.join(ROOT, "static", "i18n.js"), encoding="utf-8").read()
    cs = s[s.index("  cs: {"):s.index("  en: {")]
    en = s[s.index("  en: {"):s.index("\n};")]
    def par(b):
        out = {}
        for k, a, d, c in re.findall(r"""^\s+(\w+):\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|`([^`]*)`)""", b, re.M):
            out[k] = a or d or c
        return out
    return par(cs), par(en)


def _pouzite():
    out = set()
    soubory = [f for f in glob.glob(os.path.join(ROOT, "static", "script-*.js")) if not f.endswith(".min.js")]
    soubory += glob.glob(os.path.join(ROOT, "templates", "*.html"))
    soubory += glob.glob(os.path.join(ROOT, "*.py")) + glob.glob(os.path.join(ROOT, "routes", "*.py"))
    for f in soubory:
        t = open(f, encoding="utf-8").read()
        out |= set(re.findall(r"\bt\(\s*'(\w+)'", t))
        # Klice predavane v polich [ikona, klic, ...] (paleta, sheety, stavy)
        out |= set(re.findall(r"\[\s*'fa-[\w-]+'\s*,\s*'([a-z][a-z0-9_]+)'", t))
        out |= set(re.findall(r"""data-i18n(?:-placeholder|-title)?=\\?["'](\w+)\\?["']""", t))
    return out


class I18nKlice(unittest.TestCase):
    def test_stejne_klice_v_obou_jazycich(self):
        cs, en = _bloky()
        self.assertEqual(sorted(set(cs) - set(en)), [], "chybi v EN")
        self.assertEqual(sorted(set(en) - set(cs)), [], "chybi v CS")

    def test_pouzite_klice_existuji(self):
        cs, _ = _bloky()
        # prefixy skladane za behu (t('mynotify_cat_' + k))
        chybi = sorted(k for k in _pouzite() - set(cs) if not k.endswith("_"))
        self.assertEqual(chybi, [])

    def test_promenne_sedi(self):
        cs, en = _bloky()
        v = lambda s: sorted(set(re.findall(r"\{(\w+)\}", s)))
        spatne = [k for k in cs if k in en and v(cs[k]) != v(en[k])]
        self.assertEqual(spatne, [])


if __name__ == "__main__":
    unittest.main()
