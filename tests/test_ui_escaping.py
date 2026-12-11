"""Volny text z hlidaneho stroje se nesmi vkladat do HTML neescapovany.

Pole jako last_line, message nebo cmdline nesou obsah ZE SLEDOVANEHO stroje:
cesty k souborum, prikazove radky, radky logu. Uzivatel na tom stroji je umi
ovlivnit — staci pojmenovat soubor tak, aby jmeno obsahovalo HTML.

Test zamerne hlida JEN pole s volnym textem. Naivni sken vsech polí dava
stovky falesnych nalezu (hostname je validovany na serveru, URL jdou pres
encodeURIComponent, i18n texty jsou staticke), takze by se v nich skutecny
nalez ztratil — presne to se stalo a jeden neescapovany vypis last_line
v tom seznamu prehlusily.
"""
import os
import re
import unittest

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "sentinel", "static")
_SOUBORY = ("script-core.js", "script-agents.js", "script-modals.js", "script-ui.js")

# Pole s volnym textem ze sledovaneho stroje.
# `duvod` prichazi od overwatch: je to text ze SLURMu, ktery do nej zapisuji
# spravci clusteru (`scontrol update ... reason=...`), takze jeho obsah
# urcuje clovek na druhe strane.
_VOLNY_TEXT = ("last_line", "cmdline", "subject", "duvod")

# Interpolace daneho pole, ktera NEprochazi escapovanim.
_VZOR = re.compile(
    r'\$\{(?P<expr>[^}]*\b(?:' + '|'.join(_VOLNY_TEXT) + r')\b[^}]*)\}')


def _radky(jmeno):
    with open(os.path.join(_STATIC, jmeno), encoding="utf-8") as f:
        return f.readlines()


class TestEscapovaniVolnehoTextu(unittest.TestCase):
    def test_soubory_existuji(self):
        """Pojistka, aby test neprosel naprazdno pri prejmenovani."""
        for j in _SOUBORY:
            self.assertTrue(os.path.isfile(os.path.join(_STATIC, j)), j)

    def test_volny_text_se_escapuje(self):
        nalezy = []
        for jmeno in _SOUBORY:
            for i, radek in enumerate(_radky(jmeno), 1):
                if radek.lstrip().startswith("//"):
                    continue
                # Radek bez HTML znacky neni vkladani do HTML.
                if "<" not in radek:
                    continue
                for m in _VZOR.finditer(radek):
                    expr = m.group("expr")
                    if "_escape" in expr or "_esc(" in expr:
                        continue
                    # U VNORENYCH template literalu se zachyt ${...} zastavi
                    # na prvnim }, takze escapovani dal na radku nevidi.
                    # Pole se proto povazuje za osetrene, kdyz se kdekoli na
                    # radku vyskytuje uvnitr _escape(...).
                    pole = next((f for f in _VOLNY_TEXT if f in expr), None)
                    if pole and re.search(r'_esc(?:ape)?\([^)]*\b' + pole, radek):
                        continue
                    nalezy.append(f"{jmeno}:{i}: {expr.strip()[:90]}")
        self.assertEqual(nalezy, [],
                         "volny text ze sledovaneho stroje jde do HTML "
                         "neescapovany:\n" + "\n".join(nalezy))

    def test_pomocnik_na_escapovani_existuje(self):
        src = "".join(_radky("script-modals.js"))
        self.assertIn("function _escape", src)

    def test_pomocnik_skutecne_escapuje(self):
        """Samotna existence funkce nestaci."""
        src = "".join(_radky("script-modals.js"))
        usek = src[src.index("function _escape"):]
        usek = usek[:usek.index("\n}") + 2]
        self.assertTrue(
            any(z in usek for z in ("&lt;", "replace", "textContent", "createTextNode")),
            f"_escape nic nenahrazuje: {usek[:200]}")


if __name__ == "__main__":
    unittest.main()
