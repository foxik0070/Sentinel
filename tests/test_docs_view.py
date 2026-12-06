"""Vestavena dokumentace: menu z mkdocs.yml, jazyk, odkazy, bezpecnost cest."""
import os
import tempfile
import unittest
from unittest import mock

from sentinel import docs_view

MKDOCS = """site_name: Test
markdown_extensions:
  - pymdownx.superfences:
      custom_fences:
        - name: mermaid
          format: !!python/name:pymdownx.superfences.fence_code_format
plugins:
  - i18n:
      languages:
        - locale: en
          default: true
        - locale: cs
          nav_translations:
            Introduction: Uvod
            Components: Komponenty
nav:
  - Introduction: index.md
  - Components:
      - Agent: sub/agent.md
      - Missing: sub/neni.md
"""


class DocsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.docs = os.path.join(self.tmp, "docs")
        os.makedirs(os.path.join(self.docs, "sub"))
        w = lambda p, s: open(os.path.join(self.tmp, p), "w", encoding="utf-8").write(s)
        w("mkdocs.yml", MKDOCS)
        w("docs/index.md", "# Intro\n\nSee [agent](sub/agent.md#setup).\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
        w("docs/index.cs.md", "# Uvod\n\nViz [agent](sub/agent.md).\n")
        w("docs/sub/agent.md", "# Agent\n\n## Setup\n\nThe LDAP bind works.\n\n![x](../img.png)\n")
        open(os.path.join(self.docs, "img.png"), "wb").write(b"\x89PNG")
        open(os.path.join(self.tmp, "tajne.png"), "wb").write(b"x")
        self.p = mock.patch.object(docs_view.config, "DOCS_DIR", ["/neexistuje", self.docs], create=True)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_koren_prvni_existujici(self):
        self.assertEqual(docs_view.koren(), os.path.realpath(self.docs))

    def test_bez_dokumentace(self):
        with mock.patch.object(docs_view.config, "DOCS_DIR", "/neexistuje"):
            self.assertEqual(docs_view.nav(), [])
            self.assertEqual(docs_view.stranka("index"), {})

    def test_menu_z_mkdocs_s_ceskymi_nazvy(self):
        n = docs_view.nav("cs")
        self.assertEqual(n[0], {"title": "Uvod", "slug": "index"})
        self.assertEqual(n[1]["title"], "Komponenty")
        # neexistujici soubor v menu nebude
        self.assertEqual([c["slug"] for c in n[1]["children"]], ["sub/agent"])
        self.assertEqual(docs_view.nav("en")[0]["title"], "Introduction")

    def test_cesky_soubor_a_zaloha_na_anglicky(self):
        self.assertIn("Uvod", docs_view.stranka("index", "cs")["html"])
        self.assertIn("Intro", docs_view.stranka("index", "en")["html"])
        self.assertIn("Setup", docs_view.stranka("sub/agent", "cs")["html"])

    def test_tabulka_a_odkazy(self):
        h = docs_view.stranka("index", "en")["html"]
        self.assertIn("<table", h)
        self.assertIn('data-doc="sub/agent" data-anchor="setup"', h)
        h = docs_view.stranka("sub/agent", "en")["html"]
        self.assertIn('src="/api/docs/asset?p=img.png"', h)

    def test_kapitoly_a_zaloha_jazyka(self):
        d = docs_view.stranka("sub/agent", "cs")
        self.assertEqual([(k["text"], k["level"]) for k in d["chapters"]], [("Setup", 2)])
        self.assertTrue(d["fallback"], "cesky soubor neni, slo anglicky")
        self.assertEqual(d["lang"], "en")
        self.assertFalse(docs_view.stranka("index", "cs")["fallback"])

    def test_slug_mimo_koren_nejde(self):
        for s in ("../mkdocs", "/etc/passwd", "sub/../../mkdocs", "a\\b", ""):
            self.assertEqual(docs_view._soubor(docs_view.koren(), s, "en"), "", s)

    def test_asset_jen_obrazky_uvnitr(self):
        self.assertTrue(docs_view.asset("img.png"))
        self.assertEqual(docs_view.asset("../tajne.png"), "")
        self.assertEqual(docs_view.asset("index.md"), "")

    def test_hledani(self):
        r = docs_view.hledej("ldap", "en")
        self.assertEqual(r[0]["slug"], "sub/agent")
        self.assertEqual(r[0]["heading"], "Setup")
        self.assertEqual(docs_view.hledej("x"), [])


class SkutecnaDokumentaceTest(unittest.TestCase):
    def test_vsechny_stranky_z_menu_se_vykresli(self):
        if not docs_view.koren():
            self.skipTest("sentinel-docs neni k dispozici")
        def projdi(uzly):
            for u in uzly:
                if "slug" in u:
                    for lang in ("cs", "en"):
                        self.assertTrue(docs_view.stranka(u["slug"], lang).get("html"), u["slug"])
                projdi(u.get("children", []))
        n = docs_view.nav("cs")
        self.assertGreater(len(n), 5)
        projdi(n)


if __name__ == "__main__":
    unittest.main()
