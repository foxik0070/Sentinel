"""Built-in documentation: menu from mkdocs.yml, language, links, path safety."""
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
      - Missing: sub/missing.md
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
        open(os.path.join(self.tmp, "secret.png"), "wb").write(b"x")
        self.p = mock.patch.object(docs_view.config, "DOCS_DIR", ["/nonexistent", self.docs], create=True)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_root_first_existing(self):
        self.assertEqual(docs_view.docs_root(), os.path.realpath(self.docs))

    def test_without_documentation(self):
        with mock.patch.object(docs_view.config, "DOCS_DIR", "/nonexistent"):
            self.assertEqual(docs_view.nav(), [])
            self.assertEqual(docs_view.page("index"), {})

    def test_menu_from_mkdocs_with_czech_titles(self):
        n = docs_view.nav("cs")
        self.assertEqual(n[0], {"title": "Uvod", "slug": "index"})
        self.assertEqual(n[1]["title"], "Komponenty")
        # a nonexistent file will not be in the menu
        self.assertEqual([c["slug"] for c in n[1]["children"]], ["sub/agent"])
        self.assertEqual(docs_view.nav("en")[0]["title"], "Introduction")

    def test_czech_file_and_english_fallback(self):
        self.assertIn("Uvod", docs_view.page("index", "cs")["html"])
        self.assertIn("Intro", docs_view.page("index", "en")["html"])
        self.assertIn("Setup", docs_view.page("sub/agent", "cs")["html"])

    def test_table_and_links(self):
        h = docs_view.page("index", "en")["html"]
        self.assertIn("<table", h)
        self.assertIn('data-doc="sub/agent" data-anchor="setup"', h)
        h = docs_view.page("sub/agent", "en")["html"]
        self.assertIn('src="/api/docs/asset?p=img.png"', h)

    def test_chapters_and_language_fallback(self):
        d = docs_view.page("sub/agent", "cs")
        self.assertEqual([(k["text"], k["level"]) for k in d["chapters"]], [("Setup", 2)])
        self.assertTrue(d["fallback"], "no Czech file, English was used")
        self.assertEqual(d["lang"], "en")
        self.assertFalse(docs_view.page("index", "cs")["fallback"])

    def test_slug_outside_root_rejected(self):
        for s in ("../mkdocs", "/etc/passwd", "sub/../../mkdocs", "a\\b", ""):
            self.assertEqual(docs_view._page_file(docs_view.docs_root(), s, "en"), "", s)

    def test_asset_only_images_inside(self):
        self.assertTrue(docs_view.asset("img.png"))
        self.assertEqual(docs_view.asset("../secret.png"), "")
        self.assertEqual(docs_view.asset("index.md"), "")

    def test_search(self):
        r = docs_view.search("ldap", "en")
        self.assertEqual(r[0]["slug"], "sub/agent")
        self.assertEqual(r[0]["heading"], "Setup")
        self.assertEqual(docs_view.search("x"), [])


class RealDocumentationTest(unittest.TestCase):
    def test_all_menu_pages_render(self):
        if not docs_view.docs_root():
            self.skipTest("sentinel-docs is not available")
        def walk(nodes):
            for u in nodes:
                if "slug" in u:
                    for lang in ("cs", "en"):
                        self.assertTrue(docs_view.page(u["slug"], lang).get("html"), u["slug"])
                walk(u.get("children", []))
        n = docs_view.nav("cs")
        self.assertGreater(len(n), 5)
        walk(n)


if __name__ == "__main__":
    unittest.main()
