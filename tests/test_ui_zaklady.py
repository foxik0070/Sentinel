"""Zaklady UI (script-base.js): toasty, casy, zavaznost, modaly."""
import glob
import os
import re
import unittest

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


def _src(nazev):
    return open(os.path.join(STATIC, nazev), encoding="utf-8").read()


class UiZaklady(unittest.TestCase):
    def test_toast_existuje_a_je_jen_jeden(self):
        base = _src("script-base.js")
        self.assertIn("function showToast(", base)
        self.assertIn("const _showToast", base)
        for f in glob.glob(os.path.join(STATIC, "script-*.js")):
            if f.endswith((".min.js", "script-base.js")):
                continue
            self.assertNotRegex(_src(os.path.basename(f)), r"function _?showToast\(",
                                f"{os.path.basename(f)}: druha definice toastu")

    def test_zadny_blokujici_alert(self):
        for f in glob.glob(os.path.join(STATIC, "script-*.js")):
            if f.endswith(".min.js"):
                continue
            self.assertIsNone(re.search(r"(?<![\w.$])alert\(", _src(os.path.basename(f))),
                              f"{os.path.basename(f)}: alert() blokuje okno, pouzij _uiAlert/showToast")

    def test_base_se_nacita_pred_ostatnimi_a_minifikuje(self):
        tpl = open(os.path.join(STATIC, "..", "templates", "index.html"), encoding="utf-8").read()
        skripty = re.findall(r'<script defer src="[^"]*filename=\'([^\']+)\'', tpl)
        self.assertLess(skripty.index("script-base.min.js"), skripty.index("script-core.min.js"))
        main = open(os.path.join(STATIC, "..", "__main__.py"), encoding="utf-8").read()
        self.assertIn("('script-base.js', 'script-base.min.js')", main)

    def test_zavaznost_ma_ikonu_i_text(self):
        base = _src("script-base.js")
        self.assertIn("function sevBadge(", base)
        for s in ("critical", "high", "medium", "low"):
            self.assertIn(f"{s}:", base.split("_SEV_IKONY")[1].split("};")[0])

    def test_modal_esc_zavira_vlastnim_tlacitkem(self):
        base = _src("script-base.js")
        self.assertIn("e.key === 'Escape'", base)
        self.assertIn("btn.click()", base, "zavreni musi spustit vlastni zaviraci funkci (zastavi intervaly)")


if __name__ == "__main__":
    unittest.main()
