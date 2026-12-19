"""UI basics (script-base.js): toasts, times, severity, modals."""
import glob
import os
import re
import unittest

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


def _src(name):
    return open(os.path.join(STATIC, name), encoding="utf-8").read()


class UiBasics(unittest.TestCase):
    def test_toast_exists_and_is_unique(self):
        base = _src("script-base.js")
        self.assertIn("function showToast(", base)
        self.assertIn("const _showToast", base)
        for f in glob.glob(os.path.join(STATIC, "script-*.js")):
            if f.endswith((".min.js", "script-base.js")):
                continue
            self.assertNotRegex(_src(os.path.basename(f)), r"function _?showToast\(",
                                f"{os.path.basename(f)}: second toast definition")

    def test_no_blocking_alert(self):
        for f in glob.glob(os.path.join(STATIC, "script-*.js")):
            if f.endswith(".min.js"):
                continue
            self.assertIsNone(re.search(r"(?<![\w.$])alert\(", _src(os.path.basename(f))),
                              f"{os.path.basename(f)}: alert() blocks the window, use _uiAlert/showToast")

    def test_base_loads_before_others_and_is_minified(self):
        tpl = open(os.path.join(STATIC, "..", "templates", "index.html"), encoding="utf-8").read()
        scripts = re.findall(r'<script defer src="[^"]*filename=\'([^\']+)\'', tpl)
        self.assertLess(scripts.index("script-base.min.js"), scripts.index("script-core.min.js"))
        from sentinel import assets
        self.assertIn("script-base.min.js", {os.path.basename(d) for _s, d in assets.pairs()})

    def test_severity_has_icon_and_text(self):
        base = _src("script-base.js")
        self.assertIn("function sevBadge(", base)
        for s in ("critical", "high", "medium", "low"):
            self.assertIn(f"{s}:", base.split("_SEV_ICONS")[1].split("};")[0])

    def test_modal_esc_closes_via_own_button(self):
        base = _src("script-base.js")
        self.assertIn("e.key === 'Escape'", base)
        self.assertIn("btn.click()", base, "closing must run the own close function (it stops intervals)")


if __name__ == "__main__":
    unittest.main()
