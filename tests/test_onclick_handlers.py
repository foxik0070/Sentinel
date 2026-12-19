"""Every onclick the server renders must have a function in the frontend.

The inline comment on an issue card was half a feature: routes/issues.py rendered
an icon with onclick="_icToggle(...)" and a hidden row with _icSubmit/_icHide, but none
of those three functions existed in JS. A click ended in a ReferenceError and outwardly
nothing happened — no message, no request to the server. Nothing static caught it,
because Python and JS were each fine on their own.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PY_DIRS = [os.path.join(_ROOT, "sentinel"), os.path.join(_ROOT, "sentinel", "routes")]
_STATIC = os.path.join(_ROOT, "sentinel", "static")
_TEMPLATES = os.path.join(_ROOT, "sentinel", "templates")

# Language keywords — syntactically they look like calls, but are not functions.
_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "typeof", "new",
    "delete", "void", "var", "let", "const", "function", "else", "do", "try",
    "await", "in", "of", "instanceof",
}

# Built-in functions of the browser and libraries — not ours, but they exist.
_BUILTINS = {
    "alert", "confirm", "prompt", "setTimeout", "setInterval", "clearTimeout",
    "clearInterval", "parseInt", "parseFloat", "encodeURIComponent",
    "decodeURIComponent", "fetch", "Number", "String", "Boolean", "Array",
    "Object", "Date", "Math", "JSON", "RegExp", "Error", "Promise", "Set",
    "Map", "isNaN", "btoa", "atob", "require", "Chart", "io",
}
# CSS functions inside inline styles (this.style.transform='translateY(…)').
_CSS_FUNCS = {
    "rgb", "rgba", "hsl", "hsla", "calc", "url", "translate", "translateX",
    "translateY", "scale", "rotate", "blur", "linear-gradient",
}
_EXTERNAL = _KEYWORDS | _BUILTINS | _CSS_FUNCS


def _js_sources():
    out = []
    for d, _, files in os.walk(_STATIC):
        for f in files:
            if f.endswith(".js") and not f.endswith(".min.js"):
                out.append(os.path.join(d, f))
    return out


def _defined_functions():
    names = set()
    pat = re.compile(
        r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)"      # function f()
        r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\("  # const f = (...) =>
        r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function"
        r"|window\.([A-Za-z_$][\w$]*)\s*="                  # window.f = ...
    )
    for path in _js_sources():
        with open(path, encoding="utf-8") as fh:
            for m in pat.finditer(fh.read()):
                names.update(g for g in m.groups() if g)
    return names


def _called_functions(paths, exts):
    """Names called from on*="fn(" attributes."""
    calls = {}
    # In Python the attribute is often built inside an f-string as onclick=\"...\",
    # i.e. with the quote escaped by a backslash — the regex must handle that,
    # otherwise it misses exactly the handlers the server renders.
    pat = re.compile(r"""on[a-z]+\s*=\s*\\?(["'])(.*?)(?<!\\)\\?\1""", re.S)
    fn = re.compile(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*\(")
    for root in paths:
        for d, _, files in os.walk(root):
            for f in files:
                if not f.endswith(exts):
                    continue
                p = os.path.join(d, f)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for m in pat.finditer(text):
                    for name in fn.findall(m.group(2)):
                        if name not in _EXTERNAL:
                            calls.setdefault(name, set()).add(os.path.relpath(p, _ROOT))
    return calls


class TestOnclickHandlers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defined = _defined_functions()

    def _assert_all_defined(self, calls, where):
        missing = {n: sorted(src) for n, src in calls.items() if n not in self.defined}
        self.assertEqual(missing, {},
                         f"{where}: onclick calls functions that do not exist in JS: {missing}")

    def test_python_rendered_handlers_exist(self):
        # The most important direction: HTML built in Python is not checked in any other way.
        self._assert_all_defined(_called_functions(_PY_DIRS, (".py",)), "Python")

    def test_template_handlers_exist(self):
        self._assert_all_defined(_called_functions([_TEMPLATES], (".html",)), "Templates")

    def test_js_rendered_handlers_exist(self):
        self._assert_all_defined(_called_functions([_STATIC], (".js",)), "JS")

    def test_inline_comment_functions_are_defined(self):
        # The specific case that prompted this test.
        for name in ("_icToggle", "_icSubmit", "_icHide"):
            self.assertIn(name, self.defined, f"{name} missing in the frontend")


if __name__ == "__main__":
    unittest.main()
