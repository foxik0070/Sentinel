"""The service starts as an unprivileged user and cannot write to the (root-owned) static directory: the files that the
install script produced must be recognised as current and left alone, not reported as '0 minified (Permission denied)'."""
import builtins
import os
import sys
import types

import pytest

from sentinel import assets


@pytest.fixture(autouse=True)
def _minifiers(monkeypatch):
    # the real minifiers may not be installed where the tests run
    monkeypatch.setitem(sys.modules, "rjsmin", types.SimpleNamespace(jsmin=lambda t: t.replace(" ", "")))
    monkeypatch.setitem(sys.modules, "rcssmin", types.SimpleNamespace(cssmin=lambda t: t.replace(" ", "")))


def _tree(tmp_path):
    d = tmp_path
    (d / "script-a.js").write_text("var a = 1;\n")
    (d / "i18n.js").write_text("var i = 1;\n")
    (d / "style.css").write_text("a { color: red; }\n")
    return str(d)


def test_current_files_are_not_rewritten(tmp_path, monkeypatch):
    d = _tree(tmp_path)
    n, minified, err = assets.build(d)
    assert (n, err) == (3, "")
    real_open = builtins.open

    def no_writes(path, mode="r", *a, **kw):
        if any(c in mode for c in "wa+"):
            raise PermissionError(13, "Permission denied", path)
        return real_open(path, mode, *a, **kw)
    monkeypatch.setattr(builtins, "open", no_writes)
    n, minified, err = assets.build(d)
    assert (n, err) == (3, "")                 # all three are in place, nothing had to be written


def test_a_changed_source_is_built_again(tmp_path):
    d = _tree(tmp_path)
    assets.build(d)
    src, dst = str(tmp_path / "script-a.js"), str(tmp_path / "script-a.min.js")
    (tmp_path / "script-a.js").write_text("var b = 2;\n")
    os.utime(src, (os.path.getmtime(dst) + 10, os.path.getmtime(dst) + 10))
    assets.build(d)
    assert "b=2" in (tmp_path / "script-a.min.js").read_text().replace(" ", "")


def test_an_unwritable_stale_file_is_reported(tmp_path, monkeypatch):
    d = _tree(tmp_path)
    assets.build(d)
    dst = str(tmp_path / "script-a.min.js")
    os.utime(str(tmp_path / "script-a.js"), (os.path.getmtime(dst) + 10, os.path.getmtime(dst) + 10))
    real_open = builtins.open
    monkeypatch.setattr(builtins, "open", lambda p, m="r", *a, **k: (_ for _ in ()).throw(PermissionError(13, "denied", p))
                        if "w" in m else real_open(p, m, *a, **k))
    n, minified, err = assets.build(d)
    assert n == 2 and "script-a.js" in err      # the others are current, the stale one cannot be written


def test_force_rebuilds_even_when_the_files_look_current(tmp_path):
    # a downgrade installs older sources than the bundles on disk: the install script must not trust the dates
    d = _tree(tmp_path)
    assets.build(d)
    (tmp_path / "script-a.js").write_text("var z = 9;\n")
    old = os.path.getmtime(str(tmp_path / "script-a.min.js")) - 100
    os.utime(str(tmp_path / "script-a.js"), (old, old))
    assets.build(d)
    assert "z=9" not in (tmp_path / "script-a.min.js").read_text().replace(" ", "")
    assets.build(d, force=True)
    assert "z=9" in (tmp_path / "script-a.min.js").read_text().replace(" ", "")
