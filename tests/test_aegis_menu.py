"""The Aegis entry in the menu is shown only where a probe exists (like the icon in the header)."""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent / "sentinel"


def test_menu_button_is_hidden_by_default_and_follows_the_probe_count():
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    btn = html.split('id="aegis-menu-btn"')[1].split(">")[0]
    assert "display:none" in btn                                   # nothing to open until a probe has reported
    js = (ROOT / "static" / "script-aegis.js").read_text(encoding="utf-8")
    body = js.split("function _aegBadge")[1].split("\n}\n")[0]
    assert "aegis-menu-btn" in body and "d.aegis_sensors" in body
    # the menu is switched BEFORE the early return for "no probe", otherwise it would stay as it was
    assert body.index("aegis-menu-btn") < body.index("if (!n) { el.style.display = 'none'; return; }")


def test_there_is_no_other_unconditional_entry_to_the_window():
    html = (ROOT / "templates" / "index.html").read_text(encoding="utf-8")
    entries = [l for l in html.splitlines() if "openAegis()" in l]
    assert len(entries) == 2 and all(("display:none" in l) for l in entries)
