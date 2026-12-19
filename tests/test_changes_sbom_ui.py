"""The event centre lists the changes of the last day and the vulnerabilities window offers the SBOM: wired, translated, escaped."""
import os

_STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "static")


def _read(name):
    return open(os.path.join(_STATIC, name), encoding="utf-8").read()


KEYS = ("ui_changes_title", "ui_changes_counts", "ui_changes_opened", "ui_changes_resolved", "ui_changes_new",
        "ui_changes_quiet", "ui_changes_none", "vuln_sbom_hint")


def test_texts_exist_in_both_languages():
    i18n = _read("i18n.js")
    for key in KEYS:
        assert i18n.count("    " + key + ":") == 2, key


def test_changes_section_uses_the_api_and_escapes_every_value():
    js = _read("script-ui.js")
    blk = js.split("async function _ncChanges")[1].split("async function _loadNotifCenter")[0]
    assert "/api/digest/changes?hours=24" in blk
    for field in ("x.host", "x.text", "x.plugin", "x.reason", "x.by", "x.hostname"):
        assert field in blk
    assert blk.count("_escape(") >= 9 and "innerHTML =" not in blk


def test_sbom_links_point_at_the_export():
    js = _read("script-vulns.js")
    assert 'href="/api/sbom/cyclonedx"' in js and "/api/sbom/cyclonedx?host=' + encodeURIComponent(" in js
