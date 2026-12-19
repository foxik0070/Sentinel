"""`#find/<text>` deep link (from Alert): opens the incident list filtered by the text and does nothing else."""
import pathlib

SRC = (pathlib.Path(__file__).resolve().parent.parent / "sentinel" / "static" / "script-incidents.js").read_text(encoding="utf-8")


def _handler():
    return SRC.split("function _incDeepLink()")[1].split("window.addEventListener('load'")[0]


def test_handler_is_wired_on_load_and_hashchange():
    assert "window.addEventListener('load'" in SRC and "window.addEventListener('hashchange', _incDeepLink)" in SRC


def test_handler_only_sets_the_filter():
    body = _handler()
    assert "#find\\/" in body and "openIssuesModal('all')" in body and "filterIssueCards" in body
    # the text comes from the address bar: it must never be sent anywhere or written as HTML
    for bad in ("fetch(", "innerHTML", "eval(", "XMLHttpRequest"):
        assert bad not in body, bad


def test_text_is_decoded_safely_and_limited():
    body = _handler()
    assert "try {" in body and "decodeURIComponent" in body and ".slice(0, 120)" in body


def test_alert_link_only_with_configured_address_and_valid_ips():
    # "In Alert" buttons: only when alert_url is set (meta tag), only http(s), IPv4 octets <= 255, at most 3
    fn = SRC.split("function _incAlertLinks")[1].split("// ── Deep link from other tools")[0]
    assert "meta[name=\"alert-url\"]" in fn and "https?:" in fn and "<= 255" in fn and ".slice(0, 3)" in fn
    assert "target=\"_blank\" rel=\"noopener\"" in fn and "_incEsc(" in fn and "encodeURIComponent(ip)" in fn


def test_alert_url_config_is_validated(monkeypatch, tmp_path):
    import yaml
    from pathlib import Path
    from sentinel import config
    monkeypatch.setattr(config, "ALERT_URL", "")          # restored after the test
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path / "data"))
    for n, (given, want) in enumerate((("https://alert.example.com/", "https://alert.example.com"),
                                       ("javascript:alert(1)", ""), ("alert.example.com", ""), ("", ""))):
        p = tmp_path / f"c{n}.yaml"
        p.write_text(yaml.safe_dump({"alert_url": given}))
        monkeypatch.setattr(config, "CONFIG_PATH", Path(p))
        config.load_config()
        assert config.ALERT_URL == want, given
