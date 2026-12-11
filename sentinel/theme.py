"""Vzhled podle uzivatele: predvolby a vlastni barvy.

Ulozeno v kv_settings pod `theme.<uzivatel>` jako JSON {"preset", "custom"}.
Starsi hodnoty "dark"/"light" (puvodni prepinac) se ctou jako predvolba.
Server motiv vklada primo do stranky (css_pro), takze pri nacteni
neproblikne vychozi tmavy a motiv plati na kazdem zarizeni uctu.

Barvy jdou do CSS — proto projde jen hex zapis a jen zname promenne.
"""
import json
import re

# Promenne, ktere smi uzivatel menit (zbytek odvozuje style.css).
PROMENNE = ("accent", "bg", "panel", "text-main", "text-muted", "border", "input-bg", "card-bg")

PRESETS = {
    # Svetly/tmavy podle systemu zarizeni — vychozi pro ucty bez vlastni volby.
    "auto": {"base": "auto", "vars": {}},
    "dark": {"base": "dark", "vars": {}},
    "light": {"base": "light", "vars": {}},
    "midnight": {"base": "dark", "vars": {
        "accent": "#3b82f6", "bg": "#0b1220", "panel": "#111a2e", "text-main": "#e5edf9",
        "text-muted": "#8b9ab5", "border": "#22304d", "input-bg": "#16213a", "card-bg": "#16213a"}},
    "terminal": {"base": "dark", "vars": {
        "accent": "#22c55e", "bg": "#050a05", "panel": "#0b130b", "text-main": "#d1fadf",
        "text-muted": "#6b8f6b", "border": "#1f3a1f", "input-bg": "#0f1d0f", "card-bg": "#0f1d0f"}},
    "sepia": {"base": "light", "vars": {
        "accent": "#b5651d", "bg": "#f4ecd8", "panel": "#fbf5e6", "text-main": "#3b2f1e",
        "text-muted": "#6b5c46", "border": "#e0d3b8", "input-bg": "#fffaf0", "card-bg": "#fffaf0"}},
    "contrast": {"base": "dark", "vars": {
        "accent": "#ffd400", "bg": "#000000", "panel": "#000000", "text-main": "#ffffff",
        "text-muted": "#d0d0d0", "border": "#ffffff", "input-bg": "#111111", "card-bg": "#0a0a0a"}},
}

_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def normalizuj(data) -> dict:
    """Z ulozene hodnoty (JSON, nebo stare "dark"/"light") udela {"preset", "custom"}."""
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            data = {"preset": data}
    if not isinstance(data, dict):
        data = {}
    preset = data.get("preset") if data.get("preset") in PRESETS else "auto"
    custom = {}
    for k, v in (data.get("custom") or {}).items():
        if k in PROMENNE and isinstance(v, str) and _HEX.match(v.strip()):
            custom[k] = v.strip().lower()
    return {"preset": preset, "custom": custom}


def je_svetly(t: dict) -> bool:
    """Svetly z pohledu serveru. U "auto" rozhoduje prohlizec (je_auto)."""
    return PRESETS[t["preset"]]["base"] == "light"


def je_auto(t: dict) -> bool:
    return PRESETS[t["preset"]]["base"] == "auto"


def css_pro(t: dict) -> str:
    """CSS promenne motivu. Prazdne pro vychozi tmavy bez uprav."""
    hodnoty = dict(PRESETS[t["preset"]]["vars"])
    hodnoty.update(t["custom"])
    if not hodnoty:
        return ""
    radky = [f"--{k}:{v};" for k, v in hodnoty.items() if k in PROMENNE and _HEX.match(v)]
    if "text-main" in hodnoty:
        radky.append(f"--text:{hodnoty['text-main']};")
    if "panel" in hodnoty:
        radky.append(f"--msg-bot:{hodnoty['panel']};")
    # Stejna specificita jako body.light-mode, ale pozdeji v kaskade -> vyhrava.
    return "body,body.light-mode{" + "".join(radky) + "}"


def nacti(username: str) -> dict:
    from . import state
    return normalizuj(state.get_setting(f"theme.{username}") or "auto")


def uloz(username: str, data) -> dict:
    from . import state
    t = normalizuj(data)
    state.set_setting(f"theme.{username}", json.dumps(t))
    return t
