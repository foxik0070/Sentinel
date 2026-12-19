"""Per-user appearance: presets and custom colours.

Stored in kv_settings under `theme.<user>` as JSON {"preset", "custom"}.
Older values "dark"/"light" (the original toggle) are read as a preset.
The server embeds the theme directly into the page (css_pro), so the default
dark theme does not flash on load and the theme applies on every device of the account.

Colours go into CSS — so only hex notation and only known variables pass.
"""
import json
import re

# Variables the user may change (style.css derives the rest).
THEME_VARIABLES = ("accent", "bg", "panel", "text-main", "text-muted", "border", "input-bg", "card-bg")

PRESETS = {
    # Light/dark following the device's system setting — default for accounts without their own choice.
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


def normalize(data) -> dict:
    """Turns a stored value (JSON, or the old "dark"/"light") into {"preset", "custom"}."""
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
        if k in THEME_VARIABLES and isinstance(v, str) and _HEX.match(v.strip()):
            custom[k] = v.strip().lower()
    return {"preset": preset, "custom": custom}


def is_light(t: dict) -> bool:
    """Light from the server's point of view. For "auto" the browser decides (je_auto)."""
    return PRESETS[t["preset"]]["base"] == "light"


def is_auto(t: dict) -> bool:
    return PRESETS[t["preset"]]["base"] == "auto"


def css_for(t: dict) -> str:
    """CSS variables of the theme. Empty for the default dark theme without changes."""
    values = dict(PRESETS[t["preset"]]["vars"])
    values.update(t["custom"])
    if not values:
        return ""
    lines = [f"--{k}:{v};" for k, v in values.items() if k in THEME_VARIABLES and _HEX.match(v)]
    if "text-main" in values:
        lines.append(f"--text:{values['text-main']};")
    if "panel" in values:
        lines.append(f"--msg-bot:{values['panel']};")
    # Same specificity as body.light-mode, but later in the cascade -> wins.
    return "body,body.light-mode{" + "".join(lines) + "}"


def load(username: str) -> dict:
    from . import state
    return normalize(state.get_setting(f"theme.{username}") or "auto")


def save(username: str, data) -> dict:
    from . import state
    t = normalize(data)
    state.set_setting(f"theme.{username}", json.dumps(t))
    return t
