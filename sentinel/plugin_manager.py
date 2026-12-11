import importlib.util
import fnmatch
import re
import os
import sys
from . import config, utils

"""
Sentinel Plugin Manager v2026.05.001
Handles dynamic imports from absolute paths and line dispatching to agnostic plugins.
"""

active_plugins = []

SELF_CHECK_KEY = "SENTINEL|detectors_missing"
STALE_INPUT_KEY = "SENTINEL|stale_input"


def _report_load_result():
    """Založí issue, když se nenačetl detektor, který config vyžaduje.

    Bez tohohle Sentinel po smazání souborů detektorů hlásil vesele OK:
    config chtěl 12 detektorů, načetlo se 0, v logu jen řádek u každého —
    a protože je nikdo nedispatchoval, jejich issues se do hodiny uklidily
    jako vyřešené. Vypadalo to, že je infrastruktura v pořádku.
    """
    expected = {d.get("plugin") for d in (config.DETECTORS or [])
                if d.get("enabled", True) and d.get("plugin") and d.get("match_pattern")}
    loaded = {inst.name for _, inst in active_plugins}
    missing = sorted(expected - loaded)

    try:
        from . import state
        if missing:
            state.save_problem(SELF_CHECK_KEY, {
                'status': 'active',
                'channel_type': 'infra',
                'plugin_name': 'sentinel_self_check',
                'host': 'sentinel',
                'last_line': (f"Nenačetlo se {len(missing)} z {len(expected)} detektorů "
                              f"z config.yaml: {', '.join(missing)}. "
                              f"Logy, které mají na starost, nikdo nezpracovává."),
            })
            state.set_issue_severity(SELF_CHECK_KEY, 'critical')
        else:
            state.resolve_problem(SELF_CHECK_KEY, reason='detectors_loaded')
    except Exception as e:
        # Self-check nesmí shodit start, ale nesmí ani selhat potichu
        utils.log_message(f"[!] PluginManager: self-check selhal: {e}")

    if missing:
        utils.log_message(f"[!] PluginManager: KRITICKÉ — nenačteno {len(missing)}/{len(expected)} "
                          f"detektorů: {', '.join(missing)}")


def slepe_detektory(now=None):
    """Nacteny detektor, jehoz vstupni logy se dlouho nezmenily: [(jmeno, hodin)].

    Kontrola nacteni (vyse) nepozna, ze detektoru prestala chodit data — po
    vypnuti sberu cetlo sest detektoru dva dny tytez soubory a Sentinel hlasil OK.
    Detektor bez jedineho souboru se preskoci (zdroj, ktery zapisuje jen pri
    udalosti, jeste nic nenapsal).
    """
    import time as _t
    now = now or _t.time()
    vychozi = float(getattr(config, "INPUT_STALE_HOURS", 24) or 0)
    try:
        soubory = os.listdir(config.LOG_DIR)
    except OSError:
        return []
    nactene = {inst.name for _, inst in active_plugins}
    out = []
    for d in config.DETECTORS or []:
        jm, vzor = d.get("plugin"), d.get("match_pattern")
        if not jm or not vzor or jm not in nactene or not d.get("enabled", True):
            continue
        try:
            prah = float(d.get("stale_hours", vychozi) or 0)
        except (TypeError, ValueError):
            prah = vychozi
        if prah <= 0:
            continue
        casy = []
        for f in soubory:
            if fnmatch.fnmatch(f, vzor):
                try:
                    casy.append(os.path.getmtime(os.path.join(config.LOG_DIR, f)))
                except OSError:
                    pass
        if casy and now - max(casy) > prah * 3600:
            out.append((jm, int((now - max(casy)) // 3600)))
    return out


def report_stale_inputs():
    """Zalozi / vyresi SENTINEL|stale_input podle slepe_detektory()."""
    from . import state
    slepe = slepe_detektory()
    if slepe:
        state.save_problem(STALE_INPUT_KEY, {
            'status': 'active',
            'channel_type': 'infra',
            'plugin_name': 'sentinel_self_check',
            'host': 'sentinel',
            'last_line': ("Detektory bez novych dat: "
                          + ", ".join(f"{j} ({h} h)" for j, h in slepe)
                          + ". Jejich vstupni logy se nemeni — zdroj dat nejspis prestal zapisovat."),
        })
        state.set_issue_severity(STALE_INPUT_KEY, 'medium')
    else:
        state.resolve_problem(STALE_INPUT_KEY, reason='inputs_fresh')
    return slepe


def _plugin_dirs():
    """Adresare s detektory, v poradi hledani.

    V Sentinelu zustava jen zaklad; zbytek detektoru se nasazuje balickem
    sentinel-plugins do vlastniho adresare, a prostredi jako HPC maji dalsi.
    Proto smi byt `plugin_dir` v config.yaml i seznam. Jediny retezec se
    chova jako driv.
    """
    raw = getattr(config, "PLUGIN_DIR", None) or os.path.join(config.SCRIPT_DIR, "plugins")
    dirs = [raw] if isinstance(raw, str) else list(raw)
    return [d for d in dirs if d]


def _find_plugin(p_name, dirs):
    """Prvni adresar, ve kterem detektor je. Poradi rozhoduje pri shode jmen."""
    for d in dirs:
        path = os.path.join(d, f"{p_name}.py")
        if os.path.exists(path):
            return path
    return None


def load_plugins():
    """Initializes plugins based on config.DETECTORS and config.PLUGIN_DIR."""
    global active_plugins
    active_plugins.clear()

    if not config.DETECTORS:
        utils.log_message("PluginManager: No detectors defined in config.yaml.")
        return

    # Zajištění, že kořenový adresář /opt/Sentinel je v systémové cestě
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if project_root not in sys.path:
        sys.path.insert(0, project_root)

    plugin_dirs = _plugin_dirs()

    for det_conf in config.DETECTORS:
        if not det_conf.get("enabled", True):
            continue

        p_name = det_conf.get("plugin")
        pattern = det_conf.get("match_pattern")
        
        if not p_name or not pattern:
            continue

        plugin_path = _find_plugin(p_name, plugin_dirs)

        if not plugin_path:
            utils.log_message(f"[!] PluginManager: Plugin '{p_name}.py' nenalezen v: "
                              f"{', '.join(plugin_dirs)}")
            continue

        try:
            # ---> KLÍČOVÁ OPRAVA: Simulace oficiálního balíčku
            # Přinutíme Python věřit, že plugin je součástí "sentinel.plugins"
            full_module_name = f"sentinel.plugins.{p_name}"

            spec = importlib.util.spec_from_file_location(full_module_name, plugin_path)
            module = importlib.util.module_from_spec(spec)

            # Zaregistrování do globálního slovníku – DÍKY TOMU FUNGUJÍ RELATIVNÍ IMPORTY (from . import base)
            sys.modules[full_module_name] = module

            spec.loader.exec_module(module)

            # 334: kontrola deklarovaných závislostí — plugin může mít
            # REQUIREMENTS = ["psutil", ...]; chybějící modul = plugin se nenačte
            # s jasnou hláškou místo ImportError někde za běhu
            missing = [req for req in getattr(module, 'REQUIREMENTS', [])
                       if importlib.util.find_spec(str(req)) is None]
            if missing:
                utils.log_message(
                    f"[!] PluginManager: '{p_name}' vyžaduje chybějící moduly: "
                    f"{', '.join(missing)} — pip install {' '.join(missing)}; plugin přeskočen"
                )
                continue

            plugin_class = getattr(module, "Detector")
            instance = plugin_class(name=p_name, config_params=det_conf.get("params", {}))
            
            regex = re.compile(fnmatch.translate(pattern))
            active_plugins.append((regex, instance))
            
            utils.log_message(f"PluginManager: Loaded '{p_name}' for '{pattern}'")
            
        except AttributeError as e:
             utils.log_message(f"[!] PluginManager: Plugin '{p_name}' is missing 'Detector' class: {e}")
        except Exception as e:
            utils.log_message(f"[!] PluginManager: Error loading '{p_name}': {e}")

    _report_load_result()

# ── Vlastni vzory (Pattern Editor) ─────────────────────────────────────────
# Zapnuty vzor se porovnava s radky logu, ktere cte jeho detektor (pole
# plugin), a pri shode zalozi nalez v nastavenem kanalu. Driv se vzory jen
# ukladaly a zadna detekce je nepouzivala.
_CUSTOM_TTL_S = 30
_custom_cache = {"ts": 0.0, "items": []}
_CUSTOM_KANALY = ("agent", "security", "infra", "root")


def invalidate_custom_patterns():
    _custom_cache["ts"] = 0.0


def _custom_patterns():
    import time as _t
    if _t.time() - _custom_cache["ts"] < _CUSTOM_TTL_S:
        return _custom_cache["items"]
    items = []
    try:
        from . import state as _state
        for p in _state.get_custom_patterns():
            if not p.get("enabled"):
                continue
            try:
                items.append((p, re.compile(p.get("pattern") or "")))
            except re.error:
                continue
    except Exception as e:
        utils.log_message(f"[!] Vlastni vzory se nepodarilo nacist: {e}")
    _custom_cache.update(ts=_t.time(), items=items)
    return items


def _apply_custom_patterns(plugin_name: str, lines: list, file_path: str):
    vzory = [(p, rx) for p, rx in _custom_patterns()
             if str(p.get("plugin", "")).lower() == str(plugin_name).lower()]
    if not vzory:
        return
    from datetime import datetime, timezone
    from . import api as _api
    for p, rx in vzory:
        shoda = None
        for line in lines:
            if rx.search(line):
                shoda = line.rstrip()
        if shoda is None:
            continue
        kanal = p.get("channel") if p.get("channel") in _CUSTOM_KANALY else "agent"
        _api.report_problem(f"PATTERN|{p['id']}|{os.path.basename(file_path)}", {
            "status": "active",
            "message": f"{p.get('name')}: {shoda[:300]}",
            "last_line": shoda[:1000],
            "channel_type": kanal,
            "severity": "WARNING",
            "host": "",
            "log_file": file_path,
            "plugin_name": "custom_pattern",
            "last_seen": datetime.now(timezone.utc).isoformat(),
        })


def dispatch(file_path: str, lines: list):
    """Dispatches lines to all plugins matching the file pattern."""
    fname = os.path.basename(file_path)
    handled = False
    for regex, plugin in active_plugins:
        if regex.match(fname):
            handled = True
            try:
                plugin.process(lines, file_path)
            except Exception as e:
                utils.log_message(f"[!] Runtime error in plugin {plugin.name}: {e}")
            try:
                _apply_custom_patterns(plugin.name, lines, file_path)
            except Exception as e:
                utils.log_message(f"[!] Vlastni vzor u {plugin.name} selhal: {e}")

    # 466: soubor, který nesleduje žádný plugin — chybějící alert není vidět,
    # takže si aspoň odložíme vzorek řádků, co vypadají jako problém.
    # Nesmí to shodit ani zpomalit watcher, proto vlastní try a levný test.
    if not handled:
        try:
            from . import unmatched
            unmatched.record(file_path, lines)
        except Exception as e:
            utils.log_message(f"[466] vzorkování nezachycených řádků selhalo: {e}")
