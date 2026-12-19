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
    """Opens an issue when a detector required by the config did not load.

    Without this, Sentinel happily reported OK after the detector files were deleted:
    the config wanted 12 detectors, 0 loaded, only one log line for each —
    and since nobody dispatched to them, their issues were cleaned up as
    resolved within an hour. It looked as if the infrastructure was fine.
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
                # Message text is matched by finding_text — keep as is.
                'last_line': (f"Nenačetlo se {len(missing)} z {len(expected)} detektorů "
                              f"z config.yaml: {', '.join(missing)}. "
                              f"Logy, které mají na starost, nikdo nezpracovává."),
            })
            state.set_issue_severity(SELF_CHECK_KEY, 'critical')
        else:
            state.resolve_problem(SELF_CHECK_KEY, reason='detectors_loaded')
    except Exception as e:
        # The self-check must not break startup, but must not fail silently either
        utils.log_message(f"[!] PluginManager: self-check failed: {e}")

    if missing:
        utils.log_message(f"[!] PluginManager: CRITICAL — not loaded {len(missing)}/{len(expected)} "
                          f"detectors: {', '.join(missing)}")


def stale_detectors(now=None):
    """Loaded detectors whose input logs have not changed for a long time: [(name, hours)].

    The load check (above) cannot tell that a detector stopped receiving data — after
    collection was switched off, six detectors read the same files for two days and
    Sentinel reported OK. A detector without a single file is skipped (a source that
    writes only on an event has not written anything yet).
    """
    import time as _t
    now = now or _t.time()
    default = float(getattr(config, "INPUT_STALE_HOURS", 24) or 0)
    try:
        files = os.listdir(config.LOG_DIR)
    except OSError:
        return []
    loaded = {inst.name for _, inst in active_plugins}
    out = []
    for d in config.DETECTORS or []:
        name, pattern = d.get("plugin"), d.get("match_pattern")
        if not name or not pattern or name not in loaded or not d.get("enabled", True):
            continue
        try:
            threshold = float(d.get("stale_hours", default) or 0)
        except (TypeError, ValueError):
            threshold = default
        if threshold <= 0:
            continue
        mtimes = []
        for f in files:
            if fnmatch.fnmatch(f, pattern):
                try:
                    mtimes.append(os.path.getmtime(os.path.join(config.LOG_DIR, f)))
                except OSError:
                    pass
        if mtimes and now - max(mtimes) > threshold * 3600:
            out.append((name, int((now - max(mtimes)) // 3600)))
    return out


def report_stale_inputs():
    """Opens / resolves SENTINEL|stale_input according to slepe_detektory()."""
    from . import state
    stale = stale_detectors()
    if stale:
        state.save_problem(STALE_INPUT_KEY, {
            'status': 'active',
            'channel_type': 'infra',
            'plugin_name': 'sentinel_self_check',
            'host': 'sentinel',
            # Message text is matched by finding_text — keep as is.
            'last_line': ("Detektory bez novych dat: "
                          + ", ".join(f"{j} ({h} h)" for j, h in stale)
                          + ". Jejich vstupni logy se nemeni — zdroj dat nejspis prestal zapisovat."),
        })
        state.set_issue_severity(STALE_INPUT_KEY, 'medium')
    else:
        state.resolve_problem(STALE_INPUT_KEY, reason='inputs_fresh')
    return stale


def _plugin_dirs():
    """Detector directories, in search order.

    Only the basics stay in Sentinel; the remaining detectors are deployed by the
    sentinel-plugins package into their own directory, and some environments have more.
    That is why `plugin_dir` in config.yaml may also be a list. A single string
    behaves as before.
    """
    raw = getattr(config, "PLUGIN_DIR", None) or os.path.join(config.SCRIPT_DIR, "plugins")
    dirs = [raw] if isinstance(raw, str) else list(raw)
    return [d for d in dirs if d]


def _find_plugin(p_name, dirs):
    """First directory containing the detector. Order decides on a name clash."""
    for d in dirs:
        path = os.path.join(d, f"{p_name}.py")
        if os.path.exists(path):
            return path
    return None


def load_plugins():
    """Initializes plugins based on config.DETECTORS and config.PLUGIN_DIR."""
    active_plugins.clear()

    if not config.DETECTORS:
        utils.log_message("PluginManager: No detectors defined in config.yaml.")
        return

    # Make sure the project root (/opt/Sentinel) is on sys.path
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
            utils.log_message(f"[!] PluginManager: Plugin '{p_name}.py' not found in: "
                              f"{', '.join(plugin_dirs)}")
            continue

        try:
            # ---> KEY FIX: simulate an official package
            # Make Python believe the plugin is part of "sentinel.plugins"
            full_module_name = f"sentinel.plugins.{p_name}"

            spec = importlib.util.spec_from_file_location(full_module_name, plugin_path)
            module = importlib.util.module_from_spec(spec)

            # Register in the global module dict – THIS IS WHAT MAKES RELATIVE IMPORTS WORK (from . import base)
            sys.modules[full_module_name] = module

            spec.loader.exec_module(module)

            # 334: check declared dependencies — a plugin may have
            # REQUIREMENTS = ["psutil", ...]; a missing module = the plugin is not loaded,
            # with a clear message instead of an ImportError somewhere at runtime
            missing = [req for req in getattr(module, 'REQUIREMENTS', [])
                       if importlib.util.find_spec(str(req)) is None]
            if missing:
                utils.log_message(
                    f"[!] PluginManager: '{p_name}' requires missing modules: "
                    f"{', '.join(missing)} — pip install {' '.join(missing)}; plugin skipped"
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

# ── Custom patterns (Pattern Editor) ───────────────────────────────────────
# An enabled pattern is matched against the log lines its detector reads (the
# plugin field), and on a match opens a finding in the configured channel. Patterns
# used to be only stored and no detection used them.
_CUSTOM_TTL_S = 30
_custom_cache = {"ts": 0.0, "items": []}
_CUSTOM_CHANNELS = ("agent", "security", "infra", "root")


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
        utils.log_message(f"[!] Failed to load custom patterns: {e}")
    _custom_cache.update(ts=_t.time(), items=items)
    return items


def _apply_custom_patterns(plugin_name: str, lines: list, file_path: str):
    patterns = [(p, rx) for p, rx in _custom_patterns()
             if str(p.get("plugin", "")).lower() == str(plugin_name).lower()]
    if not patterns:
        return
    from datetime import datetime, timezone
    from . import api as _api
    for p, rx in patterns:
        match = None
        for line in lines:
            if rx.search(line):
                match = line.rstrip()
        if match is None:
            continue
        channel = p.get("channel") if p.get("channel") in _CUSTOM_CHANNELS else "agent"
        _api.report_problem(f"PATTERN|{p['id']}|{os.path.basename(file_path)}", {
            "status": "active",
            "message": f"{p.get('name')}: {match[:300]}",
            "last_line": match[:1000],
            "channel_type": channel,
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
                utils.log_message(f"[!] Custom pattern for {plugin.name} failed: {e}")

    # 466: a file no plugin watches — a missing alert is invisible,
    # so at least keep a sample of lines that look like a problem.
    # It must not break or slow down the watcher, hence its own try and a cheap test.
    if not handled:
        try:
            from . import unmatched
            unmatched.record(file_path, lines)
        except Exception as e:
            utils.log_message(f"[466] sampling of unmatched lines failed: {e}")
