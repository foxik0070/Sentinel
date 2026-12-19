import hashlib
import json
import os
import re
import fnmatch
import time
import threading
from watchdog.events import FileSystemEventHandler

from . import config
from . import utils
from . import plugin_manager
from . import rag

IGNORE_REGEXES = []
WATCH_REGEXES = []
SNAPSHOT_REGEXES = []

# 314: Lines parsed tracking for telemetry report
_lines_parsed_count = 0
_lines_parsed_lock = threading.Lock()
_lines_parsed_last_flush = time.time()

def _track_lines_parsed(n: int):
    """Accumulate lines parsed; flush to telemetry every 60s."""
    global _lines_parsed_count, _lines_parsed_last_flush
    with _lines_parsed_lock:
        _lines_parsed_count += n
        now = time.time()
        if now - _lines_parsed_last_flush >= 60:
            rate = _lines_parsed_count / max(1, now - _lines_parsed_last_flush)
            try:
                from . import state as _st
                _st.save_telemetry('sentinel.lines_parsed_per_min', round(rate * 60, 1), 'sentinel')
            except Exception:
                pass
            _lines_parsed_count = 0
            _lines_parsed_last_flush = now

def compile_patterns():
    global IGNORE_REGEXES, WATCH_REGEXES, SNAPSHOT_REGEXES
    def to_regex(patterns):
        return [re.compile(fnmatch.translate(p)) for p in patterns]

    IGNORE_REGEXES = to_regex(config.IGNORE_PATTERNS)
    WATCH_REGEXES = to_regex(config.WATCH_PATTERNS)
    SNAPSHOT_REGEXES = to_regex(getattr(config, 'SNAPSHOT_LOGS', []) or [])
    utils.log_message("Watcher: Patterns recompiled.")

compile_patterns()

def should_process_file(path):
    name = os.path.basename(path)
    for regex in IGNORE_REGEXES:
        if regex.match(name): return False
    for regex in WATCH_REGEXES:
        if regex.match(name): return True
    return False

def is_snapshot_file(path) -> bool:
    """A file the collector rewrites completely every time (see config.SNAPSHOT_LOGS)."""
    name = os.path.basename(path)
    return any(regex.match(name) for regex in SNAPSHOT_REGEXES)

def _reinit_ldap():
    """After a config reload, re-initialises the LDAP manager if LDAP is enabled."""
    if not config.LDAP_ENABLED:
        return
    try:
        from . import auth as _auth_mod
        from flask_ldap3_login import LDAP3LoginManager
        # Runs in the watcher thread without an application context: current_app
        # raised "Working outside of application context" here and LDAP was
        # never reconfigured after a config reload.
        app = getattr(_auth_mod, 'ldap_app', None)
        if app is None:
            utils.log_message("[!] LDAP reinit skipped: application not initialised yet")
            return
        ldap_host = config.LDAP_HOST
        if not ldap_host.startswith(('ldap://', 'ldaps://')):
            ldap_host = f"ldap://{ldap_host}"
        app.config['LDAP_HOST'] = ldap_host
        app.config['LDAP_PORT'] = config.LDAP_PORT
        app.config['LDAP_USE_SSL'] = config.LDAP_USE_SSL
        app.config['LDAP_BASE_DN'] = config.LDAP_BASE_DN
        app.config['LDAP_USER_DN'] = config.LDAP_SEARCH_USER_DN
        app.config['LDAP_USER_LOGIN_ATTR'] = config.LDAP_USER_LOGIN_ATTR
        ldap_obj_filter = getattr(config, 'LDAP_USER_OBJECT_FILTER', None)
        if ldap_obj_filter:
            app.config['LDAP_USER_OBJECT_FILTER'] = ldap_obj_filter
        app.config['LDAP_USER_SEARCH_SCOPE'] = 'SUBTREE'
        app.config['LDAP_ALWAYS_SEARCH_BIND'] = True
        app.config['LDAP_BIND_USER_DN'] = getattr(config, 'LDAP_BIND_DN', None)
        app.config['LDAP_BIND_USER_PASSWORD'] = getattr(config, 'LDAP_BIND_PASSWORD', None)
        app.config['LDAP_SEARCH_FOR_GROUPS'] = False
        _auth_mod.ldap_manager = LDAP3LoginManager(app)
        utils.log_message("LDAP manager reinitialized after config reload.")
    except Exception as e:
        utils.log_message(f"[!] LDAP reinit failed: {e}")


class ConfigHandler(FileSystemEventHandler):
    def __init__(self):
        super().__init__()
        # debounce per target — saving the config must not silence the KB reindex
        self.last_reload_time = {}
        self.debounce_interval = 10.0

    def on_modified(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        """An atomically written file (os.replace) generates IN_MOVED_TO, not IN_MODIFY."""
        if not event.is_directory:
            self._handle(getattr(event, 'dest_path', '') or event.src_path)

    def _handle(self, path):
        fname = os.path.basename(path)
        apath = os.path.abspath(path)
        # We watch two directories (config + KB), so the full path decides —
        # otherwise a config.yaml in a development tree next to the KB would trigger a reload.
        cfg_dir = os.path.dirname(os.path.abspath(str(config.CONFIG_PATH or "")))
        kb_path = os.path.abspath(str(config.KB_FILE_PATH)) if config.KB_FILE_PATH else ""

        is_config = (fname in ["config.yaml", "settings.yaml"]
                     and os.path.dirname(apath) == cfg_dir)
        is_kb = bool(kb_path) and apath == kb_path
        if not (is_config or is_kb):
            return

        now = time.time()
        if now - self.last_reload_time.get(fname, 0) < self.debounce_interval:
            return

        if is_config:
            self.last_reload_time[fname] = now
            utils.log_message(f"CONFIG CHANGE DETECTED: {fname}")
            # Wait 1 s so the file write finishes before reading
            # (inotify IN_MODIFY fires on the first written byte, not after close)
            time.sleep(1.0)
            try:
                config.load_config()
                compile_patterns()
                plugin_manager.load_plugins()
                utils.log_message("Configuration & Plugins reloaded.")
                # Re-initialise the LDAP manager if LDAP is enabled
                _reinit_ldap()
                # Save a snapshot to the DB
                try:
                    from sentinel import state as _state
                    with open(config.CONFIG_PATH, 'r') as _f:
                        _state.save_config_snapshot(_f.read())
                except Exception: pass
            except Exception as e:
                utils.log_message(f"[!] Config Reload Failed: {e}")

        elif is_kb:
            self.last_reload_time[fname] = now
            utils.log_message(f"KB CHANGE DETECTED: {fname}")
            
            def run_reindex():
                try:
                    utils.log_message("Starting RAG Re-Indexing (Background) ---")
                    rag.rag_system.ingest_knowledge_base()
                    utils.log_message("RAG Re-Indexing End")
                except Exception as e:
                    utils.log_message(f"[!] KB Reload Failed: {e}")

            import threading
            t = threading.Thread(target=run_reindex, daemon=True, name="RAG-HotReload")
            t.start()

# Positions in watched logs survive a restart. Without this the startup scan
# replayed the last 200 lines of every log and issues that were long gone
# (finished root session, temperature back within limits, a test message) rose
# from the dead with a fresh last_seen — so even the stale TTL never touched them.
OFFSETS_SETTING = 'watcher.offsets'


def load_offsets() -> dict:
    """{path: offset} from the last run; {} when nothing or the record is corrupt."""
    try:
        from . import state
        raw = state.get_setting(OFFSETS_SETTING)
        data = json.loads(raw) if raw else {}
        if not isinstance(data, dict):
            return {}
        return {str(k): int(v) for k, v in data.items()}
    except Exception as e:
        utils.log_message(f"[!] Watcher: cannot load log positions ({e}) — starting from the end of files")
        return {}


def save_offsets(positions: dict):
    """Saves positions; forgets deleted files so the record does not grow forever."""
    try:
        from . import state
        alive = {p: int(off) for p, off in positions.items() if os.path.exists(p)}
        state.set_setting(OFFSETS_SETTING, json.dumps(alive))
    except Exception as e:
        utils.log_message(f"[!] Watcher: cannot save log positions: {e}")


def seed_positions(log_dir: str) -> dict:
    """{path: initial position} for all *.log in `log_dir`.

    Must run before observer.start(): otherwise the first inotify event for a file
    not yet in _file_positions reads the file from zero and replays its whole
    history. An unknown file starts at the end — we do not report history.
    """
    import glob
    saved = load_offsets()
    positions = {}
    for path in glob.glob(os.path.join(log_dir, "*.log")):
        try:
            # A snapshot always starts at zero — its content is the current state,
            # not history, so after startup we want to read it whole.
            positions[path] = 0 if is_snapshot_file(path) else saved.get(path, os.path.getsize(path))
        except OSError:
            continue
    return positions


def read_new_lines(path: str, saved_offset, max_lines: int = 200):
    """Lines added since `saved_offset` + the new position.

    saved_offset None = we have not seen the file yet → read nothing, just move
    to the end (log history makes no sense to report as a current problem).
    Offset larger than the file = rotation → read from the start.
    """
    size = os.path.getsize(path)
    if saved_offset is None and not is_snapshot_file(path):
        return [], size
    if saved_offset is None:
        saved_offset = 0
    start = 0 if int(saved_offset) > size else int(saved_offset)
    if start >= size:
        return [], size
    with open(path, "r", errors="replace") as f:
        f.seek(start)
        lines = f.readlines()
        return lines[-max_lines:], f.tell()


class LogHandler(FileSystemEventHandler):
    def __init__(self):
        self._file_positions = {}

    def on_modified(self, event):
        self._process_event(event.src_path, event.is_directory, is_new_file=False)

    def on_created(self, event):
        self._process_event(event.src_path, event.is_directory, is_new_file=True)

    def on_deleted(self, event):
        if not event.is_directory: 
            self._file_positions.pop(event.src_path, None)

    def on_moved(self, event):
        """Catches os.replace() from the orchestrator."""
        if not event.is_directory:
            self._file_positions.pop(event.src_path, None)
            self._file_positions.pop(event.dest_path, None)
            self._process_event(event.dest_path, event.is_directory, is_new_file=True)

    def _process_event(self, path, is_directory, is_new_file=False):
        if is_directory or path.endswith("sms.txt"): 
            return
            
        if not should_process_file(path): 
            return

        try:
            if not os.path.exists(path):
                self._file_positions.pop(path, None)
                return

            current_size = os.path.getsize(path)
            is_snapshot = is_snapshot_file(path)

            # If the whole file is rewritten atomically, last_pos is 0
            last_pos = 0 if is_new_file else self._file_positions.get(path, 0)

            # Protection against log rotation (size is smaller than last time)
            if current_size < last_pos:
                last_pos = 0

            if is_snapshot:
                # A snapshot carries the full current state, not an increment — read from
                # zero and dispatch even when the size is unchanged. The collector writes
                # `: > file` + append, so after a rewrite with content of the same length
                # the size matches the old position; the early return below would then
                # not call the detector's process() and its resolve would never run.
                last_pos = 0
            elif current_size == last_pos:
                # If the size has not changed, do no IO
                return

            with open(path, "r", errors="replace") as f:
                f.seek(last_pos)
                new_lines = f.readlines()
                self._file_positions[path] = f.tell() 

            if new_lines:
                # 314: Track lines_parsed for telemetry report
                _track_lines_parsed(len(new_lines))
                plugin_manager.dispatch(path, new_lines)

        except Exception as e:
            utils.log_message(f"[!] Error processing file {path}: {e}")


# --- File Integrity Monitoring (176) ---
# Default set when config.FIM_PATHS lists nothing. Files whose silent
# change means compromise: accounts, privilege escalation, remote access.
DEFAULT_FIM_PATHS = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/hosts",
    "/etc/crontab",
]

# The baseline must distinguish "the file was not there" from "I did not read the file" —
# otherwise deletion and missing permissions would merge into one event.
_FIM_MISSING = "__missing__"


def _fim_digest(path: str):
    """SHA-256 of the file, _FIM_MISSING if it does not exist, None if unreadable."""
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except FileNotFoundError:
        return _FIM_MISSING
    except OSError:
        return None


def fim_check() -> list:
    """Compares the SHA-256 of watched files against the stored baseline.

    Returns the paths that changed since the last run and creates an issue for
    them in the `security` channel with severity `high`. The first run only
    creates the baseline — otherwise enabling FIM would flag every watched file at once.

    The baseline moves on even for a reported change, so the same change is not
    reported over and over; an unreadable file does not overwrite it (missing
    permissions are not an integrity event and must not discard the original digest).
    """
    if not getattr(config, 'FIM_ENABLED', False):
        return []

    from . import state

    paths = [p for p in (getattr(config, 'FIM_PATHS', None) or DEFAULT_FIM_PATHS) if p]
    try:
        baseline = json.loads(state.get_setting('fim_state') or '{}')
    except Exception:
        baseline = {}
    first_run = not baseline

    changed = []
    for path in paths:
        digest = _fim_digest(path)
        if digest is None:
            continue
        previous = baseline.get(path)
        baseline[path] = digest

        if first_run or previous is None or previous == digest:
            continue

        if digest == _FIM_MISSING:
            message = f"Sledovaný soubor byl smazán: {path}"
        elif previous == _FIM_MISSING:
            message = f"Sledovaný soubor se znovu objevil: {path}"
        else:
            message = f"Obsah sledovaného souboru se změnil: {path}"

        key = f"FIM_CHANGE|{path}"
        try:
            state.save_problem(key, {
                'status': 'active',
                'channel_type': 'security',
                'plugin_name': 'file_integrity_monitor',
                'host': utils.get_hostname() if hasattr(utils, 'get_hostname') else 'localhost',
                'last_line': message,
            })
            state.set_issue_severity(key, 'high')
        except Exception as e:
            utils.log_message(f"[!] FIM: cannot create issue for {path}: {e}")
        changed.append(path)

    state.set_setting('fim_state', json.dumps(baseline))
    return changed
