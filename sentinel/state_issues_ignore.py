"""Ignored issue keys and agent/collector duplicate suppression.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import threading
import sqlite3
import json
import os
import time
from datetime import datetime, timezone, timedelta
from . import config
from .state_base import logger, db_lock, _get_conn
from .state_issues_lifecycle import (
    resolve_problem,
)


# ── Permanently ignored issues ───────────────────────────────────────────────
# Ignoring is enforced on WRITE (save_problem), not only on listing. Previously it was
# only in a JSON file that filtered some views — the detector created the key again on the
# next run and sent notifications, so "ignore" in fact
# meant "hide in one place".
_ignored_cache: set | None = None

_ignored_lock = threading.Lock()

def _ignored_set() -> set:
    """Set of ignored keys. Kept in memory, because save_problem
    is called on every log line."""
    global _ignored_cache
    with _ignored_lock:
        if _ignored_cache is not None:
            return _ignored_cache
        keys = set()
        try:
            conn = _get_conn()
            keys = {r[0] for r in conn.execute("SELECT key FROM ignored_issues")}
            conn.close()
        except Exception as e:
            logger.error(f"Loading ignored issues failed: {e}")
        _ignored_cache = keys
        return _ignored_cache

def _invalidate_ignored():
    global _ignored_cache
    with _ignored_lock:
        _ignored_cache = None

def is_ignored(key: str) -> bool:
    return key in _ignored_set()

_ignored_hit_ts = {}

def _record_ignored_hit(key: str, line: str):
    """Records that an ignored finding is still being reported — at most once per hour
    (save_problem is called on every log line)."""
    now = time.time()
    if now - _ignored_hit_ts.get(key, 0) < 3600:
        return
    _ignored_hit_ts[key] = now
    try:
        with db_lock:
            conn = _get_conn()
            conn.execute("UPDATE ignored_issues SET last_hit=?, hits=coalesce(hits,0)+1, last_line=? WHERE key=?",
                         (datetime.now(timezone.utc).isoformat(), str(line)[:300], key))
            conn.commit()
            conn.close()
    except Exception as e:
        logger.debug(f"zaznam zasahu ignorovaneho selhal: {e}")

_agent_alive_cache = {"ts": 0.0, "hosty": set()}

def _agent_alive(host: str) -> bool:
    """Does the machine have an agent that reported within the last AGENT_PRIMARY_MINUTES? (cache 60 s)"""
    now = time.time()
    if now - _agent_alive_cache["ts"] > 60:
        hosts = set()
        try:
            conn = _get_conn()
            try:
                start = (datetime.now(timezone.utc) - timedelta(
                    minutes=int(getattr(config, 'AGENT_PRIMARY_MINUTES', 30)))).isoformat()
                for (h, ls) in conn.execute("SELECT hostname, last_seen FROM agents"):
                    if h and ls and str(ls) >= start[:19]:
                        hosts.add(str(h).lower().split(".")[0])
            finally:
                conn.close()
        except Exception as e:
            logger.debug(f"_agent_alive: {e}")
        _agent_alive_cache.update(ts=now, hosty=hosts)
    return str(host or "").lower().split(".")[0] in _agent_alive_cache["hosty"]

def _agent_duplicate(key: str, data: dict) -> bool:
    """A collector finding that the agent reports itself on a machine with an agent."""
    plugin = (data or {}).get('plugin_name') or ''
    if plugin not in (getattr(config, 'AGENT_PRIMARY_DETECTORS', None) or []):
        return False
    return _agent_alive((data or {}).get('host'))

def resolve_agent_duplicates() -> int:
    """Resolves active collector findings on machines with a live agent. Detectors
    do not re-save an unchanged finding, so the suppression in save_problem would not
    reach records that were already created."""
    plugins = list(getattr(config, 'AGENT_PRIMARY_DETECTORS', None) or [])
    if not plugins:
        return 0
    try:
        conn = _get_conn()
        try:
            lines = conn.execute(
                "SELECT key, host FROM problems WHERE status IN ('active','validating','acknowledged') "
                "AND plugin_name IN (%s)" % ",".join("?" * len(plugins)), plugins).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.debug(f"resolve_agent_duplicates: {e}")
        return 0
    n = 0
    for key, host in lines:
        if _agent_alive(host):
            resolve_problem(key, reason='agent_primary')
            n += 1
    return n

def list_ignored() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT key, reason, created_by, created_at, last_hit, coalesce(hits,0) AS hits, "
            "coalesce(last_line,'') AS last_line FROM ignored_issues "
            "ORDER BY created_at DESC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"list_ignored selhalo: {e}")
        return []

def add_ignored(key: str, created_by: str = '', reason: str = '') -> bool:
    """The issue stops being reported. The current record is deleted so it disappears from the UI too."""
    if not key:
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT OR REPLACE INTO ignored_issues (key, reason, created_by) VALUES (?,?,?)",
                (key, reason or '', created_by or ''))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"add_ignored selhalo: {e}")
            return False
    _invalidate_ignored()
    return True

def remove_ignored(key: str) -> bool:
    """Cancels the ignore. The issue appears again when the detector reports it."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM ignored_issues WHERE key = ?", (key,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"remove_ignored selhalo: {e}")
            return False
    _invalidate_ignored()
    return True

def migrate_ignored_from_file(path: str) -> int:
    """One-off: takes over the old JSON list so the user does not lose
    what they once ignored. The file is not deleted — it serves as a backup."""
    try:
        if not os.path.exists(path):
            return 0
        with open(path, 'r') as f:
            keys = json.load(f)
        if not isinstance(keys, list) or not keys:
            return 0
    except Exception:
        return 0
    moved = 0
    existing = _ignored_set()
    for k in keys:
        if k and k not in existing and add_ignored(str(k), created_by='migrace'):
            moved += 1
    if moved:
        logger.info(f"Took over {moved} ignored issues from file {path}")
    return moved
