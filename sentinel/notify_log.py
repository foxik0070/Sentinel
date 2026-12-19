"""History of sent notifications — what reached whom, when, and whether it went through.

Without it there was no way to check afterwards whether notifications made sense
or why one did not arrive. The actual sending is recorded (including grouped
messages and every attempt of the retry queue), not just the intent. Kept for 30 days.
"""
import logging
import os
import sqlite3
import threading

logger = logging.getLogger(__name__)
_write_count = {"n": 0}
_lock = threading.Lock()
RETENTION_DAYS = 30


def _conn():
    """Own file next to the main DB: writing history must not compete for the lock
    with saving findings (and vice versa)."""
    from . import state
    path = os.path.splitext(state.DB_FILE)[0] + "_notify_log.db"
    c = sqlite3.connect(path, timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS notify_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
              "ts TEXT DEFAULT (datetime('now')), username TEXT, target TEXT, kind TEXT, channel TEXT, "
              "severity TEXT, title TEXT, body TEXT, ok INTEGER, error TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_notify_log_user ON notify_log(username, id)")
    return c


def record_notification(username, target, kind, channel, severity, title, body, ok, error=""):
    from . import state
    if not os.path.exists(state.DB_FILE):
        return   # main DB does not exist (DB deleted by a finished test) — do not create an orphaned file
    try:
        with _lock:
            c = _conn()
            try:
                c.execute("INSERT INTO notify_log (username, target, kind, channel, severity, title, body, ok, error) "
                          "VALUES (?,?,?,?,?,?,?,?,?)",
                          (username or "*", target or "", kind or "", channel or "", severity or "",
                           str(title or "")[:300], str(body or "")[:2000], 1 if ok else 0, str(error or "")[:300]))
                _write_count["n"] += 1
                cleanup = _write_count["n"] % 200 == 1
                if cleanup:
                    c.execute("DELETE FROM notify_log WHERE ts < datetime('now', ?)", ("-%d days" % RETENTION_DAYS,))
                c.commit()
            finally:
                c.close()
    except Exception as e:
        logger.debug(f"notify_log: write failed: {e}")


def wrap_logged(fn, username, target, kind, channel, severity):
    """fn(title, body, ...) — records every call; lets the exception propagate (retry queue)."""
    def _logged(*a, **k):
        title = a[0] if a else k.get("title", "")
        body = a[1] if len(a) > 1 else k.get("body", "")
        try:
            fn(*a, **k)
        except Exception as e:
            record_notification(username, target, kind, channel, severity, title, body, False, e)
            raise
        record_notification(username, target, kind, channel, severity, title, body, True)
    _logged.__name__ = getattr(fn, "__name__", "send")
    return _logged


def list_entries(username=None, errors_only=False, limit=200):
    """Latest records; username=None = all (superadmin)."""
    q = "SELECT id, ts, username, target, kind, channel, severity, title, body, ok, error FROM notify_log"
    cond, arg = [], []
    if username is not None:
        cond.append("(username=? OR username='*')"); arg.append(username)
    if errors_only:
        cond.append("ok=0")
    if cond:
        q += " WHERE " + " AND ".join(cond)
    q += " ORDER BY id DESC LIMIT ?"; arg.append(max(1, min(int(limit), 500)))
    c = _conn()
    try:
        cols = ("id", "ts", "username", "target", "kind", "channel", "severity", "title", "body", "ok", "error")
        return [dict(zip(cols, r)) for r in c.execute(q, arg).fetchall()]
    finally:
        c.close()
