"""Tamper-evident audit log of what people do in Sentinel.

Every record carries the hash of the previous one (sha256 over the previous hash and the fields of this record), so an
edited, inserted or deleted row breaks the chain from that point on and `verify()` says where. The log lives in its OWN
SQLite file next to the state database, and the head of the chain is written to the application log every hour
(`checkpoint`): a row cut off the END of the chain (which leaves no break) is caught against such an earlier checkpoint.

What is recorded: changes of settings and users, actions on findings, logins and sessions, and the READING of sensitive
data (who opened a machine's detail, an export): never the data itself, never a password or a token.
"""
import csv
import hashlib
import io
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime, timezone

logger = logging.getLogger("sentinel.audit")

KINDS = ("config", "user", "finding", "login", "session", "read")
GENESIS = "0" * 64
_lock = threading.Lock()

# log_event type -> (kind, action). Only these go to the audit; everything else stays in the application log.
EVENTS = {
    **{e: "config" for e in ("config_update", "config_restore", "ssh_config_update", "prompt_update", "integration_save", "integration_toggle",
                             "user_notify_save", "suppress_rule_add", "suppress_rule_delete", "allowed_cmds_import", "log_level_change",
                             "ssh_key_upload", "ssh_keys_delete", "system_restart", "maintenance", "kb_upload", "kb_delete", "kb_reindex")},
    **{e: "user" for e in ("local_user", "role_change", "2fa_enabled", "2fa_disabled", "agent_token_regen", "agent_bulk_token_rotate")},
    **{e: "finding" for e in ("issue_resolve", "issue_ignore", "issue_unignore", "issue_delete", "false_positive_added", "seccenter_accept",
                              "seccenter_revoke", "action_review", "action_reject", "action_execute", "action_exec", "batch_ssh", "ansible_run")},
    **{e: "login" for e in ("auth_login", "auth_fail", "auth_totp_fail", "auth_logout", "auth_banned", "sso_alert")},
    **{e: "read" for e in ("export", "db_backup")},
}


def path():
    from . import state
    return os.path.splitext(state.DB_FILE)[0] + "_audit.db"


def _conn():
    c = sqlite3.connect(path(), timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, role TEXT, ip TEXT, kind TEXT, "
              "action TEXT, target TEXT, detail TEXT, prev TEXT, hash TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_audit_kind ON audit(kind, id)")
    c.execute("CREATE TABLE IF NOT EXISTS audit_checkpoint (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, n INTEGER, head TEXT)")
    return c


def _digest(prev, ts, actor, role, ip, kind, action, target, detail):
    body = json.dumps([ts, actor, role, ip, kind, action, target, detail], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + "|" + body).encode("utf-8")).hexdigest()


def _clip(v, n):
    return str(v if v is not None else "")[:n]


def _who():
    """actor, role, ip from the request being served (empty outside a request)."""
    try:
        from flask import g, has_request_context, request
        if has_request_context():
            ip = request.headers.get("X-Real-IP") or request.remote_addr or ""
            return getattr(g, "username", "") or "", getattr(g, "user_role", "") or "", ip
    except Exception:
        pass
    return "", "", ""


def record(kind, action, target="", detail="", actor=None, role=None, ip=None):
    """Appends one record to the chain. Never raises: an audit failure must not break the action it describes."""
    if kind not in KINDS:
        kind = "config"
    try:
        a, r, i = _who()
        actor = _clip(actor if actor is not None else a, 64)
        role = _clip(role if role is not None else r, 20)
        ip = _clip(ip if ip is not None else i, 64)
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        action, target, detail = _clip(action, 80), _clip(target, 200), _clip(detail, 500)
        with _lock:
            c = _conn()
            try:
                row = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
                prev = row[0] if row else GENESIS
                h = _digest(prev, ts, actor, role, ip, kind, action, target, detail)
                with c:
                    c.execute("INSERT INTO audit (ts, actor, role, ip, kind, action, target, detail, prev, hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (ts, actor, role, ip, kind, action, target, detail, prev, h))
            finally:
                c.close()
        return True
    except Exception as e:                      # noqa: BLE001
        logger.error("audit record failed: %s", e)
        return False


def from_event(event_type, message, user=None):
    """Called by ChatService.log_event: records the event types listed in EVENTS."""
    kind = EVENTS.get(event_type)
    if kind is None and str(event_type).startswith("reaction_"):
        kind = "finding"
    if kind is None:
        return False
    return record(kind, event_type, "", message, actor=user if user else None)


def verify():
    """Walks the whole chain. -> {ok, n, bad_id, reason, checkpoint_ok}; `bad_id` is the first row that does not fit."""
    c = _conn()
    try:
        prev, n = GENESIS, 0
        for (i, ts, actor, role, ip, kind, action, target, detail, p, h) in c.execute(
                "SELECT id, ts, actor, role, ip, kind, action, target, detail, prev, hash FROM audit ORDER BY id"):
            n += 1
            if p != prev:
                return {"ok": False, "n": n, "bad_id": i, "reason": "the link to the previous record is broken (a record was removed or inserted)", "checkpoint_ok": None}
            if _digest(p, ts, actor, role, ip, kind, action, target, detail) != h:
                return {"ok": False, "n": n, "bad_id": i, "reason": "the record was changed", "checkpoint_ok": None}
            prev = h
        cp = c.execute("SELECT n, head FROM audit_checkpoint ORDER BY id DESC LIMIT 1").fetchone()
        cp_ok = True
        if cp and cp[0] > 0:
            at = c.execute("SELECT hash FROM audit ORDER BY id LIMIT 1 OFFSET ?", (cp[0] - 1,)).fetchone()
            cp_ok = bool(at) and at[0] == cp[1]            # the record that was the head at the checkpoint is still there, unchanged
        return {"ok": cp_ok, "n": n, "bad_id": None, "reason": "" if cp_ok else "the log is shorter than at an earlier checkpoint (records were cut off the end)", "checkpoint_ok": cp_ok}
    finally:
        c.close()


def checkpoint():
    """Remembers (count, head) and writes them to the application log; an external copy of the log keeps the proof."""
    c = _conn()
    try:
        row = c.execute("SELECT COUNT(*), (SELECT hash FROM audit ORDER BY id DESC LIMIT 1) FROM audit").fetchone()
        n, head = row[0], row[1] or GENESIS
        with c:
            c.execute("INSERT INTO audit_checkpoint (ts, n, head) VALUES (?,?,?)", (datetime.now(timezone.utc).isoformat(timespec="seconds"), n, head))
            c.execute("DELETE FROM audit_checkpoint WHERE id NOT IN (SELECT id FROM audit_checkpoint ORDER BY id DESC LIMIT 200)")
    finally:
        c.close()
    logger.info("audit checkpoint: n=%d head=%s", n, head)
    return n, head


def query(kind="", actor="", q="", since="", limit=100, offset=0):
    where, args = [], []
    if kind in KINDS:
        where.append("kind = ?"); args.append(kind)
    if actor:
        where.append("actor = ?"); args.append(actor)
    if since:
        where.append("ts >= ?"); args.append(since)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"          # what a person types is text, not a pattern
        where.append("(action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')"); args += [like] * 5
    sql = " WHERE " + " AND ".join(where) if where else ""
    c = _conn()
    try:
        total = c.execute("SELECT COUNT(*) FROM audit" + sql, args).fetchone()[0]
        rows = c.execute("SELECT id, ts, actor, role, ip, kind, action, target, detail FROM audit" + sql + " ORDER BY id DESC LIMIT ? OFFSET ?",
                         args + [max(1, min(int(limit), 500)), max(0, int(offset))]).fetchall()
    finally:
        c.close()
    keys = ("id", "ts", "actor", "role", "ip", "kind", "action", "target", "detail")
    return total, [dict(zip(keys, r)) for r in rows]


def export_csv(**filters):
    total, rows = query(limit=500, **filters)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "ts", "actor", "role", "ip", "kind", "action", "target", "detail"])
    for r in rows:
        w.writerow([_safe_cell(r[k]) for k in ("id", "ts", "actor", "role", "ip", "kind", "action", "target", "detail")])
    return out.getvalue()


def _safe_cell(v):
    """A spreadsheet runs a cell that starts with = + - @ as a formula."""
    s = str(v if v is not None else "")
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s
