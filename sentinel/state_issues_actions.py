"""Pending actions, action audit, SSH execution log and auto-remediation attempts.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import sqlite3
import json
from datetime import datetime, timezone, timedelta
from .state_base import logger, db_lock, _get_conn


def prune_expired_actions():
    from .state_base import ollama_queue
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            limit = (datetime.now(timezone.utc) - timedelta(minutes=60)).isoformat()

            # Find actions we are about to expire — that still have an active problem
            rows = conn.execute(
                "SELECT a.id, a.problem_key, a.cluster, a.node, a.raw_line, a.reason "
                "FROM actions a "
                "WHERE a.status='pending' AND a.created_at < ? AND a.raw_line IS NOT NULL AND a.raw_line != ''",
                (limit,)
            ).fetchall()

            conn.execute("UPDATE actions SET status='expired' WHERE status='pending' AND created_at < ?", (limit,))
            conn.commit()
            conn.close()
        except:
            return

    # Re-queue AI analysis for still active problems (outside db_lock)
    for row in rows:
        try:
            ollama_queue.put({
                "text": row["raw_line"],
                "channel": "infra",
                "type": "problem",
                "context": {
                    "problem_key": row["problem_key"],
                    "cluster": row["cluster"],
                    "node": row["node"],
                    "requeue_reason": "action_expired",
                }
            })
        except Exception as e:
            logger.debug(f"prune_expired_actions requeue failed: {e}")

def create_pending_action(problem_key, cluster, node, command, reason,
                          mode="dry_run", risk_score=0, risk_reasons=None, raw_line=None):
    new_id = None
    with db_lock:
        try:
            conn = _get_conn()
            c = conn.cursor()
            c.execute("SELECT id FROM actions WHERE problem_key=? AND status='pending'", (problem_key,))
            if c.fetchone():
                conn.close()
                return None
            created_at = datetime.now(timezone.utc).isoformat()
            reasons_json = json.dumps(risk_reasons or [])
            c.execute('''INSERT INTO actions
                         (problem_key, cluster, node, command, reason, status, created_at,
                          mode, risk_score, risk_reasons, raw_line)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                      (problem_key, cluster, node, command, reason, "pending", created_at,
                       mode, int(risk_score), reasons_json, raw_line))
            new_id = c.lastrowid
            conn.commit()
            conn.close()
        except: return None
    if new_id:
        log_action_event(new_id, "created", actor="ai",
                         risk_score=risk_score,
                         details={"mode": mode, "reasons": risk_reasons or [],
                                  "command": command, "node": node, "cluster": cluster})
    return new_id

def get_pending_actions():
    # Note: prune_expired_actions() is DELIBERATELY not called here — it was a write under db_lock
    # on the hot read path (every /status poll), which caused contention with agent ingest
    # and froze the web. Expiry is handled by the background action_cleanup_loop (every 60s).
    actions = []
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM actions WHERE status='pending' ORDER BY created_at DESC")
        rows = c.fetchall()
        conn.close()
        for row in rows: 
            actions.append(dict(row))
    except: pass
    return actions

def get_action(action_id):
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM actions WHERE id=?", (action_id,))
        row = c.fetchone()
        conn.close()
        return dict(row) if row else None
    except: return None

def list_actions(status=None, mode=None, limit=200):
    """JSON-safe list of actions filtered by status/mode (both optional).

    risk_reasons is parsed back into a Python list.
    """
    prune_expired_actions()
    out = []
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        where, args = [], []
        if status:
            where.append("status=?"); args.append(status)
        if mode:
            where.append("mode=?"); args.append(mode)
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        args.append(int(limit))
        c.execute(f"SELECT * FROM actions {clause} ORDER BY created_at DESC LIMIT ?", args)
        for row in c.fetchall():
            d = dict(row)
            try:
                d["risk_reasons"] = json.loads(d.get("risk_reasons") or "[]")
            except Exception:
                d["risk_reasons"] = []
            out.append(d)
        conn.close()
    except Exception as e:
        logger.error(f"DB Error list_actions: {e}")
    return out

def log_action_event(action_id, event, actor=None, risk_score=None, details=None):
    """Append a state-transition record for an action.

    event values used in code: 'created', 'dry_run_completed', 'reviewed',
    'rejected', 'executed', 'failed'.
    """
    try:
        details_json = json.dumps(details) if details is not None else None
    except Exception:
        details_json = str(details)
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO action_audit (action_id, event, actor, at, risk_score, details) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (int(action_id), str(event), actor,
                 datetime.now(timezone.utc).isoformat(),
                 int(risk_score) if risk_score is not None else None,
                 details_json),
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error log_action_event: {e}")
            return False

def get_action_audit(action_id, limit=200):
    """Read audit trail for one action, oldest first."""
    out = []
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM action_audit WHERE action_id=? ORDER BY at ASC LIMIT ?",
                  (int(action_id), int(limit)))
        for row in c.fetchall():
            d = dict(row)
            if d.get("details"):
                try: d["details"] = json.loads(d["details"])
                except Exception: pass
            out.append(d)
        conn.close()
    except Exception as e:
        logger.error(f"DB Error get_action_audit: {e}")
    return out

def mark_action_reviewed(action_id, reviewed_by):
    """Mark a dry-run action as human-reviewed (no execution)."""
    changed = 0
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            cur = conn.execute(
                "UPDATE actions SET status='reviewed', executed_at=?, executed_by=? "
                "WHERE id=? AND status='pending'",
                (now, reviewed_by, action_id),
            )
            changed = cur.rowcount
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error mark_action_reviewed: {e}")
            return False
    if changed > 0:
        log_action_event(action_id, "reviewed", actor=reviewed_by)
    return changed > 0

def set_dry_run_output(action_id, output):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE actions SET dry_run_output=? WHERE id=?", (output, action_id))
            conn.commit()
            conn.close()
            return True
        except: return False

def update_action_status(action_id, status, output="", executed_by=None):
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute("UPDATE actions SET status=?, output=?, executed_at=?, executed_by=? WHERE id=?", 
                         (status, output, now, executed_by, action_id))
            if status == "executed":
                cur = conn.execute("SELECT problem_key FROM actions WHERE id=?", (action_id,))
                row = cur.fetchone()
                if row and row[0]:
                    pk = row[0]
                    cur.execute("SELECT details FROM problems WHERE key=?", (pk,))
                    pr = cur.fetchone()
                    if pr:
                        d = json.loads(pr[0]) if pr[0] else {}
                        d["status"] = "validating"
                        d["last_seen"] = now
                        conn.execute("UPDATE problems SET status='validating', last_seen=?, details=? WHERE key=?", (now, json.dumps(d), pk))
                        conn.execute("UPDATE actions SET status='validating_fix' WHERE problem_key=? AND status='pending' AND id != ?", (pk, action_id))
            conn.commit()
            conn.close()
            return True
        except: return False

def has_pending_action_for_key(problem_key: str) -> bool:
    """Return True if a pending/reviewing action already exists for this problem key."""
    try:
        with db_lock:
            conn = _get_conn()
            try:
                row = conn.execute(
                    "SELECT 1 FROM actions WHERE problem_key=? AND status IN ('pending', 'reviewing') LIMIT 1",
                    (problem_key,)
                ).fetchone()
                return row is not None
            finally:
                conn.close()
    except Exception:
        return False

def has_recent_action_for_key(problem_key: str, hours: float = 24) -> bool:
    """True if a proposal was created for this issue in the last `hours` hours
    (in any state). Without this, after a proposal expired a new one was created
    right at the next occurrence — the same node drain was created 171x in a month."""
    try:
        with db_lock:
            conn = _get_conn()
            try:
                row = conn.execute(
                    "SELECT 1 FROM actions WHERE problem_key=? AND created_at > datetime('now', ?) LIMIT 1",
                    (problem_key, f"-{float(hours)} hours")
                ).fetchone()
                return row is not None
            finally:
                conn.close()
    except Exception:
        return False

# ── SSH Execute Log ────────────────────────────────────────────────────────────

def log_ssh_execute(hostname: str, command: str, actor: str, success: bool, output: str):
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO ssh_execute_log (hostname, command, actor, success, output) VALUES (?,?,?,?,?)",
            (hostname, command, actor, 1 if success else 0, (output or '')[:8000])  # 047: increased limit
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"log_ssh_execute: {e}")

def get_ssh_execute_log(limit: int = 1000) -> list:
    """493: Manual SSH interventions across machines (get_ssh_history is per host)."""
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT hostname, command, actor, executed_at, success "
                "FROM ssh_execute_log ORDER BY executed_at DESC LIMIT ?",
                (int(limit),)).fetchall()
        return [{"hostname": r[0], "command": r[1], "actor": r[2],
                 "executed_at": r[3], "success": bool(r[4])} for r in rows]
    except Exception as e:
        logger.error(f"get_ssh_execute_log: {e}")
        return []

def get_ssh_history(hostname: str, limit: int = 30) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT command, actor, executed_at, success, output FROM ssh_execute_log "
            "WHERE hostname=? ORDER BY executed_at DESC LIMIT ?",
            (hostname, limit)
        ).fetchall()
        conn.close()
        return [{"command": r[0], "actor": r[1], "at": r[2], "success": bool(r[3]), "output": r[4]} for r in rows]
    except Exception as e:
        logger.error(f"get_ssh_history: {e}")
        return []

# ── Auto-remediation ───────────────────────────────────────────────────────────

def has_auto_remediation_attempted(problem_key: str) -> bool:
    """Returns True if auto-remediation was already attempted for this issue key."""
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT 1 FROM auto_remediation_log WHERE problem_key=? LIMIT 1", (problem_key,)
        ).fetchone()
        conn.close()
        return row is not None
    except Exception as e:
        logger.error(f"has_auto_remediation_attempted: {e}")
        return True  # Safe default: don't retry on DB error

def log_auto_remediation(problem_key: str, command: str, host: str, success: bool, output: str):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO auto_remediation_log (problem_key, command, host, success, output) VALUES (?,?,?,?,?)",
                (problem_key, command, host, 1 if success else 0, output[:2000])
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"log_auto_remediation: {e}")
