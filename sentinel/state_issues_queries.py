"""Read queries over issues: active/recent lists, triage, queue, timeline, history and statistics.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import sqlite3
import json
from datetime import datetime, timezone
from . import config
from .state_base import logger, db_lock, _get_conn
from .state_issues_lifecycle import (
    _merge_problem_row,
)
from .state_issues_problems import (
    _get_suppress_rules,
    _is_suppressed,
)


def get_active_issues(include_snoozed: bool = False):
    issues = []
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        if include_snoozed:
            c.execute("SELECT * FROM problems WHERE status IN ('active', 'validating', 'acknowledged')")
        else:
            c.execute(
                "SELECT * FROM problems WHERE status IN ('active', 'validating', 'acknowledged') "
                "AND (snoozed_until IS NULL OR snoozed_until <= datetime('now'))"
            )
        rows = c.fetchall()
        conn.close()
        suppress = _get_suppress_rules()
        for row in rows:
            d = _merge_problem_row(row)
            if suppress and _is_suppressed(d.get('host', ''), d.get('plugin_name', ''), suppress):
                continue
            issues.append(d)
        from . import scope_policy
        issues = scope_policy.filter_issues(issues)       # a user with a machine scope sees only their machines
    except Exception as e:
        # Previously `except: pass` — an exception at the n-th row silently shortened the list
        # of issues for the dashboard, escalations and the daily report, with no trace
        # anywhere. We still return the list (partial is better than none), but loudly.
        logger.error(f"get_active_issues: incomplete list ({len(issues)} loaded): {e}")
    return issues

def get_recent_issues(limit: int = 8) -> list:
    """Returns the most recently updated active/validating issues."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT key, channel_type, last_seen, details
                FROM problems
                WHERE status IN ('active', 'validating')
                ORDER BY last_seen DESC LIMIT ?
            """, (limit,)).fetchall()
            conn.close()
            result = []
            for r in rows:
                d = {}
                try: d = json.loads(r['details'] or '{}')
                except Exception: pass
                result.append({
                    "key": r['key'],
                    "channel": r['channel_type'] or 'GENERAL',
                    "plugin": d.get('plugin_name', '?'),
                    "host": d.get('host', r['key'].split('|')[1] if '|' in r['key'] else '?'),
                    "last_line": d.get('last_line', ''),
                    "ts": r['last_seen'],
                })
            return result
        except Exception as e:
            logger.error(f"DB Error get_recent_issues: {e}")
            return []

def get_queue_depth() -> int:
    with db_lock:
        try:
            conn = _get_conn()
            r = conn.execute("SELECT COUNT(*) FROM task_queue WHERE status='pending'").fetchone()
            conn.close()
            return r[0] if r else 0
        except Exception:
            return 0

def get_queue_items(limit=50) -> list:
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, priority, payload, status, created_at, processed_at, worker_id FROM task_queue "
                "WHERE status IN ('pending','processing') ORDER BY priority DESC, created_at ASC LIMIT ?",
                (limit,)
            ).fetchall()
            conn.close()
            # created_at is written as aware UTC (state_base.DBQueueAdapter.put).
            # Previously naive datetime.now() (local) was taken here and the timezone was cut
            # off created_at → age_s inflated by the offset (+7200 s in summer), so
            # every queue item shone red and looked 2 h old.
            now = datetime.now(timezone.utc)
            result = []
            for row in rows:
                try:
                    p = json.loads(row["payload"]) if row["payload"] else {}
                except Exception:
                    p = {}
                ctx = p.get("context") or {}
                # Computing the item's age in seconds
                age_s = None
                try:
                    ts = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
                    if ts.tzinfo is None:      # older naive records are treated as UTC
                        ts = ts.replace(tzinfo=timezone.utc)
                    age_s = max(0, int((now - ts).total_seconds()))
                except Exception:
                    pass
                result.append({
                    "id": row["id"],
                    "priority": row["priority"],
                    "status": row["status"],
                    "created_at": row["created_at"],
                    "processed_at": row["processed_at"],
                    "worker_id": row["worker_id"],
                    "age_s": age_s,
                    "type": p.get("type", ""),
                    "channel": p.get("channel", ""),
                    "host": ctx.get("host", ctx.get("agent_id", "")),
                    "text": (p.get("text") or "")[:500],
                    "problem_key": ctx.get("problem_key", ""),
                    "source": ctx.get("source", ""),
                })
            return result
        except Exception:
            return []

def cancel_queue_item(item_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            n = conn.execute(
                "DELETE FROM task_queue WHERE id=? AND status='pending'", (item_id,)
            ).rowcount
            conn.commit()
            conn.close()
            return n > 0
        except Exception:
            return False

# ── Issue Triage ───────────────────────────────────────────────────────────────

_SEV_SCORE = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, None: 0, '': 0}

def get_triage_issues() -> list:
    """Returns active issues sorted by urgency score (severity × SLA expiry)."""
    issues = get_active_issues()
    sla_rules = getattr(config, 'SLA_RULES', {})
    now_utc = datetime.now(timezone.utc)
    scored = []
    for i in issues:
        sev_s = _SEV_SCORE.get((i.get('severity') or '').lower(), 0)
        sla_s = 0
        ch = (i.get('channel_type') or '').lower()
        if ch in sla_rules:
            try:
                fs = datetime.fromisoformat(i.get('first_seen') or i.get('last_seen', ''))
                if fs.tzinfo is None: fs = fs.replace(tzinfo=timezone.utc)
                age_h = (now_utc - fs).total_seconds() / 3600
                sla_h = sla_rules[ch]
                ratio = age_h / sla_h
                sla_s = min(int(ratio * 3), 5)  # 0–5
            except Exception: pass
        occ = min((i.get('occurrence_count') or 1) // 3, 3)
        urgency = sev_s * 3 + sla_s * 2 + occ
        i['urgency_score'] = urgency
        scored.append(i)
    scored.sort(key=lambda x: -x['urgency_score'])
    return scored

# ── Host Heatmap ───────────────────────────────────────────────────────────────

def get_host_heatmap(days: int = 7) -> list:
    """Returns the matrix {host, day, count} for the last N days."""
    try:
        conn = _get_conn()
        rows = conn.execute("""
            SELECT host, strftime('%Y-%m-%d', last_seen) as day, COUNT(*) as cnt
            FROM problems
            WHERE last_seen >= datetime('now', ?)
              AND host IS NOT NULL AND host != '' AND host != 'unknown'
            GROUP BY host, day
            ORDER BY host, day
        """, (f'-{days} days',)).fetchall()
        conn.close()
        return [{"host": r[0], "day": r[1], "count": r[2]} for r in rows]
    except Exception as e:
        logger.error(f"get_host_heatmap: {e}")
        return []

# ── Issue Timeline ─────────────────────────────────────────────────────────────

def get_issue_timeline(problem_key: str) -> list:
    """Returns a chronological list of events for the issue (comments + auto-remediation + status changes)."""
    events = []
    try:
        conn = _get_conn()
        # Comments
        rows = conn.execute(
            "SELECT 'comment' as type, author, text as detail, created_at FROM issue_comments WHERE problem_key=? ORDER BY created_at ASC",
            (problem_key,)
        ).fetchall()
        for r in rows:
            events.append({"type": r[0], "actor": r[1], "detail": r[2], "at": r[3]})
        # Auto-remediace
        rows = conn.execute(
            "SELECT 'auto_remediation' as type, host, command, attempted_at, success, output FROM auto_remediation_log WHERE problem_key=? ORDER BY attempted_at ASC",
            (problem_key,)
        ).fetchall()
        for r in rows:
            events.append({"type": r[0], "actor": f"auto ({r[1]})", "detail": f"{'✓' if r[4] else '✗'} {r[2]}: {(r[5] or '')[:100]}", "at": r[3]})
        # Action audit (linked via problem_key in actions)
        rows = conn.execute(
            "SELECT 'action' as type, aa.actor, aa.event || ': ' || COALESCE(a.command,'?') as detail, aa.at "
            "FROM action_audit aa JOIN actions a ON a.id=aa.action_id WHERE a.problem_key=? ORDER BY aa.at ASC",
            (problem_key,)
        ).fetchall()
        for r in rows:
            events.append({"type": r[0], "actor": r[1] or 'system', "detail": r[2], "at": r[3]})
        # Acknowledge info from the column
        row = conn.execute(
            "SELECT acknowledged_by, acknowledged_at FROM problems WHERE key=? AND acknowledged_by IS NOT NULL",
            (problem_key,)
        ).fetchone()
        if row and row[1]:
            events.append({"type": "acknowledged", "actor": row[0], "detail": "Issue potvrzeno (acknowledged)", "at": row[1]})
        # Tagy
        rows = conn.execute(
            "SELECT 'tag' as type, created_by, tag, created_at FROM issue_tags WHERE problem_key=? ORDER BY created_at ASC",
            (problem_key,)
        ).fetchall()
        for r in rows:
            events.append({"type": r[0], "actor": r[1] or 'auto', "detail": f"Tag přidán: #{r[2]}", "at": r[3]})

        # Events older than the CURRENT occurrence of the issue come from the
        # previous occurrence. Tags and comments are bound to the KEY and survive
        # resolution, while `first_seen` is reset on a new occurrence —
        # so an event months old shows up on the timeline of an issue that
        # "first happened today". Both data are correct, they just look
        # impossible together, hence they are marked.
        row = conn.execute("SELECT first_seen FROM problems WHERE key=?",
                           (problem_key,)).fetchone()
        first = (row[0] if row else None) or ''
        if first:
            for e in events:
                when = e.get('at') or ''
                if when and when < first:
                    e['earlier_occurrence'] = True
                    e['detail'] = (e.get('detail') or '') + ' (z předchozího výskytu)'

        conn.close()
        events.sort(key=lambda e: e.get('at') or '')
    except Exception as e:
        logger.error(f"DB Error get_issue_timeline: {e}")
    return events

_HIST_COLS = ['key', 'channel_type', 'host', 'plugin_name', 'last_line',
              'first_seen', 'last_seen', 'resolved_at', 'resolve_reason', 'resolved_by']

def get_issue_history_rows(days: int = 30, limit: int = 20000) -> list:
    """480: Raw history for alert quality analysis."""
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                f"SELECT {','.join(_HIST_COLS)} FROM issue_history "
                "WHERE resolved_at >= datetime('now', ?) AND first_seen IS NOT NULL "
                "ORDER BY resolved_at DESC LIMIT ?",
                (f'-{int(days)} days', int(limit))).fetchall()
        return [dict(zip(_HIST_COLS, r)) for r in rows]
    except Exception as e:
        logger.error(f"get_issue_history_rows: {e}")
        return []

def get_resolution_time_stats(days: int = 30) -> list:
    """258: Average issue resolution time per plugin (from issue_history)."""
    try:
        with _get_conn() as conn:
            rows = conn.execute("""
                SELECT plugin_name,
                       COUNT(*) as count,
                       AVG((julianday(resolved_at) - julianday(first_seen)) * 24) as avg_hours,
                       MIN((julianday(resolved_at) - julianday(first_seen)) * 24) as min_hours,
                       MAX((julianday(resolved_at) - julianday(first_seen)) * 24) as max_hours
                FROM issue_history
                WHERE resolved_at >= datetime('now', ?)
                  AND first_seen IS NOT NULL
                  AND plugin_name IS NOT NULL
                GROUP BY plugin_name
                ORDER BY avg_hours DESC
                LIMIT 20
            """, (f'-{days} days',)).fetchall()
        return [{"plugin": r[0], "count": r[1],
                 "avg_h": round(r[2] or 0, 1),
                 "min_h": round(r[3] or 0, 1),
                 "max_h": round(r[4] or 0, 1)} for r in rows]
    except Exception as e:
        logger.warning(f"get_resolution_time_stats: {e}")
        return []

def get_flapping_issues(days: int = 7, min_count: int = 3) -> list:
    """259: Top flapping issues — issues that recur most often in issue_history."""
    try:
        with _get_conn() as conn:
            rows = conn.execute("""
                SELECT host, plugin_name, COUNT(*) as flap_count,
                       MAX(resolved_at) as last_resolved
                FROM issue_history
                WHERE resolved_at >= datetime('now', ?)
                  AND plugin_name IS NOT NULL
                GROUP BY host, plugin_name
                HAVING flap_count >= ?
                ORDER BY flap_count DESC
                LIMIT 20
            """, (f'-{days} days', min_count)).fetchall()
        return [{"host": r[0], "plugin": r[1],
                 "count": r[2], "last_resolved": r[3]} for r in rows]
    except Exception as e:
        logger.warning(f"get_flapping_issues: {e}")
        return []

def get_alert_fatigue_stats(days: int = 30) -> list:
    """260: Alert fatigue — plugins with the most FPs."""
    try:
        with _get_conn() as conn:
            rows = conn.execute("""
                SELECT plugin_name, COUNT(*) as fp_count,
                       MAX(created_at) as last_fp
                FROM false_positive_patterns
                WHERE created_at >= datetime('now', ?)
                  AND plugin_name IS NOT NULL
                GROUP BY plugin_name
                ORDER BY fp_count DESC
                LIMIT 15
            """, (f'-{days} days',)).fetchall()
        return [{"plugin": r[0], "fp_count": r[1], "last_fp": r[2]} for r in rows]
    except Exception as e:
        logger.warning(f"get_alert_fatigue_stats: {e}")
        return []
