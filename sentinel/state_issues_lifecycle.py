"""Issue lifecycle: stale/aged resolution, security log, archive, resolve, delete, snooze, acknowledge, assign, merge, severity.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import threading
import sqlite3
import json
import os
import time
from datetime import datetime, timezone, timedelta
from . import config
from .state_base import logger, db_lock, _get_conn
from .state_issues_comments import (
    get_issue_comments,
)


# Findings of these kinds are closed only by a person: no clock and no agent report closes them. Brute-force bans made
# by an agent say "something was blocked", never "it is over". (The severity column is empty for most rows, so the
# kind is recognised by the key alone.)
HUMAN_ONLY_SUFFIXES = ("|agent_security_auth_ban",)

def is_human_only(key, severity=None):
    return str(key or '').endswith(HUMAN_ONLY_SUFFIXES)

def resolve_stale_problems(ttl_hours: int = 0) -> int:
    """Auto-resolve stale issues per the per-severity TTL from config.STALE_TTL_BY_SEVERITY.

    ttl_hours > 0 overrides the config and uses a uniform TTL (backward compatibility).
    Includes status active/validating; acknowledged has TTL × STALE_ACK_MULTIPLIER.
    TTL 0 for a severity = never resolve. Archives with resolve_reason='stale_auto'.
    """
    ttl_map = getattr(config, 'STALE_TTL_BY_SEVERITY', {}) or {}
    default_ttl = float(ttl_map.get('default', 24))
    if ttl_hours > 0:
        ttl_map = {}
        default_ttl = float(ttl_hours)
    ack_mult = max(1.0, float(getattr(config, 'STALE_ACK_MULTIPLIER', 2.0)))
    now = datetime.now(timezone.utc)
    total = 0
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT key, severity, status, last_seen FROM problems "
                "WHERE status IN ('active', 'validating', 'acknowledged')"
            ).fetchall()
            for key, severity, status, last_seen in rows:
                if is_human_only(key, severity):
                    continue  # a person closes it, the clock never does
                ttl = float(ttl_map.get((severity or '').lower(), default_ttl))
                if ttl <= 0:
                    continue  # this severity never expires
                if status == 'acknowledged':
                    ttl *= ack_mult
                try:
                    seen_dt = datetime.fromisoformat(last_seen)
                    if seen_dt.tzinfo is None:
                        seen_dt = seen_dt.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    continue
                if (now - seen_dt) > timedelta(hours=ttl):
                    _archive_problem(conn, key, reason='stale_auto')
                    conn.execute(
                        "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                        (key,)
                    )
                    conn.execute("DELETE FROM problems WHERE key=?", (key,))
                    total += 1
            conn.commit()
            conn.close()
            if total:
                logger.info(f"resolve_stale_problems: resolved {total} stale issues (per-severity TTL)")
            return total
        except Exception as e:
            logger.error(f"resolve_stale_problems failed: {e}")
            return 0

def reconcile_detector_issues(prefixes, reported_keys, host: str | None = None,
                              threshold: int | None = None) -> list:
    """Reconciliation for internal detectors — counterpart of reconcile_agent_issues.

    Intended EXCLUSIVELY for detectors that see the whole current state in one run
    (ha_detector gets the complete list of entities, capacity_detector a full sweep
    per server). For log-event detectors it is unusable: there "the key was not
    reported" only means "no new line arrived", not "the problem passed", and
    reconciliation would close live issues.

    A key missing from `reported_keys` gets missing_count+1; on reaching
    AUTO_RESOLVE_MISSING_COUNT it is archived (resolve_reason='detector_state_ok').
    The threshold dampens occasional incomplete batches (log rotation in the middle of a sweep).

    Returns the list of closed keys.
    """
    if isinstance(prefixes, str):
        prefixes = [prefixes]
    prefixes = [str(p).strip() for p in (prefixes or []) if str(p).strip()]
    if not prefixes:
        return []
    reported = set(reported_keys or ())
    limit = int(threshold if threshold is not None
                else getattr(config, 'AUTO_RESOLVE_MISSING_COUNT', 3))
    resolved = []
    try:
        with db_lock:
            conn = _get_conn()
            try:
                clauses, params = [], []
                for p in prefixes:
                    clauses.append("key LIKE ?")
                    params.append(f"{p}|%")
                sql = ("SELECT key, missing_count FROM problems "
                       f"WHERE status = 'active' AND ({' OR '.join(clauses)})")
                if host:
                    sql += " AND host = ?"
                    params.append(host)
                rows = conn.execute(sql, params).fetchall()
                for row_key, m_count in rows:
                    if row_key in reported:
                        if (m_count or 0) > 0:
                            conn.execute("UPDATE problems SET missing_count=0 WHERE key=?", (row_key,))
                        continue
                    new_count = (m_count or 0) + 1
                    if new_count >= limit:
                        _archive_problem(conn, row_key, reason='detector_state_ok')
                        conn.execute(
                            "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                            (row_key,)
                        )
                        conn.execute("DELETE FROM problems WHERE key=?", (row_key,))
                        resolved.append(row_key)
                        logger.info(f"Auto-resolved (detector state, missing {new_count}x): {row_key}")
                    else:
                        conn.execute("UPDATE problems SET missing_count=? WHERE key=?",
                                     (new_count, row_key))
                conn.commit()
            finally:
                conn.close()
    except Exception as e:
        logger.error(f"reconcile_detector_issues error: {e}")
    return resolved

def resolve_aged_event_issues(max_age_hours: int | None = None,
                              prefixes: list | None = None) -> int:
    """Archives event-type issues that exceeded the age cap (by first_seen).

    An event type (SYS_ERR, OOM_KILL, KERNEL_PANIC) is an aggregate of log events per
    type+host pair — one row that keeps the original first_seen and whose last_seen
    is refreshed by every further event on that host. resolve_stale_problems() therefore
    never touches it and the issue looks like an incident open for months, even though
    the original cause passed long ago.

    This is solved by a cap based on first_seen: once exceeded, the issue is archived
    (resolve_reason='event_max_age'). If anomalies continue, the detector creates
    a fresh issue with the correct first_seen on its next run.

    Returns the number archived.
    """
    # None = take from config; an explicit 0 means "off" and must not fall back to the default
    max_age = int(max_age_hours if max_age_hours is not None
                  else getattr(config, 'EVENT_ISSUE_MAX_AGE_HOURS', 48))
    if max_age <= 0:
        return 0
    pfx = prefixes if prefixes is not None else getattr(config, 'EVENT_ISSUE_PREFIXES', [])
    pfx = [str(p).strip().upper() for p in (pfx or []) if str(p).strip()]
    if not pfx:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age)
    total = 0
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT key, first_seen FROM problems WHERE status IN ('active', 'validating')"
            ).fetchall()
            for key, first_seen in rows:
                if not any(key.startswith(p + '|') for p in pfx):
                    continue
                try:
                    fs = datetime.fromisoformat(first_seen)
                    if fs.tzinfo is None:
                        fs = fs.replace(tzinfo=timezone.utc)
                except (TypeError, ValueError):
                    continue
                if fs >= cutoff:
                    continue
                _archive_problem(conn, key, reason='event_max_age')
                conn.execute(
                    "UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'",
                    (key,)
                )
                conn.execute("DELETE FROM problems WHERE key=?", (key,))
                total += 1
            conn.commit()
            conn.close()
            if total:
                logger.info(f"resolve_aged_event_issues: archived {total} event issues older than {max_age}h")
            return total
        except Exception as e:
            logger.error(f"resolve_aged_event_issues failed: {e}")
            return 0

# ── Permanent history of the security channel ───────────────────────────────
# issue_history is in the same database, is pruned after 90 days (prune_issue_history)
# and _archive_problem only logs errors at debug — the record is deleted either
# way. Security events therefore ALSO go to a file that is append-only,
# survives VACUUM, pruning and deletion of the issue from the UI, and is rotated by logrotate.

_SECURITY_LOG_LOCK = threading.Lock()

# The last written repeat per key: {key: (text, time)}. Kept in memory,
# so a restart means at most one extra write per key.
_SECURITY_REPEAT_LAST = {}

_SECURITY_REPEAT_INTERVAL = 3600

def _repeat_throttled(key, message):
    """True when the repeat should NOT be written.

    Every source cycle confirms an ongoing finding again. Without throttling, the
    permanent history was 99.7 % the same line — the useful records (creation,
    going quiet, closing) drowned in it and the file grew by thousands of lines a day.
    Therefore only a text change, or one confirmation per hour, is written: proof
    that the finding persisted remains.
    """
    now = time.time()
    last = _SECURITY_REPEAT_LAST.get(key)
    if last and last[0] == message and now - last[1] < _SECURITY_REPEAT_INTERVAL:
        return True
    _SECURITY_REPEAT_LAST[key] = (message, now)
    return False

def _security_log_path() -> str:
    return getattr(config, 'SECURITY_LOG_FILE', '/var/log/sentinel/security.log')

def log_security_event(key: str, event: str, host: str = '', message: str = '',
                       channel: str = '', actor: str = '', extra: dict = None) -> bool:
    """Writes one security event to the permanent history.

    `event` is what happened: new, repeat, cleared, acknowledged, resolved,
    ignored, deleted. Returns False when the write failed — the caller must not
    depend on it, but the failure is logged as a warning (not debug), so that a silent
    outage of the history is noticed.
    """
    if event == 'repeat' and _repeat_throttled(key, message or ''):
        return True
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "key": key,
        "host": host,
        "channel": channel,
        "message": (message or '')[:2000],
    }
    if actor:
        record["actor"] = actor
    if extra:
        record.update(extra)
    path = _security_log_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        line = json.dumps(record, ensure_ascii=False)
        with _SECURITY_LOG_LOCK:
            with open(path, 'a', encoding='utf-8') as f:
                f.write(line + "\n")
        return True
    except Exception as e:
        logger.warning(f"Cannot write security history to {path}: {e}")
        return False

def issue_severity(key: str) -> str:
    """Severity of the active issue (severity column), lower case; '' when there is none."""
    try:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT severity FROM problems WHERE key=?", (key,)).fetchone()
        finally:
            conn.close()
        return (r[0] or '').lower() if r else ''
    except Exception:
        return ''

def resolved_security_long_enough(key: str, min_minutes: int = 10) -> bool:
    """The last resolution of the key in issue_history: was it the security channel
    and did it last at least min_minutes? (for the summary of automatically resolved ones)."""
    try:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT channel_type, first_seen, resolved_at FROM issue_history "
                             "WHERE key=? ORDER BY id DESC LIMIT 1", (key,)).fetchone()
        finally:
            conn.close()
    except Exception:
        return False
    if not r or (r[0] or '').lower() != 'security':
        return False
    try:
        start = datetime.fromisoformat(str(r[1]).replace('Z', '+00:00'))
        end = datetime.fromisoformat(str(r[2]).replace('Z', '+00:00'))
        if start.tzinfo is None: start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None: end = end.replace(tzinfo=timezone.utc)
        return (end - start).total_seconds() >= min_minutes * 60
    except Exception:
        return True   # without a time, better to report

def resolve_cleared_noncritical() -> list:
    """Security findings that have already passed (cleared_at) and are not critical
    are resolved. Only critical ones are confirmed manually; previously everything waited.
    Returns [(key, host)] of the resolved ones."""
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT key, host FROM problems WHERE cleared_at IS NOT NULL AND cleared_at != '' "
                "AND lower(channel_type)='security' AND lower(coalesce(severity,'')) != 'critical'"
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"resolve_cleared_noncritical: {e}")
        return []
    out = []
    for key, host in rows:
        if mark_resolved(key, reason='auto_noncritical_cleared') is not False:
            out.append((key, host))
    return out

def mark_security_cleared(key: str, message: str = '') -> bool:
    """The source stopped reporting the finding, but the issue stays active.

    Security channels are not closed automatically: "the attack stopped" is not
    "there was no attack". Only the time it stopped being visible is recorded; the record
    disappears only when a human confirms or resolves it.
    """
    now = datetime.now(timezone.utc).isoformat()
    with db_lock:
        conn = None
        try:
            conn = _get_conn()
            row = conn.execute(
                "SELECT host, channel_type, cleared_at FROM problems WHERE key=?",
                (key,)).fetchone()
            if not row:
                return False
            if row[2]:
                return True  # already marked, do not report again
            conn.execute("UPDATE problems SET cleared_at=? WHERE key=?", (now, key))
            conn.commit()
            host, channel = row[0], row[1]
        except Exception as e:
            logger.error(f"mark_security_cleared({key}): {e}")
            return False
        finally:
            if conn:
                conn.close()
    log_security_event(key, 'cleared', host=host or '', message=message,
                       channel=channel or '')
    return True

def _archive_problem(conn, key, reason: str = '', resolved_by: str = ''):
    """Copy problem to issue_history before deletion."""
    try:
        row = conn.execute(
            "SELECT channel_type, host, details, last_seen, first_seen FROM problems WHERE key=?", (key,)
        ).fetchone()
        if not row: return
        ch, host, details_json, last_seen, first_seen = row
        now = datetime.now(timezone.utc).isoformat()
        det = json.loads(details_json) if details_json else {}
        conn.execute(
            "INSERT INTO issue_history (key, channel_type, host, plugin_name, last_line, first_seen, last_seen, resolved_at, resolve_reason, resolved_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (key, ch, host or det.get('host'), det.get('plugin_name'), det.get('last_line'), first_seen, last_seen, now, reason, resolved_by)
        )
        if (ch or '').lower() == 'security':
            # Every issue deletion goes through here, so one place is enough:
            # closing by a human, deletion and ignoring are written to the permanent history
            # regardless of which path they came by.
            log_security_event(key, 'resolved', host=host or det.get('host') or '',
                               message=det.get('last_line') or '', channel=ch or '',
                               actor=resolved_by, extra={"reason": reason})
    except Exception as e:
        logger.debug(f"_archive_problem: {e}")

def mark_resolved(key, reason: str = 'manual', resolved_by: str = ''):
    """Resolve and immediately delete the problem record (only active issues matter)."""
    _rag_learn_resolved(key)
    with db_lock:
        try:
            conn = _get_conn()
            c = conn.cursor()
            _archive_problem(conn, key, reason=reason, resolved_by=resolved_by)
            c.execute("UPDATE actions SET status='resolved_auto' WHERE problem_key=? AND status='pending'", (key,))
            c.execute("DELETE FROM problems WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except: return False

def resolve_problem(key, reason: str = 'auto_recovered', resolved_by: str = ''):
    """Alias for mark_resolved — used by heartbeat/SSL monitors via the state facade."""
    return mark_resolved(key, reason=reason, resolved_by=resolved_by)

def _rag_learn_resolved(key: str):
    """428: Resolved issue + its comments → RAG KB for future AI answers."""
    try:
        from . import config as _cfg
        if not getattr(_cfg, 'RAG_LEARN_RESOLVED', False):
            return
        # Comments first — without them there is nothing to learn; saves get_problem
        # on the frequent webhook resolve path (flapping alerts)
        comments = get_issue_comments(key)
        if not comments:
            return
        prob = get_problem(key)
        if not prob:
            return
        det = prob.get('details') or {}
        if isinstance(det, str):
            try: det = json.loads(det)
            except Exception: det = {}
        parts = [
            f"Vyřešený incident: {prob.get('plugin_name') or det.get('plugin_name', '?')} "
            f"na {prob.get('host') or det.get('host', '?')}",
            f"Zpráva: {(prob.get('last_line') or det.get('last_line') or '')[:300]}",
            "Řešení / poznámky: " + " | ".join(c.get('text', '')[:200] for c in comments[:5]),
        ]
        text = "\n".join(parts)

        def _learn():
            try:
                from . import rag
                rag.rag_system.add_learned_chunk(text, source="resolved_issue")
            except Exception as e2:
                logger.debug(f"_rag_learn_resolved thread: {e2}")
        # Embedding = HTTP call — must not block resolve
        threading.Thread(target=_learn, daemon=True, name="RAG-Learn").start()
    except Exception as e:
        logger.debug(f"_rag_learn_resolved: {e}")

def delete_problem(key, resolved_by: str = ''):
    with db_lock:
        try:
            conn = _get_conn()
            _archive_problem(conn, key, reason='deleted', resolved_by=resolved_by)
            conn.execute("DELETE FROM problems WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_problem: {e}")
            return False

# The columns of the problems table are authoritative. The details JSON is only a copy of the
# detector payload — its 'last_seen'/'status' overwrote the real state, so the issue
# hung in the UI with a foreign time and stale TTL and recheck were computed from it.
# The severity column is filled only by classification, so an empty one is filled from details.
_AUTHORITATIVE_FIELDS = (
    'key', 'status', 'last_seen', 'first_seen', 'occurrence_count',
    'missing_count', 'channel_type', 'plugin_name', 'host', 'last_line',
    'severity', 'snoozed_until', 'acknowledged_by', 'acknowledged_at',
    'label_color', 'merged_into', 'assigned_to', 'depends_on',
)

def _merge_problem_row(row) -> dict:
    """Row from problems + details JSON → dict where the columns override details."""
    d = dict(row)
    raw = d.pop('details', None)
    details = {}
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                details = loaded
        except Exception:
            details = {}
    for k, v in details.items():
        if k in _AUTHORITATIVE_FIELDS and d.get(k) not in (None, ''):
            continue
        d[k] = v
    return d

def get_problem(key):
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute("SELECT * FROM problems WHERE key=?", (key,))
        row = c.fetchone()
        conn.close()
        if row:
            return _merge_problem_row(row)
        return None
    except: return None

def get_snoozed_count() -> int:
    try:
        with _get_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM problems WHERE status IN ('active', 'validating') "
                "AND snoozed_until IS NOT NULL AND snoozed_until > datetime('now')"
            ).fetchone()
            return row[0] if row else 0
    except:
        return 0

def snooze_problem(key: str, hours: int):
    until = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET snoozed_until=? WHERE key=?", (until, key))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error snooze_problem: {e}")
            return False

def unsnooze_problem(key: str):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET snoozed_until=NULL WHERE key=?", (key,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error unsnooze_problem: {e}")
            return False

# ── Issue Assignee ─────────────────────────────────────────────────────────────

def assign_issue(key: str, username: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            # ensure column exists (migration guard)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(problems)").fetchall()}
            if 'assigned_to' not in cols:
                conn.execute("ALTER TABLE problems ADD COLUMN assigned_to TEXT DEFAULT NULL")
            conn.execute("UPDATE problems SET assigned_to=? WHERE key=?", (username or None, key))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"assign_issue: {e}")
            return False

# ── Issue Merge ────────────────────────────────────────────────────────────────

def merge_issues(primary_key: str, linked_key: str, actor: str) -> bool:
    """linked_key gets merged_into=primary_key and status='resolved'."""
    if primary_key == linked_key:
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "UPDATE problems SET merged_into=?, status='resolved', acknowledged_by=? WHERE key=?",
                (primary_key, actor, linked_key)
            )
            conn.commit()
            conn.close()
            logger.info(f"[merge] {linked_key} → {primary_key} by {actor}")
            return True
        except Exception as e:
            logger.error(f"merge_issues: {e}")
            return False

# ── Issue Acknowledge ──────────────────────────────────────────────────────────

def acknowledge_issue(key: str, actor: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE problems SET status='acknowledged', acknowledged_by=?, acknowledged_at=? WHERE key=? AND status IN ('active','validating')",
                (actor, now, key)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error acknowledge_issue: {e}")
            return False

def unacknowledge_issue(key: str) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "UPDATE problems SET status='active', acknowledged_by=NULL, acknowledged_at=NULL WHERE key=? AND status='acknowledged'",
                (key,)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error unacknowledge_issue: {e}")
            return False

# ── Issue Severity ─────────────────────────────────────────────────────────────

_VALID_SEVERITIES = {'low', 'medium', 'high', 'critical'}

def set_issue_severity(key: str, severity: str) -> bool:
    if severity not in _VALID_SEVERITIES and severity != '':
        return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE problems SET severity=? WHERE key=?", (severity or None, key))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error set_issue_severity: {e}")
            return False
