"""Config snapshots, sessions, API keys, TOTP, thresholds, custom patterns, sentinel errors, AI sessions.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import sqlite3
import json
from datetime import datetime, timezone
from . import config
from .state_base import logger, db_lock, _get_conn
from .state_issues_lifecycle import (
    mark_resolved,
)
from .state_issues_problems import (
    save_problem,
)


# ── Config History ────────────────────────────────────────────────────────────

def save_config_snapshot(content: str):
    """Saves a snapshot of config.yaml to the DB, keeps at most the last 5."""
    import hashlib as _hl
    content_hash = _hl.md5(content.encode()).hexdigest()
    with db_lock:
        try:
            conn = _get_conn()
            # Do not store a duplicate (same hash)
            exists = conn.execute(
                "SELECT 1 FROM config_history WHERE content_hash=? ORDER BY timestamp DESC LIMIT 1",
                (content_hash,)
            ).fetchone()
            if not exists:
                conn.execute(
                    "INSERT INTO config_history (content, content_hash) VALUES (?,?)",
                    (content, content_hash)
                )
                # Prune — ponechat max 5
                conn.execute(
                    "DELETE FROM config_history WHERE id NOT IN "
                    "(SELECT id FROM config_history ORDER BY timestamp DESC LIMIT 5)"
                )
                conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"save_config_snapshot: {e}")

def get_config_history() -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT id, timestamp, content_hash FROM config_history ORDER BY timestamp DESC LIMIT 5"
        ).fetchall()
        conn.close()
        return [{"id": r[0], "timestamp": r[1], "hash": r[2]} for r in rows]
    except Exception as e:
        logger.error(f"get_config_history: {e}")
        return []

def get_config_snapshot(snapshot_id: int) -> str | None:
    try:
        conn = _get_conn()
        row = conn.execute("SELECT content FROM config_history WHERE id=?", (snapshot_id,)).fetchone()
        conn.close()
        return row[0] if row else None
    except Exception as e:
        logger.error(f"get_config_snapshot: {e}")
        return None

# ── Session Management ────────────────────────────────────────────────────────

def session_register(session_uuid: str, username: str, role: str, ip: str, user_agent: str):
    with db_lock:
        try:
            conn = _get_conn()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT OR REPLACE INTO active_sessions (session_uuid, username, role, ip, user_agent, created_at, last_seen) VALUES (?,?,?,?,?,?,?)",
                (session_uuid, username, role, ip, user_agent[:200], now, now)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"session_register: {e}")

def session_exists(session_uuid: str) -> bool:
    """True while the login is still registered. Logout, revocation and a password
    reset delete the row, so a copied cookie stops working — also after a restart,
    when the in-memory blacklist is empty. On a DB error the session is let through
    (an unavailable DB must not log everyone out)."""
    try:
        conn = _get_conn()
        try:
            return conn.execute("SELECT 1 FROM active_sessions WHERE session_uuid=?",
                                (session_uuid,)).fetchone() is not None
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"session_exists: {e}")
        return True

def session_touch(session_uuid: str):
    try:
        conn = _get_conn()
        conn.execute("UPDATE active_sessions SET last_seen=datetime('now') WHERE session_uuid=?", (session_uuid,))
        conn.commit()
        conn.close()
    except Exception: pass

def session_remove(session_uuid: str):
    with db_lock:
        try:
            conn = _get_conn()
            # Before deleting, compute how long the session lasted — otherwise that
            # information disappears with the row and "how long was online" cannot be found.
            row = conn.execute(
                "SELECT username, created_at, last_seen FROM active_sessions WHERE session_uuid=?",
                (session_uuid,)
            ).fetchone()
            conn.execute("DELETE FROM active_sessions WHERE session_uuid=?", (session_uuid,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"session_remove: {e}")
            return
    if row:
        try:
            from .state_agents import user_audit_add_online
            start = datetime.fromisoformat(str(row[1]).replace('Z', '+00:00'))
            end = datetime.fromisoformat(str(row[2]).replace('Z', '+00:00'))
            user_audit_add_online(row[0], int((end - start).total_seconds()))
        except Exception as e:
            logger.debug(f"session_remove: session duration cannot be computed: {e}")

def list_sessions() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, session_uuid, username, role, ip, user_agent, created_at, last_seen "
            "FROM active_sessions ORDER BY last_seen DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"list_sessions: {e}")
        return []

def revoke_session(session_id: int) -> str | None:
    """Deletes the session from the DB and returns session_uuid for the blacklist."""
    with db_lock:
        try:
            conn = _get_conn()
            row = conn.execute("SELECT session_uuid FROM active_sessions WHERE id=?", (session_id,)).fetchone()
            if row:
                conn.execute("DELETE FROM active_sessions WHERE id=?", (session_id,))
                conn.commit()
                conn.close()
                return row[0]
            conn.close()
        except Exception as e:
            logger.error(f"revoke_session: {e}")
        return None

def prune_stale_sessions(hours: int = 24):
    """Removes sessions inactive for longer than N hours."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM active_sessions WHERE last_seen < datetime('now', ?)", (f'-{hours} hours',))
            conn.commit()
            conn.close()
        except Exception: pass

def prune_revoked_sessions(days: int = 30):
    """No-op: revoked sessions are already deleted by revoke_session()."""
    pass

# ── Agent Thresholds ───────────────────────────────────────────────────────────

def get_agent_thresholds(hostname: str) -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM agent_thresholds WHERE hostname=? ORDER BY created_at ASC", (hostname,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_agent_thresholds: {e}")
        return []

def set_agent_threshold(hostname: str, metric_pattern: str, above=None, below=None,
                        channel: str = 'agent', created_by: str = '') -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO agent_thresholds (hostname, metric_pattern, above, below, channel, created_by) VALUES (?,?,?,?,?,?)",
                (hostname, metric_pattern, above, below, channel, created_by)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"set_agent_threshold: {e}")
            return False

def delete_agent_threshold(threshold_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM agent_thresholds WHERE id=?", (threshold_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_agent_threshold: {e}")
            return False

def check_agent_thresholds(hostname: str, metrics_dict: dict):
    """Evaluate per-agent threshold rules against incoming metric values.
    Creates an issue when a threshold is exceeded; resolves it when OK again.
    Skips rules whose metric_pattern doesn't match any key in metrics_dict."""
    import fnmatch as _fnm
    try:
        rules = get_agent_thresholds(hostname)
    except Exception:
        return
    for rule in rules:
        pattern = rule.get('metric_pattern', '*')
        above   = rule.get('above')
        below   = rule.get('below')
        channel = rule.get('channel') or 'agent'
        rid     = rule.get('id')
        unique_key = f"THRESH|{hostname}|{rid}"

        matched_metric = None
        val_f = None
        for metric, val in metrics_dict.items():
            if _fnm.fnmatch(metric, pattern):
                try:
                    val_f = float(val)
                    matched_metric = metric
                    break
                except (ValueError, TypeError):
                    continue
        if matched_metric is None:
            continue  # metric absent from payload — leave issue state unchanged

        triggered = False
        direction = ''
        thresh_val = None
        if above is not None and val_f > float(above):
            triggered = True
            direction = 'above'
            thresh_val = above
        elif below is not None and val_f < float(below):
            triggered = True
            direction = 'below'
            thresh_val = below

        if triggered:
            msg = f"Threshold [{direction} {thresh_val}]: {matched_metric} = {val_f:.2f}"
            try:
                save_problem(unique_key, {
                    "status": "active",
                    "channel_type": channel,
                    "host": hostname,
                    "last_line": msg,
                    "plugin_name": "agent_threshold",
                    "last_seen": datetime.now(timezone.utc).isoformat(),
                    "missing_count": 0,
                })
            except Exception as e:
                logger.error(f"check_agent_thresholds save_problem: {e}")
        else:
            try:
                mark_resolved(unique_key)
            except Exception:
                pass

# ── Custom Patterns ────────────────────────────────────────────────────────────

def get_custom_patterns() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM custom_patterns ORDER BY name ASC").fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_custom_patterns: {e}")
        return []

def add_custom_pattern(name: str, plugin: str, pattern: str, channel: str = 'agent', created_by: str = '') -> bool:
    import re as _re
    try: _re.compile(pattern)
    except Exception: return False
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO custom_patterns (name, plugin, pattern, channel, created_by) VALUES (?,?,?,?,?)",
                (name.strip(), plugin.strip(), pattern.strip(), channel.strip(), created_by)
            )
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"add_custom_pattern: {e}")
            return False

def delete_custom_pattern(pattern_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM custom_patterns WHERE id=?", (pattern_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"delete_custom_pattern: {e}")
            return False

def toggle_custom_pattern(pattern_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("UPDATE custom_patterns SET enabled=1-enabled WHERE id=?", (pattern_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"toggle_custom_pattern: {e}")
            return False

# ── Sentinel Error Log ─────────────────────────────────────────────────────────

def log_sentinel_error(source: str, message: str, level: str = 'ERROR', traceback: str = None):
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO sentinel_errors (source, level, message, traceback) VALUES (?,?,?,?)",
            (source[:64], level, message[:1000], (traceback or '')[:2000])
        )
        conn.commit()
        conn.close()
    except Exception:
        pass  # Must not raise — called from error handlers

def get_sentinel_errors(limit: int = 50) -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, timestamp, source, level, message FROM sentinel_errors ORDER BY timestamp DESC LIMIT ?",
            (limit,)
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"get_sentinel_errors: {e}")
        return []

def prune_sentinel_errors(days: int = 7):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM sentinel_errors WHERE timestamp < datetime('now', ?)", (f'-{days} days',))
            conn.commit()
            conn.close()
        except Exception: pass

# ── API Keys ───────────────────────────────────────────────────────────────────

import hashlib as _hashlib

def _hash_api_key(raw_key: str) -> str:
    return _hashlib.sha256(raw_key.encode()).hexdigest()

def create_api_key(name: str, scope: str = 'read', expires_at=None, created_by: str = '', hosts=None) -> str:
    """Creates a new API key, returns the raw token (shown only once)."""
    import secrets as _sec
    raw = _sec.token_hex(32)
    key_hash = _hash_api_key(raw)
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO api_keys (name, key_hash, scope, expires_at, created_by, hosts) VALUES (?,?,?,?,?,?)",
                (name, key_hash, scope, expires_at, created_by, json.dumps([str(h).strip()[:120] for h in (hosts or []) if str(h).strip()][:100]))
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error create_api_key: {e}")
            return ''
    return raw

def list_api_keys() -> list:
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, name, scope, expires_at, created_by, created_at, last_used, COALESCE(hosts, '[]') AS hosts FROM api_keys ORDER BY created_at DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"DB Error list_api_keys: {e}")
        return []

def delete_api_key(key_id: int) -> bool:
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM api_keys WHERE id=?", (key_id,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"DB Error delete_api_key: {e}")
            return False

def verify_api_key(raw_key: str) -> dict | None:
    """Returns key record if valid and not expired, else None. Updates last_used."""
    key_hash = _hash_api_key(raw_key)
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT id, name, scope, expires_at, COALESCE(hosts, '[]') FROM api_keys WHERE key_hash=?", (key_hash,)
        ).fetchone()
        if not row:
            conn.close()
            return None
        # Check expiry
        if row[3]:
            try:
                exp = datetime.fromisoformat(row[3])
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) > exp:
                    conn.close()
                    return None
            except Exception:
                pass
        now = datetime.now(timezone.utc).isoformat()
        conn.execute("UPDATE api_keys SET last_used=? WHERE id=?", (now, row[0]))
        conn.commit()
        conn.close()
        try:
            _hosts = [str(h) for h in json.loads(row[4] or "[]")]
        except ValueError:
            _hosts = []
        return {"id": row[0], "name": row[1], "scope": row[2], "hosts": _hosts}
    except Exception as e:
        logger.error(f"DB Error verify_api_key: {e}")
        return None

# ── Agent issue lookup ─────────────────────────────────────────────────────────


# ── TOTP 2FA (346) ────────────────────────────────────────────────────────────

def totp_get(username: str) -> dict | None:
    """Returns the TOTP record for the user or None."""
    try:
        conn = _get_conn()
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM user_totp WHERE username=?", (username,)).fetchone()
        conn.close()
        return dict(row) if row else None
    except Exception as e:
        logger.error(f"totp_get: {e}")
        return None

def totp_setup(username: str) -> str:
    """Generates a new TOTP secret (disabled until confirmed). Returns the secret."""
    import pyotp
    secret = pyotp.random_base32()
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO user_totp (username, totp_secret, enabled) VALUES (?,?,0) "
                "ON CONFLICT(username) DO UPDATE SET totp_secret=excluded.totp_secret, enabled=0",
                (username, secret)
            )
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"totp_setup: {e}")
    return secret

def totp_enable(username: str, code: str) -> bool:
    """Verifies the TOTP code and activates 2FA. Returns True on success."""
    record = totp_get(username)
    if not record:
        return False
    try:
        import pyotp
        if not pyotp.TOTP(record['totp_secret']).verify(code, valid_window=1):
            return False
        with db_lock:
            conn = _get_conn()
            conn.execute("UPDATE user_totp SET enabled=1 WHERE username=?", (username,))
            conn.commit()
            conn.close()
        return True
    except Exception as e:
        logger.error(f"totp_enable: {e}")
        return False

def totp_disable(username: str) -> bool:
    """Deactivates 2FA for the user."""
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM user_totp WHERE username=?", (username,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"totp_disable: {e}")
            return False

def totp_verify(username: str, code: str) -> bool:
    """Verifies a TOTP code. Returns True if 2FA is not active or the code is correct."""
    record = totp_get(username)
    if not record or not record.get('enabled'):
        return True
    try:
        import pyotp
        return pyotp.TOTP(record['totp_secret']).verify(code, valid_window=1)
    except Exception as e:
        logger.error(f"totp_verify: {e}")
        return False

def get_user_last_login(username: str) -> str | None:
    """262: Returns the timestamp of the user's last login."""
    try:
        with _get_conn() as conn:
            row = conn.execute(
                "SELECT MAX(last_seen) FROM active_sessions WHERE username=?",
                (username,)
            ).fetchone()
        return row[0] if row else None
    except Exception as e:
        logger.warning(f"get_user_last_login: {e}")
        return None

def save_ai_sessions(host, sessions):
    """Saves a snapshot of one machine's AI sessions and closes those no longer reported.

    Session identity is `(host, pid, started_at)` — the pid alone is recycled after a machine
    restart, while the process start time does not change between polls. A repeated
    poll therefore just confirms the existing row (`last_seen`), it does not create a new one; exactly
    this way `root_audit` once grew to 101 thousand rows.

    `started_at` is missing for a process that disappeared before /proc/<pid>/stat
    could be read. It is stored as an empty string, not NULL — in SQLite
    two NULLs in a UNIQUE index are not equal, so such a session could not be
    deduplicated and every cycle would add a row.
    """
    now = datetime.now(timezone.utc).isoformat()
    with db_lock:
        try:
            conn = _get_conn()
            seen = []
            for s in sessions:
                pid = s.get("pid")
                if pid is None:
                    continue
                started = s.get("started_at") or ''
                seen.append(f"{pid}|{started}")
                conn.execute(
                    "INSERT INTO ai_sessions "
                    "(host, username, tool, category, model, pid, cwd, cmdline, remote,"
                    " started_at, first_seen, last_seen, ended_at, is_active) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NULL,1) "
                    "ON CONFLICT(host, pid, started_at) DO UPDATE SET "
                    "  last_seen = excluded.last_seen,"
                    "  model     = excluded.model,"
                    "  cwd       = excluded.cwd,"
                    "  cmdline   = excluded.cmdline,"
                    "  remote    = excluded.remote,"
                    "  ended_at  = NULL,"
                    "  is_active = 1",
                    (host, s.get("user") or '', s.get("tool") or '', s.get("category") or '',
                     s.get("model") or '', int(pid), s.get("cwd") or '', s.get("cmdline") or '',
                     s.get("remote") or '', started, now, now))

            # What the agent stopped reporting has ended. An empty list is a legitimate
            # claim "nothing is running" and closes everything.
            if seen:
                marks = ",".join("?" * len(seen))
                conn.execute(
                    f"UPDATE ai_sessions SET is_active = 0, ended_at = ? "
                    f"WHERE host = ? AND is_active = 1 "
                    f"AND (CAST(pid AS TEXT) || '|' || COALESCE(started_at,'')) NOT IN ({marks})",
                    [now, host] + seen)
            else:
                conn.execute("UPDATE ai_sessions SET is_active = 0, ended_at = ? "
                             "WHERE host = ? AND is_active = 1", (now, host))

            # A session from a machine whose agent stopped reporting completely would stay
            # active forever: only what was not in the machine's last snapshot is closed,
            # and that will not arrive anymore. The same is solved for root sessions by
            # ROOT_AUDIT_STALE_MINUTES.
            stale = int(getattr(config, 'AI_SESSIONS_STALE_MINUTES', 30))
            conn.execute("UPDATE ai_sessions SET is_active = 0, ended_at = COALESCE(ended_at, last_seen) "
                         "WHERE is_active = 1 AND last_seen < datetime('now', ?)",
                         (f'-{stale} minutes',))

            # Retention: ended sessions older than N days, and a cap per machine. Active ones
            # always pass — they are why a person looks into the modal.
            days = int(getattr(config, 'AI_SESSIONS_RETENTION_DAYS', 30))
            conn.execute("DELETE FROM ai_sessions WHERE is_active = 0 "
                         "AND last_seen < datetime('now', ?)", (f'-{days} days',))
            cap = int(getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30))
            conn.execute(
                "DELETE FROM ai_sessions WHERE id IN ("
                "  SELECT id FROM ("
                "    SELECT id, ROW_NUMBER() OVER (ORDER BY last_seen DESC) AS rn"
                "    FROM ai_sessions WHERE host = ? AND is_active = 0"
                "  ) WHERE rn > ?)",
                (host, cap))
            conn.commit()
        except Exception as e:
            logger.error(f"save_ai_sessions ({host}): {e}")
        finally:
            try:
                conn.close()
            except Exception:
                pass
