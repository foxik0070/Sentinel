"""Audit of API calls and evaluation of which of them look like an attack.

Previously nothing was logged — not even failed authentication. A failure
without a record only says "something broke": it does not tell who called,
from where, with what, and what they tried before and after.

A REFERENCE TO THE KEY IS STORED, NEVER THE KEY ITSELF. A credential should
not live in more places than necessary — a security audit must not be the
thing that widens the surface it is meant to protect.
"""
import hashlib
from datetime import datetime, timezone

from . import config, state_base
from .state_base import logger, _get_conn, db_lock

_sqlite = state_base.sqlite3

# Headers the caller's address is taken from. Behind a reverse proxy the
# real address is only in X-Forwarded-For; without it everything would look
# like localhost (the same issue as with Socket.IO behind a proxy).
ADDRESS_HEADERS = ('X-Forwarded-For', 'X-Real-IP')


def key_reference(key):
    # type: (Optional[str]) -> str
    """Short reference to a key from which the key cannot be recovered.

    Used to link several calls with the same key without the key itself
    being stored anywhere.
    """
    if not key:
        return ''
    return hashlib.sha256(key.encode('utf-8', 'replace')).hexdigest()[:12]


def _now():
    return datetime.now(timezone.utc).isoformat()


def log_api_call(method, path, status, ip='', username='', key_ref='',
                 user_agent='', ms=0):
    # type: (str, str, int, str, str, str, str, int) -> None
    """Records one call. A write failure MUST NOT break the response."""
    try:
        with db_lock:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO api_audit (ts, method, path, status, ip, username,"
                " key_ref, user_agent, ms) VALUES (?,?,?,?,?,?,?,?,?)",
                (_now(), (method or '')[:8], (path or '')[:300], int(status or 0),
                 (ip or '')[:64], (username or '')[:64], (key_ref or '')[:16],
                 (user_agent or '')[:200], int(ms or 0)))
            conn.commit()
    except Exception as e:
        # The audit is important, but not enough for its failure to cause
        # an error response. It is logged and processing continues.
        logger.error("[api_audit] write failed: %s", e)


def prune():
    # type: () -> int
    """Deletes old records. Returns the number deleted."""
    days = int(getattr(config, 'API_AUDIT_RETENTION_DAYS', 30))
    try:
        with db_lock:
            conn = _get_conn()
            c = conn.execute("DELETE FROM api_audit WHERE ts < datetime('now', ?)",
                             ('-%d days' % days,))
            conn.commit()
            return c.rowcount or 0
    except Exception as e:
        logger.error("[api_audit] prune failed: %s", e)
        return 0


def suspicious_calls(hours=1):
    # type: (int) -> Dict
    """Which of the recent calls look like an attack.

    Deliberately only a DESCRIPTION, it creates or blocks nothing — the decision
    on how to react belongs to the caller.
    """
    hours = max(1, min(int(hours or 1), 24 * 30))
    window = '-%d hours' % hours
    out = {'hours': hours, 'odmitnuta_autentizace': [], 'hromadne_cteni': [],
           'hadani_cest': []}
    try:
        with db_lock:
            conn = _get_conn()
            # Repeatedly rejected authentication from one address.
            for r in conn.execute(
                    "SELECT ip, COUNT(*) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND status IN (401, 403) "
                    "GROUP BY ip HAVING n >= ? ORDER BY n DESC LIMIT 20",
                    (window, int(getattr(config, 'API_AUDIT_AUTH_FAILS', 10)))):
                out['odmitnuta_autentizace'].append({'ip': r[0], 'pocet': r[1]})

            # One address, many successful reads — looks like scraping.
            for r in conn.execute(
                    "SELECT ip, COUNT(*) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND method = 'GET' "
                    "AND status = 200 GROUP BY ip HAVING n >= ? "
                    "ORDER BY n DESC LIMIT 20",
                    (window, int(getattr(config, 'API_AUDIT_READ_BURST', 500)))):
                out['hromadne_cteni'].append({'ip': r[0], 'pocet': r[1]})

            # Many 404s from one address — path guessing.
            for r in conn.execute(
                    "SELECT ip, COUNT(DISTINCT path) n FROM api_audit "
                    "WHERE ts > datetime('now', ?) AND status = 404 "
                    "GROUP BY ip HAVING n >= ? ORDER BY n DESC LIMIT 20",
                    (window, int(getattr(config, 'API_AUDIT_PROBE_PATHS', 20)))):
                out['hadani_cest'].append({'ip': r[0], 'ruznych_cest': r[1]})
    except Exception as e:
        logger.error("[api_audit] evaluation failed: %s", e)
    return out


def recent_calls(limit=200, ip='', errors_only=False):
    # type: (int, str, bool) -> List[Dict]
    """Recent calls for investigation."""
    query = ("SELECT ts, method, path, status, ip, username, key_ref, ms "
             "FROM api_audit")
    conditions, params = [], []
    if ip:
        conditions.append("ip = ?")
        params.append(ip)
    if errors_only:
        conditions.append("status >= 400")
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY ts DESC LIMIT ?"
    params.append(max(1, min(int(limit or 200), 5000)))
    try:
        with db_lock:
            conn = _get_conn()
            rows = conn.execute(query, params).fetchall()
    except Exception as e:
        logger.error("[api_audit] read failed: %s", e)
        return []
    return [{'ts': r[0], 'method': r[1], 'path': r[2], 'status': r[3],
             'ip': r[4], 'username': r[5], 'key_ref': r[6], 'ms': r[7]}
            for r in rows]
