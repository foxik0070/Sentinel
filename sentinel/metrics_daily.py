"""Daily summaries of sensor metrics (everything except agents) for predictions and trends.

Raw telemetry is kept only a few days; a trend over weeks needs a daily
summary. Agent metrics (category = machine name) already have hw_daily, the
other categories go here. Kept for 365 days (~500 metrics x 365 = hundreds of thousands of rows).
"""
import time

_SKIP = {"sentinel", "general"}
_agent_cache = {"ts": 0.0, "names": set()}
RETENTION_DAYS = 365


def _agent_names(conn):
    if time.time() - _agent_cache["ts"] > 300:
        try:
            _agent_cache["names"] = {r[0] for r in conn.execute("SELECT hostname FROM agents")}
        except Exception:
            pass
        _agent_cache["ts"] = time.time()
    return _agent_cache["names"]


def record(conn, rows):
    """rows: [(ts_iso, category, metric, value)] — upsert of the daily summary (the caller holds the connection)."""
    agents = _agent_names(conn)
    for ts, cat, metric, v in rows:
        if not cat or cat in _SKIP or cat in agents:
            continue
        try:
            v = float(v)
        except (TypeError, ValueError):
            continue
        if abs(v) > 1e6:      # bogus sensor reading (e.g. 2^32/100)
            continue
        conn.execute(
            "INSERT INTO metric_daily (category, metric, day, vmin, vmax, vsum, n, vlast) VALUES (?,?,?,?,?,?,1,?) "
            "ON CONFLICT(category, metric, day) DO UPDATE SET vmin=min(vmin, excluded.vmin), "
            "vmax=max(vmax, excluded.vmax), vsum=vsum+excluded.vsum, n=n+1, vlast=excluded.vlast",
            (cat, metric, str(ts)[:10], v, v, v, v))


def prune(conn):
    conn.execute("DELETE FROM metric_daily WHERE day < date('now', ?)", ("-%d days" % RETENTION_DAYS,))
