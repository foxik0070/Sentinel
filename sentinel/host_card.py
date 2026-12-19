"""Host card: agent, active incidents, AI sessions and telemetry charts.

Agents currently do not send continuous metrics (CPU, RAM, disk) as a time
series — they only report exceeded thresholds. The charts therefore show the
telemetry series that exist for the host (temperatures, AI session counts,
Home Assistant sensors...).
"""
from datetime import datetime, timedelta, timezone

from . import config


def _ts(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def data(host: str, role: str) -> dict:
    from . import state, user_notify
    from .state_base import _get_conn
    h = host.lower()
    now = datetime.now(timezone.utc)

    agent = None
    for a in state.get_all_agents():
        if str(a.get("hostname") or "").lower() == h:
            t = _ts(a.get("last_seen"))
            limit = int(a.get("heartbeat_timeout") or getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180))
            agent = {k: a.get(k) for k in ("hostname", "last_seen", "registered_at", "agent_version", "os_name",
                                           "category", "agent_group", "maintenance_until", "ip_addresses")}
            agent["online"] = bool(t and (now - t).total_seconds() <= limit)
            break

    sees_root = role in ("admin", "superadmin")
    issues = []
    for i in state.get_active_issues():
        if str(i.get("host") or "").lower() != h:
            continue
        ch = str(i.get("channel_type") or "").lower()
        if ch == "root" and not sees_root:
            continue
        issues.append({"key": i.get("key"), "channel": ch, "plugin": i.get("plugin_name"),
                          "severity": user_notify.derive_severity(ch, i.get("severity"), i.get("status")),
                          "text": str(i.get("last_line") or "")[:200], "last_seen": i.get("last_seen")})
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    issues.sort(key=lambda x: rank.get(x["severity"], 9))

    since = (now - timedelta(hours=24)).isoformat()
    c = _get_conn()
    try:
        try:
            ai = c.execute("SELECT COUNT(*) FROM ai_sessions WHERE lower(host)=? AND is_active=1", (h,)).fetchone()[0]
        except Exception:
            ai = None
        # Telemetry series: category = host, or the metric contains the host name
        # as a separate segment (temp.rpi5 yes, temp.rpi5x no).
        series_rows = c.execute(
            "SELECT category, metric, COUNT(*) FROM telemetry WHERE timestamp > ? AND "
            "(lower(category)=? OR lower(metric)=? OR lower(metric) LIKE ? OR lower(metric) LIKE ?) "
            "GROUP BY 1,2 ORDER BY 3 DESC LIMIT 6",
            (since, h, h, f"%.{h}", f"%.{h}.%")).fetchall()
        charts = []
        for cat, metric, _ in series_rows:
            body = c.execute("SELECT timestamp, value FROM telemetry WHERE category=? AND metric=? AND timestamp > ? "
                             "ORDER BY timestamp", (cat, metric, since)).fetchall()
            step = max(1, len(body) // 48)   # at most ~48 points per chart
            charts.append({"name": metric, "points": [[t, v] for t, v in body[::step]]})
    finally:
        c.close()

    return {"host": host, "agent": agent, "issues": issues, "ai_sessions": ai, "series": charts}
