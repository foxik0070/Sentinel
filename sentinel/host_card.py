"""Karta hostu: agent, aktivni incidenty, AI sezeni a grafy telemetrie.

Agenti dnes neposilaji prubezne metriky (CPU, RAM, disk) jako casovou radu —
hlasi jen prekrocene prahy. Grafy proto ukazuji ty rady telemetrie, ktere
pro host existuji (teploty, pocty AI sezeni, cidla z Home Assistantu...).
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
    ted = datetime.now(timezone.utc)

    agent = None
    for a in state.get_all_agents():
        if str(a.get("hostname") or "").lower() == h:
            t = _ts(a.get("last_seen"))
            limit = int(a.get("heartbeat_timeout") or getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180))
            agent = {k: a.get(k) for k in ("hostname", "last_seen", "registered_at", "agent_version", "os_name",
                                           "category", "agent_group", "maintenance_until", "ip_addresses")}
            agent["online"] = bool(t and (ted - t).total_seconds() <= limit)
            break

    vidi_root = role in ("admin", "superadmin")
    incidenty = []
    for i in state.get_active_issues():
        if str(i.get("host") or "").lower() != h:
            continue
        ch = str(i.get("channel_type") or "").lower()
        if ch == "root" and not vidi_root:
            continue
        incidenty.append({"key": i.get("key"), "channel": ch, "plugin": i.get("plugin_name"),
                          "severity": user_notify.odvod_zavaznost(ch, i.get("severity"), i.get("status")),
                          "text": str(i.get("last_line") or "")[:200], "last_seen": i.get("last_seen")})
    rad = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    incidenty.sort(key=lambda x: rad.get(x["severity"], 9))

    od = (ted - timedelta(hours=24)).isoformat()
    c = _get_conn()
    try:
        try:
            ai = c.execute("SELECT COUNT(*) FROM ai_sessions WHERE lower(host)=? AND is_active=1", (h,)).fetchone()[0]
        except Exception:
            ai = None
        # Rady telemetrie: kategorie = host, nebo metrika obsahuje jmeno hostu
        # jako samostatny usek (temp.rpi5 ano, temp.rpi5x ne).
        rady = c.execute(
            "SELECT category, metric, COUNT(*) FROM telemetry WHERE timestamp > ? AND "
            "(lower(category)=? OR lower(metric)=? OR lower(metric) LIKE ? OR lower(metric) LIKE ?) "
            "GROUP BY 1,2 ORDER BY 3 DESC LIMIT 6",
            (od, h, h, f"%.{h}", f"%.{h}.%")).fetchall()
        grafy = []
        for cat, metric, _ in rady:
            body = c.execute("SELECT timestamp, value FROM telemetry WHERE category=? AND metric=? AND timestamp > ? "
                             "ORDER BY timestamp", (cat, metric, od)).fetchall()
            krok = max(1, len(body) // 48)   # nejvys ~48 bodu na graf
            grafy.append({"name": metric, "points": [[t, v] for t, v in body[::krok]]})
    finally:
        c.close()

    return {"host": host, "agent": agent, "issues": incidenty, "ai_sessions": ai, "series": grafy}
