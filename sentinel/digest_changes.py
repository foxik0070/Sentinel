"""What changed in the last day(s): findings opened and closed, machines that joined or went quiet.

Plain data from the database, no AI: the AI digest tells a story, this one lists the facts and can be read by a script.
"""
from datetime import datetime, timedelta, timezone

MAX_ITEMS = 50
MAX_HOURS = 24 * 30


def _cutoff(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")


def _norm(ts):
    return str(ts or "").replace("T", " ")[:19]


def _split_reason(reason):
    base, _, note = str(reason or "").partition(":")
    return base, note


def changes(hours=24):
    from . import scope_policy, state
    try:
        hours = int(hours)
    except (TypeError, ValueError):
        hours = 24
    hours = max(1, min(hours, MAX_HOURS))
    since = "-%d hours" % hours
    opened, resolved = {}, []
    with state.db_lock:
        conn = state._get_conn()
        try:
            for key, host, plugin, line, sev, first, status in conn.execute(
                    "SELECT key, host, plugin_name, last_line, severity, first_seen, 'active' FROM problems "
                    "WHERE replace(first_seen, 'T', ' ') > datetime('now', ?) ORDER BY first_seen DESC", (since,)).fetchall():
                opened[key] = {"key": key, "host": host, "plugin": plugin, "text": (line or "")[:160], "severity": sev,
                               "first_seen": _norm(first), "status": status}
            for key, host, plugin, line, first in conn.execute(
                    "SELECT key, host, plugin_name, last_line, first_seen FROM issue_history "
                    "WHERE replace(first_seen, 'T', ' ') > datetime('now', ?) ORDER BY first_seen DESC", (since,)).fetchall():
                opened.setdefault(key, {"key": key, "host": host, "plugin": plugin, "text": (line or "")[:160], "severity": None,
                                        "first_seen": _norm(first), "status": "resolved"})
            for key, host, plugin, at, reason, by in conn.execute(
                    "SELECT key, host, plugin_name, resolved_at, resolve_reason, resolved_by FROM issue_history "
                    "WHERE replace(resolved_at, 'T', ' ') > datetime('now', ?) ORDER BY resolved_at DESC", (since,)).fetchall():
                base, note = _split_reason(reason)
                resolved.append({"key": key, "host": host, "plugin": plugin, "at": _norm(at), "reason": base or "manual",
                                 "note": note, "by": by or ""})
        finally:
            conn.close()
    opened_l = [i for i in opened.values() if scope_policy.item_ok(i)]
    resolved = [i for i in resolved if scope_policy.item_ok(i)]
    cut = _cutoff(hours)
    agents_new, agents_quiet = [], []
    for a in state.get_all_agents():
        if _norm(a.get("registered_at")) > cut:
            agents_new.append({"hostname": a.get("hostname"), "registered_at": _norm(a.get("registered_at")),
                               "approved": bool(a.get("approved"))})
        elif a.get("status") != "ONLINE" and not a.get("ignore_offline") and _norm(a.get("last_seen")) > cut:
            agents_quiet.append({"hostname": a.get("hostname"), "last_seen": _norm(a.get("last_seen"))})
    return {"hours": hours, "since": cut,
            "counts": {"opened": len(opened_l), "resolved": len(resolved), "agents_new": len(agents_new),
                       "agents_quiet": len(agents_quiet)},
            "opened": opened_l[:MAX_ITEMS], "resolved": resolved[:MAX_ITEMS],
            "agents_new": agents_new[:MAX_ITEMS], "agents_quiet": agents_quiet[:MAX_ITEMS]}
