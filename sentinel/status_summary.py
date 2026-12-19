"""A compact summary for dashboards and Home Assistant: numbers only.

Counts of open findings by severity and of machines online and offline. No machine names, no finding texts, no keys: a leaked
token reveals how many problems there are, not what the infrastructure looks like.
"""
from . import state

SEVERITIES = ("critical", "high", "medium", "low", "info")


def summary(ignored, see_root, allow):
    """`ignored`: finding keys hidden by the user; `see_root`: may the caller see the root channel; `allow(host)`: machine scope
    of the caller (None = all). The scope of the findings is already applied by state.get_active_issues()."""
    counts = {s: 0 for s in SEVERITIES}
    counts["unknown"] = 0
    total = 0
    for i in state.get_active_issues():
        if i.get("key") in ignored:
            continue
        if not see_root and str(i.get("channel_type") or "").lower() == "root":
            continue
        total += 1
        sev = str(i.get("severity") or "").lower()
        counts[sev if sev in SEVERITIES else "unknown"] += 1
    online = offline = n = 0
    for a in state.get_all_agents():
        host = a.get("hostname") or ""
        if allow is not None and not allow(host):
            continue
        n += 1
        if a.get("status") == "ONLINE":
            online += 1
        elif not a.get("ignore_offline"):
            offline += 1
    return {"findings": {"total": total, **counts}, "machines": {"total": n, "online": online, "offline": offline}}
