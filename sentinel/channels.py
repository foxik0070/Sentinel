"""Which list a finding belongs to — the ONLY place where this is decided.

The top bar (status_check), the overview and the incident windows (modal_issues)
each used to sort on their own: the overview counted RT tickets among incidents,
the bar counted agent Maintenance among "agent reports" and the window did not
show them. The header then showed a different number than the window (123
critical, nothing visible; 13 reports, 4 in the window). When everyone reads
this function, they cannot diverge.

Lists: rt, root, security, agent (incl. maintenance and predictions from agents), infra.
"""

LISTS = ("security", "root", "agent", "infra", "rt")


def issue_list(issue: dict) -> str:
    key = str(issue.get("key") or "")
    ch = str(issue.get("channel_type") or "").lower()
    if key.startswith("RT|"):
        return "rt"
    if not ch and key.startswith("AGENT|"):
        if any(x in key for x in ("agent_root_monitor", "agent_security_root_monitor")):
            return "root"
        if any(x in key for x in ("agent_port_security", "agent_vulnerability_scan", "agent_fail2ban")):
            return "security"
        return "agent"
    if ch in ("root", "security"):
        return ch
    if ch == "seccenter":
        return "security"      # shown in the Security list; its notifications are their own category
    if key.startswith(("PRED_SENS|", "PRED_SAL|")):
        return "infra"          # sensor predictions do not come from agents
    if ch in ("agent", "maintenance", "prediction") or key.startswith(("AGENT|", "HW_TREND|")):
        return "agent"
    return "infra"


def list_counts(issues, root=True):
    """Finding counts per list — the SINGLE computation for the UI bar and for
    Home Assistant (MQTT), so the numbers do not diverge. ROOT only when the
    recipient may see it."""
    out = {"infra": 0, "agent": 0, "root": 0, "rt": 0, "security": 0}
    for i in issues:
        lst = issue_list(i)
        if lst == "root":
            if root:
                out["root"] += 1
        elif lst in out:
            out[lst] += 1
        else:
            out["infra"] += 1
    return out
