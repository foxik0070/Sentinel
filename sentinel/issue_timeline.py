"""Timeline of one issue for the detail in the side panel.

Assembles events from tables that already exist: the active record (first/last
occurrence, acknowledgement), earlier resolutions (issue_history), comments,
proposed and executed actions, fix attempts and autonomous interventions.
Nothing new is stored.
"""


def _rows(c, sql, args):
    try:
        return c.execute(sql, args).fetchall()
    except Exception:
        return []   # the table does not exist in this installation — timeline without it


def data(key: str) -> dict:
    from . import user_notify
    from .state_base import _get_conn
    c = _get_conn()
    try:
        p = _rows(c, "SELECT channel_type, host, plugin_name, last_line, first_seen, last_seen, status, "
                      "occurrence_count, severity, acknowledged_at, acknowledged_by FROM problems WHERE key=?", (key,))
        hist = _rows(c, "SELECT first_seen, resolved_at, last_line FROM issue_history WHERE key=? "
                         "ORDER BY resolved_at DESC LIMIT 50", (key,))
        comments = _rows(c, "SELECT created_at, author, text FROM issue_comments WHERE problem_key=? "
                              "ORDER BY created_at DESC LIMIT 50", (key,))
        actions = _rows(c, "SELECT created_at, executed_at, status, command, executed_by FROM actions "
                         "WHERE problem_key=? ORDER BY id DESC LIMIT 30", (key,))
        fixes = _rows(c, "SELECT applied_at, applied_by, command, status, verified_at FROM fix_attempts "
                           "WHERE problem_key=? ORDER BY id DESC LIMIT 30", (key,))
        autonomy = _rows(c, "SELECT ts, action, success FROM autonomy_log WHERE trigger_key=? "
                              "ORDER BY id DESC LIMIT 30", (key,))
        remediations = _rows(c, "SELECT attempted_at, command, success FROM auto_remediation_log WHERE problem_key=? "
                              "ORDER BY attempted_at DESC LIMIT 30", (key,))
    finally:
        c.close()

    issue = None
    events = []
    if p:
        ch, host, plugin, line, fs, ls, st, oc, sev, ack_at, ack_by = p[0]
        issue = {"key": key, "channel": (ch or "").lower(), "host": host, "plugin": plugin, "text": line,
                 "first_seen": fs, "last_seen": ls, "status": st, "count": oc or 1,
                 "severity": user_notify.derive_severity(ch or "", sev, st)}
        events.append({"ts": fs, "typ": "opened"})
        if (oc or 1) > 1 and ls and ls != fs:
            events.append({"ts": ls, "typ": "repeated", "n": oc})
        if ack_at:
            events.append({"ts": ack_at, "typ": "ack", "by": ack_by})
    for fs, res, line in hist:
        events.append({"ts": res, "typ": "resolved"})
        if fs:
            events.append({"ts": fs, "typ": "opened_before", "text": (line or "")[:200]})
    for ts, author, text in comments:
        events.append({"ts": ts, "typ": "comment", "by": author, "text": (text or "")[:500]})
    for created, executed, st, cmd, who in actions:
        events.append({"ts": created, "typ": "action_proposed", "text": (cmd or "")[:200], "status": st})
        if executed:
            events.append({"ts": executed, "typ": "action_done", "text": (cmd or "")[:200], "by": who, "status": st})
    for at, who, cmd, st, ver in fixes:
        events.append({"ts": at, "typ": "fix", "text": (cmd or "")[:200], "by": who, "status": st})
    for ts, action, ok in autonomy:
        events.append({"ts": ts, "typ": "autonomy", "text": (action or "")[:200], "ok": bool(ok)})
    for ts, cmd, ok in remediations:
        events.append({"ts": ts, "typ": "autonomy", "text": (cmd or "")[:200], "ok": bool(ok)})
    events = [u for u in events if u.get("ts")]
    events.sort(key=lambda u: str(u["ts"]).replace(" ", "T"), reverse=True)
    # 501: repeated agent finding -> proposal of a permanent config change (Ansible)
    hint = None
    if issue and str(issue.get("plugin") or "").startswith("agent_"):
        from datetime import datetime, timedelta, timezone
        from . import agent_hints
        cutoff = (datetime.now(timezone.utc) - timedelta(days=agent_hints.WINDOW_DAYS)).isoformat()
        earlier = [line for fs, res, line in hist if str(res or "").replace(" ", "T") >= cutoff[:19]]
        texts = "\n".join([issue.get("text") or ""] + [x or "" for x in earlier])
        hint = agent_hints.suggest_config_change(issue["plugin"], texts, 1 + len(earlier))
    result = {"issue": issue, "events": events[:120]}
    if hint:
        result["config_hint"] = hint
    return result
