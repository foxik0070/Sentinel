"""Casova osa jednoho issue pro detail v postrannim panelu.

Sklada udalosti z tabulek, ktere uz existuji: aktivni zaznam (prvni/posledni
vyskyt, potvrzeni), drivejsi vyreseni (issue_history), komentare, navrhovane
a provedene akce, pokusy o opravu a autonomni zasahy. Nic se nove neuklada.
"""


def _radky(c, sql, args):
    try:
        return c.execute(sql, args).fetchall()
    except Exception:
        return []   # tabulka v teto instalaci neni — osa bez ni


def data(key: str) -> dict:
    from . import user_notify
    from .state_base import _get_conn
    c = _get_conn()
    try:
        p = _radky(c, "SELECT channel_type, host, plugin_name, last_line, first_seen, last_seen, status, "
                      "occurrence_count, severity, acknowledged_at, acknowledged_by FROM problems WHERE key=?", (key,))
        hist = _radky(c, "SELECT first_seen, resolved_at, last_line FROM issue_history WHERE key=? "
                         "ORDER BY resolved_at DESC LIMIT 50", (key,))
        komentare = _radky(c, "SELECT created_at, author, text FROM issue_comments WHERE problem_key=? "
                              "ORDER BY created_at DESC LIMIT 50", (key,))
        akce = _radky(c, "SELECT created_at, executed_at, status, command, executed_by FROM actions "
                         "WHERE problem_key=? ORDER BY id DESC LIMIT 30", (key,))
        opravy = _radky(c, "SELECT applied_at, applied_by, command, status, verified_at FROM fix_attempts "
                           "WHERE problem_key=? ORDER BY id DESC LIMIT 30", (key,))
        autonomie = _radky(c, "SELECT ts, action, success FROM autonomy_log WHERE trigger_key=? "
                              "ORDER BY id DESC LIMIT 30", (key,))
        remediace = _radky(c, "SELECT attempted_at, command, success FROM auto_remediation_log WHERE problem_key=? "
                              "ORDER BY attempted_at DESC LIMIT 30", (key,))
    finally:
        c.close()

    issue = None
    udalosti = []
    if p:
        ch, host, plugin, line, fs, ls, st, oc, sev, ack_at, ack_by = p[0]
        issue = {"key": key, "channel": (ch or "").lower(), "host": host, "plugin": plugin, "text": line,
                 "first_seen": fs, "last_seen": ls, "status": st, "count": oc or 1,
                 "severity": user_notify.odvod_zavaznost(ch or "", sev, st)}
        udalosti.append({"ts": fs, "typ": "opened"})
        if (oc or 1) > 1 and ls and ls != fs:
            udalosti.append({"ts": ls, "typ": "repeated", "n": oc})
        if ack_at:
            udalosti.append({"ts": ack_at, "typ": "ack", "by": ack_by})
    for fs, res, line in hist:
        udalosti.append({"ts": res, "typ": "resolved"})
        if fs:
            udalosti.append({"ts": fs, "typ": "opened_before", "text": (line or "")[:200]})
    for ts, autor, text in komentare:
        udalosti.append({"ts": ts, "typ": "comment", "by": autor, "text": (text or "")[:500]})
    for vytvoreno, provedeno, st, cmd, kdo in akce:
        udalosti.append({"ts": vytvoreno, "typ": "action_proposed", "text": (cmd or "")[:200], "status": st})
        if provedeno:
            udalosti.append({"ts": provedeno, "typ": "action_done", "text": (cmd or "")[:200], "by": kdo, "status": st})
    for at, kdo, cmd, st, ver in opravy:
        udalosti.append({"ts": at, "typ": "fix", "text": (cmd or "")[:200], "by": kdo, "status": st})
    for ts, akce_a, ok in autonomie:
        udalosti.append({"ts": ts, "typ": "autonomy", "text": (akce_a or "")[:200], "ok": bool(ok)})
    for ts, cmd, ok in remediace:
        udalosti.append({"ts": ts, "typ": "autonomy", "text": (cmd or "")[:200], "ok": bool(ok)})
    udalosti = [u for u in udalosti if u.get("ts")]
    udalosti.sort(key=lambda u: str(u["ts"]).replace(" ", "T"), reverse=True)
    # 501: opakovany nalez agenta -> navrh trvale upravy configu (Ansible)
    hint = None
    if issue and str(issue.get("plugin") or "").startswith("agent_"):
        from datetime import datetime, timedelta, timezone
        from . import agent_hints
        hranice = (datetime.now(timezone.utc) - timedelta(days=agent_hints.OKNO_DNI)).isoformat()
        drivejsi = [line for fs, res, line in hist if str(res or "").replace(" ", "T") >= hranice[:19]]
        texty = "\n".join([issue.get("text") or ""] + [x or "" for x in drivejsi])
        hint = agent_hints.navrh(issue["plugin"], texty, 1 + len(drivejsi))
    vysledek = {"issue": issue, "events": udalosti[:120]}
    if hint:
        vysledek["config_hint"] = hint
    return vysledek
