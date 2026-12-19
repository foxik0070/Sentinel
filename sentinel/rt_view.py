"""RT tickets as a compact table (instead of full issue cards).

Previously every ticket was a full card with all actions (AI, comments, menu)
and a long text — unreadable with a hundred tickets. Now: a summary at the top,
filters (queue, state, unassigned, past SLA, search) and one row per ticket.
The full card with actions expands only on click.
"""
import html
import json
import re

_RT_RE = re.compile(
    r"RT #(?P<id>\d+) \[(?P<queue>[^\]]+)\] (?P<status>\w+): (?P<subject>.*?)"
    r" \| Owner: (?P<owner>.*?) \| Age: (?P<age>[\d.]+)h"
    r"(?: \| SLA BREACH \((?P<over>[\d.]+)h over\)| \| SLA: (?P<left>[\d.]+)h left)?\s*$")

HIDDEN_QUEUES = {"IT", "Media"}
QUEUE_COLORS = {
    "Infrastruktura": "#ef4444", "Support": "#0078d4", "IT": "#fd7e14",
    "Compilations": "#a855f7", "Media": "#10b981", "Datera": "#eab308", "Spam": "#6c757d",
}
STATUS_COLORS = {"new": "#0078d4", "open": "#f59e0b", "stalled": "#8b949e", "waiting4reply": "#a855f7"}
SEVERITY_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#8b949e"}


def parse_ticket(issue: dict) -> dict:
    m = _RT_RE.match((issue.get("last_line") or "").strip())
    d = {}
    try:
        d = json.loads(issue.get("details") or "{}") or {}
    except Exception:
        d = {}
    # get_active_issues unpacks the details directly into the item (rt_url at the top level).
    if issue.get("rt_url"):
        d["rt_url"] = issue["rt_url"]
    if not m:
        return {"id": "", "queue": (issue.get("key") or "|Other").split("|")[1] if "|" in (issue.get("key") or "") else "Other",
                "status": "?", "subject": issue.get("last_line") or "", "owner": "", "age": 0.0,
                "sla_over": None, "sla_left": None, "url": d.get("rt_url", ""),
                "severity": (issue.get("severity") or "low").lower()}
    g = m.groupdict()
    return {"id": g["id"], "queue": g["queue"], "status": g["status"].lower(), "subject": g["subject"],
            "owner": g["owner"].strip(), "age": float(g["age"]),
            "sla_over": float(g["over"]) if g["over"] else None,
            "sla_left": float(g["left"]) if g["left"] else None,
            "url": d.get("rt_url", ""), "severity": (issue.get("severity") or "low").lower()}


def _age(h: float) -> str:
    return f"{int(h)} h" if h < 48 else f"{int(h // 24)} d"


def render(items: list, render_card) -> str:
    e = html.escape
    rows = []
    for i in items:
        t = parse_ticket(i)
        if t["queue"] in HIDDEN_QUEUES:
            continue
        rows.append((t, i))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows.sort(key=lambda x: (x[0]["sla_over"] is None, sev_order.get(x[0]["severity"], 9), -x[0]["age"]))

    unassigned = sum(1 for t, _ in rows if t["owner"].lower() in ("nobody", ""))
    past_sla = sum(1 for t, _ in rows if t["sla_over"] is not None)
    new_count = sum(1 for t, _ in rows if t["status"] == "new")
    oldest = max((t["age"] for t, _ in rows), default=0)
    queues = {}
    states = {}
    for t, _ in rows:
        queues[t["queue"]] = queues.get(t["queue"], 0) + 1
        states[t["status"]] = states.get(t["status"], 0) + 1

    def dl(lbl, val, color="var(--text-main)", key=""):
        return (f"<div style='flex:1 1 90px;background:var(--input-bg);border:1px solid var(--border);border-radius:6px;"
                f"padding:6px 10px;text-align:center;'><div style='font-size:1.25em;font-weight:700;color:{color};'>{val}</div>"
                f"<div style='font-size:.72em;color:var(--text-muted);' data-i18n='{key}'>{lbl}</div></div>")

    summary = ("<div style='display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;'>"
              + dl("tiketů", len(rows), key="sv_rt_tickets")
              + dl("nepřiřazené", unassigned, "#f59e0b" if unassigned else "var(--text-muted)", "sv_rt_unassigned_pl")
              + dl("po SLA", past_sla, "#ef4444" if past_sla else "var(--text-muted)", "sv_rt_past_sla")
              + dl("nové", new_count, "#0078d4" if new_count else "var(--text-muted)", "sv_rt_new")
              + dl("nejstarší", _age(oldest), key="sv_rt_oldest")
              + "</div>")

    def chip(attr, val, lbl, color, n):
        return (f"<button class='rt-chip' data-{attr}='{e(val)}' onclick='_rtChip(this)' "
                f"style='padding:3px 10px;border:1px solid {color};color:{color};background:transparent;"
                f"border-radius:12px;cursor:pointer;font-size:.78em;'>{e(lbl)} ({n})</button>")

    filters = ("<div style='display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px;'>"
              + "".join(chip("q", q, q, QUEUE_COLORS.get(q, "#888"), n) for q, n in sorted(queues.items(), key=lambda x: -x[1]))
              + "<span style='width:8px'></span>"
              + "".join(chip("s", s, s.upper(), STATUS_COLORS.get(s, "#888"), n) for s, n in sorted(states.items()))
              + "</div><div style='display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px;font-size:.82em;'>"
              + "<input id='rt-hledat' oninput='_rtFilter()' placeholder='hledat v předmětu, vlastníkovi, čísle…' data-i18n-placeholder='sv_rt_search_ph' "
              + "style='flex:1 1 220px;padding:5px 8px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;'>"
              + "<label style='cursor:pointer;'><input type='checkbox' id='rt-jen-nikdo' onchange='_rtFilter()'> <span data-i18n='sv_rt_only_unassigned'>jen nepřiřazené</span></label>"
              + "<label style='cursor:pointer;'><input type='checkbox' id='rt-jen-sla' onchange='_rtFilter()'> <span data-i18n='sv_rt_only_past_sla'>jen po SLA</span></label>"
              + "<span id='rt-pocet' style='color:var(--text-muted);margin-left:auto;'></span></div>")

    tr = []
    nobody_html = "<span data-i18n='sv_rt_unassigned'>nepřiřazeno</span>"
    for t, i in rows:
        state_color = STATUS_COLORS.get(t["status"], "#888")
        sla = (f"<span style='color:#ef4444;font-weight:700;white-space:nowrap;' title='SLA překročeno o {t['sla_over']} h'>+{_age(t['sla_over'])}</span>"
               if t["sla_over"] is not None else
               (f"<span style='color:var(--text-muted);white-space:nowrap;'><span data-i18n='sv_rt_left'>zbývá</span> {_age(t['sla_left'])}</span>" if t["sla_left"] is not None else ""))
        number = (f"<a href='{e(t['url'])}' target='_blank' rel='noopener' onclick='event.stopPropagation()' "
                 f"style='color:var(--accent);'>#{e(t['id'])} <i class='fa-solid fa-up-right-from-square' style='font-size:.7em;'></i></a>"
                 if t["url"] else f"#{e(t['id'])}")
        nobody = t["owner"].lower() in ("nobody", "")
        search_text = f"{t['id']} {t['subject']} {t['owner']} {t['queue']}".lower()
        tr.append(
            f"<div class='rt-row' data-q='{e(t['queue'])}' data-s='{e(t['status'])}' data-nikdo='{1 if nobody else 0}' "
            f"data-sla='{1 if t['sla_over'] is not None else 0}' data-text='{e(search_text)}' "
            f"style='border-left:3px solid {SEVERITY_COLORS.get(t['severity'], '#888')};border-bottom:1px solid var(--border);'>"
            f"<div onclick=\"this.parentElement.classList.toggle('rt-open')\" style='display:grid;"
            f"grid-template-columns:78px 92px 1fr 120px 64px 88px;gap:8px;align-items:center;padding:6px 8px;cursor:pointer;font-size:.84em;'>"
            f"<span>{number}</span>"
            f"<span style='color:{state_color};font-weight:600;font-size:.85em;'>{e(t['status'].upper())}</span>"
            f"<span style='min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' title='{e(t['subject'])}'>"
            f"<span style='color:{QUEUE_COLORS.get(t['queue'], '#888')};font-size:.85em;'>{e(t['queue'])}</span> · {e(t['subject'])}</span>"
            f"<span style='color:{'#f59e0b' if nobody else 'var(--text-muted)'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'>"
            f"{nobody_html if nobody else e(t['owner'])}</span>"
            f"<span style='color:var(--text-muted);'>{_age(t['age'])}</span>{sla}</div>"
            f"<div class='rt-detail' style='display:none;padding:0 8px 8px 8px;'>{render_card(i)}</div></div>")

    header = ("<div style='display:grid;grid-template-columns:78px 92px 1fr 120px 64px 88px;gap:8px;padding:4px 8px;"
                "font-size:.72em;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;"
                "border-bottom:1px solid var(--border);' class='rt-head'>"
                "<span data-i18n='sv_rt_col_ticket'>tiket</span><span data-i18n='state_col'>stav</span>"
                "<span data-i18n='sv_rt_col_queue_subject'>fronta · předmět</span><span data-i18n='sv_rt_col_owner'>vlastník</span>"
                "<span data-i18n='sv_rt_col_age'>stáří</span><span>SLA</span></div>")
    return summary + filters + "<div id='rt-tabulka'>" + header + "".join(tr) + "</div>"
