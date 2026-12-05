"""RT tikety jako kompaktni tabulka (misto plnych karet issue).

Driv byl kazdy tiket plna karta se vsemi akcemi (AI, komentare, menu)
a dlouhym textem — u stovky tiketu neprehledne. Ted: souhrn nahore,
filtry (fronta, stav, nepriradene, po SLA, hledani) a jeden radek na tiket.
Plna karta s akcemi se rozbali az na kliknuti.
"""
import html
import json
import re

_RT_RE = re.compile(
    r"RT #(?P<id>\d+) \[(?P<queue>[^\]]+)\] (?P<status>\w+): (?P<subject>.*?)"
    r" \| Owner: (?P<owner>.*?) \| Age: (?P<age>[\d.]+)h"
    r"(?: \| SLA BREACH \((?P<over>[\d.]+)h over\)| \| SLA: (?P<left>[\d.]+)h left)?\s*$")

SKRYTE_FRONTY = {"IT", "Media"}
BARVY_FRONT = {
    "Infrastruktura": "#ef4444", "Support": "#0078d4", "IT": "#fd7e14",
    "Compilations": "#a855f7", "Media": "#10b981", "Datera": "#eab308", "Spam": "#6c757d",
}
BARVY_STAVU = {"new": "#0078d4", "open": "#f59e0b", "stalled": "#8b949e", "waiting4reply": "#a855f7"}
BARVY_SEV = {"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#8b949e"}


def rozparsuj(issue: dict) -> dict:
    m = _RT_RE.match((issue.get("last_line") or "").strip())
    d = {}
    try:
        d = json.loads(issue.get("details") or "{}") or {}
    except Exception:
        d = {}
    # get_active_issues rozbali podrobnosti primo do polozky (rt_url nahore).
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


def _vek(h: float) -> str:
    return f"{int(h)} h" if h < 48 else f"{int(h // 24)} d"


def render(items: list, render_card) -> str:
    e = html.escape
    radky = []
    for i in items:
        t = rozparsuj(i)
        if t["queue"] in SKRYTE_FRONTY:
            continue
        radky.append((t, i))
    sev_poradi = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    radky.sort(key=lambda x: (x[0]["sla_over"] is None, sev_poradi.get(x[0]["severity"], 9), -x[0]["age"]))

    nepriradene = sum(1 for t, _ in radky if t["owner"].lower() in ("nobody", ""))
    po_sla = sum(1 for t, _ in radky if t["sla_over"] is not None)
    nove = sum(1 for t, _ in radky if t["status"] == "new")
    nejstarsi = max((t["age"] for t, _ in radky), default=0)
    fronty = {}
    stavy = {}
    for t, _ in radky:
        fronty[t["queue"]] = fronty.get(t["queue"], 0) + 1
        stavy[t["status"]] = stavy.get(t["status"], 0) + 1

    def dl(lbl, val, barva="var(--text-main)", klic=""):
        return (f"<div style='flex:1 1 90px;background:var(--input-bg);border:1px solid var(--border);border-radius:6px;"
                f"padding:6px 10px;text-align:center;'><div style='font-size:1.25em;font-weight:700;color:{barva};'>{val}</div>"
                f"<div style='font-size:.72em;color:var(--text-muted);' data-i18n='{klic}'>{lbl}</div></div>")

    souhrn = ("<div style='display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;'>"
              + dl("tiketů", len(radky), klic="sv_rt_tickets")
              + dl("nepřiřazené", nepriradene, "#f59e0b" if nepriradene else "var(--text-muted)", "sv_rt_unassigned_pl")
              + dl("po SLA", po_sla, "#ef4444" if po_sla else "var(--text-muted)", "sv_rt_past_sla")
              + dl("nové", nove, "#0078d4" if nove else "var(--text-muted)", "sv_rt_new")
              + dl("nejstarší", _vek(nejstarsi), klic="sv_rt_oldest")
              + "</div>")

    def chip(attr, val, lbl, barva, n):
        return (f"<button class='rt-chip' data-{attr}='{e(val)}' onclick='_rtChip(this)' "
                f"style='padding:3px 10px;border:1px solid {barva};color:{barva};background:transparent;"
                f"border-radius:12px;cursor:pointer;font-size:.78em;'>{e(lbl)} ({n})</button>")

    filtry = ("<div style='display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px;'>"
              + "".join(chip("q", q, q, BARVY_FRONT.get(q, "#888"), n) for q, n in sorted(fronty.items(), key=lambda x: -x[1]))
              + "<span style='width:8px'></span>"
              + "".join(chip("s", s, s.upper(), BARVY_STAVU.get(s, "#888"), n) for s, n in sorted(stavy.items()))
              + "</div><div style='display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px;font-size:.82em;'>"
              + "<input id='rt-hledat' oninput='_rtFiltr()' placeholder='hledat v předmětu, vlastníkovi, čísle…' data-i18n-placeholder='sv_rt_search_ph' "
              + "style='flex:1 1 220px;padding:5px 8px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;'>"
              + "<label style='cursor:pointer;'><input type='checkbox' id='rt-jen-nikdo' onchange='_rtFiltr()'> <span data-i18n='sv_rt_only_unassigned'>jen nepřiřazené</span></label>"
              + "<label style='cursor:pointer;'><input type='checkbox' id='rt-jen-sla' onchange='_rtFiltr()'> <span data-i18n='sv_rt_only_past_sla'>jen po SLA</span></label>"
              + "<span id='rt-pocet' style='color:var(--text-muted);margin-left:auto;'></span></div>")

    tr = []
    nikdo_html = "<span data-i18n='sv_rt_unassigned'>nepřiřazeno</span>"
    for t, i in radky:
        stav_b = BARVY_STAVU.get(t["status"], "#888")
        sla = (f"<span style='color:#ef4444;font-weight:700;white-space:nowrap;' title='SLA překročeno o {t['sla_over']} h'>+{_vek(t['sla_over'])}</span>"
               if t["sla_over"] is not None else
               (f"<span style='color:var(--text-muted);white-space:nowrap;'><span data-i18n='sv_rt_left'>zbývá</span> {_vek(t['sla_left'])}</span>" if t["sla_left"] is not None else ""))
        cislo = (f"<a href='{e(t['url'])}' target='_blank' rel='noopener' onclick='event.stopPropagation()' "
                 f"style='color:var(--accent);'>#{e(t['id'])} <i class='fa-solid fa-up-right-from-square' style='font-size:.7em;'></i></a>"
                 if t["url"] else f"#{e(t['id'])}")
        nikdo = t["owner"].lower() in ("nobody", "")
        hledat = f"{t['id']} {t['subject']} {t['owner']} {t['queue']}".lower()
        tr.append(
            f"<div class='rt-row' data-q='{e(t['queue'])}' data-s='{e(t['status'])}' data-nikdo='{1 if nikdo else 0}' "
            f"data-sla='{1 if t['sla_over'] is not None else 0}' data-text='{e(hledat)}' "
            f"style='border-left:3px solid {BARVY_SEV.get(t['severity'], '#888')};border-bottom:1px solid var(--border);'>"
            f"<div onclick=\"this.parentElement.classList.toggle('rt-open')\" style='display:grid;"
            f"grid-template-columns:78px 92px 1fr 120px 64px 88px;gap:8px;align-items:center;padding:6px 8px;cursor:pointer;font-size:.84em;'>"
            f"<span>{cislo}</span>"
            f"<span style='color:{stav_b};font-weight:600;font-size:.85em;'>{e(t['status'].upper())}</span>"
            f"<span style='min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;' title='{e(t['subject'])}'>"
            f"<span style='color:{BARVY_FRONT.get(t['queue'], '#888')};font-size:.85em;'>{e(t['queue'])}</span> · {e(t['subject'])}</span>"
            f"<span style='color:{'#f59e0b' if nikdo else 'var(--text-muted)'};overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'>"
            f"{nikdo_html if nikdo else e(t['owner'])}</span>"
            f"<span style='color:var(--text-muted);'>{_vek(t['age'])}</span>{sla}</div>"
            f"<div class='rt-detail' style='display:none;padding:0 8px 8px 8px;'>{render_card(i)}</div></div>")

    hlavicka = ("<div style='display:grid;grid-template-columns:78px 92px 1fr 120px 64px 88px;gap:8px;padding:4px 8px;"
                "font-size:.72em;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;"
                "border-bottom:1px solid var(--border);' class='rt-head'>"
                "<span data-i18n='sv_rt_col_ticket'>tiket</span><span data-i18n='state_col'>stav</span>"
                "<span data-i18n='sv_rt_col_queue_subject'>fronta · předmět</span><span data-i18n='sv_rt_col_owner'>vlastník</span>"
                "<span data-i18n='sv_rt_col_age'>stáří</span><span>SLA</span></div>")
    return souhrn + filtry + "<div id='rt-tabulka'>" + hlavicka + "".join(tr) + "</div>"
