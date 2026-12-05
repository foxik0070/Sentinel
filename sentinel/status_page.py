"""Verejna stavova stranka (/status a /status.json) — jen necitlive udaje.

Ukazuje: celkovy stav, stav kategorii (infrastruktura, agenti, bezpecnost)
podle zavaznosti, kolik agentu je online, kdy prisla posledni data a trend
za 24 h. NEUKAZUJE: jmena stroju, adresy, texty hlaseni, verzi Sentinelu,
kanal ROOT (prihlaseni roota) ani RT tikety.

Driv stranka volala neexistujici state.get_agents_health (vzdy 0 agentu),
scitala vsechna aktivni issue do jednoho cisla (svitila cervene porad),
ukazovala dobu behu procesu jako "uptime", verzi a vypisovala hostnames.
"""
import html
from datetime import datetime, timedelta, timezone

from . import config

KATEGORIE = ("infra", "agent", "security")
ZAVAZNOSTI = ("critical", "high", "medium", "low")

TEXTY = {
    "cs": {
        "title": "Stav služeb", "updated": "Aktualizováno", "refresh": "obnovuje se každou minutu",
        "ok": "Vše v pořádku", "minor": "V provozu, drobná hlášení", "degraded": "Částečné potíže",
        "major": "Závažný incident",
        "infra": "Infrastruktura", "agent": "Monitorované stroje", "security": "Bezpečnost",
        "critical": "kritické", "high": "vysoké", "medium": "střední", "low": "nízké",
        "no_issues": "bez hlášení", "agents": "Agenti", "online": "online", "of": "z",
        "offline": "nedostupní", "last_data": "Poslední data", "ago_min": "před {n} min",
        "ago_h": "před {n} h", "never": "zatím žádná", "trend": "Posledních 24 hodin",
        "new": "nových", "resolved": "vyřešených", "per_hour": "Nová hlášení po hodinách",
        "legend": "Barva podle nejzávažnějšího otevřeného hlášení v kategorii.",
    },
    "en": {
        "title": "Service status", "updated": "Updated", "refresh": "refreshes every minute",
        "ok": "All systems operational", "minor": "Operational, minor notices", "degraded": "Partial issues",
        "major": "Major incident",
        "infra": "Infrastructure", "agent": "Monitored hosts", "security": "Security",
        "critical": "critical", "high": "high", "medium": "medium", "low": "low",
        "no_issues": "no reports", "agents": "Agents", "online": "online", "of": "of",
        "offline": "unreachable", "last_data": "Latest data", "ago_min": "{n} min ago",
        "ago_h": "{n} h ago", "never": "none yet", "trend": "Last 24 hours",
        "new": "new", "resolved": "resolved", "per_hour": "New reports per hour",
        "legend": "Colour follows the most severe open report in the category.",
    },
}

BARVY = {"ok": "#22c55e", "minor": "#84cc16", "degraded": "#f59e0b", "major": "#ef4444"}
BARVA_SEV = {"critical": "#ef4444", "high": "#f97316", "medium": "#f59e0b", "low": "#84cc16"}


def _kategorie(issue: dict) -> str:
    ch = (issue.get("channel_type") or "").lower()
    if ch in ("root", "rt") or ch.startswith("rt"):
        return ""                                   # neverejne
    if (issue.get("key") or "").startswith("AGENT|"):
        return "security" if ch == "security" else "agent"
    if ch == "security":
        return "security"
    return "infra"


def _zavaznost(issue: dict) -> str:
    from .user_notify import odvod_zavaznost
    return odvod_zavaznost(issue.get("channel_type"), issue.get("severity"), issue.get("status"))


def _stav_z(sev_counts: dict) -> str:
    if sev_counts.get("critical"):
        return "major"
    if sev_counts.get("high"):
        return "degraded"
    if sev_counts.get("medium") or sev_counts.get("low"):
        return "minor"
    return "ok"


def data() -> dict:
    from . import state
    kat = {k: {s: 0 for s in ZAVAZNOSTI} for k in KATEGORIE}
    try:
        for i in state.get_active_issues():
            k = _kategorie(i)
            if k:
                kat[k][_zavaznost(i)] += 1
    except Exception:
        pass

    agenti = {"online": 0, "total": 0, "offline": 0, "last_data": None}
    try:
        posledni = None
        for a in state.get_all_agents():
            if a.get("ignore_offline"):
                continue
            agenti["total"] += 1
            if (a.get("status") or "").upper() == "ONLINE":
                agenti["online"] += 1
            elif not a.get("maintenance_until"):
                agenti["offline"] += 1
            ls = a.get("last_seen")
            if ls and (posledni is None or str(ls) > posledni):
                posledni = str(ls)
        agenti["last_data"] = posledni
    except Exception:
        pass

    trend = {"new": 0, "resolved": 0, "hourly": [0] * 24}
    ted = datetime.now(timezone.utc)
    od = (ted - timedelta(hours=24)).isoformat()
    try:
        with state._get_conn() as c:
            casy = [r[0] for r in c.execute("SELECT first_seen FROM problems WHERE first_seen >= ?", (od,))]
            casy += [r[0] for r in c.execute("SELECT first_seen FROM issue_history WHERE first_seen >= ?", (od,))]
            trend["resolved"] = c.execute("SELECT COUNT(*) FROM issue_history WHERE resolved_at >= ?",
                                          (od,)).fetchone()[0]
        trend["new"] = len(casy)
        for t in casy:
            try:
                dt = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                h = int((ted - dt).total_seconds() // 3600)
                if 0 <= h < 24:
                    trend["hourly"][23 - h] += 1
            except Exception:
                continue
    except Exception:
        pass

    kategorie = {k: {"severity": v, "state": _stav_z(v)} for k, v in kat.items()}
    poradi = ["ok", "minor", "degraded", "major"]
    celkem = max((kategorie[k]["state"] for k in KATEGORIE), key=poradi.index)
    if agenti["offline"] and poradi.index(celkem) < poradi.index("degraded"):
        celkem = "degraded"
    return {"instance": getattr(config, "INSTANCE_NAME", "Sentinel"), "state": celkem,
            "categories": kategorie, "agents": agenti, "trend": trend,
            "generated": ted.isoformat()}


def jazyk(request) -> str:
    q = (request.args.get("lang") or "").lower()
    if q in TEXTY:
        return q
    best = request.accept_languages.best_match(["cs", "en"]) if request.accept_languages else None
    return best or "cs"


def _pred(iso, T) -> str:
    if not iso:
        return T["never"]
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        m = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 60))
        return T["ago_min"].format(n=m) if m < 120 else T["ago_h"].format(n=m // 60)
    except Exception:
        return T["never"]


def render(d: dict, lang: str = "cs") -> str:
    T = TEXTY.get(lang, TEXTY["cs"])
    e = lambda s: html.escape(str(s))
    stav = d["state"]
    karty = ""
    for k in KATEGORIE:
        c = d["categories"][k]
        sev = c["severity"]
        detail = " · ".join(f'<span style="color:{BARVA_SEV[s]}">{sev[s]} {T[s]}</span>'
                            for s in ZAVAZNOSTI if sev[s]) or f'<span class="muted">{T["no_issues"]}</span>'
        karty += (f'<div class="row"><span class="dot" style="background:{BARVY[c["state"]]}"></span>'
                  f'<div class="grow"><b>{T[k]}</b><div class="sub">{detail}</div></div>'
                  f'<span class="pill" style="color:{BARVY[c["state"]]};border-color:{BARVY[c["state"]]}">{T[c["state"]]}</span></div>')
    a = d["agents"]
    pct = int(round(100 * a["online"] / a["total"])) if a["total"] else 0
    h = d["trend"]["hourly"]
    mx = max(h) or 1
    sloupce = "".join(f'<div class="bar" title="{v}" style="height:{max(2, int(48 * v / mx))}px"></div>' for v in h)
    druhy = "en" if lang == "cs" else "cs"
    gen = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><title>{e(d['instance'])} — {T['title']}</title>
<style>
:root{{--bg:#0d1117;--card:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e}}
@media (prefers-color-scheme: light){{:root{{--bg:#f6f8fa;--card:#fff;--line:#d0d7de;--fg:#1f2328;--muted:#57606a}}}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,Segoe UI,sans-serif}}
.wrap{{max-width:760px;margin:0 auto;padding:28px 16px 40px}}
header{{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}}
h1{{font-size:1.35em;margin:0;flex:1}} .lang{{color:var(--muted);text-decoration:none;font-size:.85em;border:1px solid var(--line);border-radius:6px;padding:3px 8px}}
.hero{{border-radius:10px;padding:18px 20px;color:#fff;font-weight:700;font-size:1.15em;background:{BARVY[stav]};margin-bottom:18px;display:flex;align-items:center;gap:10px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:6px 16px;margin-bottom:14px}}
.card h2{{font-size:.75em;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);margin:12px 0 6px}}
.row{{display:flex;align-items:center;gap:12px;padding:12px 0;border-top:1px solid var(--line)}} .card h2+.row{{border-top:none}}
.dot{{width:12px;height:12px;border-radius:50%;flex:0 0 12px}} .grow{{flex:1;min-width:0}} .sub{{font-size:.85em;margin-top:3px}}
.pill{{font-size:.78em;border:1px solid;border-radius:20px;padding:3px 10px;white-space:nowrap}} .muted{{color:var(--muted)}}
.stats{{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;padding:8px 0 14px}}
.stat{{text-align:center}} .stat .n{{font-size:1.6em;font-weight:700}} .stat .l{{font-size:.75em;color:var(--muted)}}
.meter{{height:8px;background:var(--line);border-radius:4px;overflow:hidden;margin:2px 0 14px}} .meter i{{display:block;height:100%;background:#22c55e}}
.bars{{display:flex;align-items:flex-end;gap:3px;height:52px;padding:4px 0 12px}} .bar{{flex:1;background:#3b82f6;border-radius:2px 2px 0 0;opacity:.8}}
footer{{color:var(--muted);font-size:.78em;text-align:center;margin-top:18px}}
@media (max-width:480px){{.stats{{grid-template-columns:repeat(3,1fr)}} .stat .n{{font-size:1.3em}} .pill{{display:none}}}}
</style></head><body><div class="wrap">
<header><h1>{e(d['instance'])} · {T['title']}</h1><a class="lang" href="?lang={druhy}">{druhy.upper()}</a></header>
<div class="hero"><span style="font-size:1.2em">{'✓' if stav == 'ok' else '!'}</span> {T[stav]}</div>
<div class="card"><h2>{T['title']}</h2>{karty}</div>
<div class="card"><h2>{T['agents']}</h2>
<div class="stats"><div class="stat"><div class="n" style="color:#22c55e">{a['online']}</div><div class="l">{T['online']} {T['of']} {a['total']}</div></div>
<div class="stat"><div class="n" style="color:{'#ef4444' if a['offline'] else 'var(--muted)'}">{a['offline']}</div><div class="l">{T['offline']}</div></div>
<div class="stat"><div class="n" style="font-size:1.05em;padding-top:8px">{_pred(a['last_data'], T)}</div><div class="l">{T['last_data']}</div></div></div>
<div class="meter"><i style="width:{pct}%"></i></div></div>
<div class="card"><h2>{T['trend']}</h2>
<div class="stats" style="grid-template-columns:1fr 1fr"><div class="stat"><div class="n">{d['trend']['new']}</div><div class="l">{T['new']}</div></div>
<div class="stat"><div class="n" style="color:#22c55e">{d['trend']['resolved']}</div><div class="l">{T['resolved']}</div></div></div>
<div class="l muted" style="font-size:.75em">{T['per_hour']}</div><div class="bars">{sloupce}</div></div>
<footer>{T['legend']}<br>{T['updated']}: {gen} · {T['refresh']}</footer>
</div></body></html>"""
