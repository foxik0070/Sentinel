"""Uvodni prehled: dlazdice stavu, trend, "co je noveho" a heatmapa hostu.

Jeden dotaz z UI (/api/overview) misto deseti. Zavaznost se odvozuje stejne
jako u notifikaci (user_notify.odvod_zavaznost), takze dashboard ukazuje
totez, co by chodilo na telefon. ROOT vidi admin a superadmin.
"""
from datetime import datetime, timedelta, timezone

from . import config

KATEGORIE_HEATMAPY = ("security", "agent", "infra", "root")
_PORADI = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _ts(v):
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def data(role: str, since: str = "") -> dict:
    from . import state, user_notify
    from .state_base import _get_conn
    ted = datetime.now(timezone.utc)
    vidi_root = role in ("admin", "superadmin")

    # Stejne trideni jako lista a okna incidentu (kanaly.seznam). RT tikety
    # maji vlastni seznam — v poctech incidentu nejsou (driv 123 "kritickych"
    # RT, ktere okno incidentu nezobrazi).
    from . import kanaly
    issues = []
    rt = {"celkem": 0, "kriticke": 0}
    for i in state.get_active_issues():
        ch = kanaly.seznam(i)
        if ch == "rt":
            # RT ma vlastni seznam i vlastni dlazdici (kriticke = po SLA nebo vysoka priorita)
            rt["celkem"] += 1
            if user_notify.odvod_zavaznost("infra", i.get("severity"), i.get("status")) == "critical":
                rt["kriticke"] += 1
            continue
        if ch == "root" and not vidi_root:
            continue
        sev = user_notify.odvod_zavaznost(str(i.get("channel_type") or ""), i.get("severity"), i.get("status"))
        issues.append((i, ch, sev))

    podle_sev = {k: 0 for k in _PORADI}
    podle_kanalu = {}
    for _, ch, sev in issues:
        podle_sev[sev] = podle_sev.get(sev, 0) + 1
        podle_kanalu[ch] = podle_kanalu.get(ch, 0) + 1

    # Agenti: offline = posledni kontakt starsi nez heartbeat timeout (bez ignorovanych)
    limit = int(getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180))
    # Satelitni zarizeni (alert, hw) seznam agentu nezobrazuje — prehled je
    # nepocita taky, jinak "5/13 offline" proti "5 z 12" v seznamu.
    agenti = [a for a in state.get_all_agents() if a.get("category") not in ("alert", "hw", "overwatch")]
    offline = []
    for a in agenti:
        t = _ts(a.get("last_seen"))
        if not a.get("ignore_offline") and (t is None or (ted - t).total_seconds() > limit):
            offline.append(a.get("hostname"))

    # Trend novych hlaseni po hodinach za 24 h (aktivni + vyresena)
    od = ted - timedelta(hours=24)
    hodiny = [0] * 24
    c = _get_conn()
    try:
        radky = c.execute("SELECT first_seen, channel_type FROM problems WHERE first_seen > ? "
                          "UNION ALL SELECT first_seen, channel_type FROM issue_history WHERE first_seen > ?",
                          (od.isoformat(), od.isoformat())).fetchall()
        vyreseno = 0
        novych_od = vyresenych_od = 0
        posledni_nove = []
        s = _ts(since) if since else None
        if s:
            vyresenych_od = c.execute(
                "SELECT COUNT(*) FROM issue_history WHERE resolved_at > ?" +
                ("" if vidi_root else " AND lower(coalesce(channel_type,'')) != 'root'"),
                (s.isoformat(),)).fetchone()[0]
        vyreseno = c.execute(
            "SELECT COUNT(*) FROM issue_history WHERE resolved_at > ?" +
            ("" if vidi_root else " AND lower(coalesce(channel_type,'')) != 'root'"),
            (od.isoformat(),)).fetchone()[0]
    finally:
        c.close()
    for fs, ch in radky:
        if str(ch or "").lower() == "root" and not vidi_root:
            continue
        t = _ts(fs)
        if t and t > od:
            hodiny[min(23, int((t - od).total_seconds() // 3600))] += 1

    if s:
        nove = [(i, ch, sev) for i, ch, sev in issues if (_ts(i.get("first_seen")) or ted) > s]
        novych_od = len(nove)
        nove.sort(key=lambda x: (-_PORADI.get(x[2], 0), str(x[0].get("first_seen") or "")), reverse=False)
        posledni_nove = [{"key": i.get("key"), "host": i.get("host"), "channel": ch, "severity": sev,
                          "text": str(i.get("last_line") or ""), "first_seen": i.get("first_seen")}
                         for i, ch, sev in nove[:30]]

    # Heatmapa: nejhorsi zavaznost na (host, kategorie), 15 hostu s nejvice hlasenimi
    mapa = {}
    for i, ch, sev in issues:
        kat = user_notify.kategorie_kanalu(ch)
        if kat not in KATEGORIE_HEATMAPY:
            continue
        h = str(i.get("host") or "?")[:40]
        b = mapa.setdefault(h, {"n": 0})
        b["n"] += 1
        if _PORADI.get(sev, 0) > _PORADI.get(b.get(kat, ""), 0):
            b[kat] = sev
    hosty = sorted(mapa.items(), key=lambda x: (-max((_PORADI.get(v, 0) for k, v in x[1].items() if k != "n"), default=0), -x[1]["n"]))[:15]

    autonomie = None
    if getattr(config, "AUTONOMY_ENABLED", False):
        from . import autonomy
        h24 = [z for z in autonomy.historie(200) if (_ts(z.get("ts")) or od) > od]
        autonomie = {"zasahu": len(h24), "chyb": sum(1 for z in h24 if not z.get("success"))}

    return {
        "issues": {"celkem": len(issues), "podle_sev": podle_sev, "podle_kanalu": podle_kanalu},
        "rt": rt,
        "agenti": {"celkem": len(agenti), "offline": len(offline), "offline_hosty": sorted(offline)[:10]},
        "trend": {"nove_po_hodinach": hodiny, "vyreseno_24h": vyreseno},
        "od_posledne": {"since": since, "nove": novych_od, "vyresene": vyresenych_od, "polozky": posledni_nove} if s else None,
        "heatmapa": {"kategorie": [k for k in KATEGORIE_HEATMAPY if k != "root" or vidi_root],
                     "hosty": [{"host": h, **v} for h, v in hosty]},
        "autonomie": autonomie,
    }
