"""Predikce a trendy z dennich souhrnu hardwaru (tabulka hw_daily, 180 dni).

Tri pohledy pro okno "Predikce & Trendy":
  co_nastane   predpovedi serazene podle toho, co prijde nejdriv
               (disk plny za N dni, konec zivotnosti SSD, pribyvajici sektory, ECC)
  co_se_meni   metriky s vyraznym posunem proti predchozimu obdobi
  stabilni     pocet ostatnich metrik (zbytek se nevypisuje)

Text kazde polozky se sklada v jazyce uzivatele. Jistota odhadu roste s poctem
dni dat: spolehlivy linearni odhad potrebuje aspon tyden.
"""
from datetime import datetime, timedelta, timezone

from . import nalezy_text

_POCITADLA = ("smart_realloc:", "smart_pending:", "smart_media_errors:", "edac_ce:")
# Vyrazny posun pro "co se meni" (v jednotkach metriky)
_PRAH_ZMENY = {"disk_used_pct:": 3.0, "temp_cpu": 5.0, "smart_wear_used_pct:": 2.0}


def _sklon(body):
    """Smernice linearni regrese [(x, y)] (jednotek za den), nebo None."""
    n = len(body)
    if n < 2:
        return None
    sx = sum(x for x, _ in body); sy = sum(y for _, y in body)
    sxx = sum(x * x for x, _ in body); sxy = sum(x * y for x, y in body)
    jm = n * sxx - sx * sx
    return (n * sxy - sx * sy) / jm if jm else None


def _jistota(dni):
    return "high" if dni >= 14 else ("medium" if dni >= 7 else "low")


def _zavaznost(dni):
    return "high" if dni <= 7 else ("medium" if dni <= 30 else "low")


def _cislo(v, lang):
    s = ("%d" % round(v)) if abs(v - round(v)) < 0.05 else ("%.1f" % v)
    return s.replace(".", ",") if lang == "cs" else s


def _rady(conn, host=None, od=None):
    """{(host, metric): [(den, vmax)]} serazene podle dne."""
    q = "SELECT host, metric, day, vmax FROM hw_daily"
    arg, cond = [], []
    if host:
        cond.append("host=?"); arg.append(host)
    if od:
        cond.append("day>=?"); arg.append(od)
    if cond:
        q += " WHERE " + " AND ".join(cond)
    out = {}
    for h, m, d, v in conn.execute(q + " ORDER BY day", arg):
        if v is None:
            continue
        out.setdefault((h, m), []).append((d, float(v)))
    return out


def _predpoved(host, metric, rada, dnes, lang):
    """Polozka 'co nastane', nebo None."""
    body = [((datetime.strptime(d, "%Y-%m-%d").date() - dnes).days, v) for d, v in rada]
    posledni = body[-1][1]
    dni_dat = body[-1][0] - body[0][0] + 1
    en = lang == "en"

    if metric.startswith(("disk_used_pct:", "smart_wear_used_pct:")):
        okno = [(x, v) for x, v in body if x >= (-14 if metric.startswith("disk") else -90)]
        if len(okno) < 3:
            return None
        k = _sklon(okno)
        if not k or k <= 0.05:
            return None
        za = (100.0 - posledni) / k
        if za < 0 or za > 730:
            return None
        if metric.startswith("disk"):
            text = ("Disk %s on %s will be full in ~%d days (now %s %%, +%s %% a day)" if en else
                    "Disk %s na %s bude plný za ~%d dní (teď %s %%, +%s %% denně)")
        else:
            text = ("SSD on %s reaches the end of its rated life in ~%d days (%s %% used, +%s %% a day)" if en else
                    "SSD na %s dosáhne konce životnosti za ~%d dní (opotřebení %s %%, +%s %% denně)")
            text = text % (host, round(za), _cislo(posledni, lang), _cislo(k, lang))
            return {"host": host, "metric": metric, "kind": "wear", "days": round(za),
                    "severity": _zavaznost(za), "confidence": _jistota(dni_dat), "data_days": dni_dat,
                    "value": posledni, "unit": "%", "slope": round(k, 3), "text": text}
        text = text % (metric.split(":", 1)[1], host, round(za), _cislo(posledni, lang), _cislo(k, lang))
        return {"host": host, "metric": metric, "kind": "full", "days": round(za),
                "severity": _zavaznost(za), "confidence": _jistota(dni_dat), "data_days": dni_dat,
                "value": posledni, "unit": "%", "slope": round(k, 3), "text": text}

    if metric.startswith(_POCITADLA):
        # Zaklad = posledni hodnota stara aspon 7 dni (jinak prvni v tydnu):
        # pri mezerach v datech by se jinak prirustek prehledl.
        starsi = [v for x, v in body if x <= -7]
        tyden = [v for x, v in body if x > -7]
        if not tyden or len(body) < 2:
            return None
        zaklad = starsi[-1] if starsi else body[0][1]
        pribylo = tyden[-1] - zaklad
        if pribylo <= 0:
            return None
        if metric.startswith("edac_ce:"):
            text = ("%s: %d corrected memory errors added in the last week (now %d)" if en else
                    "%s: za poslední týden přibylo %d opravených chyb paměti (celkem %d)")
            sev = "medium"
        else:
            druh = {"smart_realloc:": ("reallocated", "přemapovaných"), "smart_pending:": ("pending", "čekajících"),
                    "smart_media_errors:": ("media errors", "chyb média")}
            d = next(v for p, v in druh.items() if metric.startswith(p))
            disk = metric.split(":", 1)[1]
            text = (("%s %s: %%d %s sectors added in the last week (now %%d)" % (host, disk, d[0])) if en else
                    ("%s %s: za poslední týden přibylo %%d %s sektorů (celkem %%d)" % (host, disk, d[1])))
            return {"host": host, "metric": metric, "kind": "growing", "days": 0, "severity": "high",
                    "confidence": _jistota(dni_dat), "data_days": dni_dat, "value": posledni, "unit": "",
                    "text": text % (round(pribylo), round(posledni))}
        return {"host": host, "metric": metric, "kind": "growing", "days": 0, "severity": sev,
                "confidence": _jistota(dni_dat), "data_days": dni_dat, "value": posledni, "unit": "",
                "text": text % (host, round(pribylo), round(posledni))}
    return None


def _zmena(host, metric, rada, dnes, lang):
    """Polozka 'co se meni', nebo None."""
    prah = next((v for p, v in _PRAH_ZMENY.items() if metric.startswith(p)), None)
    if prah is None or len(rada) < 2:
        return None
    dny = [(datetime.strptime(d, "%Y-%m-%d").date(), v) for d, v in rada]
    poslednich = [v for d, v in dny if (dnes - d).days < 7]
    predtim = [v for d, v in dny if 7 <= (dnes - d).days < 14]
    if predtim and poslednich:
        pred, ted = sum(predtim) / len(predtim), sum(poslednich) / len(poslednich)
        od = None
    else:
        (d0, pred), ted = dny[0], dny[-1][1]
        od = d0.strftime("%d. %m.")
    rozdil = ted - pred
    if abs(rozdil) < prah:
        return None
    en = lang == "en"
    _, nazev, jednotka = nalezy_text.metrika(host, metric)
    jm = nazev[1 if en else 0]
    u = (" " + jednotka) if jednotka else ""
    kdy = (("since %s" % od) if en else ("od %s" % od)) if od else ("vs. previous week" if en else "proti minulému týdnu")
    text = "%s%s %s: %s%s → %s%s (%s%s%s)" % (
        jm[:1].upper() + jm[1:], (" on " if en else " na ") + host, kdy,
        _cislo(pred, lang), u, _cislo(ted, lang), u, "+" if rozdil > 0 else "−", _cislo(abs(rozdil), lang), u)
    return {"host": host, "metric": metric, "before": round(pred, 2), "after": round(ted, 2),
            "delta": round(rozdil, 2), "unit": jednotka, "since": od, "text": text}


def prehled(conn, lang="cs", horizont=30, host=None, ted=None):
    ted = ted or datetime.now(timezone.utc)
    dnes = ted.date()
    rady = _rady(conn, host=host, od=(dnes - timedelta(days=180)).strftime("%Y-%m-%d"))
    nastane, meni, stabilni = [], [], 0
    hosty, prvni = set(), None
    for (h, m), rada in rady.items():
        hosty.add(h)
        prvni = min(prvni or rada[0][0], rada[0][0])
        p = _predpoved(h, m, rada, dnes, lang)
        z = _zmena(h, m, rada, dnes, lang)
        if p and p["days"] <= horizont:
            p["series"] = [[d, v] for d, v in rada[-30:]]
            nastane.append(p)
        if z:
            z["series"] = [[d, v] for d, v in rada[-30:]]
            meni.append(z)
        if not (p and p["days"] <= horizont) and not z:
            stabilni += 1
    poradi = {"high": 0, "medium": 1, "low": 2}
    nastane.sort(key=lambda x: (poradi[x["severity"]], x["days"]))
    meni.sort(key=lambda x: -abs(x["delta"]))
    dni_dat = ((dnes - datetime.strptime(prvni, "%Y-%m-%d").date()).days + 1) if prvni else 0
    return {"co_nastane": nastane, "co_se_meni": meni, "stabilni": stabilni,
            "hostu": len(hosty), "metrik": len(rady), "data_od": prvni, "dni_dat": dni_dat,
            "horizont": horizont, "hosty": sorted(hosty)}


def detail_stroje(conn, host, dni=30, lang="cs", ted=None):
    """Rady metrik jednoho stroje za `dni` + odhad do budoucna (disk, opotrebeni)."""
    ted = ted or datetime.now(timezone.utc)
    dnes = ted.date()
    rady = _rady(conn, host=host, od=(dnes - timedelta(days=dni)).strftime("%Y-%m-%d"))
    out = []
    for (h, m), rada in sorted(rady.items(), key=lambda x: x[0][1]):
        _, nazev, jednotka = nalezy_text.metrika(h, m)
        polozka = {"metric": m, "name": nazev[1 if lang == "en" else 0], "unit": jednotka,
                   "series": [[d, v] for d, v in rada], "projection": []}
        p = _predpoved(h, m, rada, dnes, lang)
        if p and p.get("slope"):
            posl_den = datetime.strptime(rada[-1][0], "%Y-%m-%d").date()
            krok = max(1, min(p["days"], dni) // 6)
            for i in range(0, min(p["days"], dni) + 1, krok):
                v = min(100.0, rada[-1][1] + p["slope"] * i)
                polozka["projection"].append([(posl_den + timedelta(days=i)).strftime("%Y-%m-%d"), round(v, 2)])
            polozka["forecast"] = p["text"]
        out.append(polozka)
    return {"host": host, "days": dni, "metrics": out}


# ── Senzory infrastruktury (metriky mimo agenty) ───────────────────────────
# Denni prumery z metric_daily. Co je ktera metrika a jak se seskupuje, urcuji
# PRAVIDLA V CONFIGU (metric_kinds, metric_groups) — kod nezna zadne nazvy.
# Bezny rozsah se odvozuje z historie: 5.-95. percentil dennich prumeru,
# nejdriv ze 14 dni. Predpoved ze sklonu poslednich 14 dni.
import re as _re

_MIN_HISTORIE = 14
_MIN_BODU = 7
_DRUHY = ("drop_bad", "rise_bad", "trend", "ignore")


def _pravidlo(metric: str):
    """Prvni pravidlo z config.METRIC_KINDS, ktere na metriku sedi (nebo {})."""
    from . import config
    for r in getattr(config, "METRIC_KINDS", None) or []:
        try:
            if _re.search(str(r.get("match", "")), metric, _re.I):
                return r
        except (_re.error, AttributeError):
            continue
    return {}


def druh_metriky(metric: str) -> str:
    d = str(_pravidlo(metric).get("kind", "trend"))
    return d if d in _DRUHY else "trend"


def skupina_metriky(category: str, metric: str) -> str:
    from . import config
    for r in getattr(config, "METRIC_GROUPS", None) or []:
        try:
            m = _re.search(str(r.get("match", "")), metric, _re.I)
        except (_re.error, AttributeError):
            continue
        if m:
            try:
                return str(r.get("label", "{0}")).format(*(m.groups() or (m.group(0),)))
            except (IndexError, KeyError):
                return m.group(0)
    return category


def _percentil(hodnoty, p):
    s = sorted(hodnoty)
    if not s:
        return None
    k = max(0, min(len(s) - 1, int(round((len(s) - 1) * p))))
    return s[k]


def _rady_senzoru(conn, od):
    """{(category, metric): [(den, prumer)]} — bez nulovych/konstantnich a ZAMRZLYCH rad.

    Zamrzla = posledni dva dny presne tataz hodnota a vyrazne mene vzorku nez
    obvykle: zdroj prestal zapisovat a detektor dokola cte stejny soubor.
    """
    out, meze = {}, {}
    for cat, metric, den, vsum, n, vmin, vmax in conn.execute(
            "SELECT category, metric, day, vsum, n, vmin, vmax FROM metric_daily WHERE day >= ? ORDER BY day", (od,)):
        if n:
            out.setdefault((cat, metric), []).append((den, vsum / n))
            meze.setdefault((cat, metric), []).append((vmin, vmax, n))
    vysledek = {}
    for k, v in out.items():
        if druh_metriky(k[1]) == "ignore":
            continue
        if len({round(x, 6) for _, x in v}) <= 1 and abs(v[0][1]) <= 1e-9:
            continue                       # trvale nula (nezapojene cidlo)
        posl, drive = meze[k][-2:], meze[k][:-2]
        if (len(posl) == 2 and drive and all(a == b for a, b, _ in posl) and posl[0][0] == posl[1][0]
                and sum(x[2] for x in posl) / 2 < 0.5 * _percentil([x[2] for x in drive], 0.5)):
            continue                       # zamrzle: stejna hodnota a malo vzorku
        vysledek[k] = v
    return vysledek


def _predpoved_senzoru(cat, metric, rada, dnes, lang):
    druh = druh_metriky(metric)
    if druh not in ("drop_bad", "rise_bad"):
        return None
    body = [((datetime.strptime(d, "%Y-%m-%d").date() - dnes).days, v) for d, v in rada]
    dni_dat = body[-1][0] - body[0][0] + 1
    if dni_dat < _MIN_HISTORIE:
        return None
    hodnoty = [v for _, v in body]
    dolni, horni = _percentil(hodnoty, 0.05), _percentil(hodnoty, 0.95)
    if dolni is None or horni - dolni < 1e-9:
        return None
    posledni = body[-1][1]
    okno = [(x, v) for x, v in body if x >= -14]
    if len(okno) < _MIN_BODU:
        return None
    k = _sklon(okno)
    en = lang == "en"
    nazev = metric[:1].upper() + metric[1:]
    if druh == "drop_bad":
        mimo, mez = posledni < dolni, dolni
        za = (posledni - dolni) / -k if k and k < 0 else None
        smer_cs, smer_en, sloveso_cs, sloveso_en = "pod", "below", "klesne", "drop"
    else:
        mimo, mez = posledni > horni, horni
        za = (horni - posledni) / k if k and k > 0 else None
        smer_cs, smer_en, sloveso_cs, sloveso_en = "nad", "above", "stoupne", "rise"
    if mimo:
        dni, sev = 0, "high"
        text = ("%s is %s, outside its usual range (%s %s)" % (nazev, _cislo(posledni, lang), smer_en, _cislo(mez, lang)) if en else
                "%s je %s, mimo běžný rozsah (%s %s)" % (nazev, _cislo(posledni, lang), smer_cs, _cislo(mez, lang)))
    elif za is not None and 0 <= za <= 365:
        dni, sev = round(za), _zavaznost(za)
        text = ("%s will %s %s its usual range (%s) in ~%d days — now %s" % (nazev, sloveso_en, smer_en, _cislo(mez, lang), dni, _cislo(posledni, lang)) if en else
                "%s %s %s běžný rozsah (%s) za ~%d dní — teď %s" % (nazev, sloveso_cs, smer_cs, _cislo(mez, lang), dni, _cislo(posledni, lang)))
    else:
        return None
    return {"host": skupina_metriky(cat, metric), "category": cat, "metric": metric, "kind": druh, "days": dni,
            "severity": sev, "confidence": _jistota(dni_dat), "data_days": dni_dat, "value": posledni,
            "unit": str(_pravidlo(metric).get("unit", "")), "limit": mez, "slope": round(k or 0, 4), "text": text}


def _zmena_senzoru(cat, metric, rada, dnes, lang):
    if len(rada) < 2:
        return None
    pr = _pravidlo(metric)
    dny = [(datetime.strptime(d, "%Y-%m-%d").date(), v) for d, v in rada]
    poslednich = [v for d, v in dny if (dnes - d).days < 7]
    predtim = [v for d, v in dny if 7 <= (dnes - d).days < 14]
    if predtim and poslednich:
        pred, ted, od = sum(predtim) / len(predtim), sum(poslednich) / len(poslednich), None
    else:
        (d0, pred), ted = dny[0], dny[-1][1]
        od = d0.strftime("%d. %m.")
    rozdil = ted - pred
    if pr.get("change_abs") is not None:
        vyrazne = abs(rozdil) >= float(pr["change_abs"])
    else:
        vyrazne = abs(rozdil) >= float(pr.get("change_rel", 0.10)) * max(abs(pred), 1e-9)
    if not vyrazne:
        return None
    en = lang == "en"
    nazev = metric[:1].upper() + metric[1:]
    kdy = (("since %s" % od) if en else ("od %s" % od)) if od else ("vs. previous week" if en else "proti minulému týdnu")
    text = "%s %s: %s → %s (%s%s)" % (nazev, kdy, _cislo(pred, lang), _cislo(ted, lang),
                                      "+" if rozdil > 0 else "−", _cislo(abs(rozdil), lang))
    return {"host": skupina_metriky(cat, metric), "category": cat, "metric": metric, "before": round(pred, 2),
            "after": round(ted, 2), "delta": round(rozdil, 2), "unit": str(pr.get("unit", "")), "since": od, "text": text}


def prehled_senzoru(conn, lang="cs", horizont=30, host=None, ted=None):
    ted = ted or datetime.now(timezone.utc)
    dnes = ted.date()
    rady = _rady_senzoru(conn, (dnes - timedelta(days=365)).strftime("%Y-%m-%d"))
    nastane, meni, stabilni, skupiny, prvni = [], [], 0, set(), None
    for (cat, metric), rada in rady.items():
        skup = skupina_metriky(cat, metric)
        if host and skup != host:
            continue
        skupiny.add(skup)
        prvni = min(prvni or rada[0][0], rada[0][0])
        p = _predpoved_senzoru(cat, metric, rada, dnes, lang)
        z = _zmena_senzoru(cat, metric, rada, dnes, lang)
        if p and p["days"] <= horizont:
            p["series"] = [[d, round(v, 3)] for d, v in rada[-30:]]
            nastane.append(p)
        if z:
            z["series"] = [[d, round(v, 3)] for d, v in rada[-30:]]
            meni.append(z)
        if not (p and p["days"] <= horizont) and not z:
            stabilni += 1
    poradi = {"high": 0, "medium": 1, "low": 2}
    nastane.sort(key=lambda x: (poradi[x["severity"]], x["days"]))
    meni.sort(key=lambda x: -abs(x["delta"]) / max(abs(x["before"]), 1e-9))
    dni_dat = ((dnes - datetime.strptime(prvni, "%Y-%m-%d").date()).days + 1) if prvni else 0
    return {"co_nastane": nastane, "co_se_meni": meni[:40], "stabilni": stabilni, "hostu": len(skupiny),
            "metrik": len(rady), "data_od": prvni, "dni_dat": dni_dat, "horizont": horizont,
            "hosty": sorted(skupiny), "zdroj": "senzory", "min_historie": _MIN_HISTORIE}


def detail_skupiny_senzoru(conn, skupina, dni=30, lang="cs", ted=None):
    ted = ted or datetime.now(timezone.utc)
    dnes = ted.date()
    rady = _rady_senzoru(conn, (dnes - timedelta(days=max(dni, _MIN_HISTORIE * 2))).strftime("%Y-%m-%d"))
    od = (dnes - timedelta(days=dni)).strftime("%Y-%m-%d")
    out = []
    for (cat, metric), rada in sorted(rady.items(), key=lambda x: x[0][1]):
        if skupina_metriky(cat, metric) != skupina:
            continue
        polozka = {"metric": metric, "name": metric, "unit": str(_pravidlo(metric).get("unit", "")),
                   "series": [[d, round(v, 3)] for d, v in rada if d >= od], "projection": []}
        p = _predpoved_senzoru(cat, metric, rada, dnes, lang)
        if p:
            polozka["forecast"] = p["text"]
            if p.get("slope") and p["days"]:
                posl = datetime.strptime(rada[-1][0], "%Y-%m-%d").date()
                krok = max(1, min(p["days"], dni) // 6)
                for i in range(0, min(p["days"], dni) + 1, krok):
                    polozka["projection"].append([(posl + timedelta(days=i)).strftime("%Y-%m-%d"),
                                                  round(rada[-1][1] + p["slope"] * i, 3)])
        if polozka["series"]:
            out.append(polozka)
    return {"host": skupina, "days": dni, "metrics": out, "zdroj": "senzory"}


def vyhodnot_senzory():
    """Hodinove: predpovedi senzoru -> nalezy PRED_SENS|<kategorie>|<metrika> (kategorie Predikce)."""
    from . import state
    from .state_base import _get_conn
    c = _get_conn()
    try:
        cs = prehled_senzoru(c, lang="cs", horizont=30)
        en = {(x["category"], x["metric"]): x["text"] for x in prehled_senzoru(c, lang="en", horizont=30)["co_nastane"]}
    finally:
        c.close()
    zjisteno = set()
    for p in cs["co_nastane"]:
        klic = "PRED_SENS|%s|%s" % (p["category"], p["metric"])
        zjisteno.add(klic)
        state.save_problem(klic, {
            "status": "active", "channel_type": "PREDICTION", "host": p["host"], "plugin_name": "sensor_trend",
            "severity": p["severity"], "last_line": p["text"],
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "details": {"code": "prediction", "params": {"text_cs": p["text"],
                                                         "text_en": en.get((p["category"], p["metric"]), p["text"]),
                                                         "days": p["days"], "kind": p["kind"]}}})
        state.set_issue_severity(klic, p["severity"])
    for i in state.get_active_issues():
        k = str(i.get("key") or "")
        if k.startswith(("PRED_SENS|", "PRED_SAL|")) and k not in zjisteno:
            state.resolve_problem(k, reason="auto_recovered")
    return len(zjisteno)
