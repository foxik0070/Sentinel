"""Predictions and trends from daily hardware summaries (table hw_daily, 180 days).

Three views for the "Predictions & Trends" window:
  co_nastane   forecasts sorted by what comes first
               (disk full in N days, SSD end of life, growing sector counts, ECC)
  co_se_meni   metrics with a significant shift against the previous period
  stabilni     count of the remaining metrics (the rest is not listed)

Each item's text is built in the user's language. Confidence grows with the
number of days of data: a reliable linear estimate needs at least a week.
"""
from datetime import datetime, timedelta, timezone

from . import finding_text

_COUNTERS = ("smart_realloc:", "smart_pending:", "smart_media_errors:", "edac_ce:")
# Significant shift for "co_se_meni" (in metric units)
_CHANGE_THRESHOLD = {"disk_used_pct:": 3.0, "temp_cpu": 5.0, "smart_wear_used_pct:": 2.0}


def _slope(points):
    """Slope of a linear regression over [(x, y)] (units per day), or None."""
    n = len(points)
    if n < 2:
        return None
    sx = sum(x for x, _ in points); sy = sum(y for _, y in points)
    sxx = sum(x * x for x, _ in points); sxy = sum(x * y for x, y in points)
    jm = n * sxx - sx * sx
    return (n * sxy - sx * sy) / jm if jm else None


def _confidence(days):
    return "high" if days >= 14 else ("medium" if days >= 7 else "low")


def _severity(days):
    return "high" if days <= 7 else ("medium" if days <= 30 else "low")


def _fmt_num(v, lang):
    s = ("%d" % round(v)) if abs(v - round(v)) < 0.05 else ("%.1f" % v)
    return s.replace(".", ",") if lang == "cs" else s


def _series(conn, host=None, since=None):
    """{(host, metric): [(day, vmax)]} sorted by day."""
    q = "SELECT host, metric, day, vmax FROM hw_daily"
    args, conds = [], []
    if host:
        conds.append("host=?"); args.append(host)
    if since:
        conds.append("day>=?"); args.append(since)
    if conds:
        q += " WHERE " + " AND ".join(conds)
    out = {}
    for h, m, d, v in conn.execute(q + " ORDER BY day", args):
        if v is None:
            continue
        out.setdefault((h, m), []).append((d, float(v)))
    return out


def _forecast(host, metric, series, today, lang):
    """A 'co_nastane' item, or None."""
    points = [((datetime.strptime(d, "%Y-%m-%d").date() - today).days, v) for d, v in series]
    last = points[-1][1]
    data_days = points[-1][0] - points[0][0] + 1
    en = lang == "en"

    if metric.startswith(("disk_used_pct:", "smart_wear_used_pct:")):
        window = [(x, v) for x, v in points if x >= (-14 if metric.startswith("disk") else -90)]
        if len(window) < 3:
            return None
        k = _slope(window)
        if not k or k <= 0.05:
            return None
        days_left = (100.0 - last) / k
        if days_left < 0 or days_left > 730:
            return None
        if metric.startswith("disk"):
            text = ("Disk %s on %s will be full in ~%d days (now %s %%, +%s %% a day)" if en else
                    "Disk %s na %s bude plný za ~%d dní (teď %s %%, +%s %% denně)")
        else:
            text = ("SSD on %s reaches the end of its rated life in ~%d days (%s %% used, +%s %% a day)" if en else
                    "SSD na %s dosáhne konce životnosti za ~%d dní (opotřebení %s %%, +%s %% denně)")
            text = text % (host, round(days_left), _fmt_num(last, lang), _fmt_num(k, lang))
            return {"host": host, "metric": metric, "kind": "wear", "days": round(days_left),
                    "severity": _severity(days_left), "confidence": _confidence(data_days), "data_days": data_days,
                    "value": last, "unit": "%", "slope": round(k, 3), "text": text}
        text = text % (metric.split(":", 1)[1], host, round(days_left), _fmt_num(last, lang), _fmt_num(k, lang))
        return {"host": host, "metric": metric, "kind": "full", "days": round(days_left),
                "severity": _severity(days_left), "confidence": _confidence(data_days), "data_days": data_days,
                "value": last, "unit": "%", "slope": round(k, 3), "text": text}

    if metric.startswith(_COUNTERS):
        # Base = last value at least 7 days old (otherwise the first in the week):
        # with gaps in the data the increase would otherwise be missed.
        older = [v for x, v in points if x <= -7]
        week = [v for x, v in points if x > -7]
        if not week or len(points) < 2:
            return None
        base = older[-1] if older else points[0][1]
        added = week[-1] - base
        if added <= 0:
            return None
        if metric.startswith("edac_ce:"):
            text = ("%s: %d corrected memory errors added in the last week (now %d)" if en else
                    "%s: za poslední týden přibylo %d opravených chyb paměti (celkem %d)")
            sev = "medium"
        else:
            kind = {"smart_realloc:": ("reallocated", "přemapovaných"), "smart_pending:": ("pending", "čekajících"),
                    "smart_media_errors:": ("media errors", "chyb média")}
            d = next(v for p, v in kind.items() if metric.startswith(p))
            disk = metric.split(":", 1)[1]
            text = (("%s %s: %%d %s sectors added in the last week (now %%d)" % (host, disk, d[0])) if en else
                    ("%s %s: za poslední týden přibylo %%d %s sektorů (celkem %%d)" % (host, disk, d[1])))
            return {"host": host, "metric": metric, "kind": "growing", "days": 0, "severity": "high",
                    "confidence": _confidence(data_days), "data_days": data_days, "value": last, "unit": "",
                    "text": text % (round(added), round(last))}
        return {"host": host, "metric": metric, "kind": "growing", "days": 0, "severity": sev,
                "confidence": _confidence(data_days), "data_days": data_days, "value": last, "unit": "",
                "text": text % (host, round(added), round(last))}
    return None


def _change(host, metric, series, today, lang):
    """A 'co_se_meni' item, or None."""
    threshold = next((v for p, v in _CHANGE_THRESHOLD.items() if metric.startswith(p)), None)
    if threshold is None or len(series) < 2:
        return None
    day_values = [(datetime.strptime(d, "%Y-%m-%d").date(), v) for d, v in series]
    recent = [v for d, v in day_values if (today - d).days < 7]
    previous = [v for d, v in day_values if 7 <= (today - d).days < 14]
    if previous and recent:
        before, after = sum(previous) / len(previous), sum(recent) / len(recent)
        since = None
    else:
        (d0, before), after = day_values[0], day_values[-1][1]
        since = d0.strftime("%d. %m.")
    delta = after - before
    if abs(delta) < threshold:
        return None
    en = lang == "en"
    _, name, unit = finding_text.metric_info(host, metric)
    jm = name[1 if en else 0]
    u = (" " + unit) if unit else ""
    when = (("since %s" % since) if en else ("od %s" % since)) if since else ("vs. previous week" if en else "proti minulému týdnu")
    text = "%s%s %s: %s%s → %s%s (%s%s%s)" % (
        jm[:1].upper() + jm[1:], (" on " if en else " na ") + host, when,
        _fmt_num(before, lang), u, _fmt_num(after, lang), u, "+" if delta > 0 else "−", _fmt_num(abs(delta), lang), u)
    return {"host": host, "metric": metric, "before": round(before, 2), "after": round(after, 2),
            "delta": round(delta, 2), "unit": unit, "since": since, "text": text}


def overview(conn, lang="cs", horizon=30, host=None, now=None):
    now = now or datetime.now(timezone.utc)
    today = now.date()
    all_series = _series(conn, host=host, since=(today - timedelta(days=180)).strftime("%Y-%m-%d"))
    upcoming, changing, stable = [], [], 0
    hosts, first = set(), None
    for (h, m), series in all_series.items():
        hosts.add(h)
        first = min(first or series[0][0], series[0][0])
        p = _forecast(h, m, series, today, lang)
        z = _change(h, m, series, today, lang)
        if p and p["days"] <= horizon:
            p["series"] = [[d, v] for d, v in series[-30:]]
            upcoming.append(p)
        if z:
            z["series"] = [[d, v] for d, v in series[-30:]]
            changing.append(z)
        if not (p and p["days"] <= horizon) and not z:
            stable += 1
    order = {"high": 0, "medium": 1, "low": 2}
    upcoming.sort(key=lambda x: (order[x["severity"]], x["days"]))
    changing.sort(key=lambda x: -abs(x["delta"]))
    data_days = ((today - datetime.strptime(first, "%Y-%m-%d").date()).days + 1) if first else 0
    return {"co_nastane": upcoming, "co_se_meni": changing, "stabilni": stable,
            "hostu": len(hosts), "metrik": len(all_series), "data_od": first, "dni_dat": data_days,
            "horizont": horizon, "hosty": sorted(hosts)}


def host_detail(conn, host, days=30, lang="cs", now=None):
    """Metric series of one host over `dni` days + a projection into the future (disk, wear)."""
    now = now or datetime.now(timezone.utc)
    today = now.date()
    all_series = _series(conn, host=host, since=(today - timedelta(days=days)).strftime("%Y-%m-%d"))
    out = []
    for (h, m), series in sorted(all_series.items(), key=lambda x: x[0][1]):
        _, name, unit = finding_text.metric_info(h, m)
        item = {"metric": m, "name": name[1 if lang == "en" else 0], "unit": unit,
                   "series": [[d, v] for d, v in series], "projection": []}
        p = _forecast(h, m, series, today, lang)
        if p and p.get("slope"):
            last_day = datetime.strptime(series[-1][0], "%Y-%m-%d").date()
            step = max(1, min(p["days"], days) // 6)
            for i in range(0, min(p["days"], days) + 1, step):
                v = min(100.0, series[-1][1] + p["slope"] * i)
                item["projection"].append([(last_day + timedelta(days=i)).strftime("%Y-%m-%d"), round(v, 2)])
            item["forecast"] = p["text"]
        out.append(item)
    return {"host": host, "days": days, "metrics": out}


# ── Infrastructure sensors (metrics outside agents) ─────────────────────────
# Daily averages from metric_daily. What each metric is and how it is grouped is
# decided by RULES IN THE CONFIG (metric_kinds, metric_groups) — the code knows no names.
# The usual range is derived from history: 5th-95th percentile of daily averages,
# from 14 days at the earliest. The forecast uses the slope of the last 14 days.
import re as _re

_MIN_HISTORY = 14
_MIN_POINTS = 7
_KINDS = ("drop_bad", "rise_bad", "trend", "ignore")


def _rule(metric: str):
    """First rule from config.METRIC_KINDS that matches the metric (or {})."""
    from . import config
    for r in getattr(config, "METRIC_KINDS", None) or []:
        try:
            if _re.search(str(r.get("match", "")), metric, _re.I):
                return r
        except (_re.error, AttributeError):
            continue
    return {}


def metric_kind(metric: str) -> str:
    d = str(_rule(metric).get("kind", "trend"))
    return d if d in _KINDS else "trend"


def metric_group(category: str, metric: str) -> str:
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


def _percentile(values, p):
    s = sorted(values)
    if not s:
        return None
    k = max(0, min(len(s) - 1, int(round((len(s) - 1) * p))))
    return s[k]


def _sensor_series(conn, since):
    """{(category, metric): [(day, average)]} — without zero/constant and FROZEN series.

    Frozen = the last two days have exactly the same value and far fewer samples
    than usual: the source stopped writing and the detector keeps reading the same file.
    """
    out, bounds = {}, {}
    for cat, metric, day, vsum, n, vmin, vmax in conn.execute(
            "SELECT category, metric, day, vsum, n, vmin, vmax FROM metric_daily WHERE day >= ? ORDER BY day", (since,)):
        if n:
            out.setdefault((cat, metric), []).append((day, vsum / n))
            bounds.setdefault((cat, metric), []).append((vmin, vmax, n))
    result = {}
    for k, v in out.items():
        if metric_kind(k[1]) == "ignore":
            continue
        if len({round(x, 6) for _, x in v}) <= 1 and abs(v[0][1]) <= 1e-9:
            continue                       # permanently zero (sensor not connected)
        tail, earlier = bounds[k][-2:], bounds[k][:-2]
        if (len(tail) == 2 and earlier and all(a == b for a, b, _ in tail) and tail[0][0] == tail[1][0]
                and sum(x[2] for x in tail) / 2 < 0.5 * _percentile([x[2] for x in earlier], 0.5)):
            continue                       # frozen: same value and few samples
        result[k] = v
    return result


def _sensor_forecast(cat, metric, series, today, lang):
    kind = metric_kind(metric)
    if kind not in ("drop_bad", "rise_bad"):
        return None
    points = [((datetime.strptime(d, "%Y-%m-%d").date() - today).days, v) for d, v in series]
    data_days = points[-1][0] - points[0][0] + 1
    if data_days < _MIN_HISTORY:
        return None
    values = [v for _, v in points]
    lower, upper = _percentile(values, 0.05), _percentile(values, 0.95)
    if lower is None or upper - lower < 1e-9:
        return None
    last = points[-1][1]
    window = [(x, v) for x, v in points if x >= -14]
    if len(window) < _MIN_POINTS:
        return None
    k = _slope(window)
    en = lang == "en"
    name = metric[:1].upper() + metric[1:]
    if kind == "drop_bad":
        outside, bound = last < lower, lower
        days_left = (last - lower) / -k if k and k < 0 else None
        dir_cs, dir_en, verb_cs, verb_en = "pod", "below", "klesne", "drop"
    else:
        outside, bound = last > upper, upper
        days_left = (upper - last) / k if k and k > 0 else None
        dir_cs, dir_en, verb_cs, verb_en = "nad", "above", "stoupne", "rise"
    if outside:
        days, sev = 0, "high"
        text = ("%s is %s, outside its usual range (%s %s)" % (name, _fmt_num(last, lang), dir_en, _fmt_num(bound, lang)) if en else
                "%s je %s, mimo běžný rozsah (%s %s)" % (name, _fmt_num(last, lang), dir_cs, _fmt_num(bound, lang)))
    elif days_left is not None and 0 <= days_left <= 365:
        days, sev = round(days_left), _severity(days_left)
        text = ("%s will %s %s its usual range (%s) in ~%d days — now %s" % (name, verb_en, dir_en, _fmt_num(bound, lang), days, _fmt_num(last, lang)) if en else
                "%s %s %s běžný rozsah (%s) za ~%d dní — teď %s" % (name, verb_cs, dir_cs, _fmt_num(bound, lang), days, _fmt_num(last, lang)))
    else:
        return None
    return {"host": metric_group(cat, metric), "category": cat, "metric": metric, "kind": kind, "days": days,
            "severity": sev, "confidence": _confidence(data_days), "data_days": data_days, "value": last,
            "unit": str(_rule(metric).get("unit", "")), "limit": bound, "slope": round(k or 0, 4), "text": text}


def _sensor_change(cat, metric, series, today, lang):
    if len(series) < 2:
        return None
    rule = _rule(metric)
    day_values = [(datetime.strptime(d, "%Y-%m-%d").date(), v) for d, v in series]
    recent = [v for d, v in day_values if (today - d).days < 7]
    previous = [v for d, v in day_values if 7 <= (today - d).days < 14]
    if previous and recent:
        before, after, since = sum(previous) / len(previous), sum(recent) / len(recent), None
    else:
        (d0, before), after = day_values[0], day_values[-1][1]
        since = d0.strftime("%d. %m.")
    delta = after - before
    if rule.get("change_abs") is not None:
        significant = abs(delta) >= float(rule["change_abs"])
    else:
        significant = abs(delta) >= float(rule.get("change_rel", 0.10)) * max(abs(before), 1e-9)
    if not significant:
        return None
    en = lang == "en"
    name = metric[:1].upper() + metric[1:]
    when = (("since %s" % since) if en else ("od %s" % since)) if since else ("vs. previous week" if en else "proti minulému týdnu")
    text = "%s %s: %s → %s (%s%s)" % (name, when, _fmt_num(before, lang), _fmt_num(after, lang),
                                      "+" if delta > 0 else "−", _fmt_num(abs(delta), lang))
    return {"host": metric_group(cat, metric), "category": cat, "metric": metric, "before": round(before, 2),
            "after": round(after, 2), "delta": round(delta, 2), "unit": str(rule.get("unit", "")), "since": since, "text": text}


def sensor_overview(conn, lang="cs", horizon=30, host=None, now=None):
    now = now or datetime.now(timezone.utc)
    today = now.date()
    all_series = _sensor_series(conn, (today - timedelta(days=365)).strftime("%Y-%m-%d"))
    upcoming, changing, stable, groups, first = [], [], 0, set(), None
    for (cat, metric), series in all_series.items():
        grp = metric_group(cat, metric)
        if host and grp != host:
            continue
        groups.add(grp)
        first = min(first or series[0][0], series[0][0])
        p = _sensor_forecast(cat, metric, series, today, lang)
        z = _sensor_change(cat, metric, series, today, lang)
        if p and p["days"] <= horizon:
            p["series"] = [[d, round(v, 3)] for d, v in series[-30:]]
            upcoming.append(p)
        if z:
            z["series"] = [[d, round(v, 3)] for d, v in series[-30:]]
            changing.append(z)
        if not (p and p["days"] <= horizon) and not z:
            stable += 1
    order = {"high": 0, "medium": 1, "low": 2}
    upcoming.sort(key=lambda x: (order[x["severity"]], x["days"]))
    changing.sort(key=lambda x: -abs(x["delta"]) / max(abs(x["before"]), 1e-9))
    data_days = ((today - datetime.strptime(first, "%Y-%m-%d").date()).days + 1) if first else 0
    return {"co_nastane": upcoming, "co_se_meni": changing[:40], "stabilni": stable, "hostu": len(groups),
            "metrik": len(all_series), "data_od": first, "dni_dat": data_days, "horizont": horizon,
            "hosty": sorted(groups), "zdroj": "senzory", "min_historie": _MIN_HISTORY}


def sensor_group_detail(conn, group, days=30, lang="cs", now=None):
    now = now or datetime.now(timezone.utc)
    today = now.date()
    all_series = _sensor_series(conn, (today - timedelta(days=max(days, _MIN_HISTORY * 2))).strftime("%Y-%m-%d"))
    since = (today - timedelta(days=days)).strftime("%Y-%m-%d")
    out = []
    for (cat, metric), series in sorted(all_series.items(), key=lambda x: x[0][1]):
        if metric_group(cat, metric) != group:
            continue
        item = {"metric": metric, "name": metric, "unit": str(_rule(metric).get("unit", "")),
                   "series": [[d, round(v, 3)] for d, v in series if d >= since], "projection": []}
        p = _sensor_forecast(cat, metric, series, today, lang)
        if p:
            item["forecast"] = p["text"]
            if p.get("slope") and p["days"]:
                last_day = datetime.strptime(series[-1][0], "%Y-%m-%d").date()
                step = max(1, min(p["days"], days) // 6)
                for i in range(0, min(p["days"], days) + 1, step):
                    item["projection"].append([(last_day + timedelta(days=i)).strftime("%Y-%m-%d"),
                                                  round(series[-1][1] + p["slope"] * i, 3)])
        if item["series"]:
            out.append(item)
    return {"host": group, "days": days, "metrics": out, "zdroj": "senzory"}


def evaluate_sensors():
    """Hourly: sensor forecasts -> findings PRED_SENS|<category>|<metric> (Prediction category)."""
    from . import state
    from .state_base import _get_conn
    c = _get_conn()
    try:
        cs = sensor_overview(c, lang="cs", horizon=30)
        en = {(x["category"], x["metric"]): x["text"] for x in sensor_overview(c, lang="en", horizon=30)["co_nastane"]}
    finally:
        c.close()
    seen = set()
    for p in cs["co_nastane"]:
        key = "PRED_SENS|%s|%s" % (p["category"], p["metric"])
        seen.add(key)
        state.save_problem(key, {
            "status": "active", "channel_type": "PREDICTION", "host": p["host"], "plugin_name": "sensor_trend",
            "severity": p["severity"], "last_line": p["text"],
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "details": {"code": "prediction", "params": {"text_cs": p["text"],
                                                         "text_en": en.get((p["category"], p["metric"]), p["text"]),
                                                         "days": p["days"], "kind": p["kind"]}}})
        state.set_issue_severity(key, p["severity"])
    for i in state.get_active_issues():
        k = str(i.get("key") or "")
        if k.startswith(("PRED_SENS|", "PRED_SAL|")) and k not in seen:
            state.resolve_problem(k, reason="auto_recovered")
    return len(seen)
