"""
471: Predictive capacity with context — not only WHEN space runs out, but WHY.
474: Proactive health check — what is likely to break next.

Linear regression says "the disk will be full in 12 days". On its own that is of
little use: it does not say what drives the growth, or whether it makes sense at all
(growth after a one-off import is not a trend). Here context from what the system
knows is added to the number — and only on top of that do we ask the model.

The prediction is always conditional: "if the growth continues". Without that condition
the estimate would become a promise.
"""
import logging

logger = logging.getLogger(__name__)

# Below this regression reliability the prediction is reading tea leaves.
MIN_R2_FOR_FORECAST = 0.5

# Computing further ahead than this makes no sense.
MAX_FORECAST_DAYS = 365


def forecast_days_to_limit(current: float, slope_per_hour: float, limit: float = 100.0):
    """In how many days the limit is reached. None when it is not heading there."""
    try:
        cur, sl, lim = float(current), float(slope_per_hour), float(limit)
    except (TypeError, ValueError):
        return None
    if sl <= 0 or cur >= lim:
        return None
    days = (lim - cur) / sl / 24.0
    return round(days, 1) if 0 < days <= MAX_FORECAST_DAYS else None


def build_capacity_items(degrading, limit: float = 100.0) -> list:
    """471: Adds to the trends from 467 an estimate of when they hit the limit."""
    out = []
    for d in degrading or []:
        if not isinstance(d, dict):
            continue
        if (d.get('r2') or 0) < MIN_R2_FOR_FORECAST:
            continue
        days = forecast_days_to_limit(d.get('last'), d.get('slope_per_hour'), limit)
        out.append({
            "metric": d.get('metric'),
            "current": d.get('last'),
            "growth_pct": d.get('growth_pct'),
            "slope_per_hour": d.get('slope_per_hour'),
            "r2": d.get('r2'),
            "days_to_limit": days,
            "limit": limit,
            "note": ("Platí, pokud růst pokračuje stejným tempem."
                     if days else "Nesměřuje k mezi v dohledné době."),
        })
    return sorted(out, key=lambda x: (x['days_to_limit'] is None,
                                      x['days_to_limit'] if x['days_to_limit'] is not None else 1e9))


def capacity_prompt(items, changes_note: str = "") -> str:
    """471: A prompt asking for the CAUSE of the growth, not for repeating it."""
    block = "\n".join(
        f"- {i['metric']}: nyní {i['current']}, {i['slope_per_hour']:+.3f}/h, "
        f"mez za {i['days_to_limit']} dní" if i.get('days_to_limit') else
        f"- {i['metric']}: nyní {i['current']}, roste pomalu"
        for i in (items or [])[:6])
    return (
        "Jsi kapacitní plánovač. Níže jsou metriky s prokázaným růstem "
        "(už spočítaným, nepočítej ho znovu).\n\n"
        f"METRIKY:\n{block}\n"
        f"{changes_note}\n"
        "Řekni, co růst nejspíš žene a co s tím udělat DŘÍV, než se mez naplní. "
        "Nepřepisuj čísla z tabulky.\n"
        'Odpověz POUZE JSON: {"likely_cause": "<1 věta>", '
        '"recommendation": "<1-2 věty>", "urgency": "low|medium|high"}'
    )


def health_prompt(snapshot) -> str:
    """474: Weekly question "what is likely to break next"."""
    s = snapshot or {}
    lines = [
        f"AKTIVNÍ PROBLÉMY: {s.get('active_issues', 0)}",
        f"OPAKUJÍCÍ SE: {s.get('recurring', 0)}",
        f"ROSTOUCÍ METRIKY: {s.get('degrading', 0)}",
        f"METRIKY, KTERÉ PŘESTALY CHODIT: {s.get('missing', 0)}",
        f"NEÚSPĚŠNÉ OPRAVY: {s.get('failed_fixes', 0)}",
    ]
    if s.get('top_issues'):
        lines.append("NEJČASTĚJŠÍ: " + "; ".join(str(t)[:80] for t in s['top_issues'][:5]))
    if s.get('near_limit'):
        lines.append("BLÍZKO MEZE: " + "; ".join(str(t)[:80] for t in s['near_limit'][:3]))
    return (
        "Jsi zkušený SRE a děláš týdenní přehled infrastruktury.\n\n"
        + "\n".join(lines) +
        "\n\nOdpověz, co se v příštím týdnu nejspíš pokazí a čemu věnovat "
        "pozornost. Vycházej JEN z čísel výše, nic si nedomýšlej.\n"
        'Odpověz POUZE JSON: {"risks": ["<riziko 1>", "<riziko 2>"], '
        '"focus": "<na co se zaměřit, 1 věta>", "overall": "good|watch|bad"}'
    )


def build_snapshot(state, trend_detect) -> dict:
    """474: Numbers for the weekly overview. Every source isolated."""
    snap = {"active_issues": 0, "recurring": 0, "degrading": 0, "missing": 0,
            "failed_fixes": 0, "top_issues": [], "near_limit": []}
    try:
        issues = state.get_active_issues() or []
        snap["active_issues"] = len(issues)
        snap["recurring"] = sum(1 for i in issues if (i.get('recurring_count') or 0) > 1)
        snap["top_issues"] = [f"[{i.get('plugin_name')}] {i.get('host')}: "
                              f"{(i.get('last_line') or '')[:60]}" for i in issues[:5]]
    except Exception as e:
        logger.debug(f"474: issues unavailable: {e}")
    try:
        series = state.get_metric_series(hours=168)
        deg = trend_detect.detect_degradation(series)
        snap["degrading"] = len(deg)
        snap["near_limit"] = [f"{c['metric']} za {c['days_to_limit']} dní"
                              for c in build_capacity_items(deg) if c.get('days_to_limit')][:3]
        snap["missing"] = len(trend_detect.detect_missing(series))
    except Exception as e:
        logger.debug(f"474: telemetry unavailable: {e}")
    try:
        snap["failed_fixes"] = sum(1 for a in (state.get_fix_attempts(limit=500) or [])
                                   if a.get('status') == 'failed')
    except Exception as e:
        logger.debug(f"474: fix attempts unavailable: {e}")
    return snap
