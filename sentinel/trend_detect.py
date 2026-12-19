"""
467: Silent degradation detection — slow growth that has not crossed a threshold yet.
468: Missing signal — an alert on what STOPPED arriving.

Today's detectors only know "the value exceeded a limit". Two things fall through:

  467 — a metric that grows for a week and only crosses the threshold on Sunday
        night. The trend was clear well before that.

  468 — a metric that STOPPED arriving. Zero alerts can mean calm just as well
        as a broken data collection. Without this, silence after an agent
        outage is indistinguishable from silence after a resolved problem.

Both are computed DETERMINISTICALLY (regression, time gaps). AI may explain the
result, but must not decide whether a trend exists.
"""
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# At least this many points, otherwise the "trend" is just noise.
MIN_POINTS = 8

# How well the line must fit before we can speak of a trend (0-1).
# Lower would also report fluctuation around a constant value.
MIN_R2 = 0.6

# By how many percent of the starting value the metric must grow within the window.
MIN_GROWTH_PCT = 15.0

# How many times the usual interval means "stopped arriving".
# Three times survives one skipped measurement and a slight delay.
MISSING_GAP_FACTOR = 3.0

# Below this number of samples we cannot determine the usual interval.
MIN_SAMPLES_FOR_CADENCE = 5


def _parse(value):
    if isinstance(value, datetime):
        dt = value
    elif value:
        try:
            dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        except (TypeError, ValueError):
            return None
    else:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def linear_trend(points):
    """Regression over (time, value). Returns (slope_per_hour, r2) or None.

    The slope alone is not enough — without r² even random fluctuation
    crossing the line at an angle would be labelled a trend.
    """
    clean = []
    for t, v in points or []:
        dt = _parse(t)
        if dt is None:
            continue
        try:
            clean.append((dt.timestamp(), float(v)))
        except (TypeError, ValueError):
            continue
    if len(clean) < MIN_POINTS:
        return None

    n = len(clean)
    t0 = clean[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in clean]     # hours since start
    ys = [v for _, v in clean]
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    intercept = my - slope * mx

    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 0 else 0.0
    return slope, r2


def detect_degradation(series, min_growth_pct: float = MIN_GROWTH_PCT):
    """467: Metrics with demonstrable growth that are not bothering anyone yet.

    `series` = {"metric name": [(time, value), ...]}
    """
    out = []
    for name, points in (series or {}).items():
        res = linear_trend(points)
        if not res:
            continue
        slope, r2 = res
        if slope <= 0 or r2 < MIN_R2:
            continue
        vals = [float(v) for _, v in points if _is_num(v)]
        if not vals:
            continue
        first, last = vals[0], vals[-1]
        if first <= 0:
            continue
        growth_pct = (last - first) / abs(first) * 100.0
        if growth_pct < min_growth_pct:
            continue
        out.append({
            "metric": name,
            "slope_per_hour": round(slope, 4),
            "r2": round(r2, 3),
            "first": round(first, 2),
            "last": round(last, 2),
            "growth_pct": round(growth_pct, 1),
            "samples": len(vals),
        })
    return sorted(out, key=lambda x: -x["growth_pct"])


def _is_num(v):
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


def median_interval_sec(timestamps):
    """Usual interval between samples. None when it cannot be determined.

    Median, not mean — one long gap after a restart would pull the mean up
    and thereby mask further outages.
    """
    ts = sorted(t for t in (_parse(x) for x in timestamps or []) if t)
    if len(ts) < MIN_SAMPLES_FOR_CADENCE:
        return None
    gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:]) if (b - a).total_seconds() > 0]
    if not gaps:
        return None
    gaps.sort()
    n = len(gaps)
    return gaps[n // 2] if n % 2 else (gaps[n // 2 - 1] + gaps[n // 2]) / 2.0


def detect_missing(series, now=None, factor: float = MISSING_GAP_FACTOR):
    """468: Metrics that stopped arriving.

    The expected interval is derived from the metric's own history — a fixed value
    would necessarily report one of minute and daily metrics wrongly.
    """
    now = now or datetime.now(timezone.utc)
    out = []
    for name, points in (series or {}).items():
        stamps = [t for t, _ in points or []]
        cadence = median_interval_sec(stamps)
        if not cadence:
            continue
        last = max((t for t in (_parse(s) for s in stamps) if t), default=None)
        if not last:
            continue
        silent = (now - last).total_seconds()
        if silent <= cadence * factor:
            continue
        out.append({
            "metric": name,
            "last_seen": last.isoformat(),
            "silent_sec": int(silent),
            "silent_min": round(silent / 60.0, 1),
            "expected_every_sec": int(cadence),
            "missed_samples": int(silent / cadence),
        })
    return sorted(out, key=lambda x: -x["silent_sec"])


def describe_degradation(item) -> str:
    """A sentence for a human — when it becomes a problem, not just that it grows."""
    slope = item.get('slope_per_hour') or 0
    return (f"{item['metric']}: {item['first']} → {item['last']} "
            f"(+{item['growth_pct']} % za {item['samples']} měření, "
            f"{slope:+.3f}/h, spolehlivost {item['r2']}).")


def describe_missing(item) -> str:
    return (f"{item['metric']}: nic {item['silent_min']} min, "
            f"obvykle každých {item['expected_every_sec']} s "
            f"— chybí ~{item['missed_samples']} měření.")
