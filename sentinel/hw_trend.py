"""Hardware wear trend from agent metrics (483).

The agent sends metrics every ~10 min (disk_used_pct:, smart_*:, edac_ce:,
temp_cpu). Telemetry is kept only for days, but wear shows over weeks —
so a DAILY SUMMARY (min/max/average/last) of each metric is kept in the
hw_daily table for HW_DAILY_RETENTION_DAYS (180).

Reported from the trend (deterministic, no AI):
  - the disk fills up within HW_DISK_FULL_DAYS (14) by the 14-day linear trend,
  - reallocated/pending sectors, media errors or ECC errors grew within 7 days,
  - SSD wear reaches 100 % within HW_WEAR_DAYS (180).
When the condition goes away, the issue is closed. Temperature is only stored (charts).
"""
import logging
import threading
import time
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

PREFIXES = ("disk_used_pct:", "smart_realloc:", "smart_pending:", "smart_media_errors:",
           "smart_wear_used_pct:", "edac_ce:", "temp_cpu")
_COUNTERS = {"smart_realloc:": "reallocated sectors", "smart_pending:": "pending sectors",
              "smart_media_errors:": "media integrity errors", "edac_ce:": "correctable memory (ECC) errors"}
_last_evaluation = {}
_lock = threading.Lock()


def is_trend_metric(metric: str) -> bool:
    return any(metric.startswith(p) for p in PREFIXES)


def record(conn, host: str, metrics: dict, den: str = None):
    """Upsert of the daily summary (called on ingest, the caller holds the connection)."""
    den = den or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    for metric, value in metrics.items():
        if not is_trend_metric(str(metric)):
            continue
        try:
            v = float(value)
        except (TypeError, ValueError):
            continue
        conn.execute(
            "INSERT INTO hw_daily (host, metric, day, vmin, vmax, vsum, n, vlast) VALUES (?,?,?,?,?,?,1,?) "
            "ON CONFLICT(host, metric, day) DO UPDATE SET vmin=min(vmin, excluded.vmin), "
            "vmax=max(vmax, excluded.vmax), vsum=vsum+excluded.vsum, n=n+1, vlast=excluded.vlast",
            (host, metric, den, v, v, v, v))


def _slope(points):
    """Linear regression: slope per day from [(day_index, value)]."""
    n = len(points)
    sx = sum(x for x, _ in points); sy = sum(y for _, y in points)
    sxx = sum(x * x for x, _ in points); sxy = sum(x * y for x, y in points)
    denom = n * sxx - sx * sx
    if not denom:
        return 0.0
    return (n * sxy - sx * sy) / denom


def trend_findings(rows, now=None, disk_days=14, wear_days=180):
    """rows: [(metric, day 'YYYY-MM-DD', vmax, vlast)] of one host -> {metric: message}."""
    now = now or datetime.now(timezone.utc)
    today = now.date()
    by_metric = {}
    for metric, day, vmax, vlast in rows:
        d = datetime.strptime(day, "%Y-%m-%d").date()
        by_metric.setdefault(metric, []).append(((d - today).days, vmax, vlast))
    out = {}
    for metric, points in by_metric.items():
        points.sort()
        if metric.startswith("disk_used_pct:"):
            window = [(x, v) for x, v, _ in points if x >= -14]
            if len(window) < 5:
                continue
            k = _slope(window)
            last = points[-1][2]
            if k > 0.05 and last < 100:
                remaining = (100.0 - last) / k
                if remaining <= disk_days:
                    out[metric] = ("Disk %s will be full in about %d days at the current rate (%.0f%% used, +%.1f%% per day)."
                                   % (metric.split(":", 1)[1], max(1, round(remaining)), last, k))
        elif metric.startswith("smart_wear_used_pct:"):
            window = [(x, v) for x, v, _ in points if x >= -30]
            if len(window) < 7:
                continue
            k = _slope(window)
            last = points[-1][2]
            if k > 0 and (100.0 - last) / k <= wear_days:
                out[metric] = ("SSD %s wear is %.0f%% and growing %.2f%% per day — end of rated life in about %d days."
                               % (metric.split(":", 1)[1], last, k, max(1, round((100.0 - last) / k))))
        else:
            for prefix, description in _COUNTERS.items():
                if metric.startswith(prefix):
                    old = [v for x, v, _ in points if x <= -7]
                    base = old[-1] if old else (points[0][1] if points[0][0] <= -1 else None)
                    if base is None:
                        break
                    last = points[-1][2]
                    if last > base:
                        out[metric] = ("%s on %s grew from %d to %d in the last 7 days — early sign of hardware failure."
                                       % (description.capitalize(), metric.split(":", 1)[1], base, last))
                    break
    return out


def evaluate(host: str, force: bool = False):
    """At most once an hour per host: opens/closes HW_TREND|host|metric issues."""
    from . import config, state
    from .state_base import _get_conn
    now = time.time()
    with _lock:
        if not force and now - _last_evaluation.get(host, 0) < 3600:
            return
        _last_evaluation[host] = now
    since = (datetime.now(timezone.utc) - timedelta(days=31)).strftime("%Y-%m-%d")
    c = _get_conn()
    try:
        rows = c.execute("SELECT metric, day, vmax, vlast FROM hw_daily WHERE host=? AND day >= ?", (host, since)).fetchall()
    finally:
        c.close()
    # The same forecasts as the Predictions & Trends window — if notifications and
    # the window computed them differently, the numbers would diverge (badge vs. modal).
    from . import predictions
    by_metric = {}
    for metric, day, vmax, _vlast in rows:
        if vmax is not None:
            by_metric.setdefault(metric, []).append((day, float(vmax)))
    today = datetime.now(timezone.utc).date()
    limit = {"full": getattr(config, 'HW_DISK_FULL_DAYS', 14), "wear": getattr(config, 'HW_WEAR_DAYS', 180),
             "growing": 0}
    detected = {}
    for metric, series in by_metric.items():
        series.sort()
        p = predictions._forecast(host, metric, series, today, "cs")
        if p and p["days"] <= limit.get(p["kind"], 0):
            p_en = predictions._forecast(host, metric, series, today, "en")
            detected[metric] = (p, p_en["text"] if p_en else p["text"])
    prefix = "HW_TREND|%s|" % host
    for metric, (p, text_en) in detected.items():
        key = prefix + metric
        # save_problem sends the notification for a new finding itself (Prediction category).
        state.save_problem(key, {
            "status": "active", "channel_type": "PREDICTION", "host": host, "plugin_name": "hw_trend",
            "severity": p["severity"], "last_line": p["text"],
            "last_seen": datetime.now(timezone.utc).isoformat(),
            "details": {"code": "prediction", "params": {"text_cs": p["text"], "text_en": text_en,
                                                         "days": p["days"], "kind": p["kind"]}}})
        state.set_issue_severity(key, p["severity"])
    for i in state.get_active_issues():
        k = str(i.get("key") or "")
        if k.startswith(prefix) and k[len(prefix):] not in detected:
            state.resolve_problem(k, reason="auto_recovered")


def prune(days: int = 180) -> int:
    from .state_base import _get_conn, db_lock
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    with db_lock:
        c = _get_conn()
        try:
            n = c.execute("DELETE FROM hw_daily WHERE day < ?", (cutoff,)).rowcount
            c.commit()
            return n
        finally:
            c.close()
