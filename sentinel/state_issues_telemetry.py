"""Telemetry buffer, anomaly detection, pruning, health snapshots, DB vacuum.

Part of the state_issues split; everything is re-exported from sentinel.state_issues."""
import threading
import time
from datetime import datetime, timezone, timedelta
from . import config
from .state_base import logger, db_lock, _get_conn, shutdown_event
from .state_issues_problems import (
    save_problem,
)


# ── Telemetry batch buffer (127) ────────────────────────────────────────────
_telemetry_buffer: list = []          # [(ts, category, metric, value), ...]

_telemetry_buffer_lock = threading.Lock()

_TELEMETRY_FLUSH_INTERVAL = 5         # seconds


# Own load of the agent (cycle time, CPU, memory, threads): it fluctuates by nature; the agent reports a slowdown itself.
SELF_METRIC_PREFIXES = ("agent_cycle_sec", "agent_check_sec:", "agent_cpu_pct", "agent_rss_mb", "agent_threads")

def _telemetry_flush_loop():
    """Background thread: flush buffered telemetry to DB every N seconds."""
    import time as _t
    while not shutdown_event.is_set():
        _t.sleep(_TELEMETRY_FLUSH_INTERVAL)
        _flush_telemetry_buffer()

def _flush_telemetry_buffer():
    with _telemetry_buffer_lock:
        if not _telemetry_buffer:
            return
        rows = _telemetry_buffer[:]
        _telemetry_buffer.clear()
    with db_lock:
        try:
            conn = _get_conn()
            conn.executemany(
                "INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)", rows
            )
            try:
                from . import metrics_daily
                metrics_daily.record(conn, rows)
            except Exception as _md:
                logger.debug(f"metric_daily: {_md}")
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"_flush_telemetry_buffer: {e}")
            # Put rows back on failure
            with _telemetry_buffer_lock:
                _telemetry_buffer[:0] = rows

_ANOMALY_MIN_SAMPLES = 30   # we need at least 30 samples for a reliable σ

_ANOMALY_SIGMA = 3.0        # threshold: >3σ from the mean = anomaly

def _in_normal_range(metric: str, val, ranges) -> bool:
    """Is the value within the metric's absolute normal range (config
    TELEMETRY_NORMAL_RANGES)? Then it is not an anomaly, whatever the statistics say."""
    import fnmatch
    for r in ranges or []:
        try:
            if fnmatch.fnmatch(metric.lower(), str(r.get("metric", "")).lower()) \
                    and float(r.get("min", float("-inf"))) <= float(val) <= float(r.get("max", float("inf"))):
                return True
        except (TypeError, ValueError):
            continue
    return False

_anomaly_cooldown: dict = {}  # key → timestamp of the last alert (throttle 1h)

def save_telemetry_snapshot(category, data_dict):
    # 371: save_telemetry() (single-metric) uses _telemetry_buffer for batching.
    # save_telemetry_snapshot() writes directly for anomaly detection compatibility.
    anomalies = []
    with db_lock:
        try:
            conn = _get_conn()
            ts = datetime.now(timezone.utc).isoformat()
            data_to_insert = []

            for key, value in data_dict.items():
                try:
                    val_float = float(value)
                    data_to_insert.append((ts, category, key, val_float))
                except (ValueError, TypeError):
                    continue

            if data_to_insert:
                conn.executemany(
                    "INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?,?,?,?)",
                    data_to_insert
                )
                try:
                    from . import metrics_daily
                    metrics_daily.record(conn, data_to_insert)
                except Exception as _md:
                    logger.debug(f"metric_daily: {_md}")
                conn.commit()

                # Anomaly detection — baseline from the history of the same day class
                # (397: Mon-Fri vs weekend separately — weekend traffic has a different profile,
                # otherwise Saturday morning is compared against Friday values)
                import time as _time
                now_ts = _time.time()
                _is_weekend = datetime.now().weekday() >= 5
                _dow_filter = ("AND strftime('%w', timestamp) IN ('0','6')" if _is_weekend
                               else "AND strftime('%w', timestamp) NOT IN ('0','6')")
                import fnmatch as _fnm_a
                _ignore = getattr(config, 'TELEMETRY_ANOMALY_IGNORE', []) or []
                _normal = getattr(config, 'TELEMETRY_NORMAL_RANGES', []) or []
                from . import hw_trend as _hw
                for (_, cat, metric, val) in data_to_insert:
                    if any(_fnm_a.fnmatch(metric, pat) for pat in _ignore):
                        continue
                    # Wear metrics (483) are evaluated by the trend, not by sigma
                    # anomalies — sector counters and disk fill level are not noise.
                    if _hw.is_trend_metric(metric):
                        continue
                    # Agent cycle duration: fluctuates periodically (dnf/apt cache refresh),
                    # a slowdown is reported by the agent itself (agent_cycle_monitor).
                    if metric.startswith(SELF_METRIC_PREFIXES):
                        continue
                    if _in_normal_range(metric, val, _normal):
                        continue
                    cooldown_key = f"{cat}|{metric}"
                    if now_ts - _anomaly_cooldown.get(cooldown_key, 0) < 3600:
                        continue
                    rows = conn.execute(
                        f"SELECT value FROM telemetry WHERE category=? AND metric=? "
                        f"AND timestamp > datetime('now','-7 days') {_dow_filter} "
                        f"ORDER BY timestamp DESC LIMIT 288",
                        (cat, metric)
                    ).fetchall()
                    if len(rows) < _ANOMALY_MIN_SAMPLES:
                        # Fallback: few samples of the same day class (e.g. the first weekend
                        # after deployment) → classic 24h window without the filter
                        rows = conn.execute(
                            "SELECT value FROM telemetry WHERE category=? AND metric=? "
                            "AND timestamp > datetime('now','-24 hours') ORDER BY timestamp DESC LIMIT 288",
                            (cat, metric)
                        ).fetchall()
                    if len(rows) < _ANOMALY_MIN_SAMPLES:
                        continue
                    vals = [r[0] for r in rows]
                    mean = sum(vals) / len(vals)
                    variance = sum((v - mean) ** 2 for v in vals) / len(vals)
                    sigma = variance ** 0.5
                    if sigma < 1e-6:
                        continue
                    if abs(val - mean) > _ANOMALY_SIGMA * sigma:
                        direction = "↑" if val > mean else "↓"
                        anomalies.append((cat, metric, val, mean, sigma, direction))
                        _anomaly_cooldown[cooldown_key] = now_ts

            conn.close()
        except Exception as e:
            logger.error(f"Failed to save telemetry: {e}")

    # Report anomalies outside db_lock to avoid deadlock
    for (cat, metric, val, mean, sigma, direction) in anomalies:
        try:
            short = metric.split('.')[-1][:40]
            msg = f"Telemetry anomálie {direction}: {short} = {val:.2f} (průměr {mean:.2f}, σ={sigma:.2f})"
            anom_key = f"TELEMETRY_ANOMALY|{cat}|{metric}"
            from . import finding_text as _nt
            _host = _nt.metric_info(cat, metric)[0] or cat
            save_problem(anom_key, {
                "status": "active",
                "channel_type": "infra",
                # the real machine, not the category ("Hardware" for temperatures)
                "host": _host,
                "last_line": msg,
                "plugin_name": "telemetry_anomaly",
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "missing_count": 0,
                # from this data a readable text in the user's language is composed
                "details": {"code": "telemetry_anomaly",
                            "params": {"category": cat, "metric": metric, "value": round(val, 2),
                                       "mean": round(mean, 2), "direction": direction}},
            })
        except Exception as e:
            logger.error(f"Anomaly report error: {e}")

    # Telemetry alerting rules (fixed thresholds from config)
    _telem_rules = getattr(config, 'TELEMETRY_ALERTS', [])
    if _telem_rules and data_to_insert:
        import fnmatch as _fnm
        for (_, cat, metric, val) in data_to_insert:
            for rule in _telem_rules:
                if not isinstance(rule, dict): continue
                if not _fnm.fnmatch(metric, rule.get('metric', '*')): continue
                triggered = False
                if 'above' in rule and val > float(rule['above']): triggered = True
                if 'below' in rule and val < float(rule['below']): triggered = True
                if not triggered: continue
                cooldown_key = f"TALERT|{metric}"
                import time as _time2
                if _time2.time() - _anomaly_cooldown.get(cooldown_key, 0) < 3600: continue
                _anomaly_cooldown[cooldown_key] = _time2.time()
                ch = rule.get('channel', 'infra')
                direction = 'above' if 'above' in rule else 'below'
                threshold = rule.get('above', rule.get('below'))
                msg = f"Telemetry threshold [{direction} {threshold}]: {metric} = {val:.2f}"
                try:
                    save_problem(f"TALERT|{cat}|{metric}", {
                        "status": "active", "channel_type": ch, "host": cat,
                        "last_line": msg, "plugin_name": "telemetry_alert",
                        "last_seen": datetime.now(timezone.utc).isoformat(), "missing_count": 0,
                    })
                except Exception as _e: logger.error(f"telemetry_alert: {_e}")
                break  # One rule per metric per iteration

    # InfluxDB export (non-blocking)
    _influx = getattr(config, 'INFLUXDB', {})
    if _influx.get('url') and _influx.get('token') and data_to_insert:
        threading.Thread(target=_write_influxdb, args=(list(data_to_insert),), daemon=True).start()

def _write_influxdb(records: list):
    """Writes telemetry to InfluxDB in line protocol format."""
    try:
        influx = getattr(config, 'INFLUXDB', {})
        url = influx.get('url', '').rstrip('/')
        token = influx.get('token', '')
        org = influx.get('org', 'sentinel')
        bucket = influx.get('bucket', 'sentinel')
        lines = []
        for (ts, category, metric, value) in records:
            safe_metric = metric.replace(' ', '_').replace(',', '\\,').replace('=', '\\=')
            safe_cat = category.replace(' ', '_').replace(',', '\\,').replace('=', '\\=')
            lines.append(f"sentinel,category={safe_cat} {safe_metric}={value}")
        payload = '\n'.join(lines)
        import urllib.request as _ur
        req = _ur.Request(
            f"{url}/api/v2/write?org={org}&bucket={bucket}&precision=s",
            data=payload.encode(),
            headers={"Authorization": f"Token {token}", "Content-Type": "text/plain; charset=utf-8"},
            method='POST'
        )
        _ur.urlopen(req, timeout=5)
    except Exception as e:
        logger.debug(f"InfluxDB write: {e}")

def get_telemetry_context(host: str, at_iso: str = None, window_min: int = 30,
                          max_metrics: int = 8) -> list:
    """449: Telemetry around an incident — input for AI correlation.

    For every metric bound to `host` returns a comparison of the incident window against
    the preceding (equally long) baseline window, so CONCURRENCE is visible:
    "temperature +12 °C compared with the previous half hour" is more useful for diagnostics
    than an absolute number.

    Metrics are paired with the host in two ways (depending on what really arrives):
      * category = hostname          — metrics sent by the agent
      * metric contains hostname     — temp.<host>, sensor.disk_<host>_…

    Returns [{metric, category, during_avg, baseline_avg, delta, delta_pct,
            min, max, samples}] sorted by the size of the change.
    """
    if not host:
        return []
    try:
        at = datetime.fromisoformat(str(at_iso).replace('Z', '+00:00')) if at_iso \
            else datetime.now(timezone.utc)
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        at = datetime.now(timezone.utc)

    win_start = (at - timedelta(minutes=window_min)).isoformat()
    win_end = (at + timedelta(minutes=window_min)).isoformat()
    base_start = (at - timedelta(minutes=window_min * 3)).isoformat()

    out = []
    try:
        conn = _get_conn()
        try:
            rows = conn.execute(
                """
                SELECT category, metric,
                       AVG(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       MIN(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       MAX(CASE WHEN timestamp >= ? AND timestamp <= ? THEN value END),
                       COUNT(CASE WHEN timestamp >= ? AND timestamp <= ? THEN 1 END),
                       AVG(CASE WHEN timestamp >= ? AND timestamp < ? THEN value END)
                FROM telemetry
                WHERE timestamp >= ? AND timestamp <= ?
                  AND (category = ? OR metric LIKE ?)
                GROUP BY category, metric
                """,
                (win_start, win_end, win_start, win_end, win_start, win_end,
                 win_start, win_end, base_start, win_start,
                 base_start, win_end, host, f'%{host}%')
            ).fetchall()
        finally:
            conn.close()
    except Exception as e:
        logger.debug(f"get_telemetry_context({host}): {e}")
        return []

    for cat, metric, during, mn, mx, cnt, baseline in rows:
        if during is None or not cnt:
            continue
        delta = None if baseline is None else round(during - baseline, 2)
        delta_pct = None
        if baseline not in (None, 0):
            delta_pct = round((during - baseline) / abs(baseline) * 100, 1)
        out.append({
            "metric": metric, "category": cat,
            "during_avg": round(during, 2),
            "baseline_avg": None if baseline is None else round(baseline, 2),
            "delta": delta, "delta_pct": delta_pct,
            "min": round(mn, 2) if mn is not None else None,
            "max": round(mx, 2) if mx is not None else None,
            "samples": cnt,
        })
    # largest deviations first — that is what the AI should see
    out.sort(key=lambda m: abs(m["delta_pct"] or 0), reverse=True)
    return out[:max_metrics]

def get_metric_history(metric_name, limit=288):
    try:
        conn = _get_conn()
        try:
            c = conn.cursor()
            c.execute("SELECT value FROM telemetry WHERE metric=? ORDER BY timestamp DESC LIMIT ?", (metric_name, limit))
            rows = c.fetchall()
            return [r[0] for r in rows][::-1]
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"Failed to get history: {e}")
        return []

def prune_telemetry(days=2):
    limit_date = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    deleted_total = 0
    batch_size = 1000
    
    while True:
        with db_lock:
            try:
                conn = _get_conn()
                c = conn.execute(
                    f"""DELETE FROM telemetry 
                        WHERE rowid IN (
                            SELECT rowid FROM telemetry 
                            WHERE timestamp < ? 
                            LIMIT {batch_size}
                        )""", 
                    (limit_date,)
                )
                deleted_count = c.rowcount
                conn.commit()
                conn.close()
                deleted_total += deleted_count
                
                if deleted_count == 0:
                    break
            except Exception as e:
                logger.error(f"Problem during batched prune_telemetry: {e}")
                return False
        time.sleep(0.1) 
        
    if deleted_total > 0:
        logger.info(f"Pruned {deleted_total} telemetry records older than {days} days.")
        # 367: VACUUM after >10k prune
        if deleted_total > 10000:
            try:
                run_db_vacuum()
            except Exception as _ve:
                logger.warning(f"post-prune VACUUM: {_ve}")
    return True

def prune_issue_history(days: int = 90) -> int:
    """366: Prune old issue_history records older than N days.
    Also triggers VACUUM if >10k rows deleted (367).
    """
    limit_date = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    deleted = 0
    batch_size = 1000
    while True:
        with db_lock:
            try:
                conn = _get_conn()
                c = conn.execute(
                    """DELETE FROM issue_history WHERE rowid IN (
                        SELECT rowid FROM issue_history
                        WHERE resolved_at < ? LIMIT ?)""",
                    (limit_date, batch_size)
                )
                n = c.rowcount
                conn.commit()
                conn.close()
                deleted += n
                if n == 0:
                    break
            except Exception as e:
                logger.error(f"prune_issue_history: {e}")
                return deleted
        time.sleep(0.05)
    if deleted > 0:
        logger.info(f"prune_issue_history: deleted {deleted} records older than {days} days")
        # 367: VACUUM after >10k prune
        if deleted > 10000:
            try:
                run_db_vacuum()
            except Exception as _ve:
                logger.warning(f"post-prune_issue_history VACUUM: {_ve}")
    return deleted

def aggregate_telemetry(raw_after_hours: int = 24) -> int:
    """Aggregate raw telemetry older than N hours into one row per metric per hour (avg).

    Reduces DB size significantly for high-frequency metrics while keeping history.
    Returns count of metric-hours compressed.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=raw_after_hours)).strftime('%Y-%m-%dT%H:00:00')
    with db_lock:
        try:
            conn = _get_conn()
            # Find metric+hour buckets with more than one raw row
            pairs = conn.execute("""
                SELECT metric, strftime('%Y-%m-%dT%H:00:00', timestamp) AS hour,
                       COUNT(*) AS cnt,
                       AVG(CAST(value AS REAL)) AS avg_val,
                       category
                FROM telemetry
                WHERE timestamp < ?
                GROUP BY metric, hour
                HAVING cnt > 1
            """, (cutoff,)).fetchall()

            compressed = 0
            for metric, hour, cnt, avg_val, category in pairs:
                # Remove all raw rows for this bucket
                conn.execute(
                    "DELETE FROM telemetry WHERE metric=? AND strftime('%Y-%m-%dT%H:00:00', timestamp)=?",
                    (metric, hour)
                )
                # Insert single averaged row with timestamp = start of hour
                val = round(avg_val, 3) if avg_val is not None else None
                conn.execute(
                    "INSERT INTO telemetry (timestamp, category, metric, value) VALUES (?, ?, ?, ?)",
                    (hour, category, metric, val)
                )
                compressed += 1

            conn.commit()
            conn.close()
            if compressed:
                logger.info(f"aggregate_telemetry: compressed {compressed} metric-hours (cutoff={cutoff})")
            return compressed
        except Exception as e:
            logger.error(f"aggregate_telemetry error: {e}")
            return 0

def save_telemetry(metric, value, category="general"):
    # 127: Buffered single-metric insert (no anomaly detection needed for single values)
    try:
        val_float = float(value)
        ts = datetime.now(timezone.utc).isoformat()
        with _telemetry_buffer_lock:
            _telemetry_buffer.append((ts, category, metric, val_float))
    except (ValueError, TypeError):
        pass

# ── DB Vacuum ─────────────────────────────────────────────────────────────────

def run_db_vacuum():
    """Runs VACUUM on the SQLite DB to free fragmented space."""
    try:
        conn = _get_conn()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
        conn.execute("PRAGMA optimize")   # VACUUM leaves the planner statistics outdated
        conn.close()
        logger.info("DB VACUUM finished")
    except Exception as e:
        logger.error(f"run_db_vacuum: {e}")

# ── Health Snapshots ───────────────────────────────────────────────────────────

def save_health_snapshot(score: int, issues_count: int, agents_online: int, agents_total: int):
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO health_snapshots (score, issues_count, agents_online, agents_total) VALUES (?,?,?,?)",
            (score, issues_count, agents_online, agents_total)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error(f"save_health_snapshot: {e}")

def get_health_history(days: int = 7) -> list:
    try:
        conn = _get_conn()
        rows = conn.execute(
            "SELECT timestamp, score, issues_count, agents_online, agents_total FROM health_snapshots "
            "WHERE timestamp >= datetime('now',?) ORDER BY timestamp ASC",
            (f'-{days} days',)
        ).fetchall()
        conn.close()
        return [{"ts": r[0], "score": r[1], "issues": r[2], "online": r[3], "total": r[4]} for r in rows]
    except Exception as e:
        logger.error(f"get_health_history: {e}")
        return []

def prune_health_snapshots(days: int = 30):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM health_snapshots WHERE timestamp < datetime('now',?)", (f'-{days} days',))
            conn.commit()
            conn.close()
        except Exception: pass

def get_metric_series(hours: int = 24, max_metrics: int = 200,
                      min_points: int = 8) -> dict:
    """467/468: Time series of metrics for trend and collection outage analysis.

    Returns {"category.metric": [(timestamp, value), ...]} sorted by time.
    """
    try:
        with _get_conn() as conn:
            rows = conn.execute(
                "SELECT category, metric, timestamp, value FROM telemetry "
                "WHERE timestamp >= datetime('now', ?) ORDER BY timestamp",
                (f'-{int(hours)} hours',)).fetchall()
    except Exception as e:
        logger.error(f"get_metric_series: {e}")
        return {}

    series: dict = {}
    for cat, metric, ts, val in rows:
        series.setdefault(f"{cat}.{metric}", []).append((ts, val))
    # Drop short series — a trend cannot be determined from five points and they would only
    # clutter the output.
    trimmed = {k: v for k, v in series.items() if len(v) >= min_points}
    if len(trimmed) <= max_metrics:
        return trimmed
    top = sorted(trimmed.items(), key=lambda kv: -len(kv[1]))[:max_metrics]
    return dict(top)
