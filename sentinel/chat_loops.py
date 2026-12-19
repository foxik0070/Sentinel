"""Background loops of ChatService (alerts, MQTT telemetry, watchdog, cleanup, SSH update check)."""
from datetime import datetime
from datetime import timezone
import logging
import os
import subprocess
import threading
import time
from . import actions
from . import config
from . import rag
from . import state
from . import utils
from .chat_shared import _last_digest_date
from .chat_shared import global_active_clients

logger = logging.getLogger("sentinel.chat")


class LoopsMixin:
    """Methods of ChatService: loops group (moved unchanged)."""

    def broadcast_alerts_loop(self):
        while True:
            try:
                item = state.frontend_queue.get()
                if item:
                    self._emit_frontend_item(item)
            except Exception: time.sleep(1)

    def mqtt_telemetry_loop(self):
        """Sends complete telemetry to MQTT every 15 s. Safe float parsing."""
        self.log_event("task_scheduler", "Starting MQTT unified telemetry loop.")
        while True:
            try:
                time.sleep(15)
                if getattr(config, 'MQTT_ENABLED', False) and hasattr(utils, 'mqtt_manager') and utils.mqtt_manager.connected:
                    m = self.get_detailed_metrics()
                    
                    # ---------------------------------------------------------
                    # SUMMING OF CIRCUITS FOR MQTT SENSORS (FIX FOR "Unknown" STATE)
                    # ---------------------------------------------------------
                    all_active = state.get_active_issues()
                    visible = [i for i in all_active if i.get("key") not in self.ignored_issues]
                    
                    # Same computation as the UI bar (channels.list_counts) — previously it was
                    # sorted by channel_type and the HA numbers did not match the UI.
                    from . import channels
                    _p = channels.list_counts(visible)

                    # Safe swap parsing
                    swap_str = str(m.get('swap', '0'))
                    try:
                        swap_val = int(float(swap_str.split()[0])) if ' ' in swap_str else int(float(swap_str))
                    except ValueError:
                        swap_val = 0
                    
                    # Clean the latency value for HA (strip the 's' unit)
                    try:
                        latency_val = float(str(m.get('ai_lat', '0s')).replace('s', ''))
                    except ValueError:
                        latency_val = 0.0

                    # Complete JSON payload that exactly matches Auto-Discovery in utils.py
                    payload = {
                        "cpu_load": m.get('cpu_pct', 0),
                        "ram_usage": m.get('ram_pct', 0),
                        "disk_usage": m.get('disk_pct', 0),
                        "swap_usage": swap_val,
                        "db_size": m.get('db_size', '0 B'),
                        "threads": m.get('threads', 0),
                        "ai_requests": m.get('ai_req', 0),
                        "ai_latency": latency_val,
                        "queue_depth": self.chat_queue_depth,
                        "active_issues": sum(_p.values()),
                        "infra_issues": _p["infra"],
                        "agent_issues": _p["agent"],
                        "root_issues": _p["root"],
                        "security_issues": _p["security"],
                        "rt_issues": _p["rt"],
                        "uptime": m.get('uptime', '0:00:00'),
                        "rag_status": rag.rag_system.get_status() if hasattr(rag, 'rag_system') else "Unknown",
                        "active_clients": len(global_active_clients)
                    }
                    
                    # Aegis: the same numbers as the Aegis window (24 h, without muted ones).
                    try:
                        from . import state_aegis, aegis_block
                        if state_aegis.sensors():
                            _a = state_aegis.alert_stats(24)
                            payload.update({
                                "aegis_alerts_24h": _a["total"],
                                "aegis_severe_24h": _a["by_severity"].get("1", 0),
                                "aegis_muted_24h": _a["suppressed"],
                                "aegis_blocked": aegis_block.active_count(),
                            })
                    except Exception as e:
                        logger.debug(f"MQTT aegis: {e}")

                    # Send to the unified telemetry topic
                    utils.mqtt_manager.publish("telemetry", payload)
            except Exception as e:
                logger.error(f"MQTT Telemetry error: {e}")

    def _memory_watchdog(self):
        """375: RSS memory watchdog — warn + telemetry if RSS > 1.5 GB."""
        import time as _t
        _RSS_WARN_MB = 1536  # 1.5 GB
        _CHECK_INTERVAL = 120  # every 2 minutes
        _alerted = False
        while True:
            try:
                _t.sleep(_CHECK_INTERVAL)
                import resource as _res
                rss_kb = _res.getrusage(_res.RUSAGE_SELF).ru_maxrss
                # Linux: kilobytes; macOS: bytes
                import sys as _sys
                if _sys.platform == 'darwin':
                    rss_mb = rss_kb / (1024 * 1024)
                else:
                    rss_mb = rss_kb / 1024
                state.save_telemetry('sentinel.rss_mb', round(rss_mb, 1), 'sentinel')
                if rss_mb > _RSS_WARN_MB:
                    if not _alerted:
                        self.log_event("memory_warn", f"RSS memory usage {rss_mb:.0f} MB > {_RSS_WARN_MB} MB threshold", level=logging.WARNING)
                        try:
                            state.log_sentinel_error("memory_watchdog",
                                f"High RSS: {rss_mb:.0f} MB (threshold {_RSS_WARN_MB} MB)", level="WARNING")
                        except Exception:
                            pass
                        _alerted = True
                else:
                    _alerted = False
            except Exception as _e:
                logger.debug(f"memory_watchdog: {_e}")

    def action_cleanup_loop(self):
        self.log_event("task_scheduler", "Starting Action Cleanup Watchdog")
        while True:
            try:
                time.sleep(60) 
                pending_actions = state.get_pending_actions()
                if not pending_actions: continue
                now = datetime.now(timezone.utc)
                for action in pending_actions:
                    try:
                        created_str = action.get('created_at')
                        if not created_str: continue
                        created_dt = datetime.fromisoformat(created_str)
                        if (now - created_dt).total_seconds() > 900:
                            aid = action['id']
                            self.log_event("cleanup", f"Auto-expiring stuck action #{aid} (>15m)", level=logging.WARNING)
                            state.update_action_status(aid, "expired", "Timeout (15m auto-cleanup)", "System")
                    except Exception as e:
                        logger.error(f"Error parsing action time: {e}")
            except Exception as e:
                logger.error(f"Error in action_cleanup_loop: {e}")
                time.sleep(5)

    def ssh_update_check_loop(self):
        """Optional: periodically SSH each ONLINE agent to check for pending apt upgrades."""
        # Initial delay — let the system settle at startup
        for _ in range(60):
            if state.shutdown_event.is_set():
                return
            time.sleep(1)

        while not state.shutdown_event.is_set():
            if getattr(config, 'SSH_UPDATE_CHECK_ENABLED', False):
                try:
                    agents = [a for a in state.get_all_agents()
                              if a['status'] == 'ONLINE'
                              and not a['hostname'].startswith('sentinel-hw-')
                              and not a['hostname'].startswith('sentinel-alert')]
                    for agent in agents:
                        hostname = agent['hostname']
                        key = f"UPDATES|{hostname}"
                        try:
                            result = subprocess.run(
                                ['ssh', '-o', 'StrictHostKeyChecking=no',
                                 '-o', 'ConnectTimeout=5', '-o', 'BatchMode=yes',
                                 hostname,
                                 'apt list --upgradable 2>/dev/null | grep -c "\\[" || echo 0'],
                                capture_output=True, text=True, timeout=15
                            )
                            if result.returncode == 0:
                                lines = result.stdout.strip().splitlines()
                                count = int(lines[-1]) if lines and lines[-1].isdigit() else 0
                                if count > 0:
                                    payload = {
                                        'host': hostname,
                                        'cluster': actions._find_cluster_for_host(hostname) or hostname,
                                        'plugin_name': 'ssh_update_check',
                                        'last_line': f"{count} package(s) available for upgrade on {hostname}",
                                        'channel_type': 'agent',
                                        'status': 'active',
                                        'last_seen': datetime.now(timezone.utc).isoformat(),
                                    }
                                    is_new = state.save_problem(key, payload)
                                    if is_new:
                                        actions.maybe_suggest_remediation(key, payload)
                                else:
                                    state.mark_resolved(key, reason='source_recovered')
                        except Exception:
                            pass  # SSH not available for this host — skip
                except Exception as e:
                    logger.error(f"SSH update check error: {e}")

            interval = getattr(config, 'SSH_UPDATE_CHECK_INTERVAL', 3600)
            for _ in range(interval):
                if state.shutdown_event.is_set():
                    return
                time.sleep(1)

    def daily_cleanup_loop(self):
        self.log_event("task_scheduler", "Starting daily cleanup scheduler started.")
        last_cleanup_date = None
        last_report_date = None
        last_snooze_check = 0
        last_hourly_hour = None
        last_digest_date = _last_digest_date()
        while True:
            try:
                now = datetime.now()
                if now.hour == 3 and now.minute == 0 and last_cleanup_date != now.date():
                    retention = getattr(config, 'DB_RETENTION_DAYS', 2)
                    self.log_event("maintenance", f"Running telemetry cleanup (3:00 AM, retention={retention}d)...")
                    state.prune_telemetry(days=retention)
                    state.prune_sentinel_errors(days=7)
                    state.prune_health_snapshots(days=30)
                    state.prune_stale_sessions(hours=24)
                    state.prune_revoked_sessions(days=30)
                    # 545: AI decision audit — keep traceability, but not forever
                    state.prune_ai_audit(days=getattr(config, 'AI_AUDIT_RETENTION_DAYS', 90))
                    # Aegis: casove rady, alerty, toky a DNS souhrny sondy
                    try:
                        from . import state_aegis as _sa
                        _sa.prune()
                    except Exception as _ae:
                        logger.error(f"aegis prune: {_ae}")
                    # 483: denni souhrny metrik hardwaru (trend opotrebeni)
                    from . import hw_trend as _hw
                    _hw.prune(days=getattr(config, 'HW_DAILY_RETENTION_DAYS', 180))
                    # daily sensor metric summaries for predictions — 365 days
                    try:
                        from . import metrics_daily as _md
                        from .state_base import _get_conn as _gcm
                        with state.db_lock:
                            _cm = _gcm()
                            try:
                                _md.prune(_cm); _cm.commit()
                            finally:
                                _cm.close()
                    except Exception as _mde:
                        logger.debug(f"metric_daily prune: {_mde}")
                    # 366: Prune issue_history (retain 90 days)
                    _hist_days = getattr(config, 'ISSUE_HISTORY_RETENTION_DAYS', 90)
                    threading.Thread(target=state.prune_issue_history, args=(_hist_days,),
                                     daemon=True, name="IssueHistoryPrune").start()
                    # Telemetry aggregation (066)
                    _agg_hours = getattr(config, 'TELEMETRY_AGGREGATE_AFTER_HOURS', 24)
                    if _agg_hours > 0:
                        threading.Thread(target=state.aggregate_telemetry, args=(_agg_hours,),
                                         daemon=True, name="TelemetryAgg").start()
                    # DB vacuum — once a week on Sunday
                    if now.weekday() == 6:
                        threading.Thread(target=state.run_db_vacuum, daemon=True, name="DBVacuum").start()
                        self.log_event("maintenance", "DB VACUUM started (Sunday 03:00)")
                    self.last_cleanup_time = datetime.now()
                    db_path = os.path.abspath(state.DB_FILE)
                    db_size = self.format_size(os.path.getsize(db_path)) if os.path.exists(db_path) else "N/A"
                    self.log_event("maintenance_done", f"Cleanup finished. Database size: {db_size}")
                    last_cleanup_date = now.date()
                # Daily report at configured hour (default 08:00)
                _report_hour = int(getattr(config, 'ANALYTICS', {}).get('daily_report_hour', 8))
                if now.hour == _report_hour and now.minute == 0 and last_report_date != now.date():
                    last_report_date = now.date()
                    threading.Thread(target=self._send_daily_report, daemon=True, name="DailyReport").start()
                # AI daily digest (431). The config promises "-1 = disabled" and defaults
                # to 7:00, but it was scheduled only in scheduler.py, so it was
                # never sent. Without minute==0: the loop sleeps 30 s and under load
                # that single minute could be missed and the digest would drop out that day.
                _dig_hour = int(getattr(config, 'AI_DIGEST_HOUR', 7))
                if (_dig_hour >= 0 and now.hour == _dig_hour
                        and last_digest_date != now.date()):
                    last_digest_date = now.date()
                    threading.Thread(target=self._generate_ai_daily_digest,
                                     daemon=True, name="AIDailyDigest").start()
                # Apply snooze maintenance windows every 60 seconds
                cur_ts = time.time()
                if cur_ts - last_snooze_check >= 60:
                    state.apply_snooze_rules()
                    # Retention of PROBLEMS, not telemetry. Previously this was passed
                    # DB_RETENTION_DAYS (=2 days, raw telemetry retention), so
                    # changing telemetry retention unintentionally changed issue retention too.
                    # The fix existed only in scheduler.py, which nobody imports.
                    state.auto_resolve_old_problems(days=getattr(config, 'PROBLEM_RETENTION_DAYS', 30))
                    # Long-open issues whose source is silent — the same rules
                    # as the manual recheck in the UI, just without clicking.
                    try:
                        from . import issue_lifecycle as _ilc
                        for _key, _detail in _ilc.auto_recheck_pass():
                            self.log_event("issue_recheck", f"Auto-recheck resolved: {_key} — {_detail}")
                    except Exception as _e:
                        self.log_event("issue_recheck_error", str(_e), level=logging.ERROR)
                    self._run_escalation_rules()
                    self._save_health_snapshot()
                    self._run_self_monitor_webhook()
                    # 407: Heartbeat URL monitoring
                    self._check_heartbeat_urls()
                    last_snooze_check = cur_ts
                # Hourly memory hygiene. Both cleanups existed only
                # in scheduler.py, which never ran, so _GEO_CACHE
                # and user_sessions grew without limit for the whole runtime.
                if now.hour != last_hourly_hour:
                    last_hourly_hour = now.hour
                    now_t = time.time()
                    try:
                        from .routes.agents import _GEO_CACHE
                        for ip in [k for k, v in _GEO_CACHE.items()
                                   if now_t - v.get('ts', 0) > 3600]:
                            _GEO_CACHE.pop(ip, None)
                    except Exception as e:
                        logger.warning(f"geo_cache_prune: {e}")
                    try:
                        _sess_ttl = 3600 * 24
                        for sid in [k for k, v in self.user_sessions.items()
                                    if now_t - v.get('last_seen', 0) > _sess_ttl]:
                            self.user_sessions.pop(sid, None)
                    except Exception as e:
                        logger.warning(f"session_gc: {e}")
                    # Hourly jobs — both were scheduled only in scheduler.py,
                    # so they never ran. In a thread so a slow DNS resolver
                    # or AI does not hold up the maintenance loop.
                    threading.Thread(target=self._generate_hourly_joke,
                                     daemon=True, name="HourlyJoke").start()
                    # Reads config.DNS_CHECKS itself and ends immediately without them.
                    threading.Thread(target=self._check_dns_records,
                                     daemon=True, name="DNSCheck").start()
                # Weekly digest
                _wr_day = int(getattr(config, 'WEEKLY_REPORT_DAY', 0))
                _wr_hour = int(getattr(config, 'WEEKLY_REPORT_HOUR', 8))
                if (now.weekday() == _wr_day and now.hour == _wr_hour and now.minute == 0
                        and self.__class__._last_weekly_report_date != now.date()):
                    self.__class__._last_weekly_report_date = now.date()
                    threading.Thread(target=self._send_weekly_report, daemon=True, name="WeeklyReport").start()
                time.sleep(30)
            except Exception as e:
                self.log_event("maintenance_error", str(e), level=logging.ERROR)
                time.sleep(60)
