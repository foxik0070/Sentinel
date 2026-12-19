"""Routes of the system blueprint: monitoring. Registered from routes/system.py."""
import logging
import threading
import os
import json
import sqlite3
from datetime import datetime
from flask import request, jsonify, g, Response
from ..auth import requires_auth, int_param, global_active_clients, global_active_clients_lock
from .. import state, config, rag, utils

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    @bp.route('/api/sys_monitor_html')
    @requires_auth
    def sys_monitor_html():
        return jsonify({"html": service.render_sys_monitor_html(g.user_role)})

    @bp.route('/api/metrics', methods=['GET'])
    @requires_auth
    def metrics_endpoint():
        import time
        m = service.metrics
        avg_lat = sum(m["ai_latency_history"]) / len(m["ai_latency_history"]) if m["ai_latency_history"] else 0
        now = time.time()
        with global_active_clients_lock:
            stale_keys = [k for k, cdata in global_active_clients.items() if now - cdata["last_seen"] > 120]
            for k in stale_keys:
                del global_active_clients[k]

            snapshot = list(global_active_clients.values())

        clients_payload = []
        for cdata in snapshot:
            is_tunnel = cdata["ip"] in ('127.0.0.1', 'localhost', '::1')
            display_ip = 'SSH tunel' if is_tunnel else cdata["ip"]
            from .. import address_info as _adr
            clients_payload.append({
                "user": cdata["user"],
                "ip": display_ip,
                "ip_info": "" if is_tunnel else _adr.describe(cdata["ip"], request.args.get("lang", "cs")),
                "device_id": cdata["device_id"],
                "connected_since": datetime.fromtimestamp(cdata["connected_since"]).strftime('%d.%m.%Y %H:%M:%S'),
                "last_seen": datetime.fromtimestamp(cdata["last_seen"]).strftime('%H:%M:%S'),
                "is_mobile": cdata.get("is_mobile", False)
            })

        detailed = service.get_detailed_metrics()

        data = {
            "uptime_seconds": int(time.time() - m["start_timestamp"]),
            "queue_depth": service.chat_queue_depth,
            "rag_status": f"Vector DB ({rag.rag_system.get_status() if hasattr(rag, 'rag_system') else 'Ready'})",
            "ram_usage": detailed.get("ram", "N/A"),
            "cpu_load": detailed.get("cpu", "N/A"),
            "swap": detailed.get("swap", "N/A"),
            "disk": detailed.get("disk", "N/A"),
            "db_size": detailed.get("db_size", "0 B"),
            "ai": {
                "requests_total": m["ai_requests"],
                "errors_total": m["ai_errors"],
                "latency_avg_sec": round(avg_lat, 3),
                "model": config.OLLAMA_MODEL,
                "avg_latency_str": detailed.get("ai_lat", "0s")
            },
            "system": {
                "commands_executed": m["cmd_executed"],
                "threads": threading.active_count(),
                "active_clients": clients_payload
            }
        }
        return jsonify(data)

    @bp.route('/api/status_check')
    @requires_auth
    def status_check():
        service.apply_ignored_issues()
        active = state.get_active_issues()
        pending = state.get_pending_actions()
        # ROOT (root access) is visible to admin and superadmin — previously superadmin only.
        is_super = (g.user_role in ('admin', 'superadmin'))

        visible = [i for i in active if i.get("key") not in service.ignored_issues]

        # Same classification as the incident windows, overview and MQTT (channels.list_counts).
        from .. import channels
        _p = channels.list_counts(visible, root=bool(is_super or g.root_scope))
        infra_count, agent_count, root_count = _p["infra"], _p["agent"], _p["root"]
        rt_count, security_count = _p["rt"], _p["security"]

        # Number of running AI sessions for the badge. A cheap query on the index
        # idx_ai_sessions_seen; a failure must not bring down the whole status.
        ai_sessions_count = 0
        from .. import scope_policy as _spol
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    if _spol.allow_fn():
                        ai_sessions_count = sum(1 for (h,) in conn.execute("SELECT host FROM ai_sessions WHERE is_active = 1") if _spol.allow_row(h))
                    else:
                        ai_sessions_count = conn.execute(
                            "SELECT COUNT(*) FROM ai_sessions WHERE is_active = 1").fetchone()[0]
                finally:
                    conn.close()
        except Exception:
            pass

        # Cluster nodes from overwatch. The badge gets the number of FAULTY ones, because
        # that is the number you can act on.
        #
        # The modal takes the same numbers from /api/overwatch/summary, i.e. from the same
        # aggregate — it deliberately does not count the rows it downloaded. When one place
        # counts from the full table and the other from a trimmed selection, the numbers diverge
        # and the header shows something different from the modal.
        overwatch_bad = 0
        overwatch_total = 0
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    if _spol.allow_fn():
                        from .overwatch import _visible_clusters
                        vis = _visible_clusters()
                        rows_ow = [x for x in conn.execute("SELECT cluster, healthy FROM overwatch_nodes").fetchall() if x[0] in vis]
                        overwatch_total, overwatch_bad = len(rows_ow), sum(1 for x in rows_ow if x[1] == 0)
                    else:
                        r = conn.execute(
                            "SELECT COUNT(*), SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END) "
                            "FROM overwatch_nodes").fetchone()
                        overwatch_total = int((r[0] if r else 0) or 0)
                        overwatch_bad = int((r[1] if r else 0) or 0)
                finally:
                    conn.close()
        except Exception:
            pass

        overwatch_badge = {}
        try:
            from .. import state_overwatch as _so
            overwatch_badge = _so.badge(visible, bool(is_super or g.root_scope))
        except Exception:
            pass

        # Aegis: sensors and significant IDS alerts over 24 h (severity 1-2, muted excluded)
        aegis_sensors = aegis_online = aegis_alerts = 0
        try:
            from .. import state_aegis as _sa
            from datetime import datetime as _dt, timezone as _tz
            _now_utc = _dt.now(_tz.utc)
            for _s in _sa.sensors():
                aegis_sensors += 1
                try:
                    if (_now_utc - _dt.fromisoformat(_s['last_seen'])).total_seconds() < 180:
                        aegis_online += 1
                except (TypeError, ValueError):
                    pass
            if aegis_sensors and getattr(g, 'user_role', '') in ('admin', 'superadmin'):
                aegis_alerts = _sa.significant_count(24)
            if _spol.allow_fn():                 # the probe is not a machine of a user: out of a machine scope
                aegis_sensors = aegis_online = aegis_alerts = 0
        except Exception:
            pass

        rag_ready = False
        if hasattr(rag, 'rag_system'):
            rag_ready = rag.rag_system.is_ready

        return jsonify({
            # Server version, so the client does not have to guess capabilities from
            # whether it found a particular field in the data.
            "version": getattr(config, 'VERSION', ''),
            "issues": infra_count,
            "agent_issues": agent_count,
            "root_issues": root_count,
            "security_issues": security_count,
            "rt_issues": rt_count,
            "rt_enabled": bool(getattr(config, 'RT_CONFIG', {}).get('enabled')),
            "ai_sessions": ai_sessions_count,
            "overwatch_nodes": overwatch_total,
            "overwatch_bad": overwatch_bad,
            "overwatch": overwatch_badge,
            "aegis_sensors": aegis_sensors,
            "aegis_online": aegis_online,
            "aegis_alerts": aegis_alerts,
            "pending": 0 if _spol.allow_fn() else len(pending),
            "rag_ready": rag_ready,
            "queue_depth": service.chat_queue_depth,
            "mqtt_enabled": getattr(config, 'MQTT_ENABLED', False),
            "mqtt_connected": utils.mqtt_manager.connected if hasattr(utils, 'mqtt_manager') else False,
            "teams_enabled": getattr(config, 'TEAMS_ENABLED', False)
        })

    def _token_stats_today() -> dict:
        """435: Today's token statistics from kv_settings 'ai_token_stats'."""
        try:
            raw = state.get_setting('ai_token_stats')
            stats = json.loads(raw) if raw else {}
            today = datetime.now().strftime('%Y-%m-%d')
            d = stats.get(today, {})
            total_in = sum(v.get('in', 0) for v in stats.values())
            total_out = sum(v.get('out', 0) for v in stats.values())
            return {"today_in": d.get('in', 0), "today_out": d.get('out', 0),
                    "today_requests": d.get('requests', 0),
                    "total_in_30d": total_in, "total_out_30d": total_out}
        except Exception:
            return {}

    @bp.route('/api/dns/check', methods=['POST'])
    @requires_auth
    def api_dns_check_now():
        """408: Runs the DNS check now (admin) and returns the current record state."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        service._check_dns_records()
        try:
            raw = state.get_setting('dns_records_state')
            recs = json.loads(raw) if raw else {}
        except Exception:
            recs = {}
        return jsonify({"records": recs, "checks": getattr(config, 'DNS_CHECKS', [])})

    @bp.route('/api/webhooks/deliveries', methods=['GET'])
    @requires_auth
    def api_webhook_deliveries():
        """406: History of outbound webhook deliveries (last N)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        limit = int_param(request.args.get('limit'), 100, 1, 500)
        return jsonify({"deliveries": state.get_webhook_deliveries(limit)})

    @bp.route('/api/ai/token_stats', methods=['GET'])
    @requires_auth
    def api_ai_token_stats():
        """435: Daily AI token statistics (last 30 days)."""
        try:
            raw = state.get_setting('ai_token_stats')
            stats = json.loads(raw) if raw else {}
        except Exception:
            stats = {}
        days = [{"date": k, **v} for k, v in sorted(stats.items())]
        return jsonify({"days": days, "summary": _token_stats_today()})

    @bp.route('/api/connection/status', methods=['GET'])
    @requires_auth
    def api_connection_status():
        """Connection & server overview for the status modal."""
        import socket as _socket
        from .. import utils

        # Uptime
        uptime_str = service.get_uptime()
        uptime_secs = int((datetime.now() - service.start_time).total_seconds())

        # AI metrics
        lat_history = list(service.metrics.get("ai_latency_history", []))
        avg_lat = round(sum(lat_history) / len(lat_history), 1) if lat_history else 0

        # DB size
        db_size = 0
        try:
            db_path = getattr(state, 'DB_FILE', None)
            if db_path and os.path.exists(db_path):
                db_size = round(os.path.getsize(db_path) / 1024, 1)
        except Exception:
            pass

        # Active WebSocket clients
        ws_clients = len(service.metrics.get("active_users", set()))

        # Active issues count
        active_issues = len(state.get_active_issues())

        # MQTT status
        mqtt_host = getattr(config, 'MQTT_HOST', '')
        mqtt_port = getattr(config, 'MQTT_PORT', 1883)
        mqtt_enabled = getattr(config, 'MQTT_ENABLED', False)
        mqtt_connected = utils.mqtt_manager.connected if hasattr(utils, 'mqtt_manager') else False

        # Teams
        teams_enabled = getattr(config, 'TEAMS_ENABLED', False)

        # AI engine
        ai_url = getattr(config, 'OLLAMA_URL', '')
        ai_model = getattr(config, 'OLLAMA_MODEL', '')
        ai_backend = 'AI gateway' if config.AI_GATEWAY_ENABLED else 'OpenAI API'

        # Hostname
        try:
            server_hostname = _socket.gethostname()
        except Exception:
            server_hostname = 'unknown'

        return jsonify({
            "server": {
                "hostname": server_hostname,
                "host": getattr(config, 'WEB_HOST', '0.0.0.0'),
                "port": getattr(config, 'WEB_PORT', 5050),
                "uptime": uptime_str,
                "uptime_seconds": uptime_secs,
                "version": getattr(config, 'VERSION', '?'),
                "instance_name": getattr(config, 'INSTANCE_NAME', 'Sentinel'),
            },
            "stats": {
                "active_issues": active_issues,
                "ai_requests": service.metrics.get("ai_requests", 0),
                "ai_errors": service.metrics.get("ai_errors", 0),
                "avg_latency_s": avg_lat,
                "queue_depth": service.chat_queue_depth,
                "ws_clients": ws_clients,
                "db_size_kb": db_size,
            },
            "ai": {
                "backend": ai_backend,
                "url": ai_url,
                "model": ai_model,
                "tokens": _token_stats_today(),
            },
            "integrations": {
                "mqtt": {"enabled": mqtt_enabled, "connected": mqtt_connected,
                         "host": mqtt_host, "port": mqtt_port},
                "teams": {"enabled": teams_enabled,
                          "webhook": bool(getattr(config, 'TEAMS_WEBHOOK_URL', ''))},
            },
        })

    @bp.route('/api/sys_info', methods=['GET'])
    @requires_auth
    def api_sys_info():
        return jsonify({"html": service.render_sys_monitor_html(g.user_role)})

    @bp.route('/api/health/history', methods=['GET'])
    @requires_auth
    def api_health_history():
        days = min(int(request.args.get('days', 7)), 30)
        return jsonify({"history": state.get_health_history(days)})

    @bp.route('/api/system/errors', methods=['GET'])
    @requires_auth
    def api_system_errors():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        limit = min(int(request.args.get('limit', 50)), 200)
        return jsonify({"errors": state.get_sentinel_errors(limit)})

    # ── Prometheus Metrics ──────────────────────────────────────────────────

    @bp.route('/metrics', methods=['GET'])
    def prometheus_metrics():
        """Prometheus scrape endpoint. Auth: session or ?token=SCRAPE_TOKEN."""
        token = request.args.get('token', '')
        scrape_token = getattr(config, 'PROMETHEUS_SCRAPE_TOKEN', '')
        authed = False
        import hmac as _hmac
        if scrape_token and token and _hmac.compare_digest(str(token), str(scrape_token)):
            authed = True
        elif not authed:
            # fallback: session auth
            sess = service.get_session_data()
            if sess.get('authenticated'):
                authed = True
        if not authed:
            return Response("Unauthorized", status=401,
                            headers={"WWW-Authenticate": 'Bearer realm="Sentinel metrics"'})

        import re as _re
        def _sanitize(name):
            return _re.sub(r'[^a-zA-Z0-9_]', '_', name).strip('_')

        lines = [
            '# HELP sentinel_info Sentinel Commander instance info',
            '# TYPE sentinel_info gauge',
            f'sentinel_info{{instance="{_sanitize(getattr(config, "INSTANCE_NAME", "sentinel"))}"}} 1',
            '',
        ]

        # Active issues per channel
        issues = state.get_active_issues()
        ch_counts = {}
        for i in issues:
            ch = (i.get('channel_type') or 'unknown').lower()
            ch_counts[ch] = ch_counts.get(ch, 0) + 1
        lines += ['# HELP sentinel_active_issues_total Active issues per channel',
                  '# TYPE sentinel_active_issues_total gauge']
        for ch, cnt in ch_counts.items():
            lines.append(f'sentinel_active_issues_total{{channel="{ch}"}} {cnt}')
        lines.append('')

        # Agent status
        try:
            agents = state.get_all_agents()
            lines += ['# HELP sentinel_agent_online Agent online status (1=online, 0=offline)',
                      '# TYPE sentinel_agent_online gauge']
            for ag in agents:
                host = _sanitize(ag.get('hostname', 'unknown'))
                val = 1 if ag.get('status') == 'ONLINE' else 0
                lines.append(f'sentinel_agent_online{{host="{host}"}} {val}')
            lines.append('')
        except Exception:
            pass

        # Telemetry metrics — latest value per metric
        try:
            with sqlite3.connect(state.DB_FILE) as conn:
                c = conn.cursor()
                c.execute("""
                    SELECT t.metric, t.category, t.value
                    FROM telemetry t
                    INNER JOIN (
                        SELECT metric, MAX(rowid) as max_rid FROM telemetry
                        WHERE timestamp > datetime('now', '-2 hours')
                        GROUP BY metric
                    ) latest ON t.metric = latest.metric AND t.rowid = latest.max_rid
                """)
                rows = c.fetchall()

            by_cat = {}
            for metric, category, value in rows:
                by_cat.setdefault(category, []).append((metric, value))

            for category, items in by_cat.items():
                cat_s = _sanitize(category.lower())
                prom_name = f'sentinel_telemetry_{cat_s}'
                lines += [f'# HELP {prom_name} Telemetry metrics — {category}',
                          f'# TYPE {prom_name} gauge']
                for metric, value in items:
                    try:
                        fval = float(value)
                    except (TypeError, ValueError):
                        continue
                    parts = metric.split('.', 1)
                    m_type = _sanitize(parts[0])
                    m_host = _sanitize(parts[1]) if len(parts) > 1 else 'unknown'
                    lines.append(f'{prom_name}{{type="{m_type}",host="{m_host}"}} {fval}')
                lines.append('')
        except Exception as e:
            logger.error(f"Prometheus telemetry error: {e}")

        return Response('\n'.join(lines) + '\n',
                        content_type='text/plain; version=0.0.4; charset=utf-8')

    @bp.route('/api/dashboard', methods=['GET'])
    @requires_auth
    def api_dashboard():
        # ROOT (root access) is visible to admin and superadmin — previously superadmin only.
        is_super = (g.user_role in ('admin', 'superadmin'))
        active = state.get_active_issues(include_snoozed=True)
        visible = [i for i in active if i.get("key") not in service.ignored_issues]

        infra_c = security_c = agent_c = root_c = 0
        for i in visible:
            ch = i.get('channel_type', '').lower()
            key = i.get('key', '')
            if ch == 'security': security_c += 1
            elif ch == 'root': root_c += 1 if (is_super or g.root_scope) else 0
            elif key.startswith('AGENT|'): agent_c += 1
            else: infra_c += 1

        agents = [a for a in state.get_all_agents()
                  if not a['hostname'].startswith('sentinel-hw-')
                  and not a['hostname'].startswith('sentinel-alert')]
        agents_online = sum(1 for a in agents if a.get('status') == 'ONLINE')

        m = service.get_detailed_metrics()
        ai_lat = m.get('ai_lat', 'N/A')
        ai_req = service.metrics.get('ai_requests', 0)

        sparklines = []
        try:
            with sqlite3.connect(state.DB_FILE) as _sc:
                _c = _sc.cursor()
                _c.execute("""
                    SELECT metric, value FROM telemetry t
                    INNER JOIN (
                        SELECT metric as m, MAX(rowid) as mr FROM telemetry
                        WHERE metric LIKE 'temp.%' AND timestamp > datetime('now','-2 hours')
                        GROUP BY metric ORDER BY value DESC LIMIT 6
                    ) top ON t.metric = top.m AND t.rowid = top.mr
                """)
                top_metrics = [r[0] for r in _c.fetchall()]
                from .. import scope_policy as _sp2
                for metric in top_metrics:
                    hist = state.get_metric_history(metric, limit=20)
                    if hist:
                        host = metric.split('.', 1)[1] if '.' in metric else metric
                        if not _sp2.allow_row(host):
                            continue
                        sparklines.append({"host": host, "history": hist,
                                           "latest": hist[-1], "metric": metric})
        except Exception:
            pass

        from .. import scope_policy as _sp3
        if _sp3.allow_fn():            # a machine scope: what is shown is built from their findings only
            _plug = {}
            for i in visible:
                b = _plug.setdefault(i.get('plugin_name') or 'unknown', {"plugin": i.get('plugin_name') or 'unknown', "active": 0, "today": 0, "total": 0, "resolved_30d": 0, "last_seen": ""})
                b["active"] += 1; b["total"] += 1; b["last_seen"] = max(b["last_seen"], str(i.get('last_seen') or ''))
            _top_plugins = sorted(_plug.values(), key=lambda x: -x["active"])[:5]
            _recent = [x for x in state.get_recent_issues(80) if _sp3.item_ok(x)][:8]
            _pending = 0
        else:
            _top_plugins, _recent, _pending = state.get_plugin_stats()[:5], state.get_recent_issues(8), len(state.get_pending_actions())
        return jsonify({
            "issues": {
                "total": len(visible),
                "infra": infra_c,
                "agent": agent_c,
                "security": security_c,
                "root": root_c,
                "snoozed": state.get_snoozed_count(),
            },
            "agents": {
                "online": agents_online,
                "offline": len(agents) - agents_online,
                "total": len(agents),
            },
            "pending_actions": _pending,
            "ai_queue": state.get_queue_depth(),
            "ai_latency": ai_lat,
            "ai_requests": ai_req,
            "top_plugins": _top_plugins,
            "recent_issues": _recent,
            "uptime": service.get_uptime(),
            "cpu_pct": m.get('cpu_pct', 0),
            "ram_pct": m.get('ram_pct', 0),
            "disk_pct": m.get('disk_root', {}).get('pct', 0),
            "version": config.VERSION,
            "sparklines": sparklines,
        })

    # ── 359: Security headers check ─────────────────────────────────────────────

    @bp.route('/api/admin/security_check', methods=['GET'])
    @requires_auth
    def api_admin_security_check():
        """359: Verify own CSP, HSTS, X-Frame-Options, and other security headers."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        import urllib.request as _ur
        results = []
        try:
            _base = f"http://127.0.0.1:{getattr(config, 'WEB_PORT', 5050)}"
            _req = _ur.Request(f"{_base}/", headers={
                "Cookie": request.headers.get("Cookie", ""),
                config.SELF_CHECK_HEADER: "1"})
            _resp = _ur.urlopen(_req, timeout=5)
            _headers = dict(_resp.headers)
        except Exception:
            # Fall back to checking current response headers
            _headers = {}
        # Merge with current request's response headers via a test approach
        checks = [
            ("Content-Security-Policy", "csp",
             lambda h: bool(h.get("Content-Security-Policy")),
             "Missing CSP header"),
            ("Strict-Transport-Security", "hsts",
             lambda h: bool(h.get("Strict-Transport-Security")),
             "Missing HSTS header (only relevant with HTTPS)"),
            ("X-Frame-Options", "x_frame",
             lambda h: bool(h.get("X-Frame-Options")),
             "Missing X-Frame-Options"),
            ("X-Content-Type-Options", "xcto",
             lambda h: h.get("X-Content-Type-Options", "").lower() == "nosniff",
             "X-Content-Type-Options should be 'nosniff'"),
            ("Referrer-Policy", "referrer",
             lambda h: bool(h.get("Referrer-Policy")),
             "Missing Referrer-Policy"),
        ]
        # Also check app's after_request headers
        from flask import current_app as _app
        _test_headers = {}
        for rule in _app.after_request_funcs.get(None, []):
            try:
                from flask import Response as _R
                _fake = _R()
                _updated = rule(_fake)
                if _updated:
                    for k, v in _updated.headers:
                        _test_headers[k] = v
            except Exception:
                pass
        _all_headers = {**_headers, **_test_headers}
        for header_name, key, check_fn, msg in checks:
            ok = check_fn(_all_headers)
            results.append({
                "header": header_name,
                "key": key,
                "present": bool(_all_headers.get(header_name)),
                "value": _all_headers.get(header_name, ""),
                "ok": ok,
                "warning": None if ok else msg,
            })
        score = sum(1 for r in results if r["ok"])
        return jsonify({
            "results": results,
            "score": score,
            "max_score": len(results),
            "grade": "A" if score == len(results) else ("B" if score >= len(results) - 1 else "C"),
        })

    # ── 339: Timezone display config ─────────────────────────────────────────────

    @bp.route('/api/timezone/convert', methods=['POST'])
    @requires_auth
    def api_timezone_convert():
        """339: Convert a UTC timestamp to the configured DISPLAY_TZ timezone."""
        d = request.json or {}
        ts = d.get('timestamp', '').strip()
        tz_name = d.get('tz', '') or getattr(config, 'DISPLAY_TZ', '') or 'UTC'
        if not ts:
            return jsonify({"error": "timestamp required"}), 400
        try:
            from datetime import datetime as _dt, timezone as _tz
            # Parse ISO timestamp
            if ts.endswith('Z'):
                ts = ts[:-1] + '+00:00'
            dt = _dt.fromisoformat(ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=_tz.utc)
            try:
                import pytz as _pytz
                local_tz = _pytz.timezone(tz_name)
                local_dt = dt.astimezone(local_tz)
            except ImportError:
                # Fallback: just return UTC
                local_dt = dt
                tz_name = 'UTC'
            return jsonify({
                "original": ts,
                "converted": local_dt.strftime('%Y-%m-%d %H:%M:%S %Z'),
                "iso": local_dt.isoformat(),
                "tz": tz_name,
            })
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @bp.route('/api/timezone/info', methods=['GET'])
    @requires_auth
    def api_timezone_info():
        """339: Return current DISPLAY_TZ config."""
        tz = getattr(config, 'DISPLAY_TZ', '') or 'UTC'
        available = []
        try:
            import pytz as _pytz
            available = list(_pytz.all_timezones[:50])  # first 50 for UI picker
        except ImportError:
            pass
        return jsonify({"display_tz": tz, "available_timezones": available})

    @bp.route('/api/admin/log_level', methods=['GET', 'POST'])
    @requires_auth
    def api_admin_log_level():
        """338: Reads or changes the log level at runtime."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        root_logger = logging.getLogger()
        if request.method == 'GET':
            return jsonify({"level": logging.getLevelName(root_logger.level),
                            "levels": ["DEBUG", "INFO", "WARNING", "ERROR"]})
        level_str = (request.json or {}).get('level', '').upper()
        if level_str not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            return jsonify({"error": "Invalid level"}), 400
        root_logger.setLevel(level_str)
        logging.getLogger('sentinel').setLevel(level_str)
        service.log_event("log_level_change", f"Log level → {level_str}", user=g.username)
        return jsonify({"status": "ok", "level": level_str})

    # ── Added endpoints (re-added after merge) ────────────────────────────

    @bp.route('/api/admin/db_stats', methods=['GET'])
    @requires_auth
    def api_admin_db_stats():
        """300: DB statistics — size + record counts."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            db_path = getattr(state, 'DB_FILE', None)
            db_size_kb = round(os.path.getsize(db_path) / 1024, 1) if db_path and os.path.exists(db_path) else 0
            conn = state._get_conn()
            counts = {}
            for tbl in ('problems', 'issue_history', 'telemetry', 'sentinel_errors', 'actions'):
                try:
                    counts[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                except Exception:
                    counts[tbl] = 0
            conn.close()
            return jsonify({"db_size_kb": db_size_kb, "counts": counts,
                            "retention_days": getattr(config, 'DB_RETENTION_DAYS', 2)})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
