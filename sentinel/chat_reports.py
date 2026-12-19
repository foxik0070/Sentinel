"""Periodic reports, heartbeat/DNS checks, health snapshot and escalation rules of ChatService."""
import logging
from datetime import datetime
from datetime import timezone
import json
import time
from . import config
from . import state

logger = logging.getLogger("sentinel.chat")


class ReportsMixin:
    """Methods of ChatService: reports group (moved unchanged)."""

    def _send_daily_report(self):
        """Builds the daily summary and sends it via the configured integrations."""
        try:
            active = state.get_active_issues()
            agents = state.get_all_agents()
            online_agents = [a for a in agents if a.get('status') == 'ONLINE']
            offline_agents = [a for a in agents if a.get('status') != 'ONLINE' and not a.get('ignore_offline')]
            today_str = datetime.now().strftime('%Y-%m-%d')
            instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')

            # Counts per channel
            ch_counts: dict = {}
            plugin_counts: dict = {}
            top_hosts: dict = {}
            for i in active:
                ch = i.get('channel_type', 'unknown').upper()
                ch_counts[ch] = ch_counts.get(ch, 0) + 1
                pl = i.get('plugin_name', 'unknown')
                plugin_counts[pl] = plugin_counts.get(pl, 0) + 1
                h = i.get('host', 'unknown')
                top_hosts[h] = top_hosts.get(h, 0) + 1

            top_plugins = sorted(plugin_counts.items(), key=lambda x: -x[1])[:5]
            top_h = sorted(top_hosts.items(), key=lambda x: -x[1])[:5]

            # Build the message
            lines = [
                f"📊 Sentinel denní report — {today_str}",
                f"Instance: {instance}",
                "",
                f"🔔 Aktivní alertů: {len(active)} | Agentů: {len(online_agents)} online / {len(offline_agents)} offline",
            ]
            if ch_counts:
                lines.append("Kanály: " + " | ".join(f"{k}: {v}" for k, v in sorted(ch_counts.items())))
            if top_plugins:
                lines.append("Top pluginy: " + ", ".join(f"{p}({c})" for p, c in top_plugins))
            if top_h:
                lines.append("Top hosté: " + ", ".join(f"{h}({c})" for h, c in top_h))
            if offline_agents:
                offline_names = ", ".join(a['hostname'] for a in offline_agents[:8])
                if len(offline_agents) > 8:
                    offline_names += f" (+{len(offline_agents)-8})"
                lines.append(f"⚠️ Offline: {offline_names}")

            msg = "\n".join(lines)
            self._send_notification("daily_report", "report", "sentinel", msg, kind="report:daily")
            logger.info(f"Daily report sent: {len(active)} active issues, {len(offline_agents)} offline agents")
        except Exception as e:
            logger.error(f"Daily report error: {e}")

    _last_health_snap_hour = -1

    _last_self_monitor_ts = 0

    _last_weekly_report_date = None

    def _check_heartbeat_urls(self):
        """407: Ping HEARTBEAT_URLS; create issue on failure, resolve on success.
        409: Also check SSL certificate expiry for HTTPS URLs.
        """
        hb_urls = getattr(config, 'HEARTBEAT_URLS', [])
        if not hb_urls:
            return
        import urllib.request as _ur
        import ssl as _ssl_mod
        import socket as _sock
        for entry in hb_urls:
            if not isinstance(entry, dict):
                continue
            name = entry.get('name', 'heartbeat')
            url = entry.get('url', '').strip()
            timeout = int(entry.get('timeout_s', 10))
            if not url:
                continue
            issue_key = f"HEARTBEAT|{name}"
            try:
                req = _ur.Request(url, method='GET')
                resp = _ur.urlopen(req, timeout=timeout)
                if resp.status < 400:
                    state.resolve_problem(issue_key)
                else:
                    state.save_problem(issue_key, {
                        "status": "active", "channel_type": "infra", "host": name,
                        "last_line": f"Heartbeat URL '{url}' returned HTTP {resp.status}",
                        "plugin_name": "heartbeat_monitor",
                        "last_seen": datetime.now(timezone.utc).isoformat(), "missing_count": 0,
                    })
            except Exception as e:
                state.save_problem(issue_key, {
                    "status": "active", "channel_type": "infra", "host": name,
                    "last_line": f"Heartbeat URL '{url}' unreachable: {e}",
                    "plugin_name": "heartbeat_monitor",
                    "last_seen": datetime.now(timezone.utc).isoformat(), "missing_count": 0,
                })
            # 409: SSL certificate expiry check for HTTPS URLs
            if url.startswith('https://'):
                ssl_key = f"SSL_EXPIRY|{name}"
                try:
                    import urllib.parse as _up
                    parsed = _up.urlparse(url)
                    host = parsed.hostname or ''
                    port = parsed.port or 443
                    ctx = _ssl_mod.create_default_context()
                    with _sock.create_connection((host, port), timeout=timeout) as raw:
                        with ctx.wrap_socket(raw, server_hostname=host) as s:
                            cert = s.getpeercert()
                            expire_str = cert.get('notAfter', '')
                            from datetime import datetime as _dt
                            expire_dt = _dt.strptime(expire_str, '%b %d %H:%M:%S %Y %Z')
                            days_left = (expire_dt - _dt.utcnow()).days
                            if days_left <= 14:
                                state.save_problem(ssl_key, {
                                    "status": "active", "channel_type": "security", "host": name,
                                    "last_line": f"SSL cert for '{host}' expires in {days_left} days ({expire_str})",
                                    "plugin_name": "ssl_expiry_check",
                                    "last_seen": datetime.now(timezone.utc).isoformat(), "missing_count": 0,
                                })
                            else:
                                state.resolve_problem(ssl_key)
                except Exception as _se:
                    logger.debug(f"ssl_expiry_check {name}: {_se}")

    def _check_dns_records(self):
        """408: Check resolvability + changes of A/MX records of key domains.

        Resolving failure → issue DNS_FAIL|domain (high).
        Record change against last time → issue DNS_CHANGE|domain (medium) — may
        indicate a legitimate migration, but also a hijack; after confirmation resolve is enough.
        """
        checks = getattr(config, 'DNS_CHECKS', [])
        if not checks:
            return
        try:
            import dns.resolver as _dnsres
        except ImportError:
            logger.warning("DNS_CHECKS configured, but dnspython is missing — pip install dnspython")
            return
        try:
            raw = state.get_setting('dns_records_state')
            known = json.loads(raw) if raw else {}
        except Exception:
            known = {}

        resolver = _dnsres.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 8
        changed = False

        # Control domain — tells "the resolver does not work" (do not report domains)
        # from "a specific domain SERVFAILs" (report)
        resolver_ok = None
        def _resolver_works():
            nonlocal resolver_ok
            if resolver_ok is None:
                try:
                    resolver.resolve('a.root-servers.net', 'A')
                    resolver_ok = True
                except Exception:
                    resolver_ok = False
            return resolver_ok

        for chk in checks:
            domain = (chk.get('domain') or '').strip() if isinstance(chk, dict) else str(chk).strip()
            if not domain:
                continue
            rtypes = chk.get('types', ['A']) if isinstance(chk, dict) else ['A']
            for rtype in rtypes:
                rtype = str(rtype).upper()
                key = f"DNS_FAIL|{domain}|{rtype}"
                state_key = f"{domain}/{rtype}"
                try:
                    answers = resolver.resolve(domain, rtype)
                    records = sorted(str(r).lower() for r in answers)
                except (_dnsres.NXDOMAIN, _dnsres.NoAnswer) as e:
                    state.save_problem(key, {
                        "status": "active", "channel_type": "infra", "host": domain,
                        "plugin_name": "dns_monitor", "severity": "high",
                        "last_line": f"DNS {rtype} pro {domain} neresolvuje: {type(e).__name__}",
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                    })
                    continue
                except Exception as e:
                    # SERVFAIL/timeout: if the control domain resolves, this specific domain
                    # is broken — report; otherwise the resolver is down — stay quiet
                    if _resolver_works():
                        state.save_problem(key, {
                            "status": "active", "channel_type": "infra", "host": domain,
                            "plugin_name": "dns_monitor", "severity": "high",
                            "last_line": (f"DNS {rtype} pro {domain} selhává "
                                          f"({type(e).__name__}), ostatní domény resolvují"),
                            "last_seen": datetime.now(timezone.utc).isoformat(),
                        })
                    else:
                        logger.debug(f"dns_check {domain}/{rtype}: resolver down ({e})")
                    continue

                # Resolves → resolve a possible FAIL issue
                state.resolve_problem(key, reason='source_recovered')

                prev = known.get(state_key)
                if prev is not None and prev != records:
                    state.save_problem(f"DNS_CHANGE|{domain}|{rtype}", {
                        "status": "active", "channel_type": "infra", "host": domain,
                        "plugin_name": "dns_monitor", "severity": "medium",
                        "last_line": (f"DNS {rtype} záznam {domain} se změnil: "
                                      f"{', '.join(prev[:3])} → {', '.join(records[:3])}"),
                        "last_seen": datetime.now(timezone.utc).isoformat(),
                    })
                if prev != records:
                    known[state_key] = records
                    changed = True

        if changed:
            try:
                state.set_setting('dns_records_state', json.dumps(known))
            except Exception as e:
                logger.debug(f"dns_state save: {e}")

    def _run_self_monitor_webhook(self):
        url = getattr(config, 'SELF_MONITOR_WEBHOOK', '')
        interval = int(getattr(config, 'SELF_MONITOR_INTERVAL', 300))
        if not url:
            return
        now_ts = time.time()
        if now_ts - self.__class__._last_self_monitor_ts < interval:
            return
        self.__class__._last_self_monitor_ts = now_ts
        try:
            m = self.get_detailed_metrics()
            active = state.get_active_issues()
            agents = state.get_all_agents()
            payload = {
                "instance": getattr(config, 'INSTANCE_NAME', 'Sentinel'),
                "version": getattr(config, 'VERSION', '?'),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "health_score": max(0, 100 - len(active)*2 - m['cpu_pct']//5 - m['ram_pct']//5),
                "active_issues": len(active),
                "agents_online": sum(1 for a in agents if a.get('status') == 'ONLINE'),
                "agents_total": len(agents),
                "cpu_pct": m['cpu_pct'],
                "ram_pct": m['ram_pct'],
            }
            import urllib.request as _ur
            req = _ur.Request(url, data=json.dumps(payload).encode(),
                              headers={"Content-Type": "application/json"}, method='POST')
            _ur.urlopen(req, timeout=5)
            logger.debug(f"self_monitor webhook sent to {url}")
        except Exception as e:
            logger.debug(f"self_monitor_webhook error: {e}")

    def _send_weekly_report(self):
        try:
            active = state.get_active_issues()
            agents = state.get_all_agents()
            offline_agents = [a for a in agents if a.get('status') != 'ONLINE' and not a.get('ignore_offline')]
            # Top recurring issues (occurrence_count)
            top_recurring = sorted(active, key=lambda i: -(i.get('occurrence_count') or 1))[:5]
            # SLA breaches
            sla_rules = getattr(config, 'SLA_RULES', {})
            sla_breach = []
            now_utc = datetime.now(timezone.utc)
            for i in active:
                ch = (i.get('channel_type') or '').lower()
                if ch in sla_rules:
                    try:
                        fs = datetime.fromisoformat(i.get('first_seen') or i.get('last_seen', ''))
                        if fs.tzinfo is None: fs = fs.replace(tzinfo=timezone.utc)
                        if (now_utc - fs).total_seconds() / 3600 > sla_rules[ch]:
                            sla_breach.append(i)
                    except Exception: pass
            lines = [
                f"📋 Sentinel týdenní report — {now_utc.strftime('%Y-%m-%d')}",
                f"Instance: {getattr(config, 'INSTANCE_NAME', 'Sentinel')}",
                "",
                f"📊 Aktivní alertů: {len(active)} | Agentů offline: {len(offline_agents)}",
                f"⏰ SLA violations: {len(sla_breach)}",
            ]
            if top_recurring:
                lines.append("🔁 Nejčastější issues:")
                for i in top_recurring:
                    occ = i.get('occurrence_count', 1)
                    lines.append(f"  ×{occ} [{i.get('plugin_name','?')}] {i.get('host','?')}: {(i.get('last_line',''))[:60]}")
            if offline_agents:
                lines.append("⚠️ Offline agenti: " + ", ".join(a['hostname'] for a in offline_agents[:10]))
            self._send_notification("weekly_report", "report", "sentinel", "\n".join(lines), kind="report:weekly")
            logger.info(f"Weekly report sent: {len(active)} issues, {len(sla_breach)} SLA breaches")
        except Exception as e:
            logger.error(f"_send_weekly_report: {e}")

    def _save_health_snapshot(self):
        now = datetime.now()
        if now.hour == self.__class__._last_health_snap_hour:
            return
        self.__class__._last_health_snap_hour = now.hour
        try:
            m = self.get_detailed_metrics()
            active = state.get_active_issues()
            agents = state.get_all_agents()
            online = sum(1 for a in agents if a.get('status') == 'ONLINE')
            score = max(0, 100 - (len(active) * 2) - (m['cpu_pct'] // 5) - (m['ram_pct'] // 5))
            state.save_health_snapshot(score, len(active), online, len(agents))
        except Exception as e:
            logger.debug(f"_save_health_snapshot: {e}")

    def _run_escalation_rules(self):
        """Escalates issues that have been active longer than N hours per config.yaml escalation_rules."""
        rules = getattr(config, 'ESCALATION_RULES', [])
        if not rules:
            return
        try:
            active = state.get_active_issues()
            now_utc = datetime.now(timezone.utc)
            for issue in active:
                # Skip acknowledged, snoozed and AUTOFAIL
                if issue.get('acknowledged_by') or issue.get('key', '').startswith('AUTOFAIL|'):
                    continue
                first_seen_str = issue.get('first_seen') or issue.get('last_seen', '')
                if not first_seen_str:
                    continue
                try:
                    fs = datetime.fromisoformat(first_seen_str)
                    if fs.tzinfo is None:
                        fs = fs.replace(tzinfo=timezone.utc)
                    age_hours = (now_utc - fs).total_seconds() / 3600
                except Exception:
                    continue
                ch = (issue.get('channel_type') or '').lower()
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    after_h = float(rule.get('after_hours', 24))
                    rule_channels = [c.strip().lower() for c in str(rule.get('channels', '*')).split(',')]
                    target_sev = rule.get('severity', 'high')
                    if age_hours >= after_h and ('*' in rule_channels or ch in rule_channels):
                        cur_sev = (issue.get('severity') or '').lower()
                        sev_order = {'': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
                        if sev_order.get(cur_sev, 0) < sev_order.get(target_sev, 3):
                            state.set_issue_severity(issue['key'], target_sev)
                            # 499: the escalation carries context — mainly what has already
                            # been tried and did not work. A bare "active 26h → HIGH"
                            # does not help whoever takes over the problem.
                            try:
                                from . import escalation, ai_profiles
                                _prof = ai_profiles.for_task('summarize')
                                msg = escalation.build(
                                    state, issue, age_hours, target_sev,
                                    ask_ai=lambda p: self.execute_ollama(
                                        p, num_ctx=_prof['num_ctx'],
                                        max_tokens=_prof['max_tokens'],
                                        temperature=_prof['temperature']))
                            except Exception as _ee:
                                logger.error(f"[escalation] context failed, sending a bare message: {_ee}")
                                msg = (
                                    f"⚠️ Eskalace: [{ch.upper()}] {issue.get('host','?')} — "
                                    f"'{(issue.get('last_line',''))[:80]}' "
                                    f"aktivní {age_hours:.1f}h → priorita {target_sev.upper()}"
                                )
                            # throttle is per key: a constant "escalation" meant that
                            # only the FIRST escalation was sent per hour. And since the
                            # severity is already raised, the condition no longer holds next time → the other
                            # escalations were never sent. The key must be per issue.
                            self._send_notification(f"escalation_{issue['key']}", ch,
                                                    issue.get('host', 'sentinel'), msg,
                                                    severity=target_sev)
                            logger.info(f"[escalation] {issue['key']} → {target_sev} ({age_hours:.1f}h)")
                            break  # Only one rule per issue per cycle
        except Exception as e:
            logger.error(f"_run_escalation_rules error: {e}")
