"""Issue routes: delete/unignore, history, snooze and suppress rules, AI analysis, runbooks."""
import base64
import logging
from datetime import datetime
from flask import request, jsonify, g
from ..auth import requires_auth
from .. import (state, config, ai_guard)

logger = logging.getLogger("sentinel.chat")
from .issues_helpers import (_channel_label_html)


def register(bp, service):
    @bp.route('/api/issues/<key_b64>/delete', methods=['DELETE'])
    @requires_auth
    def api_issue_delete(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            k = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        state.delete_problem(k, resolved_by=g.username)
        service.log_event("issue_delete", f"Deleted issue: {k}", user=g.username)
        return jsonify({"status": "ok"})

    # A second definition of /ignore (POST) used to be here too — same path, only a different
    # function name. Werkzeug takes the first registered one, so it was dead code
    # that moreover did NOT delete the record. Removed.

    @bp.route('/api/issues/<key_b64>/ignore', methods=['DELETE'])
    @requires_auth
    def api_issue_unignore(key_b64):
        """Cancel ignoring. The issue reappears when the detector reports it."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            k = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        state.remove_ignored(k)
        service.ignored_issues.discard(k)
        service.log_event("issue_unignore", f"{k} watched again by user {g.username}")
        return jsonify({"status": "ok", "ignored": False})

    @bp.route('/api/issues/ignored', methods=['GET'])
    @requires_auth
    def api_issues_ignored_list():
        """What is ignored — so it can be traced back and cancelled."""
        from .. import scope_policy
        return jsonify({"ignored": [i for i in state.list_ignored() if scope_policy.key_ok(i.get("key", ""))]})

    @bp.route('/api/digest/changes', methods=['GET'])
    @requires_auth
    def api_digest_changes():
        """What changed in the last N hours (1 to 720, default 24): findings opened and closed, machines that joined
        or went quiet. Only what the caller may see."""
        from .. import digest_changes
        try:
            hours = int(request.args.get('hours', 24))
        except (TypeError, ValueError):
            hours = 24
        return jsonify(digest_changes.changes(hours))

    @bp.route('/api/issues/history', methods=['GET'])
    @requires_auth
    def api_issues_history():
        q = request.args.get('q', '').strip()
        host = request.args.get('host', '').strip()
        channel = request.args.get('channel', '').strip()
        days = min(int(request.args.get('days', 30)), 365)
        limit = min(int(request.args.get('limit', 100)), 500)
        try:
            conn = state._get_conn()
            # Resolved issues from issue_history
            h_where = ["resolved_at > datetime('now', ?)"]
            h_params = [f'-{days} days']
            if q:
                h_where.append("(last_line LIKE ? OR key LIKE ? OR host LIKE ?)")
                h_params += [f'%{q}%', f'%{q}%', f'%{q}%']
            if host:
                h_where.append("host = ?")
                h_params.append(host)
            if channel:
                h_where.append("channel_type = ?")
                h_params.append(channel)

            # Active issues from problems — uses indexed columns
            p_where = ["last_seen > datetime('now', ?)"]
            p_params = [f'-{days} days']
            if q:
                p_where.append("(last_line LIKE ? OR key LIKE ? OR host LIKE ?)")
                p_params += [f'%{q}%', f'%{q}%', f'%{q}%']
            if host:
                p_where.append("host = ?")
                p_params.append(host)
            if channel:
                p_where.append("channel_type = ?")
                p_params.append(channel)

            sql = (
                f"SELECT key, channel_type, host, plugin_name, last_line, last_seen, resolved_at, 'resolved' AS issue_status, resolve_reason, resolved_by, NULL AS severity "
                f"FROM issue_history WHERE {' AND '.join(h_where)} "
                f"UNION ALL "
                f"SELECT key, channel_type, host, plugin_name, last_line, last_seen, NULL, 'active', NULL, NULL, severity "
                f"FROM problems WHERE {' AND '.join(p_where)} "
                f"ORDER BY last_seen DESC LIMIT ?"
            )
            rows = conn.execute(sql, h_params + p_params + [limit]).fetchall()
            conn.close()
            cols = ['key', 'channel_type', 'host', 'plugin_name', 'last_line', 'last_seen', 'resolved_at', 'issue_status', 'resolve_reason', 'resolved_by', 'severity']
            from sentinel.user_notify import derive_severity
            items = [dict(zip(cols, r)) for r in rows]
            from .. import scope_policy
            items = [it for it in items if scope_policy.item_ok(it)]
            rows = items
            for it in items:
                # Effective severity, the same rule notifications use (an
                # empty DB column is derived from the channel).
                if it['issue_status'] == 'active':
                    it['severity'] = derive_severity(it['channel_type'], it['severity'])
            return jsonify({"items": items, "count": len(rows)})
        except Exception as e:
            return jsonify({"error": str(e), "items": []}), 500

    @bp.route('/api/snooze/rules', methods=['GET'])
    @requires_auth
    def api_snooze_rules_get():
        return jsonify({"rules": state.get_snooze_rules()})

    @bp.route('/api/snooze/rules', methods=['POST'])
    @requires_auth
    def api_snooze_rules_add():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        name = d.get('name', '').strip()
        channels = d.get('channels', '*').strip() or '*'
        days = d.get('days', '*').strip() or '*'
        hosts = d.get('hosts', '').strip() or None
        try:
            start_h = int(d.get('start_hour', 0))
            end_h   = int(d.get('end_hour', 6))
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid hours"}), 400
        if not name:
            return jsonify({"error": "Name required"}), 400
        if not (0 <= start_h <= 23 and 0 <= end_h <= 23):
            return jsonify({"error": "Hours must be 0-23"}), 400
        ok = state.add_snooze_rule(name, channels, start_h, end_h, days, hosts)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/snooze/rules/<int:rule_id>', methods=['DELETE'])
    @requires_auth
    def api_snooze_rules_delete(rule_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_snooze_rule(rule_id)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/snooze/rules/<int:rule_id>/toggle', methods=['POST'])
    @requires_auth
    def api_snooze_rules_toggle(rule_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        enabled = bool((request.json or {}).get('enabled', True))
        ok = state.toggle_snooze_rule(rule_id, enabled)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/suppress/rules', methods=['GET'])
    @requires_auth
    def api_suppress_rules_get():
        try:
            conn = state._get_conn()
            rows = conn.execute(
                "SELECT id, host_pattern, plugin_pattern, reason, created_by, created_at, expires_at "
                "FROM suppress_rules ORDER BY created_at DESC"
            ).fetchall()
            conn.close()
            cols = ['id', 'host_pattern', 'plugin_pattern', 'reason', 'created_by', 'created_at', 'expires_at']
            return jsonify({"rules": [dict(zip(cols, r)) for r in rows]})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/suppress/rules', methods=['POST'])
    @requires_auth
    def api_suppress_rules_add():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.get_json(silent=True) or {}
        host_pattern = d.get('host_pattern', '*').strip() or '*'
        plugin_pattern = d.get('plugin_pattern', '*').strip() or '*'
        reason = d.get('reason', '').strip()[:200]
        expires_at = d.get('expires_at', None)
        try:
            conn = state._get_conn()
            conn.execute(
                "INSERT INTO suppress_rules (host_pattern, plugin_pattern, reason, created_by, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (host_pattern, plugin_pattern, reason, g.username, expires_at or None)
            )
            conn.commit()
            conn.close()
            service.log_event("suppress_rule_add", f"{host_pattern} / {plugin_pattern}", user=g.username)
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/suppress/rules/<int:rule_id>', methods=['DELETE'])
    @requires_auth
    def api_suppress_rules_delete(rule_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            conn = state._get_conn()
            conn.execute("DELETE FROM suppress_rules WHERE id = ?", (rule_id,))
            conn.commit()
            conn.close()
            service.log_event("suppress_rule_delete", f"id={rule_id}", user=g.username)
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    # ── AI Analysis ─────────────────────────────────────────────────────────

    @bp.route('/api/analyze/active_issues', methods=['POST'])
    @requires_auth
    def api_analyze_active_issues():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        channel = (request.json or {}).get('channel', None)
        all_active = state.get_active_issues()
        # Filter by channel if provided
        if channel:
            ch_map = {'infra': lambda i: not i.get('key','').startswith('AGENT|') and (i.get('channel_type','') or '').lower() not in ('security','root'),
                      'agent': lambda i: i.get('key','').startswith('AGENT|'),
                      'security': lambda i: (i.get('channel_type','') or '').lower() == 'security',
                      'root': lambda i: (i.get('channel_type','') or '').lower() == 'root'}
            fn = ch_map.get(channel)
            active = [i for i in all_active if fn(i)] if fn else all_active
        else:
            active = all_active
        if not active:
            return jsonify({"reply": "Žádné aktivní issues k analýze."})
        channel_label = {'infra': 'Infrastruktura', 'agent': 'Agenti', 'security': 'Security', 'root': 'Root'}.get(channel, 'Všechny kategorie')

        # 156: Per-host history context — for each unique host, fetch last 3 resolved issues
        unique_hosts = list({i.get('host') for i in active[:50] if i.get('host') and i.get('host') != 'unknown'})[:10]
        host_history = {}
        if unique_hosts:
            try:
                conn = state._get_conn()
                for h in unique_hosts:
                    rows = conn.execute(
                        "SELECT plugin_name, last_line, resolved_at FROM issue_history "
                        "WHERE host=? ORDER BY resolved_at DESC LIMIT 3", (h,)
                    ).fetchall()
                    if rows:
                        host_history[h] = [f"  [{r[0]}] {(r[1] or '')[:80]} ({(r[2] or '')[:10]})" for r in rows]
                conn.close()
            except Exception:
                pass

        lines = []
        for i in active[:50]:  # max 50
            ch = (i.get('channel_type') or 'GENERAL').upper()
            pl = i.get('plugin_name') or '?'
            host = i.get('host') or '?'
            msg = (i.get('last_line') or '')[:120]
            occ = i.get('occurrence_count', 1)
            occ_str = f" (×{occ})" if occ and occ > 1 else ""
            lines.append(f"[{ch}][{pl}] {host}: {msg}{occ_str}")
        issues_text = "\n".join(lines)
        prompt = (
            f"Jsi senior sysadmin. Analyzuj níže uvedený seznam {len(active)} aktivních alertů "
            f"z monitorovacího systému Sentinel (kategorie: {channel_label}).\n\n"
            f"Pro každou skupinu podobných problémů navrhni jeden konkrétní akční krok. "
            f"Identifikuj nejkritičtější problém. Odpověz strukturovaně, max 300 slov.\n\n"
            f"ALERTY:\n{ai_guard.untrusted(issues_text, 'seznam alertů', max_len=8000)}" +
            (("\n\nHISTORIE HOSTŮ (posledně vyřešené issues):\n" +
              ai_guard.untrusted("\n".join(f"{h}:\n" + "\n".join(v) for h, v in host_history.items()),
                                 "historie issues"))
             if host_history else "")
        )
        try:
            reply = service.execute_ollama(prompt, num_ctx=4096, max_tokens=600)
            instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
            header = (
                f"<div style='margin-bottom:10px; padding-bottom:8px; border-bottom:1px solid var(--border);'>"
                f"<small style='color:var(--text-muted); text-transform:uppercase;'><span data-i18n='batch_ai_btn'>AI Souhrn</span> — {_channel_label_html(channel, channel_label)} · {len(active)} <span data-i18n='sv_alerts_count'>alertů</span> · {instance}</small>"
                f"</div>"
            )
            return jsonify({"reply": header + reply.replace('\n', '<br>')})
        except Exception as e:
            logger.error(f"analyze_active_issues error: {e}")
            return jsonify({"reply": f"Chyba AI: {e}"}), 500

    # ── AI Trend Report ─────────────────────────────────────────────────────

    @bp.route('/api/analyze/trend_report', methods=['POST'])
    @requires_auth
    def api_analyze_trend():
        days = min(int((request.json or {}).get('days', 7)), 30)
        try:
            conn = state._get_conn()
            # Top plugins over N days
            rows_plugin = conn.execute("""
                SELECT plugin_name, COUNT(*) as cnt FROM issues_view_union
                WHERE last_seen >= datetime('now', ?) AND plugin_name IS NOT NULL
                GROUP BY plugin_name ORDER BY cnt DESC LIMIT 10
            """.replace('issues_view_union', '(SELECT plugin_name, last_seen FROM problems UNION ALL SELECT plugin_name, last_seen FROM issue_history)'),
                (f'-{days} days',)
            ).fetchall()
            top_plugins = [(r[0], r[1]) for r in rows_plugin]
            # Top hosts
            rows_host = conn.execute("""
                SELECT host, COUNT(*) as cnt FROM
                (SELECT host, last_seen FROM problems UNION ALL SELECT host, last_seen FROM issue_history)
                WHERE last_seen >= datetime('now', ?) AND host IS NOT NULL AND host != 'unknown'
                GROUP BY host ORDER BY cnt DESC LIMIT 8
            """, (f'-{days} days',)).fetchall()
            top_hosts = [(r[0], r[1]) for r in rows_host]
            # SLA breach count
            active = state.get_active_issues()
            sla_rules = getattr(config, 'SLA_RULES', {})
            sla_breach = 0
            for i in active:
                ch = (i.get('channel_type') or '').lower()
                if ch in sla_rules:
                    try:
                        from datetime import timezone as _tz3
                        fs = datetime.fromisoformat(i.get('first_seen') or i.get('last_seen', ''))
                        if fs.tzinfo is None: fs = fs.replace(tzinfo=_tz3.utc)
                        if (datetime.now(_tz3.utc) - fs).total_seconds() / 3600 > sla_rules[ch]:
                            sla_breach += 1
                    except Exception: pass
            conn.close()
            plugins_str = ", ".join(f"{p}({c})" for p, c in top_plugins)
            hosts_str = ", ".join(f"{h}({c})" for h, c in top_hosts)
            prompt = (
                f"Jsi senior sysadmin. Analyzuj trend za posledních {days} dní v monitoring systému.\n\n"
                f"Aktuálně aktivní issues: {len(active)}\n"
                f"SLA violations: {sla_breach}\n"
                f"Top pluginy (issue count): {plugins_str or 'žádné'}\n"
                f"Top hosté (issue count): {hosts_str or 'žádné'}\n\n"
                f"Navrhni:\n1. Co se zlepšilo/zhoršilo\n2. Systémy vyžadující pozornost\n3. Konkrétní doporučení\n\n"
                f"Odpověz stručně a strukturovaně, max 350 slov."
            )
            reply = service.execute_ollama(prompt, num_ctx=2048, max_tokens=500)
            header = (f"<div style='margin-bottom:10px;padding-bottom:8px;border-bottom:1px solid var(--border);'>"
                      f"<small style='color:var(--text-muted);text-transform:uppercase;'><span data-i18n='sv_ai_trend_report'>AI Trend report</span> — "
                      f"<span data-i18n='sv_last_n_prefix'>posledních</span> {days} <span data-i18n='sv_days'>dní</span></small></div>")
            return jsonify({"reply": header + reply.replace('\n', '<br>')})
        except Exception as e:
            logger.error(f"trend_report: {e}")
            return jsonify({"reply": f"Chyba: {e}"}), 500

    # ── AI Correlation / Root Cause ─────────────────────────────────────────

    @bp.route('/api/analyze/auto_clusters', methods=['POST'])
    @requires_auth
    def api_auto_clusters():
        """168: Automatically groups active issues algorithmically, optionally named by AI."""
        from datetime import timezone as _tz, timedelta as _td, datetime as _dt

        d = request.json or {}
        window_min = int(d.get('window_min', 30))
        use_ai = bool(d.get('use_ai', True))
        channel_filter = d.get('channel')

        issues = state.get_active_issues()
        if channel_filter:
            ch_map = {
                'infra': lambda i: (i.get('channel_type','') or '').lower() not in ('security','root','agent'),
                'agent': lambda i: (i.get('channel_type','') or '').lower() == 'agent',
                'security': lambda i: (i.get('channel_type','') or '').lower() == 'security',
                'root': lambda i: (i.get('channel_type','') or '').lower() == 'root',
            }
            fn = ch_map.get(channel_filter)
            if fn:
                issues = [i for i in issues if fn(i)]

        if not issues:
            return jsonify({"clusters": [], "message": "Žádné aktivní issues."})

        window = _td(minutes=window_min)
        now = _dt.now(_tz.utc)

        def _parse_ts(ts):
            if not ts:
                return now
            try:
                return _dt.fromisoformat(ts.replace('Z', '+00:00'))
            except Exception:
                return now

        # Assign each issue to a bucket key: (plugin_name, host) — then time-correlate
        # Cluster by: same plugin across multiple hosts in same time window
        plugin_buckets: dict = {}
        host_buckets: dict = {}
        for issue in issues:
            plugin = (issue.get('plugin_name') or '').lower()
            host = (issue.get('host') or '').lower()
            ts = _parse_ts(issue.get('last_seen'))
            if plugin:
                plugin_buckets.setdefault(plugin, []).append((ts, issue))
            if host:
                host_buckets.setdefault(host, []).append((ts, issue))

        clusters = []
        seen_keys: set = set()

        # 1. Plugin clusters: same plugin, multiple hosts, within window
        for plugin, items in plugin_buckets.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda x: x[0])
            t0 = items[0][0]
            group = [it[1] for it in items if it[0] - t0 <= window]
            if len(group) < 2:
                continue
            hosts = list({i.get('host','?') for i in group})
            if len(hosts) < 2:
                continue  # same-host multi-issue handled by host bucket
            cid = f"plugin:{plugin}"
            if cid in seen_keys:
                continue
            seen_keys.add(cid)
            clusters.append({
                "id": cid, "type": "plugin",
                "label": f"Plugin '{plugin}' na {len(hosts)} hostech",
                "hosts": hosts, "plugin": plugin,
                "issues": [{"key": i.get('key',''), "host": i.get('host',''), "last_line": (i.get('last_line',''))[:120]} for i in group],
                "ai_summary": None,
            })

        # 2. Host clusters: same host, multiple issues within window
        for host, items in host_buckets.items():
            if len(items) < 2:
                continue
            items.sort(key=lambda x: x[0])
            t0 = items[0][0]
            group = [it[1] for it in items if it[0] - t0 <= window]
            if len(group) < 2:
                continue
            cid = f"host:{host}"
            if cid in seen_keys:
                continue
            seen_keys.add(cid)
            plugins = list({i.get('plugin_name','?') for i in group})
            clusters.append({
                "id": cid, "type": "host",
                "label": f"Host '{host}' — {len(group)} issues",
                "hosts": [host], "plugins": plugins,
                "issues": [{"key": i.get('key',''), "plugin": i.get('plugin_name',''), "last_line": (i.get('last_line',''))[:120]} for i in group],
                "ai_summary": None,
            })

        # 3. Optional AI summary per cluster (batch — one call for all clusters)
        if use_ai and clusters:
            try:
                cluster_text = "\n\n".join(
                    f"CLUSTER {idx+1} ({c['type']}): {c['label']}\n"
                    + "\n".join(f"  - {i.get('host') or i.get('plugin','?')}: {i.get('last_line','')[:80]}" for i in c['issues'])
                    for idx, c in enumerate(clusters[:8])  # limit 8
                )
                prompt = (
                    "Jsi senior sysadmin. Pro každý cluster issues níže napiš JEDNU větu s pravděpodobnou root cause.\n"
                    "Odpověz POUZE čísly a větami, bez dalšího textu:\n"
                    "1. <root cause>\n2. <root cause>\n...\n\n"
                    + ai_guard.untrusted(cluster_text, "clustery issues", max_len=8000)
                )
                raw = service.execute_ollama(prompt, num_ctx=2048, max_tokens=300)
                for line in raw.splitlines():
                    line = line.strip()
                    if line and line[0].isdigit() and '. ' in line:
                        idx_str, summary = line.split('. ', 1)
                        try:
                            idx = int(idx_str) - 1
                            if 0 <= idx < len(clusters):
                                clusters[idx]['ai_summary'] = summary.strip()
                        except ValueError:
                            pass
            except Exception:
                pass

        return jsonify({"clusters": clusters, "total": len(clusters), "window_min": window_min})

    @bp.route('/api/analyze/correlate', methods=['POST'])
    @requires_auth
    def api_analyze_correlate():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        channel = (request.json or {}).get('channel', None)
        all_active = state.get_active_issues()
        if channel:
            ch_map = {'infra': lambda i: not i.get('key','').startswith('AGENT|') and (i.get('channel_type','') or '').lower() not in ('security','root'),
                      'agent': lambda i: i.get('key','').startswith('AGENT|'),
                      'security': lambda i: (i.get('channel_type','') or '').lower() == 'security',
                      'root': lambda i: (i.get('channel_type','') or '').lower() == 'root'}
            fn = ch_map.get(channel)
            active = [i for i in all_active if fn(i)] if fn else all_active
        else:
            active = all_active
        if not active:
            return jsonify({"reply": "Žádné aktivní issues."})
        channel_label = {'infra': 'Infrastruktura', 'agent': 'Agenti', 'security': 'Security', 'root': 'Root'}.get(channel, 'Všechny kategorie')
        lines = [f"[{(i.get('channel_type','?')).upper()}][{i.get('plugin_name','?')}] {i.get('host','?')}: {(i.get('last_line',''))[:100]}"
                 for i in active[:40]]
        prompt = (
            f"Jsi senior sysadmin. Analyzuj {len(active)} aktivních alertů (kategorie: {channel_label}) "
            f"a identifikuj skupiny issues které pravděpodobně sdílí stejnou příčinu (root cause).\n\n"
            f"Pro každou skupinu:\n"
            f"1. Jméno skupiny a počet issues\n"
            f"2. Pravděpodobná příčina (1 věta)\n"
            f"3. Doporučená akce\n\n"
            f"Odpověz stručně a strukturovaně. Max 400 slov.\n\nALERTY:\n"
            + ai_guard.untrusted('\n'.join(lines), "seznam alertů", max_len=6000)
        )
        try:
            reply = service.execute_ollama(prompt, num_ctx=4096, max_tokens=600)
            instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
            header = (f"<div style='margin-bottom:10px;padding-bottom:8px;border-bottom:1px solid var(--border);'>"
                      f"<small style='color:var(--text-muted);text-transform:uppercase;'><span data-i18n='sv_ai_correlation'>AI Korelace</span> — {_channel_label_html(channel, channel_label)} · {len(active)} issues · {instance}</small></div>")
            return jsonify({"reply": header + reply.replace('\n', '<br>')})
        except Exception as e:
            return jsonify({"reply": f"Chyba AI: {e}"}), 500

    # ── Runbooks (060) ──────────────────────────────────────────────────────────

    @bp.route('/api/runbooks', methods=['GET'])
    @requires_auth
    def api_runbooks_list():
        return jsonify({"runbooks": state.list_runbooks()})

    @bp.route('/api/runbooks/<issue_type_b64>', methods=['GET'])
    @requires_auth
    def api_runbook_get(issue_type_b64):
        try:
            issue_type = base64.b64decode(issue_type_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        rb = state.get_runbook(issue_type)
        if not rb:
            return jsonify({"error": "Runbook not found"}), 404
        return jsonify(rb)

    @bp.route('/api/runbooks/generate', methods=['POST'])
    @requires_auth
    def api_runbook_generate():
        """060: AI generates a runbook for the given issue type."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.get_json(silent=True) or {}
        plugin = (d.get('plugin') or '').strip()
        channel = (d.get('channel') or '').strip()
        last_line = (d.get('last_line') or '').strip()
        if not plugin:
            return jsonify({"error": "plugin is required"}), 400
        issue_type = f"{channel.upper()}|{plugin}" if channel else plugin
        prompt = (
            f"Jsi senior sysadmin. Vytvoř stručný runbook (krok-za-krokem postup řešení) "
            f"pro tento typ incidentu:\n\n"
            f"Plugin: {plugin}\nKanál: {channel or 'obecný'}\n"
            f"Příklad zprávy:\n{ai_guard.untrusted(last_line[:200]) if last_line else 'N/A'}\n\n"
            f"Runbook musí obsahovat:\n"
            f"1. Příčina (1-2 věty)\n"
            f"2. Okamžité kroky (číslovaný seznam, max 5)\n"
            f"3. Ověření opravy\n"
            f"4. Prevence (max 2 body)\n\n"
            f"Odpověz strukturovaně, bez HTML tagů. Max 300 slov."
        )
        try:
            content = service.execute_ollama(prompt, num_ctx=2048, max_tokens=500)
            # 507: without this check, during an AI outage the error message was stored in the
            # DB as a runbook ("Chyba spojení s AI: …")
            if not service._ai_reply_ok(content):
                return jsonify({"error": f"AI unavailable: {str(content)[:150]}"}), 503
            state.save_runbook(issue_type, content, plugin=plugin, channel=channel, created_by=g.username)
            service.log_event("runbook_generate", f"Runbook generated: {issue_type}", user=g.username)
            return jsonify({"status": "ok", "issue_type": issue_type, "content": content})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/runbooks/<int:rb_id>', methods=['DELETE'])
    @requires_auth
    def api_runbook_delete(rb_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_runbook(rb_id)
        return jsonify({"status": "ok" if ok else "error"})
