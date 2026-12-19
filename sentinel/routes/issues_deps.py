"""Issue routes: dependencies, similar issues, false positives, digest, markdown, postmortem, SLO."""
import base64
import html
import logging
import json
from datetime import datetime, timezone, timedelta
from flask import request, jsonify, g
from ..auth import requires_auth, int_param
from .. import (state, config, ai_guard)

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    # ── 023 Issue dependencies ──────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/depends', methods=['GET'])
    @requires_auth
    def api_issue_depends_get(key_b64):
        import base64
        import json as _json
        key = base64.urlsafe_b64decode(key_b64 + '==').decode()
        with state.db_lock:
            conn = state._get_conn()
            try:
                row = conn.execute("SELECT depends_on FROM problems WHERE key=?", (key,)).fetchone()
                if not row:
                    return jsonify({"error": "Not found"}), 404
                deps = _json.loads(row[0] or '[]')
                # Load info about blocking issues
                dep_infos = []
                for dkey in deps:
                    r = conn.execute(
                        "SELECT key, status, last_line, severity FROM problems WHERE key=?", (dkey,)
                    ).fetchone()
                    if r:
                        dep_infos.append({"key": r[0], "status": r[1],
                                          "last_line": r[2], "severity": r[3]})
                    else:
                        dep_infos.append({"key": dkey, "status": "unknown"})
                return jsonify({"depends_on": dep_infos})
            finally:
                conn.close()

    @bp.route('/api/issues/<key_b64>/depends', methods=['POST'])
    @requires_auth
    def api_issue_depends_add(key_b64):
        import base64
        import json as _json
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        key = base64.urlsafe_b64decode(key_b64 + '==').decode()
        dep_key = (request.json or {}).get('depends_on_key', '').strip()
        if not dep_key or dep_key == key:
            return jsonify({"error": "Invalid key"}), 400
        with state.db_lock:
            conn = state._get_conn()
            try:
                row = conn.execute("SELECT depends_on FROM problems WHERE key=?", (key,)).fetchone()
                if not row:
                    return jsonify({"error": "Not found"}), 404
                deps = _json.loads(row[0] or '[]')
                if dep_key not in deps:
                    deps.append(dep_key)
                    conn.execute("UPDATE problems SET depends_on=? WHERE key=?",
                                 (_json.dumps(deps), key))
                return jsonify({"status": "ok", "depends_on": deps})
            finally:
                conn.close()

    @bp.route('/api/issues/<key_b64>/depends', methods=['DELETE'])
    @requires_auth
    def api_issue_depends_remove(key_b64):
        import base64
        import json as _json
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        key = base64.urlsafe_b64decode(key_b64 + '==').decode()
        dep_key = (request.json or {}).get('depends_on_key', '').strip()
        with state.db_lock:
            conn = state._get_conn()
            try:
                row = conn.execute("SELECT depends_on FROM problems WHERE key=?", (key,)).fetchone()
                if not row:
                    return jsonify({"error": "Not found"}), 404
                deps = [d for d in _json.loads(row[0] or '[]') if d != dep_key]
                conn.execute("UPDATE problems SET depends_on=? WHERE key=?",
                             (_json.dumps(deps), key))
                return jsonify({"status": "ok", "depends_on": deps})
            finally:
                conn.close()

    @bp.route('/api/issues/<key_b64>/blocked_by', methods=['GET'])
    @requires_auth
    def api_issue_blocked_by(key_b64):
        """Returns the list of issues that depend on this issue (it blocks them)."""
        import base64
        import json as _json
        key = base64.urlsafe_b64decode(key_b64 + '==').decode()
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT key, status, last_line, severity FROM problems "
                    "WHERE depends_on LIKE ? AND status NOT IN ('resolved','expired')",
                    (f'%{key}%',)
                ).fetchall()
                blockers = [{"key": r[0], "status": r[1], "last_line": r[2], "severity": r[3]}
                            for r in rows if key in _json.loads(
                                conn.execute("SELECT depends_on FROM problems WHERE key=?",
                                             (r[0],)).fetchone()[0] or '[]')]
                return jsonify({"blocked_by": blockers})
            finally:
                conn.close()

    # ── Issues list for dep graph (119) ─────────────────────────────────────

    @bp.route('/api/issues/with_deps', methods=['GET'])
    @requires_auth
    def api_issues_with_deps():
        """Returns issues that have depends_on (for the dependency graph)."""
        import json as _json
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    """SELECT key, host, plugin_name, status, depends_on, severity
                       FROM problems
                       WHERE depends_on != '[]' AND depends_on IS NOT NULL
                         AND status NOT IN ('resolved','expired')
                       LIMIT 200"""
                ).fetchall()
                # Fetch all keys referenced as deps
                all_dep_keys = set()
                result = []
                for r in rows:
                    deps = _json.loads(r[4] or '[]')
                    result.append({"key": r[0], "host": r[1], "plugin_name": r[2], "status": r[3], "depends_on": deps, "severity": r[5]})
                    all_dep_keys.update(deps)
                # Fetch info for dep keys not already in result
                existing = {r["key"] for r in result}
                missing = all_dep_keys - existing
                if missing:
                    placeholders = ','.join(['?'] * len(missing))
                    dep_rows = conn.execute(
                        f"SELECT key, host, plugin_name, status, '[]' as depends_on, severity FROM problems WHERE key IN ({placeholders})",
                        list(missing)
                    ).fetchall()
                    for r in dep_rows:
                        result.append({"key": r[0], "host": r[1], "plugin_name": r[2], "status": r[3], "depends_on": [], "severity": r[5]})
                from .. import scope_policy
                result = [dict(x, depends_on=[d for d in x["depends_on"] if scope_policy.key_ok(d)]) for x in result if scope_policy.item_ok(x)]
                return jsonify({"issues": result})
            finally:
                conn.close()

    # ── Similar incidents (059) ──────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/similar', methods=['GET'])
    @requires_auth
    def api_issue_similar(key_b64):
        """Finds similar historical incidents using text similarity."""
        import base64 as _b64
        import re as _re
        key = _b64.urlsafe_b64decode(key_b64 + '==').decode()
        with state.db_lock:
            conn = state._get_conn()
            try:
                row = conn.execute(
                    "SELECT plugin_name, host, last_line FROM problems WHERE key=?", (key,)
                ).fetchone()
                if not row:
                    return jsonify({"error": "Issue not found"}), 404
                plugin, host, msg = row

                # Tokenize query message
                def _tokens(s):
                    return set(_re.findall(r'[a-zA-Z0-9_/.-]{3,}', (s or '').lower()))

                q_tokens = _tokens(msg)
                if not q_tokens:
                    return jsonify({"similar": []})

                # Fetch recent history (last 90 days, same plugin preferred)
                rows = conn.execute(
                    """SELECT id, key, channel_type, host, plugin_name, last_line, resolved_at
                       FROM issue_history
                       WHERE resolved_at > datetime('now', '-90 days')
                         AND key != ?
                       ORDER BY resolved_at DESC LIMIT 500""",
                    (key,)
                ).fetchall()

                scored = []
                for r in rows:
                    r_tokens = _tokens(r[5])
                    if not r_tokens: continue
                    overlap = len(q_tokens & r_tokens)
                    union = len(q_tokens | r_tokens)
                    jaccard = overlap / union if union else 0
                    # Boost same plugin
                    if r[4] == plugin: jaccard = min(1.0, jaccard * 1.3)
                    if jaccard > 0.25:
                        scored.append({
                            "id": r[0], "host": r[3], "plugin_name": r[4],
                            "last_line": (r[5] or '')[:120],
                            "resolved_at": r[6],
                            "similarity": round(jaccard, 2)
                        })

                scored.sort(key=lambda x: -x["similarity"])
                return jsonify({"similar": scored[:10], "query_plugin": plugin, "query_host": host})
            finally:
                conn.close()

    # ── False Positive patterns (057) ────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/false_positive', methods=['POST'])
    @requires_auth
    def api_issue_mark_fp(key_b64):
        """Adds an FP pattern from the issue (plugin + host_pattern + msg_pattern)."""
        import base64 as _b64
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "admin required"}), 403
        key = _b64.urlsafe_b64decode(key_b64 + '==').decode()
        body = request.json or {}
        with state.db_lock:
            conn = state._get_conn()
            try:
                row = conn.execute(
                    "SELECT plugin_name, host, last_line FROM problems WHERE key=?", (key,)
                ).fetchone()
                if not row:
                    return jsonify({"error": "Issue not found"}), 404
                plugin, host, msg = row
                host_pat = body.get('host_pattern', host or '*')
                msg_pat = body.get('msg_pattern', msg or '*')
                conn.execute(
                    "INSERT INTO false_positive_patterns (plugin_name, host_pattern, msg_pattern, created_by) VALUES (?,?,?,?)",
                    (plugin or '*', host_pat, msg_pat, g.username)
                )
                conn.commit()
                service.log_event("false_positive_added", f"FP: plugin={plugin} host={host_pat} msg={msg_pat[:80]}", user=g.username)
                return jsonify({"status": "ok", "plugin": plugin, "host_pattern": host_pat, "msg_pattern": msg_pat})
            finally:
                conn.close()

    @bp.route('/api/false_positives', methods=['GET'])
    @requires_auth
    def api_fp_list():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT id, plugin_name, host_pattern, msg_pattern, created_by, created_at, hit_count FROM false_positive_patterns ORDER BY id DESC"
                ).fetchall()
                return jsonify({"patterns": [
                    {"id": r[0], "plugin_name": r[1], "host_pattern": r[2], "msg_pattern": r[3],
                     "created_by": r[4], "created_at": r[5], "hit_count": r[6]}
                    for r in rows
                ]})
            finally:
                conn.close()

    @bp.route('/api/false_positives/<int:fp_id>', methods=['DELETE'])
    @requires_auth
    def api_fp_delete(fp_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            try:
                conn.execute("DELETE FROM false_positive_patterns WHERE id=?", (fp_id,))
                conn.commit()
                return jsonify({"status": "ok"})
            finally:
                conn.close()

    # ── Sarcastic jokes about infrastructure ───────────────────────────────────

    @bp.route('/api/analyze/infra_joke', methods=['POST'])
    @requires_auth
    def api_infra_joke():
        """Sarcastic joke about the current state of the infrastructure from templates."""
        lang = (request.get_json(silent=True) or {}).get('lang', 'cs')
        joke = service.pick_infra_joke(lang=lang, source='manual')
        return jsonify({"joke": joke})

    @bp.route('/api/analyze/daily_digest', methods=['GET'])
    @requires_auth
    def api_daily_digest_get():
        """431: Returns the latest AI daily digest."""
        raw = state.get_setting('ai_daily_digest')
        if not raw:
            return jsonify({"digest": None})
        try:
            d = json.loads(raw)
        except Exception:
            d = {"date": "", "text": raw}
        d["text"] = html.escape(d.get("text", ""))
        return jsonify({"digest": d})

    @bp.route('/api/analyze/daily_digest', methods=['POST'])
    @requires_auth
    def api_daily_digest_generate():
        """431: Generates the AI digest right away (admin)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        service._generate_ai_daily_digest()
        raw = state.get_setting('ai_daily_digest')
        try:
            d = json.loads(raw) if raw else None
        except Exception:
            d = None
        if d:
            d["text"] = html.escape(d.get("text", ""))
        return jsonify({"digest": d})

    @bp.route('/api/analyze/infra_joke_log', methods=['GET'])
    @requires_auth
    def api_infra_joke_log():
        """Returns the history of the last 20 jokes."""
        with state.db_lock:
            conn = state._get_conn()
            try:
                rows = conn.execute(
                    "SELECT joke, source, created_at FROM infra_jokes ORDER BY id DESC LIMIT 20"
                ).fetchall()
                return jsonify({"log": [
                    {"joke": r[0], "source": r[1], "ts": r[2]}
                    for r in rows
                ]})
            finally:
                conn.close()

    # ── 377: Issue copy as Markdown ─────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/markdown', methods=['GET'])
    @requires_auth
    def api_issue_markdown(key_b64):
        """377: Return issue formatted as Markdown for copy-to-clipboard."""
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        try:
            conn = state._get_conn()
            row = conn.execute(
                "SELECT key, channel_type, host, plugin_name, last_line, first_seen, last_seen, status, severity, occurrence_count, assigned_to FROM problems WHERE key=?",
                (key,)
            ).fetchone()
            comments = conn.execute(
                "SELECT author, created_at, text FROM issue_comments WHERE problem_key=? ORDER BY created_at ASC LIMIT 20",
                (key,)
            ).fetchall()
            conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        if not row:
            return jsonify({"error": "Issue not found"}), 404
        r_key, ch, host, plugin, last_line, first_seen, last_seen, status, severity, occ, assigned = row
        lines = [
            f"## Issue: {r_key}",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| **Status** | {status or 'active'} |",
            f"| **Severity** | {severity or 'N/A'} |",
            f"| **Channel** | {ch or 'N/A'} |",
            f"| **Host** | {host or 'N/A'} |",
            f"| **Plugin** | {plugin or 'N/A'} |",
            f"| **First seen** | {(first_seen or '').replace('T', ' ')[:19]} |",
            f"| **Last seen** | {(last_seen or '').replace('T', ' ')[:19]} |",
            f"| **Occurrences** | {occ or 1} |",
            f"| **Assigned to** | {assigned or 'unassigned'} |",
            "",
            "### Message",
            "```",
            last_line or "(no message)",
            "```",
        ]
        if comments:
            lines += ["", "### Comments"]
            for user, ts, text in comments:
                lines.append(f"**{user}** ({(ts or '').replace('T', ' ')[:16]}): {text}")
        return jsonify({"markdown": "\n".join(lines), "key": r_key})

    # ── 399: Issue forecast ──────────────────────────────────────────────────────

    @bp.route('/api/analytics/forecast', methods=['GET'])
    @requires_auth
    def api_analytics_forecast():
        """399: Linear regression forecast — predict issue count for next N days."""
        days_back = int(request.args.get('days_back', 14))
        days_ahead = int(request.args.get('days_ahead', 7))
        days_back = max(7, min(90, days_back))
        days_ahead = max(1, min(30, days_ahead))
        try:
            conn = state._get_conn()
            rows = conn.execute("""
                SELECT strftime('%Y-%m-%d', last_seen) as day, COUNT(*) as cnt
                FROM problems
                WHERE last_seen >= datetime('now', ?)
                GROUP BY day ORDER BY day ASC
            """, (f'-{days_back} days',)).fetchall()
            conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        from datetime import date as _date, timedelta as _td
        today = _date.today()
        # Fill missing days with 0
        day_counts = {}
        for day, cnt in rows:
            day_counts[day] = cnt
        x_vals, y_vals = [], []
        for i in range(days_back):
            d = (today - _td(days=days_back - 1 - i)).isoformat()
            x_vals.append(i)
            y_vals.append(day_counts.get(d, 0))
        # Linear regression
        n = len(x_vals)
        if n < 2:
            return jsonify({"error": "Insufficient data"}), 400
        sum_x = sum(x_vals)
        sum_y = sum(y_vals)
        sum_xx = sum(x * x for x in x_vals)
        sum_xy = sum(x * y for x, y in zip(x_vals, y_vals))
        denom = n * sum_xx - sum_x * sum_x
        if denom == 0:
            slope, intercept = 0, sum_y / n
        else:
            slope = (n * sum_xy - sum_x * sum_y) / denom
            intercept = (sum_y - slope * sum_x) / n
        # Build historical + forecast
        history = [{"day": (today - _td(days=days_back - 1 - i)).isoformat(),
                     "actual": y_vals[i],
                     "predicted": round(max(0, intercept + slope * i), 1)}
                   for i in range(n)]
        forecast = []
        for i in range(days_ahead):
            fx = n + i
            forecast.append({"day": (today + _td(days=i + 1)).isoformat(),
                              "predicted": round(max(0, intercept + slope * fx), 1)})
        trend = "up" if slope > 0.1 else ("down" if slope < -0.1 else "stable")
        return jsonify({
            "history": history,
            "forecast": forecast,
            "slope": round(slope, 3),
            "intercept": round(intercept, 3),
            "trend": trend,
            "days_back": days_back,
            "days_ahead": days_ahead,
        })

    # ── 405: Incident postmortem template ────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/postmortem', methods=['GET'])
    @requires_auth
    def api_issue_postmortem(key_b64):
        """405: AI-generated postmortem Markdown for a resolved/active issue."""
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        try:
            conn = state._get_conn()
            row = conn.execute(
                "SELECT key, channel_type, host, plugin_name, last_line, first_seen, last_seen, status, severity FROM problems WHERE key=?",
                (key,)
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT key, channel_type, host, plugin_name, last_line, first_seen, last_seen, 'resolved', NULL FROM issue_history WHERE key=?",
                    (key,)
                ).fetchone()
            comments = conn.execute(
                "SELECT author, created_at, text FROM issue_comments WHERE problem_key=? ORDER BY created_at ASC LIMIT 10",
                (key,)
            ).fetchall()
            conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        if not row:
            return jsonify({"error": "Issue not found"}), 404
        r_key, ch, host, plugin, last_line, first_seen, last_seen, status, severity = row
        comments_text = "\n".join([f"- {u} ({ts[:16]}): {t}" for u, ts, t in comments]) or "Žádné komentáře."
        prompt = (
            f"Vytvoř postmortem report v Markdownu pro incident:\n"
            f"Host: {host}, Plugin: {plugin}, Kanál: {ch}, Severity: {severity}\n"
            f"Zpráva:\n{ai_guard.untrusted(last_line or '')}\n"
            f"Začátek: {first_seen}, Konec: {last_seen}, Status: {status}\n"
            f"Komentáře: {comments_text}\n\n"
            f"Postmortem musí obsahovat: Shrnutí, Timeline, Root Cause, Impact, Action Items."
        )
        try:
            md = service.execute_ollama(prompt, num_ctx=2048, max_tokens=800)
        except Exception as e:
            # Fallback template if AI unavailable
            md = (
                f"## Postmortem: {r_key}\n\n"
                f"### Shrnutí\n{last_line}\n\n"
                f"### Timeline\n- **Začátek:** {first_seen}\n- **Konec:** {last_seen}\n\n"
                f"### Root Cause\nTBD\n\n"
                f"### Impact\nHost: {host}, Kanál: {ch}\n\n"
                f"### Action Items\n- [ ] Doplnit příčinu\n- [ ] Preventivní opatření\n\n"
                f"*AI nedostupná: {e}*"
            )
        return jsonify({"postmortem": md, "key": r_key})

    # ── Analytics endpoints (restored) ───────────────────────────────────────

    @bp.route('/api/analytics/resolution_time', methods=['GET'])
    @requires_auth
    def api_resolution_time():
        """258: Average resolution time per plugin."""
        days = int_param(request.args.get('days', 30), 30, 1, 365)
        return jsonify({"stats": state.get_resolution_time_stats(days), "days": days})

    @bp.route('/api/analytics/slo', methods=['GET'])
    @requires_auth
    def api_analytics_slo():
        """404: SLO tracking — uptime and error budget per host over N days.

        Outage = duration of DOWN|* issues (availability_detector) from issue_history
        + active DOWN problems. Hosts without an outage = 100 %."""
        days = int_param(request.args.get('days'), 30, 1, 90)
        window_min = days * 24 * 60
        targets = getattr(config, 'SLO_TARGETS', {}) or {}
        default_target = float(targets.get('default', 99.9))
        now = datetime.now(timezone.utc)
        window_start = now - timedelta(days=days)

        def _minutes(start_str, end_str):
            try:
                s = datetime.fromisoformat((start_str or '').replace('Z', '+00:00'))
                if s.tzinfo is None:
                    s = s.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                return 0.0
            try:
                e = datetime.fromisoformat((end_str or '').replace('Z', '+00:00'))
                if e.tzinfo is None:
                    e = e.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                e = now
            s = max(s, window_start)
            e = min(e, now)
            return max(0.0, (e - s).total_seconds() / 60)

        downtime: dict = {}
        with state.db_lock:
            conn = state._get_conn()
            try:
                hist = conn.execute(
                    "SELECT host, COALESCE(first_seen, last_seen), resolved_at FROM issue_history "
                    "WHERE key LIKE 'DOWN|%' AND resolved_at > ?",
                    (window_start.isoformat(),)
                ).fetchall()
                active = conn.execute(
                    "SELECT host, COALESCE(first_seen, last_seen), NULL FROM problems "
                    "WHERE key LIKE 'DOWN|%' AND status IN ('active','validating','acknowledged')"
                ).fetchall()
            finally:
                conn.close()
        for host, start, end in list(hist) + list(active):
            if host:
                downtime[host] = downtime.get(host, 0.0) + _minutes(start, end)

        # Hosts: agents + hosts with outages + explicit SLO targets
        hosts = {a.get('hostname') for a in state.get_all_agents() if a.get('hostname')}
        hosts |= set(downtime.keys())
        hosts |= {h for h in targets.keys() if h != 'default'}

        results = []
        for host in sorted(hosts):
            target = float(targets.get(host, default_target))
            down_min = round(downtime.get(host, 0.0), 1)
            uptime_pct = round(max(0.0, (window_min - down_min) / window_min * 100), 3)
            budget_min = round(window_min * (100 - target) / 100, 1)
            remaining_min = round(budget_min - down_min, 1)
            used_pct = round(min(999, down_min / budget_min * 100), 1) if budget_min > 0 else 0
            status = 'ok'
            if remaining_min < 0:
                status = 'exhausted'
            elif used_pct >= 75:
                status = 'warning'
            results.append({
                "host": host, "target_pct": target, "uptime_pct": uptime_pct,
                "downtime_min": down_min, "budget_min": budget_min,
                "budget_remaining_min": remaining_min, "budget_used_pct": used_pct,
                "status": status,
            })
        # Worst first
        results.sort(key=lambda r: r["budget_remaining_min"])
        return jsonify({"days": days, "slo": results})

    @bp.route('/api/analytics/flapping', methods=['GET'])
    @requires_auth
    def api_flapping_issues():
        """259: Top flapping issues."""
        days = int_param(request.args.get('days', 7), 7, 1, 90)
        min_count = int_param(request.args.get('min', 3), 3, 2, 50)
        return jsonify({"issues": state.get_flapping_issues(days, min_count)})

    @bp.route('/api/analytics/alert_fatigue', methods=['GET'])
    @requires_auth
    def api_alert_fatigue():
        """260: Alert fatigue stats."""
        days = int_param(request.args.get('days', 30), 30, 1, 365)
        return jsonify({"stats": state.get_alert_fatigue_stats(days)})

    @bp.route('/api/analytics/changes_recent', methods=['GET'])
    @requires_auth
    def api_changes_recent():
        """Increment of issues over the last window (default 1 h).

        Previously it was computed "since the last login", but the boundary was taken
        from MAX(active_sessions.last_seen), which is not the login time but the last
        session heartbeat. The main flaw, however, was the FORMAT: last_seen is stored
        as naive UTC with a space ("2026-11-29 23:00:21"), while first_seen
        and resolved_at are ISO with an offset ("2026-11-30T05:35:11+00:00").
        The comparison `first_seen >= last_login` thus compared two different
        formats as STRINGS and the resulting numbers meant nothing.

        The boundary is therefore computed in Python in the same format as the
        compared columns are stored in.
        """
        hours = int_param(request.args.get('hours', 1), 1, 1, 168)
        since_dt = datetime.now(timezone.utc) - timedelta(hours=hours)
        since = since_dt.isoformat()
        try:
            with state._get_conn() as conn:
                new_count = conn.execute(
                    "SELECT COUNT(*) FROM problems WHERE first_seen >= ?",
                    (since,)).fetchone()[0]
                resolved_count = conn.execute(
                    "SELECT COUNT(*) FROM issue_history WHERE resolved_at >= ?",
                    (since,)).fetchone()[0]
        except Exception as e:
            logger.warning(f"api_changes_recent: {e}")
            new_count = resolved_count = 0
        return jsonify({
            "hours": hours,
            "since": since,
            "new_count": new_count,
            "resolved_count": resolved_count,
        })
