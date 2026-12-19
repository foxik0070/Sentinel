"""Issue routes: modal list, comments, tags, acknowledge, resolve, ignore, bulk actions, export."""
import base64
import os
import logging
import json
from flask import request, jsonify, g, Response
from ..auth import requires_auth, int_param, can_read_logs
from .. import timeline_match
from .. import (state, config, utils, ai_guard)

logger = logging.getLogger("sentinel.chat")
from .issues_helpers import (_detector_name, _text_issue)

from .issues_render import make_modal_renderer


def register(bp, service):
    generate_modal_issues_html = make_modal_renderer(service)

    @bp.route('/api/modal_issues/<channel>')
    @requires_auth
    def get_modal_issues_html(channel):
        if channel not in ['agent', 'root', 'security', 'infra', 'rt', 'all']:
            return jsonify({"html": "Invalid channel"}), 400
        include_snoozed = request.args.get('snoozed', '0') == '1'
        snoozed_count = state.get_snoozed_count()
        html_content = generate_modal_issues_html(channel, include_snoozed=include_snoozed)
        return jsonify({"html": html_content, "snoozed_count": snoozed_count})

    @bp.route('/api/issues/reorder', methods=['POST'])
    @requires_auth
    def api_issues_reorder():
        data = request.json or {}
        channel = data.get('channel', '')
        keys = data.get('order', [])
        if channel not in ['agent', 'root', 'security', 'infra'] or not isinstance(keys, list):
            return jsonify({"error": "Invalid input"}), 400
        # keys are base64-encoded — store as-is (they identify issues)
        state.set_issue_user_order(g.username, channel, keys)
        return jsonify({"status": "ok"})

    @bp.route('/api/issues/delete_all/<channel>', methods=['POST'])
    @requires_auth
    def api_issues_delete_all(channel):
        """Delete all active problems in the given channel category."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        if channel not in ('agent', 'root', 'security', 'infra'):
            return jsonify({"status": "error", "message": "Invalid channel"}), 400
        try:
            with state.db_lock:
                conn = state._get_conn()
                try:
                    c = conn.execute(
                        "SELECT key FROM problems WHERE LOWER(channel_type)=? AND status='active'",
                        (channel,)
                    )
                    keys = [r[0] for r in c.fetchall()]
                    conn.execute(
                        "DELETE FROM problems WHERE LOWER(channel_type)=? AND status='active'",
                        (channel,)
                    )
                    conn.execute(
                        "UPDATE actions SET status='resolved_auto' WHERE problem_key IN ({}) AND status='pending'".format(
                            ','.join('?' * len(keys))
                        ),
                        keys
                    ) if keys else None
                    conn.commit()
                finally:
                    conn.close()
            return jsonify({"status": "ok", "deleted": len(keys)})
        except Exception as e:
            logger.error(f"delete_all error: {e}")
            return jsonify({"status": "error", "message": str(e)}), 500

    @bp.route('/api/issues/meta')
    @requires_auth
    def api_issues_meta():
        issues = state.get_active_issues(include_snoozed=True)
        channels = sorted({i.get('channel_type', '').upper() for i in issues if i.get('channel_type')})
        plugins  = sorted({i.get('plugin_name', '') for i in issues if i.get('plugin_name')})
        statuses = sorted({i.get('status', '') for i in issues if i.get('status')})
        return jsonify({"channels": channels, "plugins": plugins, "statuses": statuses, "total": len(issues)})

    @bp.route('/api/issues/snooze', methods=['POST'])
    @requires_auth
    def api_issues_snooze():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        key_b64 = data.get('key')
        hours = int(data.get('hours', 4))
        if not key_b64 or hours not in (1, 4, 24, 72):
            return jsonify({"error": "Invalid params"}), 400
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        ok = state.snooze_problem(key, hours)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/unsnooze', methods=['POST'])
    @requires_auth
    def api_issues_unsnooze():
        if g.user_role not in ['admin', 'superadmin']:
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        key_b64 = data.get('key')
        if not key_b64:
            return jsonify({"error": "Missing key"}), 400
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        ok = state.unsnooze_problem(key)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/comment_counts', methods=['GET'])
    @requires_auth
    def api_comment_counts():
        from .. import scope_policy
        return jsonify({k: v for k, v in state.get_comment_counts().items() if scope_policy.key_ok(k)})

    @bp.route('/api/issues/<key_b64>/detail', methods=['GET'])
    @requires_auth
    def api_issue_detail(key_b64):
        """Issue detail and its timeline (side panel in the UI). The older
        /timeline (only comments and actions) stays for the original windows."""
        from .. import issue_timeline
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "bad key"}), 400
        d = issue_timeline.data(key)
        if not d["issue"] and not d["events"]:
            return jsonify({"error": "not found"}), 404
        ch = (d["issue"] or {}).get("channel", "")
        if ch == "root" and not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        if d["issue"]:
            # finding text in the UI language (finding_text catalog)
            p = state.get_problem(key) or {}
            d["issue"]["text"] = _text_issue({"last_line": d["issue"].get("text"), "details": p.get("details"),
                                              "plugin_name": d["issue"].get("plugin"), "key": key})
            d["issue"]["plugin_label"] = _detector_name(d["issue"].get("plugin"))
        return jsonify(d)

    @bp.route('/api/issues/<key_b64>/comments', methods=['GET'])
    @requires_auth
    def api_get_comments(key_b64):
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        return jsonify({"comments": state.get_issue_comments(key)})

    @bp.route('/api/issues/<key_b64>/comments', methods=['POST'])
    @requires_auth
    def api_add_comment(key_b64):
        try:
            key = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        text = (request.json or {}).get('text', '').strip()
        if not text:
            return jsonify({"error": "Empty comment"}), 400
        if len(text) > 2000:
            return jsonify({"error": "Comment too long"}), 400
        ok = state.add_issue_comment(key, g.username, text)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/comments/<int:comment_id>', methods=['DELETE'])
    @requires_auth
    def api_delete_comment(comment_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_issue_comment(comment_id)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Issue Tags ──────────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/tags', methods=['GET'])
    @requires_auth
    def api_get_tags(key_b64):
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        return jsonify({"tags": state.get_issue_tags(key)})

    @bp.route('/api/issues/<key_b64>/tags', methods=['POST'])
    @requires_auth
    def api_add_tag(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        tag = (request.json or {}).get('tag', '').strip()
        if not tag:
            return jsonify({"error": "Tag must not be empty"}), 400
        ok = state.add_issue_tag(key, tag, g.username)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/tags/<int:tag_id>', methods=['DELETE'])
    @requires_auth
    def api_delete_tag(tag_id):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_issue_tag(tag_id)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/tags/all', methods=['GET'])
    @requires_auth
    def api_all_tags():
        from .. import scope_policy
        if scope_policy.allow_fn():                      # a machine scope: the tag cloud of their findings only
            cnt = {}
            for k, tags in state.get_tag_counts().items():
                if scope_policy.key_ok(k):
                    for t_ in tags:
                        cnt[t_] = cnt.get(t_, 0) + 1
            return jsonify({"tags": [{"tag": t_, "count": n} for t_, n in sorted(cnt.items(), key=lambda x: -x[1])]})
        return jsonify({"tags": state.get_all_tags()})

    @bp.route('/api/issues/tags/counts', methods=['GET'])
    @requires_auth
    def api_tag_counts():
        from .. import scope_policy
        counts = state.get_tag_counts()
        return jsonify({k: v for k, v in counts.items() if scope_policy.key_ok(k)} if isinstance(counts, dict) else counts)

    # ── Issue Acknowledge ───────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/acknowledge', methods=['POST'])
    @requires_auth
    def api_acknowledge_issue(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        ok = state.acknowledge_issue(key, g.username)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/<key_b64>/unacknowledge', methods=['POST'])
    @requires_auth
    def api_unacknowledge_issue(key_b64):
        from .. import scope_policy as _spa
        if not _spa.may_act():
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        ok = state.unacknowledge_issue(key)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/issues/<key_b64>/delete', methods=['POST'])
    @requires_auth
    def api_delete_issue(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        state.delete_problem(key)
        return jsonify({"status": "ok"})

    @bp.route('/api/correlate', methods=['POST'])
    @requires_auth
    def api_correlate():
        """Compares a foreign attack timeline with what Sentinel has.

        Accepts either an uploaded file (`file`) or text in the body (`text`).
        The input is FOREIGN and untrusted: nothing from it is executed, no
        reaction is created, addresses are only compared.

        Even an empty result is meaningful: an indicator we have nothing for
        is a GAP IN COVERAGE, not good news.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403

        text = ''
        file_name = ''
        f = request.files.get('file')
        if f is not None:
            file_name = os.path.basename(f.filename or 'nahrany-soubor')
            data = f.read(timeline_match.MAX_CHARS + 1)
            try:
                text = data.decode('utf-8', errors='replace')
            except Exception:
                return jsonify({"error": "file cannot be read as text"}), 400
        else:
            req_body = request.get_json(silent=True) or {}
            text = req_body.get('text') or ''
            file_name = req_body.get('name') or 'vlozeny text'
        if not (text or '').strip():
            return jsonify({"error": "empty input"}), 400

        window_minutes = int_param(request.args.get('window'), default=30, min_val=1, max_val=1440)
        try:
            result_data = timeline_match.correlate(text, window_minutes=window_minutes)
        except Exception as e:
            logger.error("[correlate] failed: %s", e)
            return jsonify({"error": "correlation failed: %s" % e}), 500

        result_data['zdroj'] = file_name
        service.log_event(
            "correlate",
            "%s: %d indicators, %d matched, %d unmatched (window %d min), user %s"
            % (file_name, result_data['souhrn']['indikatoru'],
               result_data['souhrn']['se_shodou'], result_data['souhrn']['bez_shody'],
               window_minutes, g.username))
        return jsonify(result_data)

    @bp.route('/api/correlate/explain', methods=['POST'])
    @requires_auth
    def api_correlate_explain():
        """Summary of the correlation by the model. The input is foreign, so it goes
        in as untrusted data."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        req_body = request.get_json(silent=True) or {}
        summary_data = req_body.get('result')
        if not isinstance(summary_data, dict):
            return jsonify({"error": "missing correlation result"}), 400

        try:
            dump = json.dumps(summary_data, ensure_ascii=False)[:9000]
        except Exception:
            return jsonify({"error": "result cannot be processed"}), 400

        block = ai_guard.untrusted(dump, "vysledek korelace cizi osy", max_len=9500)
        prompt = (
            "Jsi sluzebni inzenyr. Nize je vysledek porovnani cizi casove osy "
            "utoku s nasimi zaznamy.\n\n%s\n\n"
            "Odpovez strucne: (1) co z toho vyplyva, (2) ktere indikatory jsme "
            "NEVIDELI a co to znamena pro pokryti monitoringu, (3) co overit "
            "dal. Nedomyslej si data, ktera tam nejsou." % block
        )
        try:
            answer = service.execute_ollama(prompt, num_ctx=8192, max_tokens=800)
        except Exception as e:
            return jsonify({"error": "model did not respond: %s" % e}), 502
        return jsonify({"reply": (answer or '').strip()})

    @bp.route('/api/issues/<key_b64>/analyze', methods=['POST'])
    @requires_auth
    def api_analyze_issue(key_b64):
        """Send an incident for analysis INCLUDING the end of its log.

        The model used to get only the summary line of the issue, from which it is
        often impossible to tell what actually happened. The end of the log the issue
        points to gives context that the line does not have.

        The log path comes from the DB, which detectors write to, so it MUST go
        through `_safe_log_path()` — otherwise a tampered record could be used to
        read an arbitrary file. Both the log content and the issue text go to the
        model as UNTRUSTED data: an attacker writes whatever they want into the log.
        """
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        i = state.get_problem(key)
        if not i:
            return jsonify({"error": "issue does not exist"}), 404
        # The same rule as the issue detail: a ROOT finding is not for a viewer.
        from .. import channels as _channels
        if (_channels.issue_list({"key": key, "channel_type": i.get('channel_type')}) == 'root'
                and not (g.root_scope or g.user_role in ('admin', 'superadmin'))):
            return jsonify({"error": "Forbidden"}), 403

        det = i.get('details')
        if isinstance(det, str):
            try: det = json.loads(det)
            except Exception: det = {}
        det = det if isinstance(det, dict) else {}

        description = [
            "Incident: %s" % key,
            "Uzel: %s" % (i.get('host') or '?'),
            "Detektor: %s" % (i.get('plugin_name') or '?'),
            "Prvni vyskyt: %s" % (i.get('first_seen') or '?'),
            "Naposledy: %s" % (i.get('last_seen') or '?'),
            "Vyskytu: %s" % (i.get('occurrence_count') or 1),
            "Hlaseni: %s" % (i.get('last_line') or ''),
        ]
        records_list = det.get('records') or i.get('records') or []
        if isinstance(records_list, list) and records_list:
            description.append("Zachycene adresy:")
            for z in records_list[:20]:
                if isinstance(z, dict):
                    description.append("  %s  typ=%s  pokusu=%s  naposled=%s" % (
                        z.get('ip', '?'), z.get('type') or z.get('types') or '',
                        z.get('count', '?'), z.get('last', '')))

        # The end of the log the issue points to.
        log_txt, log_name = '', (det.get('log_file') or '')
        if log_name and can_read_logs():
            log_path = service._safe_log_path(log_name)
            if log_path and os.path.exists(log_path):
                try:
                    content_text = utils.read_file_mmap(log_path)
                    # The excerpt is deliberately modest: on a small backend (Hailo,
                    # small gemma) a longer prompt means minutes of waiting and
                    # the user thinks the action does not work. Whoever has a
                    # powerful model raises it in the configuration.
                    _max = int(getattr(config, 'ANALYZE_LOG_CHARS', 3000) or 3000)
                    log_txt = content_text[-_max:]
                except Exception:
                    log_txt = ''

        block = ai_guard.untrusted("\n".join(description), "popis incidentu", max_len=4000)
        if log_txt:
            block += "\n\n" + ai_guard.untrusted(
                log_txt, "konec logu %s" % os.path.basename(log_name),
                max_len=int(getattr(config, 'ANALYZE_LOG_CHARS', 3000) or 3000) + 500)
        else:
            block += "\n\n(Log k tomuto incidentu nebyl dostupny.)"

        prompt = (
            "Jsi sluzebni inzenyr. Nize je incident z monitoringu a konec logu, "
            "na ktery ukazuje.\n\n%s\n\n"
            "Odpovez strucne a konkretne: (1) co se stalo, (2) jestli to je "
            "skutecny problem nebo plany poplach a proc, (3) co overit nebo "
            "udelat jako prvni. Pokud data na posouzeni nestaci, rekni ktera "
            "chybi — nedomyslej si je." % block
        )
        try:
            answer = service.execute_ollama(prompt, num_ctx=8192, max_tokens=700)
        except Exception as e:
            return jsonify({"error": "model did not respond: %s" % e}), 502
        if not (answer or '').strip():
            return jsonify({"error": "model returned an empty response"}), 502

        # Stored as a comment, otherwise the analysis would vanish when the window closes.
        state.add_issue_comment(key, 'AI analýza (%s)' % g.username, answer.strip())
        service.log_event("issue_analyze",
                          f"{key} sent for analysis by user {g.username}"
                          + (f" with log {os.path.basename(log_name)}" if log_txt else " without log"))
        return jsonify({"status": "ok", "reply": answer.strip(),
                        "log_used": bool(log_txt),
                        "log_name": os.path.basename(log_name) if log_txt else ''})

    @bp.route('/api/issues/<key_b64>/resolve', methods=['POST'])
    @requires_auth
    def api_resolve_issue(key_b64):
        """Mark as resolved by a human.

        Differs from ignoring: resolved means "this has been handled", not
        "never report this to me again". When the detector finds the same state
        again, the issue IS CREATED AGAIN — precisely because the problem persists.
        Permanent silence is what ignoring is for.
        """
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        if not state.get_problem(key):
            return jsonify({"error": "issue does not exist"}), 404
        note = (request.get_json(silent=True) or {}).get('note', '') if request.is_json else ''
        reason = 'manual:%s' % note[:120] if note else 'manual'
        if not state.mark_resolved(key, reason=reason, resolved_by=g.username):
            return jsonify({"error": "cannot save"}), 500
        service.log_event("issue_resolve",
                          f"{key} marked as resolved by user {g.username}"
                          + (f" ({note})" if note else ""))
        return jsonify({"status": "ok", "resolved": True,
                        "resolved_by": g.username})

    @bp.route('/api/issues/<key_b64>/ignore', methods=['POST'])
    @requires_auth
    def api_ignore_issue(key_b64):
        """Ignore permanently. Enforced in save_problem, so the issue is
        not created again and sends no notification."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        reason = (request.get_json(silent=True) or {}).get('reason', '') if request.is_json else ''
        if not state.add_ignored(key, created_by=g.username, reason=reason):
            return jsonify({"error": "cannot save"}), 500
        state.delete_problem(key)
        service.ignored_issues.add(key)
        service.log_event("issue_ignore", f"{key} ignored by user {g.username}"
                                          + (f" ({reason})" if reason else ""))
        return jsonify({"status": "ok", "ignored": True})

    @bp.route('/api/issues/<key_b64>/label_color', methods=['POST'])
    @requires_auth
    def api_set_label_color(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        color = (request.json or {}).get('color', '')
        # Allowed: empty string (clear) or 6-char hex color
        import re as _re
        if color and not _re.match(r'^#[0-9a-fA-F]{6}$', color):
            return jsonify({"error": "invalid color"}), 400
        try:
            conn = state._get_conn()
            conn.execute("UPDATE problems SET label_color=? WHERE key=?", (color or None, key))
            conn.commit(); conn.close()
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/issues/<key_b64>/timeline', methods=['GET'])
    @requires_auth
    def api_issue_timeline(key_b64):
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        return jsonify({"timeline": state.get_issue_timeline(key)})

    # ── Issue Severity ──────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/severity', methods=['POST'])
    @requires_auth
    def api_set_severity(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        severity = (request.json or {}).get('severity', '').strip().lower()
        if severity not in ('low', 'medium', 'high', 'critical', ''):
            return jsonify({"error": "Invalid severity value"}), 400
        ok = state.set_issue_severity(key, severity)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Issue Assignee ──────────────────────────────────────────────────────

    @bp.route('/api/issues/<key_b64>/assign', methods=['POST'])
    @requires_auth
    def api_assign_issue(key_b64):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try: key = base64.b64decode(key_b64).decode()
        except Exception: return jsonify({"error": "bad key"}), 400
        username = (request.json or {}).get('username', '').strip() or None
        ok = state.assign_issue(key, username)
        return jsonify({"status": "ok" if ok else "error"})

    # ── Bulk Acknowledge ────────────────────────────────────────────────────

    @bp.route('/api/issues/bulk_acknowledge', methods=['POST'])
    @requires_auth
    def api_bulk_acknowledge():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        keys_b64 = (request.json or {}).get('keys', [])
        count = 0
        for kb64 in keys_b64:
            try:
                key = base64.b64decode(kb64).decode()
                if state.acknowledge_issue(key, g.username):
                    count += 1
            except Exception:
                pass
        return jsonify({"status": "ok", "acknowledged": count})

    @bp.route('/api/issues/bulk_resolve', methods=['POST'])
    @requires_auth
    def api_bulk_resolve():
        """Mark several findings as handled by a human (like /resolve, one by one). A note is required: it is what
        tells later why a whole group was closed."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        body = request.get_json(silent=True) or {}
        keys_b64 = body.get('keys') or []
        note = str(body.get('note') or '').strip()[:120]
        if not isinstance(keys_b64, list) or not keys_b64:
            return jsonify({"error": "no findings selected"}), 400
        if len(keys_b64) > 200:
            return jsonify({"error": "at most 200 findings at once"}), 400
        if not note:
            return jsonify({"error": "a note is required"}), 400
        resolved = skipped = 0
        for kb64 in keys_b64:
            try:
                key = base64.b64decode(kb64).decode()
            except Exception:
                skipped += 1
                continue
            if state.get_problem(key) and state.mark_resolved(key, reason='manual:%s' % note, resolved_by=g.username):
                resolved += 1
            else:
                skipped += 1
        service.log_event("issue_resolve", f"{resolved} findings marked as resolved by user {g.username} ({note})")
        return jsonify({"status": "ok", "resolved": resolved, "skipped": skipped})

    @bp.route('/api/issues/bulk_severity', methods=['POST'])
    @requires_auth
    def api_bulk_severity():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        keys_b64 = data.get('keys', [])
        severity = data.get('severity', '').lower()
        if severity not in ('critical', 'high', 'medium', 'low', ''):
            return jsonify({"error": "invalid severity"}), 400
        count = 0
        try:
            conn = state._get_conn()
            for kb64 in keys_b64:
                try:
                    key = base64.b64decode(kb64).decode()
                    conn.execute("UPDATE problems SET severity=? WHERE key=?", (severity or None, key))
                    count += 1
                except Exception:
                    pass
            conn.commit(); conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        return jsonify({"status": "ok", "updated": count})

    @bp.route('/api/issues/bulk_assign', methods=['POST'])
    @requires_auth
    def api_bulk_assign():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        data = request.json or {}
        keys_b64 = data.get('keys', [])
        username = data.get('username', '').strip()
        if not username:
            return jsonify({"error": "username required"}), 400
        count = 0
        try:
            conn = state._get_conn()
            for kb64 in keys_b64:
                try:
                    key = base64.b64decode(kb64).decode()
                    conn.execute("UPDATE problems SET assigned_to=? WHERE key=?", (username, key))
                    count += 1
                except Exception:
                    pass
            conn.commit(); conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        return jsonify({"status": "ok", "assigned": count})

    # ── Issue Triage ────────────────────────────────────────────────────────

    @bp.route('/api/issues/export_csv', methods=['POST'])
    @requires_auth
    def api_issues_export_csv():
        """265: Export of selected issues to CSV."""
        d = request.get_json(silent=True) or {}
        keys = d.get('keys') or []
        if not isinstance(keys, list) or not keys:
            return jsonify({"error": "keys required"}), 400
        decoded = []
        for kb64 in keys[:500]:
            try:
                decoded.append(base64.b64decode(kb64).decode())
            except Exception:
                continue
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(['key', 'channel', 'host', 'plugin', 'severity', 'status',
                    'first_seen', 'last_seen', 'occurrences', 'message'])
        with state.db_lock:
            conn = state._get_conn()
            try:
                for k in decoded:
                    row = conn.execute(
                        "SELECT key, channel_type, host, plugin_name, severity, status, "
                        "first_seen, last_seen, occurrence_count, last_line "
                        "FROM problems WHERE key=?", (k,)
                    ).fetchone()
                    if row:
                        w.writerow(row)
            finally:
                conn.close()
        return Response(buf.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename=sentinel_issues.csv'})

    @bp.route('/api/issues/triage', methods=['GET'])
    @requires_auth
    def api_issues_triage():
        return jsonify({"issues": state.get_triage_issues()})
