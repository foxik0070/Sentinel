"""Routes of the system blueprint: plugins. Registered from routes/system.py."""
import logging
import os
import yaml
from flask import request, jsonify, g
from ..auth import requires_auth
from .. import state, config, ai_guard

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    @bp.route('/api/plugins/<plugin_name>/log', methods=['GET'])
    @requires_auth
    def api_plugin_log(plugin_name):
        limit = min(int(request.args.get('limit', 100)), 500)
        try:
            conn = state._get_conn()
            rows = conn.execute(
                """SELECT key, status, host, last_line, last_seen, channel_type
                   FROM problems
                   WHERE plugin_name = ?
                   ORDER BY last_seen DESC LIMIT ?""",
                (plugin_name, limit)
            ).fetchall()
            conn.close()
            entries = [
                {"key": r[0], "status": r[1], "host": r[2] or "—",
                 "last_line": r[3] or "", "last_seen": (r[4] or "")[:16], "channel": r[5] or ""}
                for r in rows
            ]
            return jsonify({"status": "ok", "plugin": plugin_name, "entries": entries})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    # ── 219: Internal wiki ──────────────────────────────────────────────────
    @bp.route('/api/wiki', methods=['GET'])
    @requires_auth
    def api_wiki_list():
        conn = state._get_conn()
        rows = conn.execute("SELECT id, slug, title, updated_at, updated_by FROM wiki_pages ORDER BY title").fetchall()
        conn.close()
        return jsonify({"pages": [{"id":r[0],"slug":r[1],"title":r[2],"updated_at":r[3],"updated_by":r[4]} for r in rows]})

    @bp.route('/api/wiki/<slug>', methods=['GET'])
    @requires_auth
    def api_wiki_get(slug):
        conn = state._get_conn()
        row = conn.execute("SELECT id, slug, title, content, updated_at, updated_by FROM wiki_pages WHERE slug=?", (slug,)).fetchone()
        conn.close()
        if not row: return jsonify({"error": "Not found"}), 404
        return jsonify({"id":row[0],"slug":row[1],"title":row[2],"content":row[3],"updated_at":row[4],"updated_by":row[5]})

    @bp.route('/api/wiki', methods=['POST'])
    @requires_auth
    def api_wiki_save():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        title = (d.get('title') or '').strip()
        slug  = (d.get('slug')  or '').strip()
        content = d.get('content', '')
        if not title or not slug:
            return jsonify({"error": "title and slug required"}), 400
        import re as _re
        if not _re.match(r'^[a-z0-9_-]+$', slug):
            return jsonify({"error": "slug must be lowercase alphanumeric with - and _"}), 400
        conn = state._get_conn()
        conn.execute("""INSERT INTO wiki_pages (slug, title, content, updated_at, updated_by)
                        VALUES (?,?,?,datetime('now'),?)
                        ON CONFLICT(slug) DO UPDATE SET title=excluded.title, content=excluded.content,
                        updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                     (slug, title, content, g.username))
        conn.commit(); conn.close()
        return jsonify({"status": "ok", "slug": slug})

    @bp.route('/api/wiki/<slug>', methods=['DELETE'])
    @requires_auth
    def api_wiki_delete(slug):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        conn = state._get_conn()
        conn.execute("DELETE FROM wiki_pages WHERE slug=?", (slug,))
        conn.commit(); conn.close()
        return jsonify({"status": "ok"})

    @bp.route('/api/patterns', methods=['GET'])
    @requires_auth
    def api_patterns_get():
        return jsonify({"patterns": state.get_custom_patterns()})

    @bp.route('/api/patterns', methods=['POST'])
    @requires_auth
    def api_patterns_add():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        name = d.get('name', '').strip()
        plugin = d.get('plugin', '').strip()
        pattern = d.get('pattern', '').strip()
        channel = d.get('channel', 'agent').strip()
        if not name or not plugin or not pattern:
            return jsonify({"error": "name, plugin and pattern are required"}), 400
        ok = state.add_custom_pattern(name, plugin, pattern, channel, g.username)
        from .. import plugin_manager as _pm
        _pm.invalidate_custom_patterns()
        return jsonify({"status": "ok" if ok else "error — invalid regex"})

    @bp.route('/api/patterns/<int:pid>/toggle', methods=['POST'])
    @requires_auth
    def api_patterns_toggle(pid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.toggle_custom_pattern(pid)
        from .. import plugin_manager as _pm
        _pm.invalidate_custom_patterns()
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/patterns/<int:pid>', methods=['DELETE'])
    @requires_auth
    def api_patterns_delete(pid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_custom_pattern(pid)
        from .. import plugin_manager as _pm
        _pm.invalidate_custom_patterns()
        return jsonify({"status": "ok" if ok else "error"})

    # /api/patterns/test removed: it ran an arbitrary regex from anyone
    # logged in (even a viewer) without limits — ReDoS. The Patterns tab was removed.

    @bp.route('/api/changelog', methods=['GET'])
    @requires_auth
    def api_changelog():
        try:
            import subprocess as _sp
            limit = min(int(request.args.get('limit', 30)), 100)
            repo = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
            result = _sp.run(
                ['git', '-c', 'safe.directory=*', 'log', f'--max-count={limit}',
                 '--format=%H|%h|%s|%an|%ar'],
                cwd=repo, capture_output=True, text=True, timeout=5
            )
            commits = []
            for line in result.stdout.strip().splitlines():
                parts = line.split('|', 4)
                if len(parts) == 5:
                    commits.append({"hash": parts[0], "short": parts[1], "subject": parts[2], "author": parts[3], "when": parts[4]})
            return jsonify({"commits": commits})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/comments/templates', methods=['GET'])
    @requires_auth
    def api_comment_templates_get():
        return jsonify({"templates": state.get_comment_templates()})

    @bp.route('/api/comments/templates', methods=['POST'])
    @requires_auth
    def api_comment_templates_add():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        d = request.json or {}
        name = d.get('name', '').strip()
        text = d.get('text', '').strip()
        if not name or not text:
            return jsonify({"error": "Name and text are required"}), 400
        ok = state.add_comment_template(name, text, g.username)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/comments/templates/<int:tid>', methods=['DELETE'])
    @requires_auth
    def api_comment_templates_delete(tid):
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        ok = state.delete_comment_template(tid)
        return jsonify({"status": "ok" if ok else "error"})

    @bp.route('/api/ignored', methods=['GET'])
    @requires_auth
    def api_ignored_get():
        """Ignored findings from the DB: when and by whom, whether it still reports and what."""
        import base64
        from .. import finding_text
        lang = request.args.get('lang') or 'cs'
        items = []
        for row in state.list_ignored():
            k = row["key"]
            key_parts = k.split("|")
            plugin = key_parts[-1] if len(key_parts) >= 3 else ""
            items.append({**row, "key_b64": base64.b64encode(k.encode()).decode(),
                          "host": key_parts[1] if len(key_parts) >= 3 else "",
                          "plugin_label": finding_text.detector_name(plugin, lang) if plugin else k,
                          "last_text": finding_text.text(row.get("last_line") or "", lang, plugin=plugin, key=k)})
        return jsonify({"ignored": items})

    @bp.route('/api/ignored/<key_b64>', methods=['DELETE'])
    @requires_auth
    def api_ignored_delete(key_b64):
        import base64
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            k = base64.b64decode(key_b64).decode()
        except Exception:
            return jsonify({"error": "Bad key"}), 400
        # Previously the key was removed only from memory — it stayed in the DB and on the next
        # sync the ignore came back. The "Cancel ignore" button thus did nothing.
        state.remove_ignored(k)
        service.ignored_issues.discard(k)
        service.log_event("issue_unignore", f"{k} watched again by user {g.username}")
        return jsonify({"status": "ok"})

    @bp.route('/api/plugins/toggle', methods=['POST'])
    @requires_auth
    def api_plugins_toggle():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        data = request.json or {}
        plugin_name = data.get('plugin', '').strip()
        enabled = bool(data.get('enabled', False))
        if not plugin_name:
            return jsonify({"status": "error", "message": "Missing plugin name"}), 400

        # Update in-memory config
        matched = False
        for det in config.DETECTORS:
            if det.get('plugin') == plugin_name:
                det['enabled'] = enabled
                matched = True
                break
        if not matched:
            return jsonify({"status": "error", "message": "Plugin not found"}), 404

        # Persist to YAML — hot-reload watcher will call load_config + load_plugins
        try:
            with open(config.CONFIG_PATH, 'r') as f:
                cfg_data = yaml.safe_load(f) or {}
            for det in cfg_data.get('detectors', []):
                if det.get('plugin') == plugin_name:
                    det['enabled'] = enabled
                    break
            with open(config.CONFIG_PATH, 'w') as f:
                yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

        return jsonify({"status": "ok", "plugin": plugin_name, "enabled": enabled})

    @bp.route('/api/plugins/stats', methods=['GET'])
    @requires_auth
    def api_plugins_stats():
        stats = state.get_plugin_stats()
        det_map = {d.get('plugin'): d for d in config.DETECTORS}
        for s in stats:
            det = det_map.get(s['plugin'], {})
            s['enabled'] = det.get('enabled', True)
            s['notify'] = det.get('notify', True)
        return jsonify({"stats": stats})

    @bp.route('/api/plugins/toggle_notify', methods=['POST'])
    @requires_auth
    def api_plugins_toggle_notify():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "Unauthorized"}), 403
        data = request.json or {}
        plugin_name = data.get('plugin', '').strip()
        notify = bool(data.get('notify', True))
        if not plugin_name:
            return jsonify({"status": "error", "message": "Missing plugin name"}), 400

        matched = False
        for det in config.DETECTORS:
            if det.get('plugin') == plugin_name:
                det['notify'] = notify
                matched = True
                break
        if not matched:
            return jsonify({"status": "error", "message": "Plugin not found"}), 404

        try:
            with open(config.CONFIG_PATH, 'r') as f:
                cfg_data = yaml.safe_load(f) or {}
            for det in cfg_data.get('detectors', []):
                if det.get('plugin') == plugin_name:
                    det['notify'] = notify
                    break
            with open(config.CONFIG_PATH, 'w') as f:
                yaml.dump(cfg_data, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

        service.log_event("plugin_notify", f"Plugin {plugin_name} notify={notify}", user=g.username)
        return jsonify({"status": "ok", "plugin": plugin_name, "notify": notify})

    @bp.route('/api/plugins/graph', methods=['GET'])
    @requires_auth
    def api_plugins_graph():
        from sentinel import plugin_manager as _pm
        nodes, edges = [], []
        for rx, pl in _pm.active_plugins:
            nodes.append({"id": pl.name, "type": "plugin"})
            # Pattern from the detectors config
            det = next((d for d in config.DETECTORS if d.get('plugin') == pl.name), {})
            pattern = det.get('match_pattern', rx.pattern)
            log_id = f"log:{pattern}"
            if not any(n['id'] == log_id for n in nodes):
                nodes.append({"id": log_id, "type": "log", "label": pattern})
            edges.append({"from": log_id, "to": pl.name})
        # Channel mappings from state
        ch_map = {}
        try:
            conn = state._get_conn()
            rows = conn.execute("SELECT DISTINCT plugin_name, channel_type FROM problems WHERE plugin_name IS NOT NULL AND channel_type IS NOT NULL").fetchall()
            conn.close()
            for pn, ch in rows:
                ch_map.setdefault(pn, set()).add(ch.lower())
        except Exception: pass
        for pn, channels in ch_map.items():
            for ch in channels:
                ch_id = f"channel:{ch}"
                if not any(n['id'] == ch_id for n in nodes):
                    nodes.append({"id": ch_id, "type": "channel", "label": ch.upper()})
                if not any(e['from'] == pn and e['to'] == ch_id for e in edges):
                    edges.append({"from": pn, "to": ch_id})
        return jsonify({"nodes": nodes, "edges": edges})

    @bp.route('/api/plugins/reload', methods=['POST'])
    @requires_auth
    def api_plugins_reload():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            from sentinel import plugin_manager as _pm
            _pm.load_plugins()
            loaded = [{"name": pl.name, "pattern": rx.pattern} for rx, pl in _pm.active_plugins]
            logger.info(f"[plugin_reload] {g.username} reloaded {len(loaded)} plugins")
            return jsonify({"status": "ok", "loaded": loaded, "count": len(loaded)})
        except Exception as e:
            logger.error(f"plugin_reload error: {e}")
            return jsonify({"status": "error", "message": str(e)}), 500

    @bp.route('/api/patterns/suggest', methods=['POST'])
    @requires_auth
    def api_patterns_suggest():
        """055: AI proposes a new custom pattern from historical issues."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            conn = state._get_conn()
            # Take the most frequent issues without an existing custom pattern
            rows = conn.execute("""
                SELECT plugin_name, last_line, COUNT(*) as cnt
                FROM problems
                WHERE last_seen >= datetime('now', '-30 days')
                  AND plugin_name NOT IN (SELECT plugin FROM custom_patterns WHERE enabled=1)
                GROUP BY plugin_name, last_line
                ORDER BY cnt DESC
                LIMIT 20
            """).fetchall()
            conn.close()
            if not rows:
                return jsonify({"suggestions": [], "message": "Žádné historické issues k analýze."})
            samples = "\n".join(f"[{r[0]}] {r[1]} (×{r[2]})" for r in rows)
            prompt = (
                "Jsi expert na log monitoring. Analyzuj tyto opakující se log zprávy "
                "a navrhni 3 konkrétní regex patterny pro detekci podobných incidentů.\n\n"
                f"LOG ZPRÁVY:\n{ai_guard.untrusted(samples, 'log zprávy', max_len=8000)}\n\n"
                "Pro každý pattern odpověz POUZE ve formátu JSON pole:\n"
                '[{"name":"...", "plugin":"...", "pattern":"...", "channel":"agent", "reason":"..."}]\n'
                "Pattern musí být validní Python regex. Žádný jiný text."
            )
            # 506: ask_json also parses models that add a sentence around it,
            # and on invalid output repeats the query with a correction
            ok, suggestions, raw = service.ask_json(
                prompt, expect='array', num_ctx=2048, max_tokens=500)
            if not ok or not isinstance(suggestions, list):
                return jsonify({"suggestions": [],
                                "message": "AI did not produce valid JSON output.",
                                "raw": raw[:300]})
            # keep only items with the required fields — the model sometimes returns half
            suggestions = [s for s in suggestions
                           if isinstance(s, dict) and s.get('pattern') and s.get('name')]
            return jsonify({"suggestions": suggestions})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
