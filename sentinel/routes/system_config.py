"""Routes of the system blueprint: config. Registered from routes/system.py."""
import logging
import os
import subprocess
import yaml
from flask import request, jsonify, g
from ..auth import requires_auth, int_param
from .. import state, config

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    @bp.route('/api/config/view', methods=['GET'])
    @requires_auth
    def api_config_view():
        # Passwords are masked, but the rest (LDAP bind DN, key paths,
        # jump host, internal URLs) does not belong in a viewer's hands.
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        # 350: Mask sensitive fields — password/token/secret/api_key → "***"
        _MASK = '***'
        def _mask(v):
            return _MASK if v else ''
        return jsonify({
            'instance_name': config.INSTANCE_NAME,
            'version': config.VERSION,
            'subversion': config.SUBVERSION,
            'ollama_url': config.OLLAMA_URL,
            'ollama_model': config.OLLAMA_MODEL,
            'ollama_num_ctx': config.OLLAMA_NUM_CTX,
            'ollama_api_key': _mask(getattr(config, 'OLLAMA_API_KEY', '')),
            'log_dir': config.LOG_DIR,
            'data_dir': config.DATA_DIR,
            'kb_file_path': config.KB_FILE_PATH,
            'worker_threads': config.WORKER_THREADS,
            'web_port': config.WEB_PORT,
            'plugin_dir': config.PLUGIN_DIR,
            'teams_enabled': config.TEAMS_ENABLED,
            # MQTT
            'mqtt_enabled': config.MQTT_ENABLED,
            'mqtt_host': getattr(config, 'MQTT_HOST', ''),
            'mqtt_port': getattr(config, 'MQTT_PORT', 1883),
            'mqtt_user': getattr(config, 'MQTT_USER', ''),
            'mqtt_pass': _mask(getattr(config, 'MQTT_PASS', '')),
            'mqtt_topic_prefix': getattr(config, 'MQTT_TOPIC_PREFIX', 'sentinel'),
            # LDAP
            'ldap_enabled': getattr(config, 'LDAP_ENABLED', False),
            'ldap_host': getattr(config, 'LDAP_HOST', ''),
            'ldap_port': getattr(config, 'LDAP_PORT', 389),
            'ldap_use_ssl': getattr(config, 'LDAP_USE_SSL', False),
            'ldap_base_dn': getattr(config, 'LDAP_BASE_DN', ''),
            'ldap_bind_dn': getattr(config, 'LDAP_BIND_DN', '') or '',
            'ldap_bind_password': _mask(getattr(config, 'LDAP_BIND_PASSWORD', '')),
            # SSH
            'ssh_user': getattr(config, 'SSH_USER', 'root'),
            'ssh_key_path': getattr(config, 'SSH_KEY_PATH', ''),
            'ssh_jump_host': getattr(config, 'SSH_JUMP_HOST', ''),
            # Webhook
            'webhook_url': getattr(config, 'WEBHOOK_URL', ''),
            'webhook_secret': _mask(getattr(config, 'WEBHOOK_SECRET', '')),
            # misc
            'watch_patterns': config.WATCH_PATTERNS,
            'ignore_patterns': config.IGNORE_PATTERNS,
            'issue_expiry_days': getattr(config, 'ISSUE_EXPIRY_DAYS', {}),
            'auto_severity_enabled':  getattr(config, 'AUTO_SEVERITY_ENABLED', False),
            'auto_duplicate_enabled': getattr(config, 'AUTO_DUPLICATE_ENABLED', True),
        })

    @bp.route('/api/config/validate', methods=['GET'])
    @requires_auth
    def api_config_validate():
        """214: Return config validation warnings."""
        warns = getattr(config, 'VALIDATION_WARNINGS', [])
        return jsonify({"warnings": warns, "count": len(warns),
                        "has_critical": any(w['level'] == 'critical' for w in warns)})

    @bp.route('/api/config/backup', methods=['GET'])
    @requires_auth
    def api_config_backup():
        """Download current config.yaml."""
        # Full config incl. secrets (client_api_key = superadmin): superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        try:
            with open(config.CONFIG_PATH, 'r') as f:
                content = f.read()
            from flask import Response as _Resp
            return _Resp(content, mimetype='application/x-yaml',
                         headers={'Content-Disposition': 'attachment; filename=sentinel-config.yaml'})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/config/restore', methods=['POST'])
    @requires_auth
    def api_config_restore():
        """Upload a new config.yaml (replaces current, triggers reload)."""
        # Full config incl. secrets (client_api_key = superadmin): superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        f = request.files.get('file')
        if not f:
            return jsonify({"error": "No file"}), 400
        try:
            content = f.read(512 * 1024)  # max 512 KB
            parsed = yaml.safe_load(content)
            if not isinstance(parsed, dict):
                return jsonify({"error": "Invalid YAML: expected a mapping"}), 400
        except yaml.YAMLError as e:
            return jsonify({"error": f"YAML parse error: {e}"}), 400
        cfg_path = str(config.CONFIG_PATH)
        try:
            with open(cfg_path, 'wb') as out:
                out.write(content)
        except Exception as e:
            return jsonify({"error": f"Write failed: {e}"}), 500
        service.log_event("config_restore", "Config restored from UI upload", user=g.username)
        return jsonify({"status": "ok", "message": "Config uložen. Sentinel načte nový config automaticky."})

    @bp.route('/api/config/update', methods=['POST'])
    @requires_auth
    def api_config_update():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        data = request.json or {}

        # Flat fields: (yaml_key, config_attr, type, min_val_or_None)
        _FLAT = [
            ('instance_name',           'INSTANCE_NAME',         str,   None),
            ('db_retention_days',            'DB_RETENTION_DAYS',            int, 1),
            ('problem_retention_days',       'PROBLEM_RETENTION_DAYS',       int, 1),
            ('issue_history_retention_days', 'ISSUE_HISTORY_RETENTION_DAYS', int, 1),
            ('ollama_model',            'OLLAMA_MODEL',           str,   None),
            ('ollama_url',              'OLLAMA_URL',             str,   None),
            ('ollama_num_ctx',          'OLLAMA_NUM_CTX',         int,   128),
            ('worker_threads',          'WORKER_THREADS',         int,   1),
            ('log_dir',                 'LOG_DIR',                str,   None),
            ('auto_severity_enabled',   'AUTO_SEVERITY_ENABLED',  bool,  None),
            ('auto_duplicate_enabled',  'AUTO_DUPLICATE_ENABLED', bool,  None),
        ]
        # Nested fields: (dot_path, config_attr, type)
        _NESTED = [
            ('mqtt.enabled',         'MQTT_ENABLED',         bool),
            ('mqtt.host',            'MQTT_HOST',            str),
            ('mqtt.port',            'MQTT_PORT',            int),
            ('mqtt.user',            'MQTT_USER',            str),
            ('mqtt.pass',            'MQTT_PASS',            str),
            ('mqtt.topic_prefix',    'MQTT_TOPIC_PREFIX',    str),
            ('ldap.enabled',         'LDAP_ENABLED',         bool),
            ('ldap.host',            'LDAP_HOST',            str),
            ('ldap.port',            'LDAP_PORT',            int),
            ('ldap.use_ssl',         'LDAP_USE_SSL',         bool),
            ('ldap.base_dn',         'LDAP_BASE_DN',         str),
            ('ldap.bind_dn',         'LDAP_BIND_DN',         str),
            ('ldap.bind_password',   'LDAP_BIND_PASSWORD',   str),
            ('ssh_execution.user',   'SSH_USER',             str),
            ('ssh_execution.jump_host', 'SSH_JUMP_HOST',     str),
            ('ssh_execution.key_path',  'SSH_KEY_PATH',      str),
        ]

        # Keys that decide who logs in, where remote commands go with the root key,
        # which files the log viewer may read and where AI data is sent. Changing them
        # would let an admin raise themselves to superadmin or read the config with its
        # secrets, so they belong to the superadmin only.
        _SUPERADMIN_ONLY = ('db_retention_days', 'problem_retention_days', 'issue_history_retention_days', 'log_dir', 'ollama_url', 'ldap.', 'ssh_execution.', 'mqtt.host', 'mqtt.user', 'mqtt.pass')

        # Parse incoming payload (uses flat key names, nested use dot notation in key)
        updates_flat = {}
        updates_nested = {}

        for yaml_key, attr, typ, minval in _FLAT:
            if yaml_key not in data: continue
            try:
                val = bool(data[yaml_key]) if typ is bool else typ(data[yaml_key])
                if typ is int and minval is not None and val < minval:
                    raise ValueError
                updates_flat[yaml_key] = (attr, val)
            except (ValueError, TypeError):
                return jsonify({"status": "error", "message": f"Invalid value for {yaml_key}"}), 400

        for dot_path, attr, typ in _NESTED:
            if dot_path not in data: continue
            try:
                raw_val = data[dot_path]
                if typ is bool:
                    val = bool(raw_val) if not isinstance(raw_val, str) else raw_val.lower() in ('true','1','yes')
                else:
                    val = typ(raw_val)
                updates_nested[dot_path] = (attr, val)
            except (ValueError, TypeError):
                return jsonify({"status": "error", "message": f"Invalid value for {dot_path}"}), 400

        # 209: issue_expiry_days — dict field, handled separately
        expiry_update = None
        if 'issue_expiry_days' in data:
            raw_exp = data['issue_expiry_days']
            if isinstance(raw_exp, dict):
                expiry_update = {k.lower(): float(v) for k, v in raw_exp.items() if isinstance(v, (int, float)) and float(v) > 0}

        # The settings form sends every field; only a real change is refused.
        if g.user_role != 'superadmin':
            denied = sorted(k for k, (attr, val) in {**updates_flat, **updates_nested}.items()
                            if any(k == p or (p.endswith('.') and k.startswith(p)) for p in _SUPERADMIN_ONLY)
                            and val != getattr(config, attr, None))
            if denied:
                return jsonify({"status": "error", "message": "superadmin required to change: " + ", ".join(denied)}), 403

        if not updates_flat and not updates_nested and expiry_update is None:
            return jsonify({"status": "error", "message": "No valid fields to update"}), 400

        # Apply to in-memory config
        for _, (attr, val) in {**updates_flat, **updates_nested}.items():
            setattr(config, attr, val)
        if expiry_update is not None:
            config.ISSUE_EXPIRY_DAYS = expiry_update

        # Persist to YAML file
        cfg_path = str(config.CONFIG_PATH)
        try:
            with open(cfg_path, 'r') as f:
                cfg_yaml = yaml.safe_load(f) or {}

            for yaml_key, (_, val) in updates_flat.items():
                cfg_yaml[yaml_key] = val

            for dot_path, (_, val) in updates_nested.items():
                parts = dot_path.split('.')
                node = cfg_yaml
                for p in parts[:-1]:
                    if p not in node or not isinstance(node[p], dict):
                        node[p] = {}
                    node = node[p]
                node[parts[-1]] = val

            if expiry_update is not None:
                cfg_yaml['issue_expiry_days'] = expiry_update

            with open(cfg_path, 'w') as f:
                yaml.dump(cfg_yaml, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
        except Exception as e:
            service.log_event("config_update", f"Persisted in memory only: {e}", user=g.username)
            all_keys = list(updates_flat.keys()) + list(updates_nested.keys())
            return jsonify({"status": "warning", "message": f"Applied in memory; file write failed: {e}", "updated": all_keys})

        all_keys = list(updates_flat.keys()) + list(updates_nested.keys())
        if expiry_update is not None: all_keys.append('issue_expiry_days')
        service.log_event("config_update", f"Config updated: {all_keys}", user=g.username)
        return jsonify({"status": "ok", "updated": all_keys})

    @bp.route('/api/system/restart', methods=['POST'])
    @requires_auth
    def api_system_restart():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"status": "error", "message": "admin required"}), 403
        try:
            service.log_event("system_restart", "Service restart requested via UI", user=g.username)
            subprocess.Popen(['sudo', 'systemctl', 'restart', 'sentinel'])
            return jsonify({"status": "ok", "message": "Restart zahájen"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 500

    @bp.route('/api/config/history', methods=['GET'])
    @requires_auth
    def api_config_history():
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        return jsonify({"history": state.get_config_history()})

    @bp.route('/api/config/history/<int:sid>', methods=['GET'])
    @requires_auth
    def api_config_history_get(sid):
        # Snapshots hold the full config incl. secrets: superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        content = state.get_config_snapshot(sid)
        if content is None:
            return jsonify({"error": "Snapshot not found"}), 404
        return jsonify({"content": content})

    @bp.route('/api/config/history/diff', methods=['GET'])
    @requires_auth
    def api_config_history_diff():
        """333: Unified diff between two config snapshots."""
        # Snapshots hold the full config incl. secrets: superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        import difflib as _dl
        sid_from = int_param(request.args.get('from'), 0, 1, 10**9)
        sid_to = int_param(request.args.get('to'), 0, 1, 10**9)
        a = state.get_config_snapshot(sid_from)
        b = state.get_config_snapshot(sid_to)
        if a is None or b is None:
            return jsonify({"error": "Snapshot not found"}), 404
        diff = '\n'.join(_dl.unified_diff(
            a.splitlines(), b.splitlines(),
            fromfile=f'snapshot #{sid_from}', tofile=f'snapshot #{sid_to}', lineterm=''
        ))
        return jsonify({"diff": diff, "has_diff": bool(diff)})

    @bp.route('/api/config/diff', methods=['GET'])
    @requires_auth
    def api_config_diff():
        # Full config incl. secrets (client_api_key = superadmin): superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "Forbidden"}), 403
        import difflib as _dl
        example_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), '..', 'config.yaml.example')
        try:
            with open(str(config.CONFIG_PATH)) as f:
                current = f.readlines()
            with open(example_path) as f:
                example = f.readlines()
            diff = list(_dl.unified_diff(current, example, fromfile='current config', tofile='config.yaml.example', lineterm=''))
            return jsonify({"diff": ''.join(diff), "has_diff": bool(diff)})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    # ── 427: Prompt library ─────────────────────────────────────────────────────

    @bp.route('/api/prompts', methods=['GET'])
    @requires_auth
    def api_prompts_get():
        """427: Return current PROMPTS dict from config/DB."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        prompts = dict(getattr(config, 'PROMPTS', {}))
        # Also check DB overrides
        try:
            conn = state._get_conn()
            rows = conn.execute("SELECT name, template FROM prompt_library ORDER BY name ASC").fetchall()
            conn.close()
            for name, template in rows:
                prompts[name] = template
        except Exception:
            pass  # Table may not exist yet
        return jsonify({"prompts": prompts})

    @bp.route('/api/prompts/<name>', methods=['PUT'])
    @requires_auth
    def api_prompts_update(name):
        """427: Update or create a prompt in DB."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        template = (request.json or {}).get('template', '').strip()
        if not template:
            return jsonify({"error": "template required"}), 400
        name = name.strip()[:64]
        try:
            with state.db_lock:
                conn = state._get_conn()
                conn.execute(
                    "INSERT INTO prompt_library (name, template, updated_by) VALUES (?,?,?) "
                    "ON CONFLICT(name) DO UPDATE SET template=excluded.template, updated_by=excluded.updated_by",
                    (name, template, g.username)
                )
                conn.commit()
                conn.close()
            # Also update in-memory config
            config.PROMPTS[name] = template
            service.log_event("prompt_update", f"Prompt '{name}' updated", user=g.username)
            return jsonify({"status": "ok", "name": name})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/prompts/<name>', methods=['DELETE'])
    @requires_auth
    def api_prompts_delete(name):
        """427: Delete a prompt override from DB."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            with state.db_lock:
                conn = state._get_conn()
                conn.execute("DELETE FROM prompt_library WHERE name=?", (name.strip(),))
                conn.commit()
                conn.close()
            return jsonify({"status": "ok"})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/config/hash_password', methods=['POST'])
    @requires_auth
    def api_config_hash_password():
        """347: Returns the bcrypt hash of the given password."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        plain = (request.json or {}).get('password', '').strip()
        if not plain or len(plain) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        try:
            import bcrypt as _bcrypt
            hashed = _bcrypt.hashpw(plain.encode(), _bcrypt.gensalt(rounds=12)).decode()
            return jsonify({"hash": hashed})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/admin/audit_trail', methods=['GET'])
    @requires_auth
    def api_admin_audit_trail():
        """311: Unified audit trail."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        limit = int_param(request.args.get('limit', 50), 50, 1, 200)
        events = []
        try:
            conn = state._get_conn()
            import sqlite3 as _sq; conn.row_factory = _sq.Row
            # Config changes: snapshots in config_history (the config_audit table never
            # existed and the whole endpoint ended with an error).
            for r in conn.execute("SELECT timestamp as at, '' as actor, 'config_change' as type, 'snapshot #'||id as detail FROM config_history ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall():
                events.append(dict(r))
            for r in conn.execute("SELECT executed_at as at, actor, 'ssh_execute' as type, hostname||': '||command as detail FROM ssh_execute_log ORDER BY executed_at DESC LIMIT ?", (limit,)).fetchall():
                events.append(dict(r))
            for r in conn.execute("SELECT aa.at, aa.actor, 'action_'||aa.event as type, a.command||' ('||aa.event||')' as detail FROM action_audit aa JOIN actions a ON a.id=aa.action_id ORDER BY aa.at DESC LIMIT ?", (limit,)).fetchall():
                events.append(dict(r))
            conn.close()
        except Exception as e:
            return jsonify({"error": str(e)}), 500
        events.sort(key=lambda e: e.get('at') or '', reverse=True)
        return jsonify({"events": events[:limit]})
