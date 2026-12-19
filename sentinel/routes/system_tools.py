"""Routes of the system blueprint: tools. Registered from routes/system.py."""
import logging
import os
import subprocess
import yaml
from flask import request, jsonify, g
from ..auth import requires_auth
from .. import config

logger = logging.getLogger("sentinel.chat")


def register(bp, service):
    @bp.route('/api/openapi.json')
    @requires_auth
    def api_openapi_spec():
        # The spec is built from registered routes, so it is always up to date.
        # (The formerly hand-written static/openapi.json was outdated and not even valid JSON.)
        import re as _re
        from flask import current_app
        paths = {}
        for rule in current_app.url_map.iter_rules():
            if rule.endpoint == 'static' or rule.rule.startswith('/static'):
                continue
            path = _re.sub(r'<(?:[^:<>]+:)?([^<>]+)>', r'{\1}', rule.rule)
            view = current_app.view_functions.get(rule.endpoint)
            doc = (getattr(view, '__doc__', '') or '').strip()
            summary = doc.splitlines()[0][:120] if doc else rule.endpoint.split('.')[-1]
            tag = rule.endpoint.split('.')[0] if '.' in rule.endpoint else 'core'
            params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                      for n in rule.arguments]
            for m in sorted((rule.methods or set()) - {'HEAD', 'OPTIONS'}):
                op = {"summary": summary, "tags": [tag],
                      "responses": {"200": {"description": "OK"}}}
                if params:
                    op["parameters"] = params
                paths.setdefault(path, {})[m.lower()] = op
        return jsonify({
            "openapi": "3.0.3",
            "info": {"title": "Sentinel API", "version": getattr(config, 'VERSION', '')},
            "components": {"securitySchemes": {
                "apiKey": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "basicAuth": {"type": "http", "scheme": "basic"}}},
            "security": [{"apiKey": []}, {"basicAuth": []}],
            "paths": dict(sorted(paths.items())),
        })

    @bp.route('/api/docs')
    @requires_auth
    def api_docs():
        return """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Sentinel API Docs</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/static/vendor/swagger-ui-5.17.14.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="/static/vendor/swagger-ui-bundle-5.17.14.js"></script>
<script>
SwaggerUIBundle({
  url: '/api/openapi.json',
  dom_id: '#swagger-ui',
  deepLinking: true,
  presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
  layout: 'BaseLayout'
});
</script>
</body>
</html>""", 200, {'Content-Type': 'text/html'}

    @bp.route('/api/system/ssh-config', methods=['GET'])
    @requires_auth
    def api_ssh_config_get():
        """Returns the current SSH configuration and key fingerprint."""
        key_path = getattr(config, 'SSH_KEY_PATH', '')
        ssh_user = getattr(config, 'SSH_USER', 'root')
        jump_host = getattr(config, 'SSH_JUMP_HOST', '')
        key_exists = os.path.isfile(key_path) if key_path else False
        fingerprint = None
        pubkey = None
        if key_exists:
            try:
                r = subprocess.run(['ssh-keygen', '-l', '-f', key_path],
                                   capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    fingerprint = r.stdout.strip()
                # Derive the public key for authorized_keys
                r2 = subprocess.run(['ssh-keygen', '-y', '-f', key_path],
                                    capture_output=True, text=True, timeout=5)
                if r2.returncode == 0:
                    pubkey = r2.stdout.strip()
            except Exception:
                pass
        return jsonify({
            "key_path": key_path,
            "key_exists": key_exists,
            "fingerprint": fingerprint,
            "pubkey": pubkey,
            "ssh_user": ssh_user,
            "jump_host": jump_host,
        })

    @bp.route('/api/system/ssh-config', methods=['POST'])
    @requires_auth
    def api_ssh_config_update():
        """Updates the SSH configuration in config.yaml."""
        # Where remote root commands go and with which key: superadmin only
        # (the same keys are superadmin-only in /api/config/update).
        if g.user_role != 'superadmin':
            return jsonify({"error": "admin required"}), 403
        d = request.get_json(silent=True) or {}
        updates = {}
        if 'ssh_user' in d:
            updates['user'] = str(d['ssh_user']).strip()[:64]
        if 'jump_host' in d:
            updates['jump_host'] = str(d['jump_host']).strip()[:256]
        if 'key_path' in d:
            kp = str(d['key_path']).strip()
            if not os.path.isabs(kp):
                return jsonify({"error": "key_path must be an absolute path"}), 400
            updates['key_path'] = kp
        if not updates:
            return jsonify({"error": "No field to update"}), 400
        try:
            with open(str(config.CONFIG_PATH), 'r') as f:
                cfg = yaml.safe_load(f) or {}
            ssh_sect = cfg.setdefault('ssh_execution', {})
            ssh_sect.update(updates)
            with open(str(config.CONFIG_PATH), 'w') as f:
                yaml.dump(cfg, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
            # Apply immediately to the running config
            if 'key_path' in updates:
                config.SSH_KEY_PATH = updates['key_path']
            if 'user' in updates:
                config.SSH_USER = updates['user']
            if 'jump_host' in updates:
                config.SSH_JUMP_HOST = updates['jump_host']
            service.log_event("ssh_config_update", f"SSH config updated: {list(updates.keys())}", user=g.username)
            return jsonify({"status": "ok", "updated": updates})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/system/ssh-key', methods=['POST'])
    @requires_auth
    def api_ssh_key_upload():
        """Uploads a new SSH private key. Admin only."""
        # The key used for root commands on every host: superadmin only.
        if g.user_role != 'superadmin':
            return jsonify({"error": "superadmin required"}), 403
        key_path = getattr(config, 'SSH_KEY_PATH', '/opt/Sentinel/conf/.id_ed25519')
        # Accepts JSON with PEM content OR a form-data file
        if request.is_json:
            pem = (request.get_json(silent=True) or {}).get('pem', '').strip()
        else:
            f = request.files.get('key')
            if not f:
                return jsonify({"error": "Missing file or PEM content"}), 400
            pem = f.read(32768).decode('utf-8', errors='replace').strip()
        if not pem.startswith('-----BEGIN'):
            return jsonify({"error": "Invalid key format (must start with -----BEGIN)"}), 400
        # Store
        try:
            os.makedirs(os.path.dirname(key_path), exist_ok=True)
            # Back up the old key
            if os.path.exists(key_path):
                import shutil
                shutil.copy2(key_path, key_path + '.bak')
            with open(key_path, 'w') as kf:
                kf.write(pem + '\n')
            os.chmod(key_path, 0o600)
            # Verify it is valid
            r = subprocess.run(['ssh-keygen', '-l', '-f', key_path],
                               capture_output=True, text=True, timeout=5)
            if r.returncode != 0:
                # Restore the backup
                if os.path.exists(key_path + '.bak'):
                    shutil.copy2(key_path + '.bak', key_path)
                return jsonify({"error": f"Invalid key: {r.stderr.strip()}"}), 400
            fingerprint = r.stdout.strip()
            r2 = subprocess.run(['ssh-keygen', '-y', '-f', key_path],
                                capture_output=True, text=True, timeout=5)
            pubkey = r2.stdout.strip() if r2.returncode == 0 else None
            service.log_event("ssh_key_upload", f"SSH key uploaded, fingerprint: {fingerprint}", user=g.username)
            return jsonify({"status": "ok", "fingerprint": fingerprint, "pubkey": pubkey, "key_path": key_path})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/system/ssh-pubkey', methods=['GET'])
    @requires_auth
    def api_ssh_pubkey():
        """Returns the public key as text for copying into authorized_keys."""
        key_path = getattr(config, 'SSH_KEY_PATH', '')
        if not key_path or not os.path.isfile(key_path):
            return jsonify({"error": "Key does not exist"}), 404
        try:
            r = subprocess.run(['ssh-keygen', '-y', '-f', key_path],
                               capture_output=True, text=True, timeout=5)
            if r.returncode != 0:
                return jsonify({"error": r.stderr.strip()}), 500
            return jsonify({"pubkey": r.stdout.strip(), "key_path": key_path})
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    @bp.route('/api/system/ssh-test', methods=['POST'])
    @requires_auth
    def api_ssh_test():
        """Tests the SSH connection to the given host using the current key."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Unauthorized"}), 403
        data = request.json or {}
        host = data.get('host', '').strip()
        if not host:
            return jsonify({"error": "Missing host"}), 400
        key_path = getattr(config, 'SSH_KEY_PATH', '')
        ssh_user = getattr(config, 'SSH_USER', 'root')
        jump_host = getattr(config, 'SSH_JUMP_HOST', '')
        if not key_path or not os.path.isfile(key_path):
            return jsonify({"ok": False, "output": "Key not found: " + key_path}), 200
        from .agents import _valid_hostname
        if not _valid_hostname(host):
            return jsonify({"error": "Invalid host"}), 400
        # The same builder as real remote commands: known_hosts with accept-new,
        # not StrictHostKeyChecking=no (that would hand the root key to any impostor).
        from ..ssh_utils import build_ssh_cmd
        cmd = build_ssh_cmd(host, 'hostname', timeout=8, user=ssh_user, key=key_path, jump=jump_host or None)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            ok = r.returncode == 0
            output = (r.stdout.strip() or r.stderr.strip())[:500]
            return jsonify({"ok": ok, "output": output or ('OK' if ok else 'Selhalo')})
        except subprocess.TimeoutExpired:
            return jsonify({"ok": False, "output": "Timeout (15s)"}), 200
        except Exception as e:
            return jsonify({"ok": False, "output": str(e)}), 200

    @bp.route('/api/system/logrotate', methods=['POST'])
    @requires_auth
    def api_logrotate_trigger():
        """093: Runs logrotate for sentinel logs from the UI."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        try:
            result = subprocess.run(
                ['logrotate', '-f', '/etc/logrotate.d/sentinel'],
                capture_output=True, text=True, timeout=30
            )
            ok = result.returncode == 0
            service.log_event("logrotate", f"Logrotate triggered (rc={result.returncode})", user=g.username)
            return jsonify({
                "status": "ok" if ok else "error",
                "rc": result.returncode,
                "output": (result.stdout + result.stderr).strip()[:500] or "OK"
            })
        except FileNotFoundError:
            return jsonify({"error": "logrotate is not installed"}), 500
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    def _is_private_url(url: str) -> bool:
        """Return True if URL resolves to a private/loopback IP range (SSRF guard)."""
        import ipaddress as _ipa
        import urllib.parse as _up
        import socket as _sock
        try:
            parsed = _up.urlparse(url)
            host = parsed.hostname or ''
            if not host:
                return True
            try:
                addr = _ipa.ip_address(host)
            except ValueError:
                # DNS resolve
                try:
                    addr = _ipa.ip_address(_sock.gethostbyname(host))
                except Exception:
                    return False  # Can't resolve — allow, will fail later
            return (addr.is_private or addr.is_loopback or
                    addr.is_link_local or addr.is_multicast or
                    addr.is_reserved)
        except Exception:
            return False

    @bp.route('/api/system/test-url', methods=['POST'])
    @requires_auth
    def api_test_url():
        """Tests HTTP reachability of a URL (for the registration modal)."""
        import requests as _req
        import time as _time
        d = request.json or {}
        url = (d.get('url') or '').strip().rstrip('/')
        if not url or not url.startswith('http'):
            return jsonify({"ok": False, "error": "Invalid URL"}), 400
        # SSRF: without this the endpoint could be abused as a scanner of the internal network
        # (metadata 169.254.169.254, localhost, private ranges).
        # Admin may test internal addresses too — it is their network; other roles may not.
        if g.user_role not in ('admin', 'superadmin') and _is_private_url(url):
            return jsonify({"ok": False, "error": "Only admin may test internal addresses"}), 403
        try:
            t0 = _time.monotonic()
            r = _req.get(url, timeout=6, allow_redirects=True)
            ms = int((_time.monotonic() - t0) * 1000)
            return jsonify({"ok": r.status_code < 500, "status": r.status_code, "ms": ms})
        except _req.exceptions.ConnectionError:
            return jsonify({"ok": False, "error": "Unreachable"})
        except _req.exceptions.Timeout:
            return jsonify({"ok": False, "error": "Timeout"})
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)})

    # ── 354: SSRF protection helper ─────────────────────────────────────────────

    @bp.route('/api/admin/validate_url', methods=['POST'])
    @requires_auth
    def api_admin_validate_url():
        """354: Validate a URL is not pointing to a private IP (SSRF check)."""
        if g.user_role not in ('admin', 'superadmin'):
            return jsonify({"error": "Forbidden"}), 403
        url = (request.json or {}).get('url', '').strip()
        if not url:
            return jsonify({"error": "url required"}), 400
        is_private = _is_private_url(url)
        return jsonify({"url": url, "safe": not is_private,
                        "warning": "URL resolves to private/loopback address — SSRF risk" if is_private else None})

    # ── 356: Rate limit /api/analyze/* ─────────────────────────────────────────

    _analyze_rate: dict = {}  # ip → [timestamps]
    _ANALYZE_MAX = 10  # 10/min per IP

    def _check_analyze_rate(ip: str) -> bool:
        import time as _t
        now = _t.time()
        window = _analyze_rate.setdefault(ip, [])
        _analyze_rate[ip] = [ts for ts in window if now - ts < 60]
        if len(_analyze_rate[ip]) >= _ANALYZE_MAX:
            return False
        _analyze_rate[ip].append(now)
        return True

    @bp.before_app_request
    def _rate_limit_analyze():
        if request.path.startswith('/api/analyze/'):
            ip = request.remote_addr or '127.0.0.1'
            if ip not in ('127.0.0.1', '::1') and not _check_analyze_rate(ip):
                return jsonify({"error": "Rate limit exceeded (max 10/min)"}), 429
