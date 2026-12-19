import time
import logging
import secrets
from flask import Blueprint, request, jsonify, render_template, g, session, redirect, url_for
from ..auth import requires_auth, int_param, check_auth, get_real_ip, _REVOKED_SESSIONS, global_active_clients, global_active_clients_lock, _ensure_csrf_token
from .. import state, config, utils

# 346: 2FA pending — session key for the state "logged in locally, waiting for TOTP"
_TOTP_PENDING_KEY = '_totp_pending_user'

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service, socketio):
    bp = Blueprint('main', __name__)

    # PWA: manifest and service worker without login — the browser downloads the manifest
    # without cookies and the SW must live at the root to control the whole application.
    # They contain nothing sensitive apart from the instance name.
    @bp.route('/manifest.webmanifest')
    def pwa_manifest():
        from flask import Response
        import json as _json
        app_name = "Sentinel" + (f" — {config.INSTANCE_NAME}" if getattr(config, 'INSTANCE_NAME', '') else "")
        m = {
            "name": app_name, "short_name": "Sentinel",
            "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#0f0f0f", "theme_color": "#0f0f0f",
            "icons": [
                {"src": url_for('static', filename='icons/icon-192.png'), "sizes": "192x192", "type": "image/png"},
                {"src": url_for('static', filename='icons/icon-512.png'), "sizes": "512x512", "type": "image/png"},
                {"src": url_for('static', filename='icons/maskable-512.png'), "sizes": "512x512",
                 "type": "image/png", "purpose": "maskable"},
            ],
        }
        r = Response(_json.dumps(m, ensure_ascii=False), mimetype='application/manifest+json')
        r.headers['Cache-Control'] = 'no-cache'
        return r

    @bp.route('/sw.js')
    def pwa_sw():
        from flask import send_from_directory
        import os as _os
        r = send_from_directory(_os.path.join(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))), 'static'), 'sw.js',
                                mimetype='application/javascript', max_age=0)
        r.headers['Cache-Control'] = 'no-cache'
        return r

    @bp.route('/')
    @requires_auth
    def index():
        if g.username: service.metrics["active_users"].add(g.username)
        _ensure_csrf_token()
        from .. import theme as _theme
        _t = _theme.load(g.username) if g.username else _theme.normalize("dark")
        _acc = getattr(g, 'access', None)
        _user_access = {"restricted": bool(_acc and not _acc.unrestricted),
                        "perms": sorted(_acc.perms) if _acc and _acc.perms is not None else None,
                        "scoped": bool(_acc and _acc.scope is not None)}
        return render_template(
            'index.html',
            theme_css=_theme.css_for(_t),
            theme_light=_theme.is_light(_t),
            theme_auto=_theme.is_auto(_t),
            log_groups=config.LOG_GROUPS,
            version=config.VERSION,
            subversion=config.SUBVERSION,
            instance_name=config.INSTANCE_NAME,
            teams_enabled=config.TEAMS_ENABLED,
            autonomy_enabled=getattr(config, 'AUTONOMY_ENABLED', False),
            ai_proposals_enabled=getattr(config, 'AUTO_REMEDIATION_ENABLED', True),
            role=g.user_role,
            user_access=_user_access,
            username=g.username,
            client_ip=get_real_ip(),
            default_creds_warning=getattr(service, '_default_creds_warning', False),
            documentation_url=config.DOCUMENTATION_URL,
            alert_url=config.ALERT_URL,
            sso_alert=bool(config.SSO_ENABLED and config.ALERT_URL and len(config.SSO_SECRET or '') >= 32),
        )

    @bp.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            # 281: Brute-force protection
            client_ip = get_real_ip()
            if utils.security.is_ip_banned(client_ip):
                service.log_event("auth_banned", f"Banned IP {client_ip} attempted login", level=logging.WARNING)
                return render_template('login.html', error="Příliš mnoho pokusů. Zkuste to později."), 429
            u, p = request.form.get('username'), request.form.get('password')
            role = check_auth(u, p)
            if role:
                # 346: Zkontrolovat 2FA
                if state.totp_get(u) and state.totp_get(u).get('enabled'):
                    session[_TOTP_PENDING_KEY] = {'user': u, 'role': role}
                    return render_template('login.html', totp_required=True)
                _complete_login(u, role, service)
                return redirect(url_for('main.index'))
            utils.security.register_failed_login(client_ip)
            service.log_event("auth_fail", f"Failed login attempt for {u} from {client_ip}", level=logging.WARNING)
            return render_template('login.html', error="Neplatné údaje")
        return render_template('login.html')

    @bp.route('/login/totp', methods=['POST'])
    def login_totp():
        """346: Second login step — TOTP code verification."""
        pending = session.get(_TOTP_PENDING_KEY)
        if not pending:
            return redirect(url_for('main.login'))
        # 346: brute-force protection — without it the 6-digit code could be guessed without limit
        # (valid_window=1 additionally makes 3 codes valid). /login has this protection.
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip):
            service.log_event("auth_banned", f"Banned IP {client_ip} trying TOTP",
                              level=logging.WARNING)
            session.pop(_TOTP_PENDING_KEY, None)
            return render_template('login.html', error="Příliš mnoho pokusů. Zkuste to později."), 429
        code = (request.form.get('totp_code') or '').strip()
        u, role = pending['user'], pending['role']
        if state.totp_verify(u, code):
            session.pop(_TOTP_PENDING_KEY, None)
            _complete_login(u, role, service)
            return redirect(url_for('main.index'))
        # Wrong code — count the attempt and stay on the TOTP form
        utils.security.register_failed_login(client_ip)
        service.log_event("auth_totp_fail", f"Invalid TOTP code for '{u}' from {client_ip}",
                          level=logging.WARNING)
        return render_template('login.html', totp_required=True, error="Neplatný kód. Zkuste znovu.")

    def _complete_login(u, role, svc):
        """Finalises the login — writes the session to the DB."""
        session['user'], session['role'] = u, role
        session['_born'] = time.time()  # 348: absolute timeout marker
        _suuid = secrets.token_hex(16)
        session['_suuid'] = _suuid
        _ip = get_real_ip()
        state.session_register(_suuid, u, role, _ip,
                               request.headers.get('User-Agent', ''))
        # The only local accounts are the two from the config; anything else went through LDAP.
        _src = 'local' if u in (config.WEB_USER, config.WEB_VIEWER_USER) else 'ldap'
        if state.user_audit_login(u, _ip, _src) and role not in ('admin', 'superadmin'):
            from .. import permissions
            permissions.ensure_minimal(u)         # a new user starts with the minimum (when user_scope is on)
        svc.log_event("auth_login", f"User {u} logged in as {role}")

    @bp.route('/logout')
    def logout():
        u = session.get('user', 'unknown')
        _suuid = session.get('_suuid')
        if _suuid:
            state.session_remove(_suuid)
            _REVOKED_SESSIONS.add(_suuid)
        service.log_event("auth_logout", f"User {u} logged out")
        session.clear()
        return redirect(url_for('main.login'))

    # ── 346: 2FA / TOTP management ───────────────────────────────────────────────

    @bp.route('/api/2fa/status', methods=['GET'])
    @requires_auth
    def api_2fa_status():
        """Returns the 2FA status for the logged-in user."""
        record = state.totp_get(g.username)
        return jsonify({"enabled": bool(record and record.get('enabled'))})

    @bp.route('/api/2fa/setup', methods=['POST'])
    @requires_auth
    def api_2fa_setup():
        """Generates a new TOTP secret, returns the provisioning URI + QR code (base64 PNG)."""
        import pyotp
        import qrcode
        import io
        import base64
        secret = state.totp_setup(g.username)
        instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(name=g.username, issuer_name=f"Sentinel {instance}")
        # QR code as base64 PNG
        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode()
        return jsonify({"secret": secret, "uri": uri, "qr_png_b64": qr_b64})

    @bp.route('/api/2fa/enable', methods=['POST'])
    @requires_auth
    def api_2fa_enable():
        """Enables 2FA after verifying the first TOTP code."""
        code = (request.json or {}).get('code', '').strip()
        if not code:
            return jsonify({"error": "Code is required"}), 400
        if state.totp_enable(g.username, code):
            service.log_event("2fa_enabled", f"2FA enabled for {g.username}", user=g.username)
            return jsonify({"status": "ok"})
        return jsonify({"error": "Invalid code"}), 400

    @bp.route('/api/2fa/disable', methods=['POST'])
    @requires_auth
    def api_2fa_disable():
        """Disables 2FA (requires the current TOTP code or admin rights)."""
        is_admin = g.user_role in ('admin', 'superadmin')
        target = (request.json or {}).get('username', g.username)
        # Own deactivation: requires a valid code
        if target == g.username and not is_admin:
            code = (request.json or {}).get('code', '').strip()
            if not state.totp_verify(g.username, code):
                return jsonify({"error": "Invalid TOTP code"}), 403
        elif target != g.username and not is_admin:
            return jsonify({"error": "Forbidden"}), 403
        state.totp_disable(target)
        service.log_event("2fa_disabled", f"2FA disabled for {target}", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/get_status_html')
    @requires_auth
    def get_status_html_api():
        return jsonify({"html": service.get_status_html(g.user_role)})

    @bp.route('/api/root_audit', methods=['GET'])
    @requires_auth
    def get_root_audit():
        # Same rule as the ROOT channel in the lists: admin, superadmin
        # or a read key with the read:root scope.
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            try:
                # A global limit gave the whole window to a single busy cluster —
                # the others did not make it into the listing at all. So we take the last
                # N per cluster; the per-server window keeps the query bounded even on a table
                # with hundreds of thousands of rows.
                per_cluster = int(getattr(config, 'ROOT_AUDIT_HISTORY_PER_CLUSTER', 30))
                from .. import root_audit as _ra
                c = conn.execute(
                    "SELECT " + _ra.COLUMNS + " FROM ("
                    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY server"
                    "                            ORDER BY is_active DESC, connected_at DESC) AS rn"
                    "  FROM root_audit"
                    ") WHERE rn <= ? ORDER BY is_active DESC, connected_at DESC",
                    (per_cluster,)
                )
                from .. import api as _api
                from .. import scope_policy as _spol
                rows, _per_cluster_seen = [], {}
                for r in c.fetchall():
                    d = _ra.row_to_dict(r)
                    origin = d["origin"]
                    # The detector writes the cluster name straight into `server`, so
                    # there is nothing to derive it from — deriving it would also mangle it:
                    # a domain rule does not match a bare cluster name and it would fall into INFRA.
                    cluster = d["server"] if origin == 'detector' else _api.get_cluster_from_host(d["server"])
                    if not _spol.allow_row(d["server"], cluster):
                        continue                       # a user with a machine scope sees only their machines
                    # Active sessions always pass — they are why people look here.
                    if not d["is_active"]:
                        if _per_cluster_seen.get(cluster, 0) >= per_cluster:
                            continue
                        _per_cluster_seen[cluster] = _per_cluster_seen.get(cluster, 0) + 1
                    d["cluster"] = cluster
                    rows.append(_ra.enrich(d))
                total = conn.execute("SELECT COUNT(*) FROM root_audit").fetchone()[0]
                # The list above is capped per machine; the machine view shows the real count.
                totals = {r[0]: r[1] for r in conn.execute("SELECT server, COUNT(*) FROM root_audit GROUP BY server")
                          if _spol.allow_row(r[0], r[0] if r[0] in _per_cluster_seen else None)}
                if _spol.allow_fn():
                    total = sum(totals.values())          # a machine scope: the count of their machines only
            finally:
                conn.close()
        if request.args.get('format') == 'v2':
            return jsonify({"rows": rows, "total": total, "server_totals": totals})
        return jsonify(rows)

    def _root_history_rows(a):
        """Root sessions matching the history filters, enriched (person, ip_info, cluster).
        Filters: server, ip, osoba (substring of key owner / fingerprint / VPN user),
        person (exact person key "kind|label"), od, do (ISO date), aktivni=1, externi=1,
        q (search in everything)."""
        from .. import root_audit as _ra
        from .. import api as _api
        where, par = [], []
        for column, param in (("server", "server"), ("ip", "ip")):
            if a.get(param):
                where.append(f"{column} = ?"); par.append(a[param])
        if a.get("od"):
            where.append("connected_at >= ?"); par.append(a["od"])
        if a.get("do"):
            where.append("connected_at <= ?"); par.append(a["do"] + "T23:59:59" if len(a["do"]) == 10 else a["do"])
        if a.get("aktivni") == "1":
            where.append("is_active = 1")
        sql = "SELECT " + _ra.COLUMNS + " FROM root_audit" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY is_active DESC, connected_at DESC LIMIT 20000"
        with state.db_lock:
            conn = state._get_conn()
            try:
                all_rows = [_ra.row_to_dict(r) for r in conn.execute(sql, par).fetchall()]
            finally:
                conn.close()
        person, q = (a.get("osoba") or "").lower(), (a.get("q") or "").lower()
        exact = a.get("person")
        out = []
        for d in all_rows:
            d = _ra.enrich(d)
            if a.get("externi") == "1" and not d["external"]:
                continue
            if person and person not in (d["osoba"]["label"] or d["osoba"]["kind"]).lower():
                continue
            if exact is not None and exact != _ra.person_key(d["osoba"]):
                continue
            if q:
                ii = d.get("ip_info") or {}
                txt = " ".join(str(x) for x in (d["server"], d["ip"], d["tty"], d["osoba"]["label"], d["jump"],
                                                ii.get("ptr"), ii.get("vpn_user"), d.get("key_fp"))).lower()
                if q not in txt:
                    continue
            d["cluster"] = d["server"] if d["origin"] == 'detector' else _api.get_cluster_from_host(d["server"])
            from .. import scope_policy as _spol
            if not _spol.allow_row(d["server"], d["cluster"]):
                continue
            out.append(d)
        return out

    @bp.route('/api/root_audit/history', methods=['GET'])
    @requires_auth
    def get_root_audit_history():
        """Full history of root sessions with filters and paging (see _root_history_rows)."""
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        from .. import audit
        audit.record("read", "root_audit_history", "", "")
        a = request.args
        out = _root_history_rows(a)
        try:
            limit = max(1, min(500, int(a.get("limit", 50))))
            offset = max(0, int(a.get("offset", 0)))
        except ValueError:
            limit, offset = 50, 0
        return jsonify({"total": len(out), "rows": out[offset:offset + limit], "limit": limit, "offset": offset})

    @bp.route('/api/root_audit/people', methods=['GET'])
    @requires_auth
    def get_root_audit_people():
        """Session history grouped by person: active sessions + the last `recent`
        ended ones per person, the rest only counted (full list: history?person=)."""
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        from .. import root_audit as _ra
        a = request.args
        recent = int_param(a.get("recent"), default=3, min_val=0, max_val=50)
        groups = {}
        for d in _root_history_rows(a):
            k = _ra.person_key(d["osoba"])
            grp = groups.setdefault(k, {"key": k, "osoba": d["osoba"], "total": 0, "active": 0,
                                        "servers": set(), "last": "", "first": "", "rows": [], "ended_shown": 0})
            grp["total"] += 1
            grp["servers"].add(d["server"])
            at = d.get("connected_at") or ""
            grp["last"] = max(grp["last"], at)
            grp["first"] = min(grp["first"] or at, at)
            if d["is_active"]:
                grp["active"] += 1
                grp["rows"].append(d)
            elif grp["ended_shown"] < recent:
                grp["ended_shown"] += 1
                grp["rows"].append(d)
        people = []
        for grp in groups.values():
            grp["servers"] = sorted(grp["servers"])
            grp["hidden"] = grp["total"] - len(grp["rows"])
            del grp["ended_shown"]
            people.append(grp)
        people.sort(key=lambda x: (x["active"], x["last"]), reverse=True)
        return jsonify({"people": people, "total": sum(p["total"] for p in people), "recent": recent})

    @bp.route('/api/ai_sessions', methods=['GET'])
    @requires_auth
    def get_ai_sessions():
        """Captured AI sessions for the modal: active always, ended ones capped per machine."""
        per_host = int(getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30))
        with state.db_lock:
            conn = state._get_conn()
            try:
                # The cap applies ONLY to ended sessions. When the partition included
                # active ones too, a machine with hundreds of running processes returned 30
                # and the badge (which counts all active ones) then matched nothing
                # that was visible in the modal.
                c = conn.execute(
                    "SELECT host, username, tool, category, model, pid, cwd, cmdline,"
                    "       remote, started_at, first_seen, last_seen, ended_at, is_active FROM ("
                    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY host, is_active"
                    "                               ORDER BY last_seen DESC) AS rn"
                    "  FROM ai_sessions"
                    ") WHERE is_active = 1 OR rn <= ? ORDER BY is_active DESC, last_seen DESC",
                    (per_host,))
                from .. import api as _api
                rows = []
                from .. import scope_policy as _spol
                for r in c.fetchall():
                    if not _spol.allow_row(r[0]):
                        continue
                    rows.append({
                        "host": r[0], "user": r[1], "tool": r[2], "category": r[3],
                        "model": r[4], "pid": r[5], "cwd": r[6], "cmdline": r[7],
                        "remote": r[8], "started_at": r[9], "first_seen": r[10],
                        "last_seen": r[11], "ended_at": r[12], "is_active": bool(r[13]),
                        "cluster": _api.get_cluster_from_host(r[0]),
                    })
            finally:
                conn.close()
        return jsonify(rows)

    # Who is logged in on which Socket.IO connection (sid -> (user, role)).
    _socket_users = {}

    @socketio.on('connect')
    def handle_connect(auth=None):
        # The connection carries alert text and private messages — rejected without login.
        from flask import request as _rq
        from ..auth import socket_identity
        ident = socket_identity(auth)
        if not ident:
            return False
        _socket_users[_rq.sid] = ident
        from flask_socketio import join_room
        from ..auth import socket_access
        from .. import socket_scope
        access = socket_access(ident, auth)
        if access.unrestricted:
            join_room('auth')
            if ident[1] in ('admin', 'superadmin'):
                join_room('root')
        else:
            socket_scope.register(_rq.sid, access)       # a restricted connection gets events one by one (socket_scope.emit)

    @socketio.on('disconnect')
    def handle_disconnect(*_args):
        from flask import request as _rq
        _socket_users.pop(_rq.sid, None)
        from .. import socket_scope
        socket_scope.unregister(_rq.sid)

    @socketio.on('join_private')
    def handle_join_private(data):
        from flask_socketio import join_room
        room_id = data.get('room_id', '').strip()
        from .. import socket_scope
        from flask import request as _rq2
        if room_id and not socket_scope.is_reserved(room_id) and not socket_scope.is_restricted(_rq2.sid):      # not `auth`/`root`, and not another connection's own room
            join_room(room_id)

    @socketio.on('ping_presence')
    def handle_ping_presence(data):
        room_id = data.get('room_id', '').strip()
        user = data.get('user', 'admin').strip()

        if room_id:
            client_ip = get_real_ip()
            now = time.time()
            # Record the background mobile connection among active clients
            with global_active_clients_lock:
                global_active_clients[room_id] = {
                    "user": f"{user} (Mobil)",
                    "ip": client_ip,
                    "device_id": room_id,
                    "connected_since": global_active_clients.get(room_id, {}).get("connected_since", now),
                    "last_seen": now,
                    "is_mobile": True
                }

    @socketio.on('send_private_msg')
    def handle_send_private_msg(data):
        from flask import request as _rq
        ident = _socket_users.get(_rq.sid)
        if not ident or ident[1] not in ('admin', 'superadmin'):
            return
        target_ip = data.get('target', '').strip()
        if target_ip and data.get('message'):
            socketio.emit('receive_private_msg', data, room=target_ip)

    return bp
