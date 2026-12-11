import time
import logging
import secrets
from flask import Blueprint, request, jsonify, render_template, g, session, redirect, url_for
from ..auth import requires_auth, check_auth, get_real_ip, _REVOKED_SESSIONS, global_active_clients, global_active_clients_lock, _ensure_csrf_token
from .. import state, config, utils

# 346: 2FA pending — session klíč pro stav "přihlášen lokálně, čeká na TOTP"
_TOTP_PENDING_KEY = '_totp_pending_user'

logger = logging.getLogger("sentinel.chat")


def create_blueprint(service, socketio):
    bp = Blueprint('main', __name__)

    # PWA: manifest a service worker bez prihlaseni — prohlizec manifest stahuje
    # bez cookies a SW musi lezet na koreni, aby ridil celou aplikaci.
    # Neobsahuji nic citliveho krome nazvu instance.
    @bp.route('/manifest.webmanifest')
    def pwa_manifest():
        from flask import Response
        import json as _json
        nazev = "Sentinel" + (f" — {config.INSTANCE_NAME}" if getattr(config, 'INSTANCE_NAME', '') else "")
        m = {
            "name": nazev, "short_name": "Sentinel",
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
        _t = _theme.nacti(g.username) if g.username else _theme.normalizuj("dark")
        return render_template(
            'index.html',
            theme_css=_theme.css_pro(_t),
            theme_light=_theme.je_svetly(_t),
            theme_auto=_theme.je_auto(_t),
            log_groups=config.LOG_GROUPS,
            version=config.VERSION,
            subversion=config.SUBVERSION,
            instance_name=config.INSTANCE_NAME,
            teams_enabled=config.TEAMS_ENABLED,
            autonomy_enabled=getattr(config, 'AUTONOMY_ENABLED', False),
            ai_proposals_enabled=getattr(config, 'AUTO_REMEDIATION_ENABLED', True),
            role=g.user_role,
            username=g.username,
            client_ip=get_real_ip(),
            default_creds_warning=getattr(service, '_default_creds_warning', False),
            documentation_url=config.DOCUMENTATION_URL,
        )

    @bp.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            # 281: Brute-force ochrana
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
        """346: Druhý krok přihlášení — ověření TOTP kódu."""
        pending = session.get(_TOTP_PENDING_KEY)
        if not pending:
            return redirect(url_for('main.login'))
        # 346: brute-force ochrana — bez ní šlo 6místný kód hádat neomezeně
        # (valid_window=1 navíc dělá platné 3 kódy). /login tuhle ochranu má.
        client_ip = get_real_ip()
        if utils.security.is_ip_banned(client_ip):
            service.log_event("auth_banned", f"Banned IP {client_ip} zkouší TOTP",
                              level=logging.WARNING)
            session.pop(_TOTP_PENDING_KEY, None)
            return render_template('login.html', error="Příliš mnoho pokusů. Zkuste to později."), 429
        code = (request.form.get('totp_code') or '').strip()
        u, role = pending['user'], pending['role']
        if state.totp_verify(u, code):
            session.pop(_TOTP_PENDING_KEY, None)
            _complete_login(u, role, service)
            return redirect(url_for('main.index'))
        # Špatný kód — započítat pokus a zůstat na TOTP formuláři
        utils.security.register_failed_login(client_ip)
        service.log_event("auth_totp_fail", f"Neplatný TOTP kód pro '{u}' z {client_ip}",
                          level=logging.WARNING)
        return render_template('login.html', totp_required=True, error="Neplatný kód. Zkuste znovu.")

    def _complete_login(u, role, svc):
        """Finalizuje přihlášení — zapíše session do DB."""
        session['user'], session['role'] = u, role
        session['_born'] = time.time()  # 348: absolute timeout marker
        _suuid = secrets.token_hex(16)
        session['_suuid'] = _suuid
        _ip = get_real_ip()
        state.session_register(_suuid, u, role, _ip,
                               request.headers.get('User-Agent', ''))
        # Lokální účty jsou jen ty dva z configu; cokoli jiného prošlo LDAPem.
        _src = 'local' if u in (config.WEB_USER, config.WEB_VIEWER_USER) else 'ldap'
        state.user_audit_login(u, _ip, _src)
        svc.log_event("auth_login", f"User {u} logged in as {role}")

    @bp.route('/logout')
    def logout():
        u = session.get('user', 'unknown')
        _suuid = session.get('_suuid')
        if _suuid:
            state.session_remove(_suuid)
        service.log_event("auth_logout", f"User {u} logged out")
        session.clear()
        return redirect(url_for('main.login'))

    # ── 346: 2FA / TOTP management ───────────────────────────────────────────────

    @bp.route('/api/2fa/status', methods=['GET'])
    @requires_auth
    def api_2fa_status():
        """Vrátí stav 2FA pro přihlášeného uživatele."""
        record = state.totp_get(g.username)
        return jsonify({"enabled": bool(record and record.get('enabled'))})

    @bp.route('/api/2fa/setup', methods=['POST'])
    @requires_auth
    def api_2fa_setup():
        """Vygeneruje nový TOTP secret, vrátí provisioning URI + QR kód (base64 PNG)."""
        import pyotp, qrcode, io, base64
        secret = state.totp_setup(g.username)
        instance = getattr(config, 'INSTANCE_NAME', 'Sentinel')
        totp = pyotp.TOTP(secret)
        uri = totp.provisioning_uri(name=g.username, issuer_name=f"Sentinel {instance}")
        # QR kód jako base64 PNG
        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode()
        return jsonify({"secret": secret, "uri": uri, "qr_png_b64": qr_b64})

    @bp.route('/api/2fa/enable', methods=['POST'])
    @requires_auth
    def api_2fa_enable():
        """Aktivuje 2FA po ověření prvního TOTP kódu."""
        code = (request.json or {}).get('code', '').strip()
        if not code:
            return jsonify({"error": "Kód je povinný"}), 400
        if state.totp_enable(g.username, code):
            service.log_event("2fa_enabled", f"2FA aktivováno pro {g.username}", user=g.username)
            return jsonify({"status": "ok"})
        return jsonify({"error": "Neplatný kód"}), 400

    @bp.route('/api/2fa/disable', methods=['POST'])
    @requires_auth
    def api_2fa_disable():
        """Deaktivuje 2FA (vyžaduje aktuální TOTP kód nebo admin právo)."""
        is_admin = g.user_role in ('admin', 'superadmin')
        target = (request.json or {}).get('username', g.username)
        # Vlastní deaktivace: vyžaduje platný kód
        if target == g.username and not is_admin:
            code = (request.json or {}).get('code', '').strip()
            if not state.totp_verify(g.username, code):
                return jsonify({"error": "Neplatný TOTP kód"}), 403
        elif target != g.username and not is_admin:
            return jsonify({"error": "Forbidden"}), 403
        state.totp_disable(target)
        service.log_event("2fa_disabled", f"2FA deaktivováno pro {target}", user=g.username)
        return jsonify({"status": "ok"})

    @bp.route('/api/get_status_html')
    @requires_auth
    def get_status_html_api():
        return jsonify({"html": service.get_status_html(g.user_role)})

    @bp.route('/api/root_audit', methods=['GET'])
    @requires_auth
    def get_root_audit():
        # Stejne pravidlo jako kanal ROOT v seznamech: admin, superadmin
        # nebo ctecí klic s rozsahem read:root.
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        with state.db_lock:
            conn = state._get_conn()
            try:
                # Globální limit dával celé okno jedinému rušnému clusteru —
                # ostatní se do výpisu nedostaly vůbec. Bereme proto posledních
                # N na cluster; okno per server drží dotaz omezený i na tabulce
                # se stovkami tisíc řádků.
                per_cluster = int(getattr(config, 'ROOT_AUDIT_HISTORY_PER_CLUSTER', 30))
                from .. import root_audit as _ra
                c = conn.execute(
                    "SELECT " + _ra.SLOUPCE + " FROM ("
                    "  SELECT *, ROW_NUMBER() OVER (PARTITION BY server"
                    "                            ORDER BY is_active DESC, connected_at DESC) AS rn"
                    "  FROM root_audit"
                    ") WHERE rn <= ? ORDER BY is_active DESC, connected_at DESC",
                    (per_cluster,)
                )
                from .. import api as _api
                rows, _per_cluster_seen = [], {}
                for r in c.fetchall():
                    d = _ra.radek(r)
                    origin = d["origin"]
                    # Detektor do `server` píše rovnou název clusteru, takže
                    # ho není z čeho odvozovat — odvozování ho navíc mrší:
                    # pravidlo s doménou na holé jméno clusteru nesedí a spadlo by do INFRA.
                    cluster = d["server"] if origin == 'detector' else _api.get_cluster_from_host(d["server"])
                    # Aktivní relace projdou vždy — kvůli nim se sem člověk dívá.
                    if not d["is_active"]:
                        if _per_cluster_seen.get(cluster, 0) >= per_cluster:
                            continue
                        _per_cluster_seen[cluster] = _per_cluster_seen.get(cluster, 0) + 1
                    d["cluster"] = cluster
                    rows.append(_ra.obohat(d))
                total = conn.execute("SELECT COUNT(*) FROM root_audit").fetchone()[0]
            finally:
                conn.close()
        if request.args.get('format') == 'v2':
            return jsonify({"rows": rows, "total": total})
        return jsonify(rows)

    @bp.route('/api/root_audit/history', methods=['GET'])
    @requires_auth
    def get_root_audit_history():
        """Cela historie root relaci s filtry a strankovanim (pod-okno root auditu).
        Filtry: server, ip, osoba (vlastnik klice / otisk / uzivatel VPN), od, do
        (ISO datum), aktivni=1, externi=1, q (hledani ve vsem)."""
        if not (g.root_scope or g.user_role in ('admin', 'superadmin')):
            return jsonify({"error": "Forbidden"}), 403
        from .. import root_audit as _ra
        from .. import api as _api
        a = request.args
        where, par = [], []
        for pole, klic in (("server", "server"), ("ip", "ip")):
            if a.get(klic):
                where.append(f"{pole} = ?"); par.append(a[klic])
        if a.get("od"):
            where.append("connected_at >= ?"); par.append(a["od"])
        if a.get("do"):
            where.append("connected_at <= ?"); par.append(a["do"] + "T23:59:59" if len(a["do"]) == 10 else a["do"])
        if a.get("aktivni") == "1":
            where.append("is_active = 1")
        sql = "SELECT " + _ra.SLOUPCE + " FROM root_audit" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY is_active DESC, connected_at DESC LIMIT 20000"
        with state.db_lock:
            conn = state._get_conn()
            try:
                vse = [_ra.radek(r) for r in conn.execute(sql, par).fetchall()]
            finally:
                conn.close()
        osoba, q = (a.get("osoba") or "").lower(), (a.get("q") or "").lower()
        out = []
        for d in vse:
            d = _ra.obohat(d)
            if a.get("externi") == "1" and not d["external"]:
                continue
            if osoba and osoba not in (d["osoba"]["label"] or d["osoba"]["kind"]).lower():
                continue
            if q:
                ii = d.get("ip_info") or {}
                txt = " ".join(str(x) for x in (d["server"], d["ip"], d["tty"], d["osoba"]["label"], d["jump"],
                                                ii.get("ptr"), ii.get("vpn_user"), d.get("key_fp"))).lower()
                if q not in txt:
                    continue
            d["cluster"] = d["server"] if d["origin"] == 'detector' else _api.get_cluster_from_host(d["server"])
            out.append(d)
        try:
            limit = max(1, min(500, int(a.get("limit", 50))))
            offset = max(0, int(a.get("offset", 0)))
        except ValueError:
            limit, offset = 50, 0
        return jsonify({"total": len(out), "rows": out[offset:offset + limit], "limit": limit, "offset": offset})

    @bp.route('/api/ai_sessions', methods=['GET'])
    @requires_auth
    def get_ai_sessions():
        """Zachycená AI sezení pro modal: aktivní vždy, ukončená po stropu na stroj."""
        per_host = int(getattr(config, 'AI_SESSIONS_HISTORY_PER_HOST', 30))
        with state.db_lock:
            conn = state._get_conn()
            try:
                # Strop plati JEN na ukoncena sezeni. Kdyz partition zahrnovala
                # i aktivni, stroj se stovkami bezicich procesu jich vratil 30
                # a badge (ktery pocita vsechna aktivni) pak nesedel na nic,
                # co bylo v modalu videt.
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
                for r in c.fetchall():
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

    # Kdo je ke kteremu Socket.IO spojeni prihlaseny (sid -> (uzivatel, role)).
    _socket_users = {}

    @socketio.on('connect')
    def handle_connect(auth=None):
        # Spojeni nese text alertu a soukrome zpravy — bez prihlaseni se odmitne.
        from flask import request as _rq
        from ..auth import socket_identity
        ident = socket_identity(auth)
        if not ident:
            return False
        _socket_users[_rq.sid] = ident
        from flask_socketio import join_room
        join_room('auth')
        if ident[1] in ('admin', 'superadmin'):
            join_room('root')

    @socketio.on('disconnect')
    def handle_disconnect(*_args):
        from flask import request as _rq
        _socket_users.pop(_rq.sid, None)

    @socketio.on('join_private')
    def handle_join_private(data):
        from flask_socketio import join_room
        room_id = data.get('room_id', '').strip()
        if room_id:
            join_room(room_id)

    @socketio.on('ping_presence')
    def handle_ping_presence(data):
        room_id = data.get('room_id', '').strip()
        user = data.get('user', 'admin').strip()

        if room_id:
            client_ip = get_real_ip()
            now = time.time()
            # Zapíšeme mobilní spojení z pozadí do aktivních klientů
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
