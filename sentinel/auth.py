import logging
import threading
import os
import time
import json
import requests
import secrets
from functools import wraps
from flask import request, jsonify, g, redirect, url_for, session, Response
from . import state, config, utils


# --- STRUCTURED LOGGING SETUP ---
class JsonFormatter(logging.Formatter):
    def format(self, record):
        log_entry = {
            "timestamp": __import__('datetime').datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "module": record.module,
            "message": record.getMessage(),
        }
        if hasattr(record, 'event_type'):
            log_entry['event_type'] = record.event_type
        if hasattr(record, 'duration_ms'):
            log_entry['duration_ms'] = record.duration_ms
        if hasattr(record, 'user'):
            log_entry['user'] = record.user

        return json.dumps(log_entry)

logger = logging.getLogger("sentinel.chat")
handler = logging.StreamHandler()
handler.setFormatter(JsonFormatter())
logger.handlers = [handler]
logger.setLevel(logging.INFO)
ldap_manager = None


# --- AUTH HELPER ---
def _role_for_user(username: str) -> str | None:
    """Check DB role overrides first, then return None to fall through to defaults."""
    try:
        from . import state as _state
        db_roles = {r['username']: r['role'] for r in _state.get_all_user_roles()}
        return db_roles.get(username)
    except Exception:
        return None

def _check_password(plain: str, stored: str) -> bool:
    """347: Verifies the password — supports a bcrypt hash ($2b$) and plaintext (fallback).

    Production: web.password_hash in config.yaml ($2b$... generated bcrypt).
    Development/migration: web.password in config.yaml (plaintext).
    """
    if not plain or not stored:
        return False
    if stored.startswith('$2b$') or stored.startswith('$2a$') or stored.startswith('$2y$'):
        try:
            import bcrypt as _bcrypt
            return _bcrypt.checkpw(plain.encode(), stored.encode())
        except Exception:
            return False
    # Plaintext fallback — keeps backward compatibility (constant-time comparison)
    import hmac as _hmac
    return bool(stored) and _hmac.compare_digest(str(plain).encode(), str(stored).encode())


def check_auth(username: str, password: str) -> str | None:
    # 347: bcrypt hash or plaintext fallback
    if username == config.WEB_USER and _check_password(password, config.WEB_PASS):
        # The account from config.yaml is the instance owner: whoever has the config has
        # full access anyway. It used to get only 'admin', so on an instance with LDAP
        # and unfilled groups NOBODY was superadmin — and roles are set only by a
        # superadmin. So the first administrator could not be created at all, not even for oneself.
        return _role_for_user(username) or 'superadmin'
    if username == config.WEB_VIEWER_USER and config.WEB_VIEWER_USER and config.WEB_VIEWER_PASS \
            and _check_password(password, config.WEB_VIEWER_PASS):
        return _role_for_user(username) or 'viewer'
    # Local accounts from the UI (local_users). Before LDAP: a local account is the
    # administrator's intent, not an accident; names from config.yaml cannot be created.
    try:
        from . import local_users as _lu
        if _lu.verify(username, password):
            return _role_for_user(username) or 'viewer'
    except Exception as e:
        logger.error(f"local_users: {e}")

    if config.LDAP_ENABLED:
        logger.info(f"LDAP CHECK: verifying user '{username}'...")
        is_success = False

        # Primary path: flask-ldap3-login manager
        if ldap_manager:
            try:
                response = ldap_manager.authenticate(username, password)
                is_success = str(response.status) in (
                    'success', 'AuthenticationResponseStatus.success'
                ) or (hasattr(response.status, 'value') and response.status.value == 'success')
                if not is_success:
                    logger.warning(f"LDAP FAIL (manager): {response.status}")
            except Exception as e:
                logger.error(f"LDAP Auth Error (manager): {e}")

        # Fallback path: direct ldap3 bind (works even when ldap_manager is None)
        if not is_success:
            try:
                import ldap3
                _host = config.ldap_server_host(config.LDAP_HOST, config.LDAP_USE_SSL)
                _server = ldap3.Server(_host, port=config.LDAP_PORT,
                                       use_ssl=config.LDAP_USE_SSL, connect_timeout=5)
                # First look up the user's DN via the bind account
                _svc = ldap3.Connection(_server,
                                        user=getattr(config, 'LDAP_BIND_DN', None),
                                        password=getattr(config, 'LDAP_BIND_PASSWORD', None),
                                        auto_bind=True)
                _attr = config.LDAP_USER_LOGIN_ATTR
                _base = f"{config.LDAP_SEARCH_USER_DN},{config.LDAP_BASE_DN}"
                _svc.search(_base, f"({_attr}={ldap3.utils.conv.escape_filter_chars(username)})",
                            attributes=[_attr])
                if _svc.entries:
                    _user_dn = _svc.entries[0].entry_dn
                    _user_conn = ldap3.Connection(_server, user=_user_dn,
                                                  password=password, auto_bind=True)
                    is_success = _user_conn.bound
                    _user_conn.unbind()
                _svc.unbind()
                if is_success:
                    logger.info(f"LDAP: login SUCCESSFUL (fallback) for {username}")
                else:
                    logger.warning(f"LDAP FAIL (fallback): user '{username}' not found or wrong password")
            except ldap3.core.exceptions.LDAPBindError:
                logger.warning(f"LDAP FAIL (fallback): wrong password for '{username}'")
            except Exception as e:
                logger.error(f"LDAP Auth Error (fallback): {e}")

        if is_success:
            db_role = _role_for_user(username)
            if db_role:
                return db_role
            if username in config.LDAP_SUPERADMINS:
                return 'superadmin'
            if username in config.LDAP_ADMINS:
                return 'admin'
            if username in getattr(config, 'LDAP_OPERATORS', []):
                return 'operator'
            if username in config.LDAP_VIEWERS:
                return 'viewer'
            return 'viewer'

    return None

def authenticate():
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({"error": "Unauthorized"}), 401
    return redirect(url_for('main.login'))

global_active_clients = {}
global_active_clients_lock = threading.Lock()

_REVOKED_SESSIONS: set = set()   # UUIDs of revoked sessions (in-memory blacklist)
_SESSION_TOUCH_TS: dict = {}     # suuid → timestamp of the last touch (throttle)

def int_param(value, default: int = 0, min_val: int = 0, max_val: int = 9999) -> int:
    """242: Safe conversion of a query/body parameter to int with a range."""
    try:
        v = int(value)
        return max(min_val, min(max_val, v))
    except (TypeError, ValueError):
        return default

def enforce_key_limit(key_rec):
    """429 response when this API key is over its limit for its scope, else None. Counts a request once even
    though the key is recognised in more than one place."""
    if getattr(g, '_key_counted', False):
        return None
    g._key_counted = True
    ok, limit = utils.security.check_key_rate_limit(key_rec.get('id'), key_rec.get('scope', 'read'))
    if ok:
        return None
    resp = jsonify({"error": "Rate limit exceeded for this API key", "limit_per_minute": limit})
    resp.status_code = 429
    resp.headers['Retry-After'] = '30'
    utils.log_message(f"[api_key] '{key_rec.get('name')}' ({key_rec.get('scope')}) over its limit of {limit}/min")
    return resp


def get_real_ip() -> str:
    """232: Returns the real client IP — reads X-Forwarded-For only from trusted proxies."""
    import ipaddress as _ipa
    remote = request.remote_addr or '127.0.0.1'
    trusted = getattr(config, 'TRUSTED_PROXIES', ['127.0.0.1', '::1'])
    # Normalize trusted list (strip prefixes)
    trusted_set = set()
    for t in trusted:
        try:
            net = _ipa.ip_network(t, strict=False)
            trusted_set.add(net)
        except ValueError:
            pass
    def _is_trusted(ip: str) -> bool:
        try:
            addr = _ipa.ip_address(ip)
            return any(addr in net for net in trusted_set)
        except ValueError:
            return False
    if not _is_trusted(remote):
        return remote
    # Try X-Real-IP first (nginx sets this to single real IP)
    real_ip = request.headers.get('X-Real-IP', '').strip()
    if real_ip:
        try:
            _ipa.ip_address(real_ip)
            return real_ip
        except ValueError:
            pass
    # X-Forwarded-For: "client, proxy1, proxy2" — first entry is real client
    xff = request.headers.get('X-Forwarded-For', '').strip()
    if xff:
        candidate = xff.split(',')[0].strip()
        try:
            _ipa.ip_address(candidate)
            return candidate
        except ValueError:
            pass
    return remote

def request_is_https() -> bool:
    """True when the browser reached us over HTTPS: directly, or through a trusted proxy that says so.
    X-Forwarded-Proto is believed only from a trusted proxy, otherwise anyone could claim it."""
    if request.is_secure:
        return True
    if (request.headers.get('X-Forwarded-Proto', '').split(',')[0].strip().lower() != 'https'):
        return False
    return get_real_ip() != (request.remote_addr or '')


def apply_cookie_policy(app):
    """The session cookie is not sent with cross-site POSTs (second line of defence next
    to the CSRF token) and is not readable from JavaScript. Flask sets no SameSite
    attribute by default. It also carries the Secure flag whenever the request came over
    HTTPS (decided per request: the same build runs plain HTTP on a LAN and behind TLS)."""
    from flask.sessions import SecureCookieSessionInterface

    class _Iface(SecureCookieSessionInterface):
        def get_cookie_secure(self, app_):
            try:
                return request_is_https()
            except RuntimeError:        # outside a request
                return False

    app.session_interface = _Iface()
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['SESSION_COOKIE_HTTPONLY'] = True


def _ensure_csrf_token() -> str:
    """Returns the CSRF token for the current session, creating it if needed."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf() -> bool:
    """Validates the CSRF token for state-changing requests via session cookie."""
    if request.method not in ('POST', 'PUT', 'DELETE', 'PATCH'):
        return True
    # API key or Basic auth → CSRF not required (machine-to-machine)
    if request.headers.get('X-API-Key'):
        return True
    if request.authorization:
        return True
    # No path exceptions: devices (agent, alert, hw) send data to the ingest
    # endpoints with their own token, not with a session, so this check never
    # applies to them. The former prefixes '/api/sentinel-hw/' and
    # '/api/sentinel-alert' only switched CSRF off for the admin actions
    # under them (register, revoke-token, set-url, delete).
    token = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token') or ''
    expected = session.get('csrf_token', '')
    return bool(expected and secrets.compare_digest(token, expected))

# 287: fine-grained scopes — new granular scopes + backward compatibility
_SCOPE_TO_ROLE = {
    'admin':         'superadmin',  # backward compatibility
    'write':         'admin',
    'read':          'viewer',
    'read:issues':   'viewer',
    # A read key that additionally sees the ROOT channel. The role stays
    # `viewer` — ROOT is handled via g.root_scope, so that seeing the overview
    # does not have to be paid for with write permission.
    'read:root':     'viewer',
    'write:actions': 'admin',
    'admin:users':   'superadmin',
}


def socket_access(ident, auth_payload=None):
    """permissions.Access of a new Socket.IO connection: a person is resolved by name, a key sees what its scope allows."""
    from . import permissions
    _k = request.headers.get('X-API-Key') or (auth_payload.get('api_key') if isinstance(auth_payload, dict) else None)
    if _k:
        rec = state.verify_api_key(_k)
        if rec and rec.get('hosts') and permissions.enabled():
            return permissions.Access(perms=None, scope=rec['hosts'], role=ident[1])
        return permissions.FULL
    return permissions.resolve(ident[0], ident[1])


def socket_identity(auth_payload=None):
    """(user, role) for a new Socket.IO connection, or None.

    The connection carries alert text and private messages, so the same applies as for
    REST: a valid web session, Basic (name and password), or an API key
    in the X-API-Key header (a client without headers may send it in the auth payload
    as {"api_key": ...}).
    """
    api_key = request.headers.get('X-API-Key')
    if not api_key and isinstance(auth_payload, dict):
        api_key = auth_payload.get('api_key')
    if api_key:
        secure_token = getattr(config, 'CLIENT_API_KEY', '')
        if secure_token and secrets.compare_digest(str(api_key), str(secure_token)):
            return (request.headers.get('X-Client-User') or 'admin', 'superadmin')
        key_rec = state.verify_api_key(api_key)
        if key_rec:
            return (key_rec.get('name', 'api-key'),
                    _SCOPE_TO_ROLE.get(key_rec.get('scope', 'read'), 'viewer'))
        return None
    if request.authorization and request.authorization.username:
        role = check_auth(request.authorization.username, request.authorization.password or '')
        return (request.authorization.username, role) if role else None
    if 'user' in session:
        if not _session_registered(session.get('_suuid')):
            return None
        _max_hours = config.SECURITY.get('session_max_hours', 12)
        _born = session.get('_born')
        if _born and (time.time() - _born) > _max_hours * 3600:
            return None
        return (session.get('user', 'anonymous'), session.get('role', 'viewer'))
    return None


_SESSION_OK_TS: dict = {}     # suuid -> time of the last successful DB check
_SESSION_RECHECK_SEC = 30


def _session_registered(suuid) -> bool:
    """The session cookie is signed on the client; it is valid only while its login is
    in the DB (see state.session_exists). Checked at most every 30 s per session."""
    if not suuid or suuid in _REVOKED_SESSIONS:
        return False
    now = time.time()
    if now - _SESSION_OK_TS.get(suuid, 0) < _SESSION_RECHECK_SEC:
        return True
    if not state.session_exists(suuid):
        _SESSION_OK_TS.pop(suuid, None)
        return False
    _SESSION_OK_TS[suuid] = now
    return True


def requires_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = get_real_ip()
        if not client_ip.startswith('192.168.') and client_ip not in ['127.0.0.1', '::1']:
            if utils.security.is_ip_banned(client_ip): return Response("Banned", 403)

        tracked_user = "anonymous"
        is_mobile = False

        client_user_header = request.headers.get('X-Client-User')
        if client_user_header:
            is_mobile = True

        # Visibility of the ROOT channel is its own permission, not derived from the role:
        # `read:root` grants it to a read key without adding write permission.
        # The default False applies to all paths below that do not set it.
        g.root_scope = False
        from . import permissions as _perm
        g.access = _perm.FULL                  # API keys: everything their scope allows (a key has no user scope yet)
        _user_login = False

        # 1. CHECK FOR X-API-KEY (mobile app or REST API keys)
        api_key = request.headers.get('X-API-Key')
        if not api_key and request.path.startswith('/api/logs/tail'):
            api_key = request.args.get('api_key')
        secure_token = getattr(config, 'CLIENT_API_KEY', '')

        if api_key and secure_token and secrets.compare_digest(str(api_key), str(secure_token)):
            g.user_role = 'superadmin'
            g.username = client_user_header if client_user_header else 'admin'
            tracked_user = f"{g.username} (Mobil)"
        elif api_key:
            # A watched credential is recorded and NOT let through. Handled
            # before verification so that it does not even reach a database query.
            _watched = False
            try:
                from . import api_guard
                if api_guard.is_watched_credential(api_key):
                    api_guard.record_event(
                        'udaj', ip=client_ip,
                        user_agent=request.headers.get('User-Agent', ''))
                    _watched = True
            except Exception:
                pass
            if _watched:
                # The response is the same as for any other invalid credential.
                return authenticate()

            # A reference to the credential for the audit, so calls with the same key can be linked.
            # The REFERENCE is written, never the key itself.
            try:
                from . import state_audit
                g.api_key_ref = state_audit.key_reference(api_key)
            except Exception:
                pass

            # Verification via the DB api_keys table
            key_rec = state.verify_api_key(api_key)
            if key_rec:
                _limited = enforce_key_limit(key_rec)
                if _limited is not None:
                    return _limited
                scope = key_rec.get('scope', 'read')
                g.user_role = _SCOPE_TO_ROLE.get(scope, 'viewer')
                g.root_scope = (scope == 'read:root')
                g.username = key_rec.get('name', 'api-key')
                if key_rec.get('hosts') and _perm.enabled():
                    # A key with a machine scope sees only those machines, whatever its owner may see (same rules as for a person)
                    g.access = _perm.Access(perms=None, scope=key_rec['hosts'], role=g.user_role)
                    from . import scope_policy as _spk
                    _kd = _spk.guard(g.access, request.url_rule.rule if request.url_rule else '', request.method, request.view_args)
                    if _kd:
                        return Response(json.dumps({"error": _kd[1]}), _kd[0], {'Content-Type': 'application/json'})
                tracked_user = f"{g.username} (API Key [{scope}])"
            else:
                # 103: rate-limit failed API key attempts
                if not utils.security.check_api_key_rate_limit(api_key[:8], client_ip):
                    return Response("Too Many Requests", 429)
                return authenticate()

        # 2. CHECK THE WEB SESSION (cookies for the Web UI)
        elif 'user' in session:
            # Check session revocation
            _suuid = session.get('_suuid')
            if not _session_registered(_suuid):
                session.clear()
                return authenticate()
            # 348: Absolute session timeout
            _max_hours = config.SECURITY.get('session_max_hours', 12)
            _session_born = session.get('_born')
            if _session_born and (time.time() - _session_born) > _max_hours * 3600:
                session.clear()
                return authenticate()
            g.username = session.get('user', 'anonymous')
            tracked_user = g.username
            # 231: CSRF validation for session-based state-changing requests
            if not validate_csrf():
                return Response('CSRF token invalid or missing', 403,
                                {'Content-Type': 'application/json',
                                 'X-CSRF-Error': '1'})
            # Touch the session in the DB (throttled — not every request)
            if _suuid:
                import time as _t
                _now_t = _t.time()
                if _now_t - _SESSION_TOUCH_TS.get(_suuid, 0) > 60:
                    _SESSION_TOUCH_TS[_suuid] = _now_t
                    state.session_touch(_suuid)
            # 286: Role refresh from DB — picks up changes made by an admin at runtime
            # Throttled to once per 5 minutes per session to avoid a DB hit on every request
            _role_refresh_key = f"role_refresh_{_suuid or g.username}"
            _now_t2 = time.time()
            if _now_t2 - _SESSION_TOUCH_TS.get(_role_refresh_key, 0) > 300:
                _SESSION_TOUCH_TS[_role_refresh_key] = _now_t2
                _db_role = _role_for_user(g.username)
                if _db_role and _db_role != session.get('role'):
                    session['role'] = _db_role
            g.user_role = session.get('role', 'user')
            _user_login = True

        # 3. HTTP BASIC AUTH (Fallback)
        else:
            auth = request.authorization
            if not auth or not check_auth(auth.username, auth.password):
                if auth: utils.security.register_failed_login(client_ip)
                return authenticate()

            # 346: Basic auth cannot do an interactive second factor — if the user
            # has 2FA enabled, this path must not bypass it (otherwise it protects only /login).
            try:
                _totp = state.totp_get(auth.username)
                if _totp and _totp.get('enabled'):
                    logger.warning(f"Basic auth rejected for '{auth.username}': 2FA is enabled")
                    return Response(
                        "2FA is enabled — use the web login or an API key.",
                        401, {'WWW-Authenticate': 'Basic realm="Sentinel"'})
            except Exception as _e:
                logger.debug(f"Basic auth TOTP check: {_e}")

            g.user_role = check_auth(auth.username, auth.password)
            g.username = auth.username
            _user_login = True
            tracked_user = f"{g.username} (Mobil)" if is_mobile else g.username

        # Permissions and machine scope of a person (not of a key): resolved once, enforced here and where data are loaded
        if _user_login:
            from . import scope_policy as _sp
            g.access = _perm.resolve(g.username, g.user_role)
            if not g.access.unrestricted:
                _denied = _sp.guard(g.access, request.url_rule.rule if request.url_rule else '', request.method, request.view_args)
                if _denied:
                    return Response(json.dumps({"error": _denied[1]}), _denied[0], {'Content-Type': 'application/json'})

        # 102: IP whitelist per-role
        _role_whitelist = getattr(config, 'IP_WHITELIST', {})
        if _role_whitelist and hasattr(g, 'user_role'):
            _allowed = _role_whitelist.get(g.user_role, _role_whitelist.get('*', []))
            if _allowed:
                import ipaddress as _ip
                _client = client_ip
                _ok = False
                for cidr in _allowed:
                    try:
                        if _ip.ip_address(_client) in _ip.ip_network(cidr, strict=False):
                            _ok = True; break
                    except Exception:
                        if cidr == _client:
                            _ok = True; break
                if not _ok:
                    return Response(f"Access denied for role {g.user_role} from {_client}", 403)

        # Connection Tracker update — only for human clients (not agents/devices)
        _agent_paths = ('/api/v1/', '/api/sentinel-hw/', '/api/sentinel-alert')
        _is_agent_request = any(request.path.startswith(p) for p in _agent_paths)
        _is_excluded_device = client_ip in getattr(config, 'EXCLUDED_CLIENT_IPS', [])
        # Sentinel's own self-check is not a client — otherwise it lists itself among
        # connected users as "admin @ SSH tunel".
        _is_self_check = bool(request.headers.get(
            getattr(config, 'SELF_CHECK_HEADER', 'X-Sentinel-Self-Check')))
        if not _is_agent_request and not _is_excluded_device and not _is_self_check:
            now = time.time()
            device_id = request.headers.get('X-Device-ID', client_ip)
            with global_active_clients_lock:
                global_active_clients[device_id] = {
                    "user": tracked_user,
                    "ip": client_ip,
                    "device_id": device_id,
                    "connected_since": global_active_clients.get(device_id, {}).get("connected_since", now),
                    "last_seen": now,
                    "is_mobile": is_mobile
                }

        return f(*args, **kwargs)
    return decorated

IGNORED_FILE = os.path.join(config.LOG_DIR, "ignored_issues.json")

# Session cache for sentinel-hw device proxying (avoids login on every request)
_hw_sessions: dict = {}
_hw_sessions_lock = threading.Lock()

def _hw_get_session(base_url: str, hostname: str) -> requests.Session:
    """Return an authenticated requests.Session for a sentinel-hw device, re-logging in if needed."""
    _session = requests.Session()
    # The device gets its own login (hw.web_user / hw.web_pass), never the Sentinel
    # superadmin account: that used to be sent to every device, over plain HTTP.
    # Without it the proxy does not log in and the device answers as for anyone else.
    user = str(getattr(config, 'HW_WEB_USER', '') or '')
    passwd = str(getattr(config, 'HW_WEB_PASS', '') or '')
    for user, passwd in ([(user, passwd)] if user and passwd else []):
        try:
            resp = _session.post(f"{base_url}/login",
                                data={'username': user, 'password': passwd},
                                allow_redirects=False, timeout=5)
            if resp.status_code == 302:
                return _session
        except Exception:
            pass
    return _session


def can_read_logs() -> bool:
    """Raw log files are for admins: they hold data a viewer does not see in the
    UI (ROOT findings, addresses, commands). Background tasks have no user."""
    from flask import has_request_context
    if not has_request_context():
        return True
    return getattr(g, 'user_role', None) in ('admin', 'superadmin')
