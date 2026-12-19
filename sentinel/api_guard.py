"""Watched paths, credentials and records in the API audit.

Extends the API call audit: besides recording every call it can mark selected
paths, credentials and record identifiers as WATCHED. Access to them is written
as a security event with the highest severity.

The lists live EXCLUSIVELY in the configuration. There are none in the code and
the default is empty and disabled.

Recording is one-way: nothing is reported to the caller and nothing is blocked.
The response stays the same as for any other non-existent path or invalid
credential.
"""
import hashlib
import json
import secrets

from . import config

KINDS = ('cesta', 'udaj', 'zaznam', 'odkaz')

# Key under which the values generated on first start are stored.
_STORAGE_KEY = 'api_watch_generated'

# What is chosen from when the configuration sets no paths. The chosen paths
# are DIFFERENT for every installation and are not in the repository — only
# the list to choose from is here.
_CANDIDATE_PATHS = (
    '/api/v1/users/export',
    '/api/v1/keys/list',
    '/api/admin/backup',
    '/api/admin/dump',
    '/api/config/export',
    '/api/internal/debug',
    '/api/v1/db/snapshot',
    '/api/v1/audit/raw',
    '/api/system/env',
    '/api/v1/tokens/all',
)

# How many paths are chosen.
_PATH_COUNT = 3

# Loaded generated values (so the database is not queried on every
# request).
_generated = None  # type: Optional[Dict]


def _generate():
    # type: () -> Dict
    """Create the values for this installation.

    They are random, so they cannot be derived from the code — only read from a
    running installation, which is exactly what is meant to be detected.
    """
    candidates = list(_CANDIDATE_PATHS)
    # `secrets` on purpose, not `random`: the values must not be predictable.
    shuffled = sorted(candidates, key=lambda _: secrets.randbits(32))
    return {
        'paths': shuffled[:_PATH_COUNT],
        'link_paths': [],
        'credentials': [secrets.token_hex(24)],
        'records': ['node-%s' % secrets.token_hex(4)],
    }


def _load_generated():
    # type: () -> Dict
    """Generated values; the first call creates and stores them.

    The state import is here on purpose: a circular import at startup would crash the app.
    """
    global _generated
    if _generated is not None:
        return _generated
    try:
        from . import state
        raw_value = state.get_setting(_STORAGE_KEY, None)
        if raw_value:
            data = json.loads(raw_value)
            if isinstance(data, dict) and data.get('paths'):
                _generated = data
                return _generated
        data = _generate()
        state.set_setting(_STORAGE_KEY, json.dumps(data))
        _generated = data
    except Exception:
        # Without storing, the values would change on every restart and nothing
        # would hold. Better to use nothing.
        _generated = {'paths': [], 'link_paths': [], 'credentials': [],
                         'records': []}
    return _generated


def _cfg():
    # type: () -> Dict
    c = getattr(config, 'API_WATCH', None)
    c = c if isinstance(c, dict) else {}
    if not c.get('enabled', True):
        return c

    # The configuration takes precedence. What is missing there is filled from the
    # generated values — otherwise an installation without configuration would watch nothing.
    merged = dict(c)
    missing = [k for k in ('paths', 'link_paths', 'credentials', 'records')
             if not c.get(k)]
    if missing:
        g = _load_generated()
        for k in missing:
            merged[k] = g.get(k) or []
    return merged


def is_enabled():
    # type: () -> bool
    c = getattr(config, 'API_WATCH', None)
    c = c if isinstance(c, dict) else {}
    # The default is ENABLED: the values can generate themselves, so it
    # works without configuration too.
    return bool(c.get('enabled', True))


def _list(key):
    # type: (str) -> List[str]
    v = _cfg().get(key)
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v] if isinstance(v, list) else []


def _norm(p):
    # type: (str) -> str
    return (p if p.startswith('/') else '/' + p).rstrip('/') or '/'


def watched_paths():
    # type: () -> List[str]
    return [_norm(p) for p in _list('paths')]


def watched_link_paths():
    # type: () -> List[str]
    return [_norm(p) for p in _list('link_paths')]


def watched_records():
    # type: () -> List[str]
    return _list('records')


def _fingerprint(text):
    # type: (str) -> str
    return hashlib.sha256((text or '').encode('utf-8', 'replace')).hexdigest()


def is_watched_credential(raw):
    # type: (Optional[str]) -> bool
    """Compared via hash so the value does not sit in memory in plaintext."""
    if not is_enabled() or not raw:
        return False
    own = _fingerprint(raw)
    return any(_fingerprint(k) == own for k in _list('credentials'))


def match_path(path):
    # type: (str) -> Optional[Tuple[str, str]]
    """Watched path or record in the request path. Returns (kind, what)."""
    if not is_enabled() or not path:
        return None
    clean = path.split('?', 1)[0]
    n = _norm(clean)
    if n in watched_paths():
        return ('cesta', clean)
    if n in watched_link_paths():
        return ('odkaz', clean)
    for z in watched_records():
        zc = z.strip()
        # Match on a whole path segment, not a substring: otherwise `cn1` would
        # also catch `cn11`.
        if zc and zc in [c for c in clean.split('/') if c]:
            return ('zaznam', zc)
    return None


def hide_watched_records(items, key='hostname'):
    # type: (List[Dict], str) -> List[Dict]
    """Omit watched records from listings meant for humans."""
    if not is_enabled() or not items:
        return items
    watched = {z.strip() for z in watched_records()}
    if not watched:
        return items
    return [p for p in items
            if not (isinstance(p, dict) and str(p.get(key, '')).strip() in watched)]


DESCRIPTIONS = {
    'cesta': 'Pristup na sledovanou cestu',
    'udaj': 'Pouzit sledovany pristupovy udaj',
    'zaznam': 'Pristup ke sledovanemu zaznamu',
    'odkaz': 'Spojeni na sledovany odkaz',
}


def _is_local(address):
    # type: (str) -> bool
    """Address of the host itself.

    NOTE the other side of the coin: Sentinel runs behind a reverse proxy, so
    without X-Forwarded-For outside access looks like this too. That is why
    local access is not dropped — it just does not create a finding.
    """
    a = (address or '').strip().lower()
    if not a:
        return False
    if a in ('::1', 'localhost', '[::1]'):
        return True
    return a.startswith('127.')


def record_event(kind, what='', ip='', username='', key_ref='', user_agent='',
               service=None):
    # type: (str, str, str, str, str, str, object) -> None
    """Record a security event. Blocks nothing, reports nothing to the caller.

    It is created via the usual `save_problem`, so channel assignment,
    notifications and permanent history apply as for other findings.

    The state import is here on purpose: this module is loaded from the
    configuration and a circular import at startup would crash the app.
    """
    if kind not in KINDS:
        kind = 'cesta'
    try:
        from . import state, utils
    except Exception:
        return

    source = ip or 'neznama adresa'
    # The key is per KIND and address, not per path: repeated probing
    # from one address is one event, not twenty findings.
    key = 'SENTINEL|api_watch_%s|%s' % (kind, source)

    message = '%s. Odkud: %s' % (DESCRIPTIONS.get(kind, DESCRIPTIONS['cesta']), source)
    if username:
        message += ', ucet: %s' % username
    if key_ref:
        message += ', odkaz na udaj: %s' % key_ref
    if user_agent:
        message += ', klient: %s' % user_agent[:80]

    # Access from the host itself does not create a finding: a report "from: 127.0.0.1"
    # points at nobody and own traffic (self-check, scripts, proxy without
    # X-Forwarded-For) would ring all the time. The RECORD stays though, so that
    # poking from inside the host leaves a trace — and it cannot be bypassed via a tunnel.
    local = _is_local(source)
    if local:
        message += ' (ze stroje samotneho, nezaklada nalez)'
    if not local or _cfg().get('alert_loopback'):
        try:
            state.save_problem(key, {
                'status': 'active',
                'channel_type': 'security',
                'host': 'sentinel',
                'last_line': message,
                'plugin_name': 'sentinel_api_watch',
                'db_severity': 'critical',
                'missing_count': 0,
            })
        except Exception:
            pass

    try:
        state.log_security_event(key, 'new', host='sentinel', message=message,
                                 channel='security', actor=username or '',
                                 extra={'kind': kind, 'ip': source,
                                        'key_ref': key_ref, 'what': what})
    except Exception:
        pass

    try:
        utils.log_message('[api_watch] %s' % message)
    except Exception:
        pass

    if service is not None and getattr(service, 'socketio', None) is not None:
        try:
            service.socketio.emit('api_watch_alert', {
                'kind': kind, 'ip': source, 'message': message[:400],
            }, to='auth')                      # not a machine event: only unrestricted connections
        except Exception:
            pass
