"""Correlation of an external attack timeline against what Sentinel has.

What it is for: an attack report arrives from elsewhere (from a CSIRT, a
colleague, another installation) and we need to find out whether we saw the
same — and above all WHAT WE DID NOT SEE. An empty result for an indicator is
not good news, it is a gap in coverage.

The input is a FOREIGN FILE, hence untrusted: nothing from it is used as a
command, it triggers no response and goes to the model only through ai_guard.
"""
import re
from datetime import datetime, timedelta, timezone

# Private ranges are reported separately: an address from our own network in a
# foreign report usually means a wrongly translated NAT address, not an attacker.
_PRIVATE_RANGES = (
    re.compile(r'^10\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'),
    re.compile(r'^169\.254\.'),
)

_IP = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
_HOST = re.compile(r'\b([a-z][a-z0-9-]{1,30}(?:\.[a-z0-9-]{2,30}){1,4})\b', re.I)
_KEY = re.compile(r'\b(SHA256:[A-Za-z0-9+/=]{20,})\b')
_ACCOUNT = re.compile(r'(?:user|ucet|account|login|for)[\s=:]+([a-z_][a-z0-9_.-]{1,31})\b', re.I)
_PORT = re.compile(r'\bport\s+(\d{1,5})\b', re.I)

# Times: ISO, syslog ("Dec  1 10:00:00"), "YYYY-MM-DD HH:MM:SS", epoch.
_TIME_ISO = re.compile(r'\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)')
_TIME_SYSLOG = re.compile(r'\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b')
_TIME_EPOCH = re.compile(r'\b(1[6-9]\d{8}|2\d{9})\b')
_MONTHS = {m: i + 1 for i, m in enumerate(
    ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
     'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'])}

# Caps: the input is foreign, so it must not be possible to send a file that
# hammers the database. When exceeded, truncation MUST be visible, not silent.
MAX_CHARS = 2_000_000
MAX_INDICATORS = 60
MAX_EXAMPLES = 5


def _is_private(ip):
    return any(v.search(ip) for v in _PRIVATE_RANGES)


def _valid_ip(ip):
    try:
        return all(0 <= int(c) <= 255 for c in ip.split('.'))
    except Exception:
        return False


def _unique(items, cap):
    """Keeps the order of first occurrence, truncates at the cap."""
    seen, out = set(), []
    for x in items:
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
        if len(out) >= cap:
            break
    return out


def extract_indicators(text, year=None):
    """Extracts from the text what can be compared. Evaluates nothing."""
    text = (text or '')[:MAX_CHARS]
    year = year or datetime.now(timezone.utc).year

    all_ips = [m for m in _IP.findall(text) if _valid_ip(m)]
    addresses = _unique([i for i in all_ips if not _is_private(i)], MAX_INDICATORS)
    private = _unique([i for i in all_ips if _is_private(i)], MAX_INDICATORS)

    # Hostnames: drop what is just the tail of an IP or a file.
    hosts = [h for h in _HOST.findall(text)
             if not _IP.fullmatch(h) and not h.lower().endswith(
                 ('.log', '.conf', '.py', '.txt', '.json', '.gz'))]

    times = []
    for d, t in _TIME_ISO.findall(text):
        times.append('%sT%s' % (d, t if len(t) == 8 else t + ':00'))
    for mon, day, t in _TIME_SYSLOG.findall(text):
        if mon in _MONTHS:
            times.append('%04d-%02d-%02dT%s' % (year, _MONTHS[mon], int(day), t))
    for e in _TIME_EPOCH.findall(text):
        try:
            times.append(datetime.fromtimestamp(int(e), timezone.utc)
                        .strftime('%Y-%m-%dT%H:%M:%S'))
        except Exception:
            pass

    return {
        'adresy': addresses,
        'soukrome_adresy': private,
        'hosty': _unique([h.lower() for h in hosts], MAX_INDICATORS),
        'ucty': _unique([u.lower() for u in _ACCOUNT.findall(text)], MAX_INDICATORS),
        'klice': _unique(_KEY.findall(text), MAX_INDICATORS),
        'porty': _unique(_PORT.findall(text), MAX_INDICATORS),
        'casy': _unique(sorted(times), MAX_INDICATORS),
        'zkraceno': len(text or '') >= MAX_CHARS,
    }


def _query(conn, sql, params, cap=MAX_EXAMPLES):
    try:
        return conn.execute(sql, params).fetchmany(cap)
    except Exception:
        return []


def _about_address(conn, ip):
    """What Sentinel knows about an address. Detectors often have it only in the
    finding text, so it is searched there too — otherwise a match would be missed."""
    like = '%' + ip + '%'
    findings = []

    for r in _query(conn, "SELECT server, connected_at, tty, origin FROM root_audit "
                          "WHERE ip = ? ORDER BY connected_at DESC", (ip,)):
        findings.append({'kde': 'root_audit', 'co': 'přihlášení roota',
                       'uzel': r[0], 'kdy': r[1],
                       'detail': 'tty=%s origin=%s' % (r[2] or '?', r[3] or '?')})

    for r in _query(conn, "SELECT ts, method, path, status, username, user_agent "
                          "FROM api_audit WHERE ip = ? ORDER BY ts DESC", (ip,)):
        findings.append({'kde': 'api_audit', 'co': 'volání API',
                       'kdy': r[0],
                       'detail': '%s %s -> %s, účet=%s, klient=%s'
                                 % (r[1], r[2], r[3], r[4] or '-', (r[5] or '')[:40])})

    for r in _query(conn, "SELECT key, host, last_line, last_seen FROM problems "
                          "WHERE last_line LIKE ? ORDER BY last_seen DESC", (like,)):
        findings.append({'kde': 'problems', 'co': 'aktivní nález',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s' % (r[0], (r[2] or '')[:90])})

    for r in _query(conn, "SELECT key, host, last_line, last_seen, resolved_at "
                          "FROM issue_history WHERE last_line LIKE ? "
                          "ORDER BY last_seen DESC", (like,)):
        findings.append({'kde': 'issue_history', 'co': 'uzavřený nález',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s (uzavřeno %s)'
                                 % (r[0], (r[2] or '')[:70], r[4] or '?')})

    for r in _query(conn, "SELECT username, last_login, login_count FROM user_audit "
                          "WHERE last_ip = ?", (ip,)):
        findings.append({'kde': 'user_audit', 'co': 'přihlášení uživatele',
                       'kdy': r[1], 'detail': 'účet=%s, přihlášení=%s' % (r[0], r[2])})

    return findings


def _about_account(conn, account):
    findings = []
    for r in _query(conn, "SELECT host, tool, started_at, cmdline FROM ai_sessions "
                          "WHERE lower(username) = ? ORDER BY started_at DESC", (account,)):
        findings.append({'kde': 'ai_sessions', 'co': 'sezení s AI nástrojem',
                       'uzel': r[0], 'kdy': r[2],
                       'detail': '%s: %s' % (r[1], (r[3] or '')[:80])})
    for r in _query(conn, "SELECT ts, method, path, ip FROM api_audit "
                          "WHERE lower(username) = ? ORDER BY ts DESC", (account,)):
        findings.append({'kde': 'api_audit', 'co': 'volání API',
                       'kdy': r[0], 'detail': '%s %s z %s' % (r[1], r[2], r[3])})
    for r in _query(conn, "SELECT username, auth_source, last_login, last_ip "
                          "FROM user_audit WHERE lower(username) = ?", (account,)):
        findings.append({'kde': 'user_audit', 'co': 'známý účet',
                       'kdy': r[2], 'detail': 'zdroj=%s, z %s' % (r[1], r[3] or '?')})
    return findings


def _about_host(conn, host):
    findings = []
    like = host.split('.')[0] + '%'
    for r in _query(conn, "SELECT key, last_line, last_seen FROM problems "
                          "WHERE lower(host) = ? OR lower(host) LIKE ? "
                          "ORDER BY last_seen DESC", (host, like)):
        findings.append({'kde': 'problems', 'co': 'aktivní nález',
                       'uzel': host, 'kdy': r[2],
                       'detail': '%s: %s' % (r[0], (r[1] or '')[:90])})
    for r in _query(conn, "SELECT server, ip, connected_at FROM root_audit "
                          "WHERE lower(server) = ? OR lower(server) LIKE ? "
                          "ORDER BY connected_at DESC", (host, like)):
        findings.append({'kde': 'root_audit', 'co': 'přihlášení roota',
                       'uzel': r[0], 'kdy': r[2], 'detail': 'z %s' % r[1]})
    return findings


def _in_window(conn, time_iso, minutes):
    """What happened on our side around the given time."""
    try:
        t = datetime.fromisoformat(time_iso)
    except Exception:
        return []
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    start = (t - timedelta(minutes=minutes)).isoformat()
    end = (t + timedelta(minutes=minutes)).isoformat()
    findings = []
    for r in _query(conn, "SELECT key, host, last_line, first_seen FROM issue_history "
                          "WHERE first_seen BETWEEN ? AND ? ORDER BY first_seen", (start, end)):
        findings.append({'kde': 'issue_history', 'co': 'nález v tomtéž okně',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s' % (r[0], (r[2] or '')[:80])})
    for r in _query(conn, "SELECT server, ip, connected_at FROM root_audit "
                          "WHERE connected_at BETWEEN ? AND ? ORDER BY connected_at",
                    (start, end)):
        findings.append({'kde': 'root_audit', 'co': 'přihlášení roota v tomtéž okně',
                       'uzel': r[0], 'kdy': r[2], 'detail': 'z %s' % r[1]})
    return findings


def correlate(text, window_minutes=30, conn=None):
    """Compares the foreign timeline with what we have. Also returns what we did NOT see."""
    ind = extract_indicators(text)
    if conn is None:
        from . import state
        conn = state._get_conn()

    matches, no_match = [], []

    for ip in ind['adresy']:
        n = _about_address(conn, ip)
        (matches if n else no_match).append(
            {'typ': 'adresa', 'hodnota': ip, 'nalezy': n})

    # Private addresses separately: a match here means our own machine, not an attacker.
    for ip in ind['soukrome_adresy']:
        n = _about_address(conn, ip)
        if n:
            matches.append({'typ': 'soukromá adresa', 'hodnota': ip, 'nalezy': n,
                          'poznamka': 'Adresa z vlastní sítě — v cizím hlášení '
                                      'obvykle znamená špatně přeloženou NAT, '
                                      'ne útočníka.'})

    for u in ind['ucty']:
        n = _about_account(conn, u)
        (matches if n else no_match).append(
            {'typ': 'účet', 'hodnota': u, 'nalezy': n})

    for h in ind['hosty']:
        n = _about_host(conn, h)
        if n:
            matches.append({'typ': 'uzel', 'hodnota': h, 'nalezy': n})

    windows = []
    for ts in ind['casy'][:10]:
        n = _in_window(conn, ts, window_minutes)
        if n:
            windows.append({'cas': ts, 'okno_minut': window_minutes, 'nalezy': n})

    return {
        'indikatory': ind,
        'shody': matches,
        'bez_shody': no_match,
        'casova_okna': windows,
        'souhrn': {
            'indikatoru': (len(ind['adresy']) + len(ind['ucty'])
                           + len(ind['hosty']) + len(ind['klice'])),
            'se_shodou': len(matches),
            'bez_shody': len(no_match),
            'okno_minut': window_minutes,
        },
    }
