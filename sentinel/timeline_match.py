"""Korelace cizi casove osy utoku proti tomu, co ma Sentinel.

K cemu to je: prijde hlaseni o utoku odjinud (od CSIRT, od kolegy, z jine
instalace) a je potreba zjistit, jestli jsme totez videli — a hlavne CO
JSME NEVIDELI. Prazdny vysledek u indikatoru neni dobra zprava, je to
mezera v pokryti.

Vstup je CIZI SOUBOR, tedy neduveryhodny: nic z nej se nepouziva jako
prikaz, nespousti zadnou reakci a do modelu jde jen pres ai_guard.
"""
import re
from datetime import datetime, timedelta, timezone

# Soukrome rozsahy se hlasi zvlast: adresa z vlastni site v cizim hlaseni
# obvykle znamena spatne prelozenou NAT adresu, ne utocnika.
_SOUKROME = (
    re.compile(r'^10\.'),
    re.compile(r'^192\.168\.'),
    re.compile(r'^172\.(1[6-9]|2\d|3[01])\.'),
    re.compile(r'^127\.'),
    re.compile(r'^169\.254\.'),
)

_IP = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
_HOST = re.compile(r'\b([a-z][a-z0-9-]{1,30}(?:\.[a-z0-9-]{2,30}){1,4})\b', re.I)
_KLIC = re.compile(r'\b(SHA256:[A-Za-z0-9+/=]{20,})\b')
_UCET = re.compile(r'(?:user|ucet|account|login|for)[\s=:]+([a-z_][a-z0-9_.-]{1,31})\b', re.I)
_PORT = re.compile(r'\bport\s+(\d{1,5})\b', re.I)

# Casy: ISO, syslog ("Dec  1 10:00:00"), "YYYY-MM-DD HH:MM:SS", epocha.
_CAS_ISO = re.compile(r'\b(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)')
_CAS_SYSLOG = re.compile(r'\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b')
_CAS_EPOCHA = re.compile(r'\b(1[6-9]\d{8}|2\d{9})\b')
_MESICE = {m: i + 1 for i, m in enumerate(
    ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
     'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'])}

# Stropy: vstup je cizi, takze se nesmi dat poslat soubor, ktery rozdota
# databazi. Pri prekroceni se rezat MUSI viditelne, ne potichu.
MAX_ZNAKU = 2_000_000
MAX_INDIKATORU = 60
MAX_PRIKLADU = 5


def _je_soukroma(ip):
    return any(v.search(ip) for v in _SOUKROME)


def _platna_ip(ip):
    try:
        return all(0 <= int(c) <= 255 for c in ip.split('.'))
    except Exception:
        return False


def _unikaty(seznam, strop):
    """Zachova poradi prvniho vyskytu, usekne na strop."""
    videne, out = set(), []
    for x in seznam:
        if x in videne:
            continue
        videne.add(x)
        out.append(x)
        if len(out) >= strop:
            break
    return out


def indikatory(text, rok=None):
    """Vytahne z textu to, co jde porovnat. Nic nevyhodnocuje."""
    text = (text or '')[:MAX_ZNAKU]
    rok = rok or datetime.now(timezone.utc).year

    ip_vse = [m for m in _IP.findall(text) if _platna_ip(m)]
    adresy = _unikaty([i for i in ip_vse if not _je_soukroma(i)], MAX_INDIKATORU)
    soukrome = _unikaty([i for i in ip_vse if _je_soukroma(i)], MAX_INDIKATORU)

    # Hostnames: vyradi se to, co je jen konec IP nebo soubor.
    hosty = [h for h in _HOST.findall(text)
             if not _IP.fullmatch(h) and not h.lower().endswith(
                 ('.log', '.conf', '.py', '.txt', '.json', '.gz'))]

    casy = []
    for d, t in _CAS_ISO.findall(text):
        casy.append('%sT%s' % (d, t if len(t) == 8 else t + ':00'))
    for mes, den, t in _CAS_SYSLOG.findall(text):
        if mes in _MESICE:
            casy.append('%04d-%02d-%02dT%s' % (rok, _MESICE[mes], int(den), t))
    for e in _CAS_EPOCHA.findall(text):
        try:
            casy.append(datetime.fromtimestamp(int(e), timezone.utc)
                        .strftime('%Y-%m-%dT%H:%M:%S'))
        except Exception:
            pass

    return {
        'adresy': adresy,
        'soukrome_adresy': soukrome,
        'hosty': _unikaty([h.lower() for h in hosty], MAX_INDIKATORU),
        'ucty': _unikaty([u.lower() for u in _UCET.findall(text)], MAX_INDIKATORU),
        'klice': _unikaty(_KLIC.findall(text), MAX_INDIKATORU),
        'porty': _unikaty(_PORT.findall(text), MAX_INDIKATORU),
        'casy': _unikaty(sorted(casy), MAX_INDIKATORU),
        'zkraceno': len(text or '') >= MAX_ZNAKU,
    }


def _dotaz(conn, sql, params, strop=MAX_PRIKLADU):
    try:
        return conn.execute(sql, params).fetchmany(strop)
    except Exception:
        return []


def _o_adrese(conn, ip):
    """Co Sentinel o adrese vi. Detektory ji casto maji jen v textu hlaseni,
    takze se hleda i tam — jinak by shoda unikla."""
    jako = '%' + ip + '%'
    nalezy = []

    for r in _dotaz(conn, "SELECT server, connected_at, tty, origin FROM root_audit "
                          "WHERE ip = ? ORDER BY connected_at DESC", (ip,)):
        nalezy.append({'kde': 'root_audit', 'co': 'přihlášení roota',
                       'uzel': r[0], 'kdy': r[1],
                       'detail': 'tty=%s origin=%s' % (r[2] or '?', r[3] or '?')})

    for r in _dotaz(conn, "SELECT ts, method, path, status, username, user_agent "
                          "FROM api_audit WHERE ip = ? ORDER BY ts DESC", (ip,)):
        nalezy.append({'kde': 'api_audit', 'co': 'volání API',
                       'kdy': r[0],
                       'detail': '%s %s -> %s, účet=%s, klient=%s'
                                 % (r[1], r[2], r[3], r[4] or '-', (r[5] or '')[:40])})

    for r in _dotaz(conn, "SELECT key, host, last_line, last_seen FROM problems "
                          "WHERE last_line LIKE ? ORDER BY last_seen DESC", (jako,)):
        nalezy.append({'kde': 'problems', 'co': 'aktivní nález',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s' % (r[0], (r[2] or '')[:90])})

    for r in _dotaz(conn, "SELECT key, host, last_line, last_seen, resolved_at "
                          "FROM issue_history WHERE last_line LIKE ? "
                          "ORDER BY last_seen DESC", (jako,)):
        nalezy.append({'kde': 'issue_history', 'co': 'uzavřený nález',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s (uzavřeno %s)'
                                 % (r[0], (r[2] or '')[:70], r[4] or '?')})

    for r in _dotaz(conn, "SELECT username, last_login, login_count FROM user_audit "
                          "WHERE last_ip = ?", (ip,)):
        nalezy.append({'kde': 'user_audit', 'co': 'přihlášení uživatele',
                       'kdy': r[1], 'detail': 'účet=%s, přihlášení=%s' % (r[0], r[2])})

    return nalezy


def _o_uctu(conn, ucet):
    nalezy = []
    for r in _dotaz(conn, "SELECT host, tool, started_at, cmdline FROM ai_sessions "
                          "WHERE lower(username) = ? ORDER BY started_at DESC", (ucet,)):
        nalezy.append({'kde': 'ai_sessions', 'co': 'sezení s AI nástrojem',
                       'uzel': r[0], 'kdy': r[2],
                       'detail': '%s: %s' % (r[1], (r[3] or '')[:80])})
    for r in _dotaz(conn, "SELECT ts, method, path, ip FROM api_audit "
                          "WHERE lower(username) = ? ORDER BY ts DESC", (ucet,)):
        nalezy.append({'kde': 'api_audit', 'co': 'volání API',
                       'kdy': r[0], 'detail': '%s %s z %s' % (r[1], r[2], r[3])})
    for r in _dotaz(conn, "SELECT username, auth_source, last_login, last_ip "
                          "FROM user_audit WHERE lower(username) = ?", (ucet,)):
        nalezy.append({'kde': 'user_audit', 'co': 'známý účet',
                       'kdy': r[2], 'detail': 'zdroj=%s, z %s' % (r[1], r[3] or '?')})
    return nalezy


def _o_hostu(conn, host):
    nalezy = []
    jako = host.split('.')[0] + '%'
    for r in _dotaz(conn, "SELECT key, last_line, last_seen FROM problems "
                          "WHERE lower(host) = ? OR lower(host) LIKE ? "
                          "ORDER BY last_seen DESC", (host, jako)):
        nalezy.append({'kde': 'problems', 'co': 'aktivní nález',
                       'uzel': host, 'kdy': r[2],
                       'detail': '%s: %s' % (r[0], (r[1] or '')[:90])})
    for r in _dotaz(conn, "SELECT server, ip, connected_at FROM root_audit "
                          "WHERE lower(server) = ? OR lower(server) LIKE ? "
                          "ORDER BY connected_at DESC", (host, jako)):
        nalezy.append({'kde': 'root_audit', 'co': 'přihlášení roota',
                       'uzel': r[0], 'kdy': r[2], 'detail': 'z %s' % r[1]})
    return nalezy


def _v_okne(conn, cas_iso, minut):
    """Co se u nas delo v okoli daneho casu."""
    try:
        t = datetime.fromisoformat(cas_iso)
    except Exception:
        return []
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    od = (t - timedelta(minutes=minut)).isoformat()
    do = (t + timedelta(minutes=minut)).isoformat()
    nalezy = []
    for r in _dotaz(conn, "SELECT key, host, last_line, first_seen FROM issue_history "
                          "WHERE first_seen BETWEEN ? AND ? ORDER BY first_seen", (od, do)):
        nalezy.append({'kde': 'issue_history', 'co': 'nález v tomtéž okně',
                       'uzel': r[1], 'kdy': r[3],
                       'detail': '%s: %s' % (r[0], (r[2] or '')[:80])})
    for r in _dotaz(conn, "SELECT server, ip, connected_at FROM root_audit "
                          "WHERE connected_at BETWEEN ? AND ? ORDER BY connected_at",
                    (od, do)):
        nalezy.append({'kde': 'root_audit', 'co': 'přihlášení roota v tomtéž okně',
                       'uzel': r[0], 'kdy': r[2], 'detail': 'z %s' % r[1]})
    return nalezy


def koreluj(text, okno_minut=30, conn=None):
    """Porovna cizi osu s tim, co mame. Vraci i to, co jsme NEVIDELI."""
    ind = indikatory(text)
    if conn is None:
        from . import state
        conn = state._get_conn()

    shody, bez_shody = [], []

    for ip in ind['adresy']:
        n = _o_adrese(conn, ip)
        (shody if n else bez_shody).append(
            {'typ': 'adresa', 'hodnota': ip, 'nalezy': n})

    # Soukrome adresy zvlast: shoda tu znamena nas vlastni stroj, ne utocnika.
    for ip in ind['soukrome_adresy']:
        n = _o_adrese(conn, ip)
        if n:
            shody.append({'typ': 'soukromá adresa', 'hodnota': ip, 'nalezy': n,
                          'poznamka': 'Adresa z vlastní sítě — v cizím hlášení '
                                      'obvykle znamená špatně přeloženou NAT, '
                                      'ne útočníka.'})

    for u in ind['ucty']:
        n = _o_uctu(conn, u)
        (shody if n else bez_shody).append(
            {'typ': 'účet', 'hodnota': u, 'nalezy': n})

    for h in ind['hosty']:
        n = _o_hostu(conn, h)
        if n:
            shody.append({'typ': 'uzel', 'hodnota': h, 'nalezy': n})

    okna = []
    for cas in ind['casy'][:10]:
        n = _v_okne(conn, cas, okno_minut)
        if n:
            okna.append({'cas': cas, 'okno_minut': okno_minut, 'nalezy': n})

    return {
        'indikatory': ind,
        'shody': shody,
        'bez_shody': bez_shody,
        'casova_okna': okna,
        'souhrn': {
            'indikatoru': (len(ind['adresy']) + len(ind['ucty'])
                           + len(ind['hosty']) + len(ind['klice'])),
            'se_shodou': len(shody),
            'bez_shody': len(bez_shody),
            'okno_minut': okno_minut,
        },
    }
