"""Forenzni dotazy: slouceni stop z vice tabulek do jedne casove osy.

Pri vysetrovani je nejdriv potreba vedet, co se na stroji dalo v danem okne —
kdo se prihlasil, jake nalezy vznikly a zmizely, co kdo spustil. Ty udaje
lezi v ctyrech tabulkach s jinymi nazvy casovych sloupcu, takze se dosud
musely sklada ruzne a rucne.

Cteni je zamerne oddelene od zapisu: tento modul nic nemeni.
"""
import json
import os
from datetime import datetime, timedelta, timezone

from . import config, state_base
from .state_base import logger, _get_conn

# Row i vyjimky se berou ZE STEJNEHO modulu, odkud pochazi spojeni.
# Aplikace za behu podstrci pysqlite3 misto sqlite3, takze vlastni
# `import sqlite3` tady muze byt jina implementace nez ta, kterou pouzil
# _get_conn — a michani obou konci na "instance of cursor required for
# first argument". Projevi se az v plne testovaci sade.
_sqlite = state_base.sqlite3

# Zdroje casove osy. Kazdy radek dostane jednotny tvar:
#   {ts, source, kind, host, actor, detail, severity}
_SOURCES = ('root', 'issues', 'actions', 'logins', 'ai')


def _iso(value) -> str:
    return str(value) if value else ''


def _window(hours: int) -> str:
    """Hranice okna jako ISO string pro porovnani v SQL."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def forensic_timeline(host: str = '', hours: int = 24, limit: int = 500,
                      sources: tuple = _SOURCES, since: str = '', until: str = '') -> list:
    """Slouceny chronologicky prehled. Nejnovejsi prvni.

    `host` prazdny = vsechny stroje. `limit` plati na KAZDY zdroj zvlast,
    aby jeden upovidany zdroj nevytlacil ostatni — kdyby se limit uplatnil
    az na slouceny vysledek, root_audit s desitkami tisic radku by prebil
    vsechno ostatni a osa by vypadala prazdna.
    """
    # Okno: since/until (ISO) maji prednost pred `hours`; bez until = ted.
    od = since or _window(hours)
    do = until or datetime.now(timezone.utc).isoformat()
    udalosti = []
    conn = None
    try:
        conn = _get_conn()
        conn.row_factory = _sqlite.Row

        if 'root' in sources:
            q = ("SELECT server, ip, connected_at, disconnected_at, is_active, tty, origin "
                 "FROM root_audit WHERE connected_at >= ? AND connected_at <= ?")
            p = [od, do]
            if host:
                q += " AND server = ?"
                p.append(host)
            q += " ORDER BY connected_at DESC LIMIT ?"
            p.append(limit)
            for r in conn.execute(q, p):
                udalosti.append({
                    "ts": _iso(r["connected_at"]),
                    "source": "root",
                    "kind": "root_prihlaseni",
                    "host": r["server"] or '',
                    "actor": f"root@{r['ip'] or '?'}",
                    "detail": (f"tty {r['tty'] or '?'}, {r['origin'] or 'neznamy zdroj'}"
                               + (", TRVA" if r["is_active"] else
                                  f", do {_iso(r['disconnected_at']) or '?'}")),
                    "severity": "warning" if r["is_active"] else "info",
                })

        if 'issues' in sources:
            q = ("SELECT key, channel_type, host, plugin_name, last_line, first_seen, "
                 "resolved_at, resolve_reason, resolved_by FROM issue_history "
                 "WHERE resolved_at >= ? AND resolved_at <= ?")
            p = [od, do]
            if host:
                q += " AND host = ?"
                p.append(host)
            q += " ORDER BY resolved_at DESC LIMIT ?"
            p.append(limit)
            for r in conn.execute(q, p):
                ch = (r["channel_type"] or '').lower()
                udalosti.append({
                    "ts": _iso(r["resolved_at"]),
                    "source": "issues",
                    "kind": "issue_zavrena",
                    "host": r["host"] or '',
                    "actor": r["resolved_by"] or r["resolve_reason"] or '',
                    "detail": f"[{ch or '?'}] {r['plugin_name'] or r['key']}: "
                              f"{(r['last_line'] or '')[:160]}",
                    "severity": "warning" if ch == 'security' else "info",
                })

        if 'actions' in sources:
            q = ("SELECT action_id, event, actor, at, risk_score, details "
                 "FROM action_audit WHERE at >= ? AND at <= ? ORDER BY at DESC LIMIT ?")
            for r in conn.execute(q, [od, do, limit]):
                det = r["details"] or ''
                if host and host not in det:
                    continue
                try:
                    risk = int(r["risk_score"] or 0)
                except (TypeError, ValueError):
                    risk = 0
                udalosti.append({
                    "ts": _iso(r["at"]),
                    "source": "actions",
                    "kind": f"akce_{r['event'] or '?'}",
                    "host": host or '',
                    "actor": r["actor"] or '',
                    "detail": f"#{r['action_id']} {det[:160]}",
                    "severity": "warning" if risk >= 50 else "info",
                })

        if 'logins' in sources:
            q = ("SELECT username, auth_source, last_login, last_ip, login_count "
                 "FROM user_audit WHERE last_login >= ? AND last_login <= ? ORDER BY last_login DESC LIMIT ?")
            for r in conn.execute(q, [od, do, limit]):
                udalosti.append({
                    "ts": _iso(r["last_login"]),
                    "source": "logins",
                    "kind": "prihlaseni_do_UI",
                    "host": '',
                    "actor": r["username"] or '',
                    "detail": f"z {r['last_ip'] or '?'} ({r['auth_source'] or '?'}), "
                              f"celkem {r['login_count'] or 0}x",
                    "severity": "info",
                })

        if 'ai' in sources:
            try:
                q = ("SELECT host, username, technology, model, started_at, ended_at, "
                     "is_active FROM ai_sessions WHERE started_at >= ? AND started_at <= ?")
                p = [od, do]
                if host:
                    q += " AND host = ?"
                    p.append(host)
                q += " ORDER BY started_at DESC LIMIT ?"
                p.append(limit)
                for r in conn.execute(q, p):
                    udalosti.append({
                        "ts": _iso(r["started_at"]),
                        "source": "ai",
                        "kind": "ai_sezeni",
                        "host": r["host"] or '',
                        "actor": r["username"] or '',
                        "detail": f"{r['technology'] or '?'}"
                                  + (f" ({r['model']})" if r["model"] else "")
                                  + (", BEZI" if r["is_active"] else ""),
                        "severity": "info",
                    })
            except _sqlite.Error as e:
                logger.debug(f"forensic_timeline: ai_sessions preskoceno ({e})")

    except Exception as e:
        logger.error(f"forensic_timeline: {e}")
    finally:
        if conn:
            conn.close()

    udalosti.sort(key=lambda u: u["ts"], reverse=True)
    return udalosti


def _soubory_historie(cesta):
    """Aktualni soubor a ZROTOVANE, od nejnovejsiho.

    Bez zrotovanych souboru prisel forenzni pohled o CELOU historii pri
    kazde rotaci: po pulnoci ukazoval nulu, i kdyz den predtim byly
    zaznamy. Rotace je pritom normalni provoz, ne vyjimka.
    """
    soubory = []
    if os.path.isfile(cesta):
        soubory.append(cesta)
    adresar = os.path.dirname(cesta) or '.'
    jmeno = os.path.basename(cesta)
    try:
        sousedni = []
        for f in os.listdir(adresar):
            if f == jmeno or not f.startswith(jmeno + '-') and not f.startswith(jmeno + '.'):
                continue
            # logrotate dava `jmeno-YYYYMMDD` nebo `jmeno.1[.gz]`
            plna = os.path.join(adresar, f)
            if os.path.isfile(plna):
                sousedni.append(plna)
        # Nejnovejsi prvni: podle casu zmeny, ne podle jmena (cislovani
        # i datum se radi jinak).
        sousedni.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        soubory.extend(sousedni)
    except OSError:
        pass
    return soubory


def _radky_souboru(cesta):
    """Radky souboru, i kdyz je zabaleny."""
    try:
        if cesta.endswith('.gz'):
            import gzip
            with gzip.open(cesta, 'rt', encoding='utf-8', errors='replace') as f:
                return f.readlines()
        with open(cesta, encoding='utf-8', errors='replace') as f:
            return f.readlines()
    except OSError:
        return []


def read_security_log(limit: int = 200, host: str = '', event: str = '') -> dict:
    """Trvala historie bezpecnostniho kanalu ze souboru.

    Cte se od konce a VCETNE ZROTOVANYCH souboru: bez nich pohled po kazde
    rotaci ukazoval nulu, protoze aktualni soubor byl prazdny.

    Vraci i `total_lines` a `path`, aby bylo videt, odkud se cetlo.
    """
    cesta = getattr(config, 'SECURITY_LOG_FILE', '/var/log/sentinel/security.log')
    vysledek = {"path": cesta, "exists": False, "total_lines": 0, "events": [],
                "files": []}
    try:
        soubory = _soubory_historie(cesta)
        if not soubory:
            return vysledek
        vysledek["exists"] = True
        vysledek["files"] = soubory

        out = []
        celkem = 0
        for soubor in soubory:
            radky = _radky_souboru(soubor)
            celkem += len(radky)
            for radek in reversed(radky):
                radek = radek.strip()
                if not radek:
                    continue
                try:
                    z = json.loads(radek)
                except ValueError:
                    continue
                if host and z.get("host") != host:
                    continue
                if event and z.get("event") != event:
                    continue
                out.append(z)
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        vysledek["total_lines"] = celkem
        vysledek["events"] = out
    except Exception as e:
        logger.error(f"read_security_log: {e}")
    return vysledek


def forensic_summary(host: str = '', hours: int = 24, since: str = '', until: str = '') -> dict:
    """Pocty na zdroj za okno — pro dlazdice v modalu."""
    udalosti = forensic_timeline(host=host, hours=hours, limit=5000, since=since, until=until)
    pocty = {}
    for u in udalosti:
        pocty[u["source"]] = pocty.get(u["source"], 0) + 1
    sec = read_security_log(limit=5000, host=host)
    return {
        "hours": hours,
        "host": host,
        "counts": pocty,
        "total": len(udalosti),
        "security_log_events": len(sec["events"]),
        "security_log_exists": sec["exists"],
    }


def auto_responses(limit: int = 200, host: str = '') -> dict:
    """Zasahy playbooku z trvale historie — provedene i odmitnute.

    Provedeny zasah ma vlastni udalost 'auto_response'. Odmitnuty se zapisuje
    jako pole u udalosti nalezu, protoze sam o sobe neni udalosti — a prave
    v rezimu dry_run je to JEDINY zaznam o tom, co by se bylo stalo.
    """
    sl = read_security_log(limit=5000, host=host)
    out = []
    for z in sl.get('events', []):
        if z.get('event') == 'auto_response':
            out.append({
                'ts': z.get('ts'), 'host': z.get('host'), 'key': z.get('key'),
                'executed': True, 'user': z.get('user'),
                'playbook': z.get('playbook'), 'trigger': z.get('trigger'),
                'steps': z.get('steps') or [], 'undo': z.get('undo'),
                'detail': z.get('message') or '',
            })
        elif z.get('auto_response_refused'):
            pl = z.get('auto_response_plan') or {}
            out.append({
                'ts': z.get('ts'), 'host': z.get('host'), 'key': z.get('key'),
                'executed': False, 'refused': z.get('auto_response_refused'),
                'user': pl.get('user'), 'playbook': pl.get('playbook'),
                'trigger': pl.get('trigger'),
                # 'would' je to, co by se bylo spustilo; 'steps' co plan obsahoval
                'steps': pl.get('would') or pl.get('steps') or [],
                'skipped': pl.get('skipped') or [],
                'detail': z.get('message') or '',
            })
        if len(out) >= limit:
            break
    return {'path': sl.get('path'), 'exists': sl.get('exists'),
            'count': len(out), 'items': out}


def search_all(term: str, hours: int = 168, limit: int = 50) -> dict:
    """Hledani jednoho vyrazu napric vsemi zdroji.

    Pri vysetrovani se vychazi z jednoho udaje — uctu, IP nebo hostname — a
    je potreba vedet, kde vsude se objevuje. Dosud se to muselo hledat
    v kazdem pohledu zvlast a snadno se na zdroj zapomnelo.
    """
    vyraz = (term or '').strip()
    vysledek = {'term': vyraz, 'hours': hours, 'sources': {}, 'total': 0}
    if not vyraz:
        return vysledek
    jehla = vyraz.lower()

    udalosti = forensic_timeline(hours=hours, limit=2000)
    for u in udalosti:
        if jehla not in ' '.join(str(u.get(k, '')) for k in
                                ('host', 'actor', 'detail', 'kind')).lower():
            continue
        vysledek['sources'].setdefault(u['source'], [])
        if len(vysledek['sources'][u['source']]) < limit:
            vysledek['sources'][u['source']].append(u)

    sl = read_security_log(limit=5000)
    for z in sl.get('events', []):
        if jehla not in json.dumps(z, ensure_ascii=False).lower():
            continue
        vysledek['sources'].setdefault('seclog', [])
        if len(vysledek['sources']['seclog']) < limit:
            vysledek['sources']['seclog'].append({
                'ts': z.get('ts'), 'source': 'seclog',
                'kind': z.get('event'), 'host': z.get('host', ''),
                'actor': z.get('actor', ''),
                'detail': f"{z.get('key','')} {z.get('message','')}".strip(),
                'severity': 'warning' if z.get('event') in ('new', 'repeat') else 'info',
            })

    vysledek['total'] = sum(len(v) for v in vysledek['sources'].values())
    return vysledek


def incident_bundle(host: str = '', hours: int = 24) -> dict:
    """Vsechno k jednomu oknu v jednom souboru.

    Dosud slo exportovat jen aktualni pohled jako CSV, takze incident report
    se skladal rucne z vice exportu a snadno v nem neco chybelo.
    """
    osa = forensic_timeline(host=host, hours=hours, limit=2000)
    sl = read_security_log(limit=5000, host=host)
    ar = auto_responses(limit=500, host=host)
    pocty = {}
    for u in osa:
        pocty[u['source']] = pocty.get(u['source'], 0) + 1
    return {
        'generated': datetime.now(timezone.utc).isoformat(),
        'window_hours': hours,
        'host': host or '(vsechny)',
        'summary': {
            'timeline_events': len(osa),
            'by_source': pocty,
            'security_log_events': len(sl.get('events', [])),
            'auto_responses': ar.get('count', 0),
        },
        'timeline': osa,
        'security_log': sl.get('events', []),
        'auto_responses': ar.get('items', []),
    }
