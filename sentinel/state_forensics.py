"""Forensic queries: merging traces from several tables into one timeline.

During an investigation the first need is to know what happened on a host in a
given window — who logged in, which findings appeared and disappeared, who ran
what. That data lives in four tables with different time column names, so it
used to be assembled separately and by hand.

Reading is deliberately separate from writing: this module changes nothing.
"""
import json
import os
from datetime import datetime, timedelta, timezone

from . import config, state_base
from .state_base import logger, _get_conn

# Row and exceptions are taken FROM THE SAME module the connection comes from.
# At runtime the application substitutes pysqlite3 for sqlite3, so an own
# `import sqlite3` here may be a different implementation than the one used by
# _get_conn — and mixing both ends with "instance of cursor required for
# first argument". It only shows up in the full test suite.
_sqlite = state_base.sqlite3

# Timeline sources. Every row gets a uniform shape:
#   {ts, source, kind, host, actor, detail, severity}
_SOURCES = ('root', 'issues', 'actions', 'logins', 'ai')


def _iso(value) -> str:
    return str(value) if value else ''


def _window(hours: int) -> str:
    """Window boundary as an ISO string for comparison in SQL."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def forensic_timeline(host: str = '', hours: int = 24, limit: int = 500,
                      sources: tuple = _SOURCES, since: str = '', until: str = '') -> list:
    """Merged chronological overview. Newest first.

    Empty `host` = all hosts. `limit` applies to EACH source separately so one
    chatty source does not push out the others — if the limit were applied to
    the merged result, root_audit with tens of thousands of rows would drown
    everything else and the timeline would look empty.
    """
    # Window: since/until (ISO) take precedence over `hours`; no until = now.
    since_ts = since or _window(hours)
    until_ts = until or datetime.now(timezone.utc).isoformat()
    events = []
    conn = None
    try:
        conn = _get_conn()
        conn.row_factory = _sqlite.Row

        if 'root' in sources:
            q = ("SELECT server, ip, connected_at, disconnected_at, is_active, tty, origin "
                 "FROM root_audit WHERE connected_at >= ? AND connected_at <= ?")
            p = [since_ts, until_ts]
            if host:
                q += " AND server = ?"
                p.append(host)
            q += " ORDER BY connected_at DESC LIMIT ?"
            p.append(limit)
            for r in conn.execute(q, p):
                events.append({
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
            p = [since_ts, until_ts]
            if host:
                q += " AND host = ?"
                p.append(host)
            q += " ORDER BY resolved_at DESC LIMIT ?"
            p.append(limit)
            for r in conn.execute(q, p):
                ch = (r["channel_type"] or '').lower()
                events.append({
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
            for r in conn.execute(q, [since_ts, until_ts, limit]):
                details = r["details"] or ''
                if host and host not in details:
                    continue
                try:
                    risk = int(r["risk_score"] or 0)
                except (TypeError, ValueError):
                    risk = 0
                events.append({
                    "ts": _iso(r["at"]),
                    "source": "actions",
                    "kind": f"akce_{r['event'] or '?'}",
                    "host": host or '',
                    "actor": r["actor"] or '',
                    "detail": f"#{r['action_id']} {details[:160]}",
                    "severity": "warning" if risk >= 50 else "info",
                })

        if 'logins' in sources:
            q = ("SELECT username, auth_source, last_login, last_ip, login_count "
                 "FROM user_audit WHERE last_login >= ? AND last_login <= ? ORDER BY last_login DESC LIMIT ?")
            for r in conn.execute(q, [since_ts, until_ts, limit]):
                events.append({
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
                p = [since_ts, until_ts]
                if host:
                    q += " AND host = ?"
                    p.append(host)
                q += " ORDER BY started_at DESC LIMIT ?"
                p.append(limit)
                for r in conn.execute(q, p):
                    events.append({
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
                logger.debug(f"forensic_timeline: ai_sessions skipped ({e})")

    except Exception as e:
        logger.error(f"forensic_timeline: {e}")
    finally:
        if conn:
            conn.close()

    events.sort(key=lambda u: u["ts"], reverse=True)
    return events


def _history_files(path):
    """The current file and the ROTATED ones, newest first.

    Without rotated files the forensic view lost the WHOLE history on every
    rotation: after midnight it showed zero even though there were entries the
    day before. Rotation is normal operation, not an exception.
    """
    files = []
    if os.path.isfile(path):
        files.append(path)
    directory = os.path.dirname(path) or '.'
    name = os.path.basename(path)
    try:
        rotated = []
        for f in os.listdir(directory):
            if f == name or not f.startswith(name + '-') and not f.startswith(name + '.'):
                continue
            # logrotate produces `name-YYYYMMDD` or `name.1[.gz]`
            full_path = os.path.join(directory, f)
            if os.path.isfile(full_path):
                rotated.append(full_path)
        # Newest first: by modification time, not by name (numbering
        # and dates sort differently).
        rotated.sort(key=lambda x: os.path.getmtime(x), reverse=True)
        files.extend(rotated)
    except OSError:
        pass
    return files


def _file_lines(path):
    """Lines of a file, even when it is compressed."""
    try:
        if path.endswith('.gz'):
            import gzip
            with gzip.open(path, 'rt', encoding='utf-8', errors='replace') as f:
                return f.readlines()
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.readlines()
    except OSError:
        return []


def read_security_log(limit: int = 200, host: str = '', event: str = '') -> dict:
    """Permanent history of the security channel from file.

    Read from the end and INCLUDING ROTATED files: without them the view showed
    zero after every rotation, because the current file was empty.

    Also returns `total_lines` and `path` so it is visible where it was read from.
    """
    path = getattr(config, 'SECURITY_LOG_FILE', '/var/log/sentinel/security.log')
    result = {"path": path, "exists": False, "total_lines": 0, "events": [],
                "files": []}
    try:
        files = _history_files(path)
        if not files:
            return result
        result["exists"] = True
        result["files"] = files

        out = []
        total = 0
        for file_path in files:
            lines = _file_lines(file_path)
            total += len(lines)
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    z = json.loads(line)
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
        result["total_lines"] = total
        result["events"] = out
    except Exception as e:
        logger.error(f"read_security_log: {e}")
    return result


def forensic_summary(host: str = '', hours: int = 24, since: str = '', until: str = '') -> dict:
    """Counts per source for the window — for the tiles in the modal."""
    events = forensic_timeline(host=host, hours=hours, limit=5000, since=since, until=until)
    counts = {}
    for u in events:
        counts[u["source"]] = counts.get(u["source"], 0) + 1
    sec = read_security_log(limit=5000, host=host)
    return {
        "hours": hours,
        "host": host,
        "counts": counts,
        "total": len(events),
        "security_log_events": len(sec["events"]),
        "security_log_exists": sec["exists"],
    }


def auto_responses(limit: int = 200, host: str = '') -> dict:
    """Playbook interventions from the permanent history — executed and refused.

    An executed intervention has its own 'auto_response' event. A refused one is
    stored as a field of the finding event, because on its own it is no event —
    and in dry_run mode it is the ONLY record of what would have happened.
    """
    seclog = read_security_log(limit=5000, host=host)
    out = []
    for z in seclog.get('events', []):
        if z.get('event') == 'auto_response':
            out.append({
                'ts': z.get('ts'), 'host': z.get('host'), 'key': z.get('key'),
                'executed': True, 'user': z.get('user'),
                'playbook': z.get('playbook'), 'trigger': z.get('trigger'),
                'steps': z.get('steps') or [], 'undo': z.get('undo'),
                'detail': z.get('message') or '',
            })
        elif z.get('auto_response_refused'):
            plan = z.get('auto_response_plan') or {}
            out.append({
                'ts': z.get('ts'), 'host': z.get('host'), 'key': z.get('key'),
                'executed': False, 'refused': z.get('auto_response_refused'),
                'user': plan.get('user'), 'playbook': plan.get('playbook'),
                'trigger': plan.get('trigger'),
                # 'would' is what would have run; 'steps' what the plan contained
                'steps': plan.get('would') or plan.get('steps') or [],
                'skipped': plan.get('skipped') or [],
                'detail': z.get('message') or '',
            })
        if len(out) >= limit:
            break
    return {'path': seclog.get('path'), 'exists': seclog.get('exists'),
            'count': len(out), 'items': out}


def search_all(term: str, hours: int = 168, limit: int = 50) -> dict:
    """Search one term across all sources.

    An investigation starts from one piece of data — an account, IP or hostname —
    and it is necessary to know everywhere it appears. Previously it had to be
    searched in each view separately and a source was easily forgotten.
    """
    query = (term or '').strip()
    result = {'term': query, 'hours': hours, 'sources': {}, 'total': 0}
    if not query:
        return result
    needle = query.lower()

    events = forensic_timeline(hours=hours, limit=2000)
    for u in events:
        if needle not in ' '.join(str(u.get(k, '')) for k in
                                ('host', 'actor', 'detail', 'kind')).lower():
            continue
        result['sources'].setdefault(u['source'], [])
        if len(result['sources'][u['source']]) < limit:
            result['sources'][u['source']].append(u)

    seclog = read_security_log(limit=5000)
    for z in seclog.get('events', []):
        if needle not in json.dumps(z, ensure_ascii=False).lower():
            continue
        result['sources'].setdefault('seclog', [])
        if len(result['sources']['seclog']) < limit:
            result['sources']['seclog'].append({
                'ts': z.get('ts'), 'source': 'seclog',
                'kind': z.get('event'), 'host': z.get('host', ''),
                'actor': z.get('actor', ''),
                'detail': f"{z.get('key','')} {z.get('message','')}".strip(),
                'severity': 'warning' if z.get('event') in ('new', 'repeat') else 'info',
            })

    result['total'] = sum(len(v) for v in result['sources'].values())
    return result


def incident_bundle(host: str = '', hours: int = 24) -> dict:
    """Everything for one window in one file.

    Previously only the current view could be exported as CSV, so an incident
    report was assembled by hand from several exports and easily missed something.
    """
    timeline = forensic_timeline(host=host, hours=hours, limit=2000)
    seclog = read_security_log(limit=5000, host=host)
    ar = auto_responses(limit=500, host=host)
    counts = {}
    for u in timeline:
        counts[u['source']] = counts.get(u['source'], 0) + 1
    return {
        'generated': datetime.now(timezone.utc).isoformat(),
        'window_hours': hours,
        'host': host or '(vsechny)',
        'summary': {
            'timeline_events': len(timeline),
            'by_source': counts,
            'security_log_events': len(seclog.get('events', [])),
            'auto_responses': ar.get('count', 0),
        },
        'timeline': timeline,
        'security_log': seclog.get('events', []),
        'auto_responses': ar.get('items', []),
    }
