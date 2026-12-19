"""Inventory of cluster nodes reported by sentinel-overwatch.

It is an INVENTORY, not a list of faults. A healthy node has a row here too, so
the state of the whole cluster is visible even when nothing is on fire. If the
state were sent only as issues, healthy nodes would be nowhere: status `ok` goes
through `mark_resolved` and nothing is left of it.

Findings (faults) are not here — `routes/overwatch.py` creates them through
`save_problem`, so they take the same path as everything else and channel
assignment, ignoring and repeat suppression apply to them.
"""
import json
from datetime import datetime, timezone

from . import config, state_base
from .state_base import logger, _get_conn, db_lock

# Row and exceptions from the same module the connection comes from — see state_forensics.
_sqlite = state_base.sqlite3


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def save_nodes(cluster, nodes, reported_by=''):
    # type: (str, List[Dict], str) -> int
    """Saves a snapshot of the nodes of one cluster. Returns the number of rows written.

    The identity is `(cluster, node)`. A repeated report only updates the existing
    row, it does not create a new one — this table must not behave like
    `root_audit` once did, which grew to hundreds of thousands of rows from
    repeated polls.

    A node missing from the snapshot is NOT closed. For sessions that makes sense,
    because the process ends; a node does not leave the cluster just because one
    report did not mention it. Vanished nodes are handled by retention on `last_seen`.
    """
    if not nodes:
        return 0
    cluster = (cluster or '')[:64]
    reported_by = (reported_by or '')[:128]
    now = _now_iso()
    written = 0

    with db_lock:
        try:
            conn = _get_conn()
            for u in nodes:
                if not isinstance(u, dict):
                    continue
                name = str(u.get('uzel') or u.get('node') or '').strip()[:128]
                if not name:
                    continue
                node_state = str(u.get('stav') or u.get('state') or '').strip()[:32]
                reason = str(u.get('duvod') or u.get('reason') or '').strip()[:256]
                unreachable = 1 if u.get('nedosazitelny') or u.get('unreachable') else 0
                healthy = 0 if (reason or unreachable or u.get('zdravy') is False) else 1
                # The agent sends the state as the single source of truth about health;
                # here it is only derived so the UI does not need to know the list of states.
                if u.get('zdravy') is not None:
                    healthy = 1 if u.get('zdravy') else 0
                ignored = 1 if u.get('ignorovany') else 0
                if ignored:
                    healthy = 1

                conn.execute(
                    "INSERT INTO overwatch_nodes "
                    "(cluster, node, state, reason, unreachable, healthy,"
                    " reported_by, first_seen, last_seen, ignored) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cluster, node) DO UPDATE SET "
                    "  state       = excluded.state,"
                    "  reason      = excluded.reason,"
                    "  unreachable = excluded.unreachable,"
                    "  healthy     = excluded.healthy,"
                    "  reported_by = excluded.reported_by,"
                    "  last_seen   = excluded.last_seen,"
                    "  ignored     = excluded.ignored",
                    (cluster, name, node_state, reason, unreachable, healthy,
                     reported_by, now, now, ignored))
                written += 1

            # Retention: a node nobody reported for N days is no longer in the
            # cluster. The default window is longer than for sessions — a node does
            # not change every hour and a short retention would delete nodes just
            # because overwatch was not running for a while.
            days = int(getattr(config, 'OVERWATCH_NODE_RETENTION_DAYS', 14))
            conn.execute("DELETE FROM overwatch_nodes WHERE last_seen < datetime('now', ?)",
                         ('-%d days' % days,))
            conn.commit()
        except Exception as e:
            logger.error("[overwatch] saving nodes failed: %s", e)
            return 0
    return written


def nodes(cluster='', faulty_only=False, limit=2000):
    # type: (str, bool, int) -> List[Dict]
    """Node inventory for the UI and API."""
    query = ("SELECT cluster, node, state, reason, unreachable, healthy,"
             " reported_by, first_seen, last_seen, COALESCE(ignored, 0) FROM overwatch_nodes")
    conditions, params = [], []
    if cluster:
        conditions.append("cluster = ?")
        params.append(cluster)
    if faulty_only:
        conditions.append("healthy = 0")
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY cluster, healthy, node LIMIT ?"
    params.append(max(1, min(int(limit or 2000), 20000)))

    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(query, params).fetchall()
        except Exception as e:
            logger.error("[overwatch] reading nodes failed: %s", e)
            return []
    return [
        {
            'cluster': r[0], 'uzel': r[1], 'stav': r[2], 'duvod': r[3],
            'nedosazitelny': bool(r[4]), 'zdravy': bool(r[5]),
            'hlasil': r[6], 'prvni_viden': r[7], 'naposledy': r[8],
            'ignorovany': bool(r[9]),
        }
        for r in rows
    ]


def summary():
    # type: () -> Dict
    """Counts per cluster. What fits into the header or a badge."""
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT cluster, COUNT(*), SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END),"
                "       MAX(last_seen) "
                "FROM overwatch_nodes GROUP BY cluster ORDER BY cluster").fetchall()
        except Exception as e:
            logger.error("[overwatch] summary failed: %s", e)
            return {'clustery': [], 'uzlu': 0, 'vadnych': 0}
    clusters = [
        {'cluster': r[0], 'uzlu': int(r[1] or 0), 'vadnych': int(r[2] or 0),
         'naposledy': r[3]}
        for r in rows
    ]
    return {
        'clustery': clusters,
        'uzlu': sum(c['uzlu'] for c in clusters),
        'vadnych': sum(c['vadnych'] for c in clusters),
    }


# The fast pass reports every 5 minutes; three missed reports = the reporter is gone.
REPORTER_OFFLINE_S = 15 * 60


def reporters():
    # type: () -> List[Dict]
    """Overwatch instances, derived from who reports the nodes.

    No table of their own is needed: every node carries `reported_by` and
    `last_seen`, which is refreshed on every report."""
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT reported_by, cluster, MAX(last_seen), COUNT(*), "
                "       SUM(CASE WHEN healthy = 0 THEN 1 ELSE 0 END), "
                "       SUM(CASE WHEN COALESCE(ignored, 0) = 1 THEN 1 ELSE 0 END) "
                "FROM overwatch_nodes WHERE COALESCE(reported_by, '') != '' "
                "GROUP BY reported_by, cluster ORDER BY cluster, reported_by").fetchall()
            # Reporters that send through agent ingest (kind overwatch) appear even
            # without a node inventory; their heartbeat is agents.last_seen.
            agents = {h: ls for h, ls in conn.execute(
                "SELECT hostname, last_seen FROM agents WHERE category='overwatch'").fetchall()}
        except Exception as e:
            logger.error("[overwatch] listing reporters failed: %s", e)
            return []
    now = datetime.now(timezone.utc)
    out = []
    rows = [list(r) for r in rows]
    for r in rows:
        if r[0] in agents and str(agents[r[0]] or '') > str(r[2] or ''):
            r[2] = agents[r[0]]
    known = {r[0] for r in rows}
    rows += [[h, '', ls, 0, 0, 0] for h, ls in sorted(agents.items()) if h not in known]
    # A reporter without a node inventory (scheduler checked on another node)
    # belongs to the same infrastructure as a reporter from its domain.
    def _domain(h):
        return h.split('.', 1)[1].lower() if '.' in h else ''
    cluster_by_domain = {_domain(r[0]): r[1] for r in rows if r[1] and _domain(r[0])}
    for r in rows:
        if not r[1]:
            r[1] = cluster_by_domain.get(_domain(r[0]), '')
    for host, cluster, last_seen, node_count, faulty, ignored_count in rows:
        try:
            t = datetime.fromisoformat(last_seen)
            if t.tzinfo is None:
                t = t.replace(tzinfo=timezone.utc)
            age = (now - t).total_seconds()
        except (TypeError, ValueError):
            age = None
        out.append({'host': host, 'cluster': cluster, 'naposledy': last_seen,
                    'stari_s': int(age) if age is not None else None,
                    'online': age is not None and age < REPORTER_OFFLINE_S,
                    'uzlu': int(node_count or 0), 'vadnych': int(faulty or 0),
                    'ignorovanych': int(ignored_count or 0)})
    return out


def active_finding_keys(cluster, areas):
    # type: (str, List[str]) -> List[str]
    """Keys of active overwatch findings in the given areas.

    Used to close what overwatch stopped reporting. Overwatch sends ONLY faults,
    so a finding disappearing is the only signal that the problem ended.

    Areas are needed because of the two passes: the fast pass must not close the
    slow pass's findings just because it did not mention them. The reporter
    therefore says which areas it evaluated, and closing happens only in those.
    """
    if not cluster or not areas:
        return []
    prefix = "OVERWATCH|%s|" % cluster
    with db_lock:
        try:
            conn = _get_conn()
            rows = conn.execute(
                "SELECT key FROM problems "
                "WHERE status IN ('active', 'validating', 'acknowledged') "
                "AND key LIKE ?", (prefix + '%',)).fetchall()
        except Exception as e:
            logger.error("[overwatch] reading active findings failed: %s", e)
            return []

    result = []
    for r in rows:
        key = r[0]
        rest = key[len(prefix):]
        for o in areas:
            if rest == o or rest.startswith(o + ":"):
                result.append(key)
                break
    return result



# Finding area of a reporter by plugin name (overwatch_* from the scheduler,
# agent_* from agent checks). First match wins.
_AREAS = (
    ("ai", ("overwatch_ai", "agent_ai")),
    ("slurm", ("overwatch_slurm", "overwatch_uzly", "overwatch_node", "overwatch_scheduler", "overwatch_chyby")),
    ("ib", ("overwatch_ib", "agent_infiniband")),
    ("sssd", ("overwatch_sssd",)),
    ("root", ("agent_security_root", "root_monitor")),
    ("disks", ("agent_disk", "agent_mount", "agent_storage", "agent_filesystem", "agent_smart",
               "agent_ssd", "agent_raid", "agent_readonly", "agent_inode")),
    ("services", ("agent_systemd", "agent_service", "overwatch_jednotky")),
    ("network", ("agent_network", "agent_port", "agent_dns", "agent_ntp")),
    ("security", ("agent_security",)),
    ("hardware", ("agent_hw", "agent_temp", "agent_ecc", "agent_kernel", "agent_memory", "agent_oom")),
)


def oblast(plugin):
    p = str(plugin or "").lower()
    for name, prefixes in _AREAS:
        if any(p.startswith(x) for x in prefixes):
            return name
    return "other"


def detail(host, role, lang="cs"):
    """One reporter: state, version, node counts and active findings by area."""
    from . import host_card
    card = host_card.data(host, role)
    hl = next((r for r in reporters() if r["host"].lower() == host.lower()), None)
    from . import finding_text, state
    full = {i.get("key"): i for i in state.get_active_issues()}
    findings = []
    for i in card.get("issues") or []:
        full_issue = full.get(i.get("key")) or {}
        det = full_issue.get("details")
        if isinstance(det, str):
            try:
                det = json.loads(det or "{}")
            except ValueError:
                det = {}
        det = det if isinstance(det, dict) else {}
        if not det.get("code") and isinstance(det.get("details"), dict):
            det = det["details"]
        text = finding_text.text(full_issue.get("last_line") or i.get("text") or "", lang, det.get("code"),
                                det.get("params"), plugin=i.get("plugin"), key=i.get("key"))
        findings.append(dict(i, text=text, oblast=oblast(i.get("plugin"))))
    series = []
    for sr in card.get("series") or []:
        _, names, unit = finding_text.metric_info(host, sr.get("name"))
        name = names[1] if lang == "en" else names[0]
        if sr.get("name") == "agent_cycle_sec":
            name = "agent check cycle" if lang == "en" else "doba cyklu kontrol"
            unit = "s"
        series.append(dict(sr, label=name + (" (%s)" % unit if unit else "")))
    return {"host": host, "reporter": hl, "agent": card.get("agent"),
            "issues": findings, "series": series}


def badge(visible_issues, sees_root):
    # type: (List[Dict], bool) -> Dict
    """Header badge: reporters online/offline and active findings of the
    overwatch hosts, with the worst severity. Uses the same visible issue list
    as the other header counts."""
    from . import user_notify
    hl = reporters()
    hosts = {r["host"].lower() for r in hl}
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    n, worst = 0, None
    for i in visible_issues:
        if str(i.get("host") or "").lower() not in hosts:
            continue
        ch = str(i.get("channel_type") or "").lower()
        if ch == "root" and not sees_root:
            continue
        n += 1
        sev = user_notify.derive_severity(ch, i.get("severity"), i.get("status"))
        if worst is None or rank.get(sev, 9) < rank.get(worst, 9):
            worst = sev
    return {"reporters": len(hl), "offline": sum(1 for r in hl if not r["online"]),
            "units": len({(r["cluster"] or r["host"]).lower() for r in hl}),
            "findings": n, "worst": worst or ""}
