"""Reactions an agent proposes (A18): storage, decisions, and what the server answers back.

The agent holds the plan; the server holds only what a person needs to decide (host, trigger, steps in plain data)
and the decision. Approving does NOT send a plan to the agent: it only says "run the one you proposed, with this id".
So a request to the server can never make an agent run something the agent did not plan itself, and the agent still
applies every one of its own safety checks (protected addresses, never_lock, pause) before it acts.

Status: pending -> approved -> executed / not_run   (the agent reported the outcome)
        pending -> rejected -> closed               (the agent confirmed it dropped the proposal)
        pending -> expired                          (nobody decided in EXPIRE_HOURS)
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from . import state

logger = logging.getLogger("sentinel.chat")
KEY = "AGENT|{host}|agent_reaction_pending"
EXPIRE_HOURS = 48
MAX_PER_REPORT = 20
_ID = re.compile(r"^[0-9a-f]{16}$")
KINDS = ("ai", "persistence")


def _now():
    return datetime.now(timezone.utc)


def _rows(sql, args=()):
    conn = state._get_conn()
    try:
        cur = conn.execute(sql, args)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    finally:
        conn.close()


def _run(sql, args=()):
    with state.db_lock:
        conn = state._get_conn()
        try:
            n = conn.execute(sql, args).rowcount
            conn.commit()
            return n
        finally:
            conn.close()


def _clean(p):
    """A proposal from an agent as it may be stored, or None."""
    if not isinstance(p, dict) or not _ID.match(str(p.get("id", ""))):
        return None
    kind = str(p.get("kind", ""))
    if kind not in KINDS:
        return None
    steps = p.get("steps") if isinstance(p.get("steps"), list) else []
    blob = json.dumps(steps[:20], default=str)
    if len(blob) > 8000:                       # too much to show a person: keep the proposal, drop the detail
        blob = "[]"
    return {"id": p["id"], "kind": kind, "trigger": str(p.get("trigger", ""))[:60], "steps": blob}


def ingest(host, proposals, results):
    """Takes what the agent reported. Returns the answer fields for it."""
    new = 0
    if isinstance(proposals, list):
        for p in proposals[:MAX_PER_REPORT]:
            c = _clean(p)
            if c and _run("INSERT OR IGNORE INTO agent_proposals (host, id, kind, trigger, steps, status, created_at) "
                          "VALUES (?,?,?,?,?, 'pending', ?)", (host, c["id"], c["kind"], c["trigger"], c["steps"], _now().isoformat())):
                new += 1
    received = []
    if isinstance(results, list):
        for r in results[:50]:
            if not isinstance(r, dict) or not _ID.match(str(r.get("id", ""))):
                continue
            row = _rows("SELECT status FROM agent_proposals WHERE host=? AND id=?", (host, r["id"]))
            if row:
                st = row[0]["status"]
                if st == "approved":
                    new_st = "executed" if r.get("executed") else "not_run"
                elif st == "rejected":
                    new_st = "closed"
                else:
                    new_st = None
                if new_st:
                    _run("UPDATE agent_proposals SET status=?, result=? WHERE host=? AND id=?",
                         (new_st, str(r.get("refused") or ("carried out" if r.get("executed") else ""))[:300], host, r["id"]))
            received.append(r["id"])
    cutoff = (_now() - timedelta(hours=EXPIRE_HOURS)).isoformat()
    _run("UPDATE agent_proposals SET status='expired' WHERE status='pending' AND created_at < ?", (cutoff,))
    # a proposal the agent no longer lists (it dropped it itself) is not waiting for anybody
    if isinstance(proposals, list):
        listed = {str(p.get("id")) for p in proposals if isinstance(p, dict)}
        for r in _rows("SELECT id FROM agent_proposals WHERE host=? AND status='pending'", (host,)):
            if r["id"] not in listed:
                _run("UPDATE agent_proposals SET status='expired' WHERE host=? AND id=?", (host, r["id"]))
    sync_finding(host)
    ans = {"approvals": True}
    appr = [r["id"] for r in _rows("SELECT id FROM agent_proposals WHERE host=? AND status='approved'", (host,))]
    rej = [r["id"] for r in _rows("SELECT id FROM agent_proposals WHERE host=? AND status='rejected'", (host,))]
    if appr:
        ans["approved_proposals"] = appr
    if rej:
        ans["rejected_proposals"] = rej
    if received:
        ans["results_received"] = received
    return ans


def sync_finding(host):
    """One finding per host: open while something waits for a decision, closed otherwise."""
    pend = _rows("SELECT id, kind, trigger, steps FROM agent_proposals WHERE host=? AND status='pending' ORDER BY created_at", (host,))
    key = KEY.format(host=host)
    if not pend:
        state.resolve_problem(key, reason="decided")
        return
    parts = []
    for p in pend[:5]:
        try:
            st = json.loads(p["steps"] or "[]")
        except ValueError:
            st = []
        who = ", ".join(sorted({str(s.get("user") or s.get("tool") or s.get("step") or "") for s in st if isinstance(s, dict)} - {""}))
        parts.append(f"{p['trigger']}" + (f" ({who})" if who else ""))
    msg = f"Agent proposes {len(pend)} reaction(s) waiting for approval: {'; '.join(parts)}."
    state.save_problem(key, {"status": "active", "last_line": msg, "channel_type": "agent", "severity": "high", "host": host,
                             "plugin_name": "agent_reaction_pending", "last_seen": _now().isoformat()})


def listing(status=None, limit=200):
    sql = "SELECT host, id, kind, trigger, steps, status, created_at, decided_by, decided_at, result FROM agent_proposals"
    args = []
    if status:
        sql += " WHERE status=?"; args.append(status)
    sql += " ORDER BY created_at DESC LIMIT ?"; args.append(int(limit))
    out = _rows(sql, args)
    for r in out:
        try:
            r["steps"] = json.loads(r["steps"] or "[]")
        except ValueError:
            r["steps"] = []
    return out


def decide(host, pid, decision, user):
    """True when a PENDING proposal was decided now (a second click, or one that expired, changes nothing)."""
    if decision not in ("approve", "reject") or not _ID.match(str(pid)):
        return False
    new = "approved" if decision == "approve" else "rejected"
    n = _run("UPDATE agent_proposals SET status=?, decided_by=?, decided_at=? WHERE host=? AND id=? AND status='pending'",
             (new, str(user)[:80], _now().isoformat(), host, pid))
    if n:
        sync_finding(host)
        logger.info(f"[reaction] {user} {new} proposal {pid} of '{host}'")
    return bool(n)
