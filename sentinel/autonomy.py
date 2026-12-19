"""Autonomous response — Sentinel intervenes by itself and announces every
intervention in the "autonomy" notification category.

Enabled in config.yaml:

    autonomy:
      enabled: true            # without it nothing runs autonomously and the
                               # "Autonomy" menu is not shown
      updates:
        enabled: true          # security update findings ->
                               # update of all packages (no reboot)
        exclude_hosts: []      # patterns of hosts that are not updated
        cooldown_hours: 6      # one host at most once per this period
        max_hosts_per_run: 10
        batch_delay_s: 120     # collect findings before running the batch

Updates run over SSH (user/key from ssh_execution) by calling
`/usr/local/sbin/sentinel-update` (deploy/sentinel-update), for which the
sentinel user has sudo on the host — nothing else. The result of the whole
batch goes out as one message for all servers.
"""
import fnmatch
import logging
import re
import threading
import time
from datetime import datetime, timezone

from . import config

logger = logging.getLogger("sentinel.autonomy")

UPDATE_CMD = "/usr/local/sbin/sentinel-update"
_SUMMARY_RE = re.compile(r"SENTINEL_UPDATE status=(\S+) upgraded=(\d+) reboot=(\S+) pm=(\S+)")

_queue: set = set()
_queue_lock = threading.Lock()
_batch_timer = None
_running = threading.Lock()


# ── config ──────────────────────────────────────────────────────────────────

def is_enabled() -> bool:
    return bool(getattr(config, "AUTONOMY_ENABLED", False))


def _updates_cfg() -> dict:
    return getattr(config, "AUTONOMY_UPDATES", {}) or {}


def updates_enabled() -> bool:
    return is_enabled() and bool(_updates_cfg().get("enabled", False))


# ── log ─────────────────────────────────────────────────────────────────────

def _conn():
    from .state_base import _get_conn
    return _get_conn()


def write_log(kind: str, host: str, action: str, success: bool, detail: str = "", trigger: str = ""):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO autonomy_log (ts, kind, host, action, success, detail, trigger_key) "
                      "VALUES (?,?,?,?,?,?,?)",
                      (datetime.now(timezone.utc).isoformat(), kind, host, action,
                       1 if success else 0, (detail or "")[-4000:], trigger or ""))
            c.commit()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy log: {e}")


def history(limit: int = 200) -> list:
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT ts, kind, host, action, success, detail, trigger_key "
                             "FROM autonomy_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        finally:
            c.close()
    except Exception:
        return []
    return [{"ts": r[0], "kind": r[1], "host": r[2], "action": r[3], "success": bool(r[4]),
             "detail": r[5], "trigger": r[6]} for r in rows]


def _last_attempt(host: str, kind: str) -> float:
    """Time of the last try (successful or not): a failed update must not be retried at once."""
    try:
        c = _conn()
        try:
            r = c.execute("SELECT ts FROM autonomy_log WHERE host=? AND kind=? ORDER BY id DESC LIMIT 1", (host, kind)).fetchone()
        finally:
            c.close()
        return datetime.fromisoformat(r[0]).timestamp() if r else 0.0
    except Exception:
        return 0.0


def host_offline(host: str) -> bool:
    """The agent of the machine has not reported within its heartbeat timeout (a machine that is switched on only
    now and then). Unknown machines count as reachable: the SSH attempt decides."""
    try:
        from . import state
        c = state._get_conn()
        try:
            r = c.execute("SELECT last_seen, heartbeat_timeout FROM agents WHERE hostname=?", (host,)).fetchone()
        finally:
            c.close()
        if not r or not r[0]:
            return False
        seen = datetime.fromisoformat(str(r[0]).replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=timezone.utc)
        limit = float(r[1] or getattr(config, "AGENT_HEARTBEAT_TIMEOUT", 180) or 180)
        return (datetime.now(timezone.utc) - seen).total_seconds() > limit
    except Exception:
        return False


_UNREACHABLE = ("No route to host", "Connection timed out", "Connection refused", "Network is unreachable",
                "Could not resolve hostname", "Connection reset", "Operation timed out")


def unreachable(out: str) -> bool:
    return any(x in (out or "") for x in _UNREACHABLE)


def readable_reason(out: str, status: str = "") -> str:
    """One readable line instead of the raw STDERR of ssh."""
    o = out or ""
    if unreachable(o):
        return "stroj není dosažitelný (vypnutý nebo mimo síť)"
    if "Permission denied" in o:
        return "SSH přihlášení bylo odmítnuto (klíč účtu sentinel)"
    if "timed out" in o.lower() or status == "exception":
        return "příkaz neskončil včas nebo selhal"
    last = [l for l in o.strip().splitlines() if l.strip()][-1:] or [""]
    return last[0].replace("STDERR:", "").strip()[:120] or (status or "neznámá chyba")


def _last_success(host: str, kind: str) -> float:
    try:
        c = _conn()
        try:
            r = c.execute("SELECT ts FROM autonomy_log WHERE host=? AND kind=? AND success=1 "
                          "ORDER BY id DESC LIMIT 1", (host, kind)).fetchone()
        finally:
            c.close()
        return datetime.fromisoformat(r[0]).timestamp() if r else 0.0
    except Exception:
        return 0.0


# ── updates ─────────────────────────────────────────────────────────────────

def is_update_finding(key: str, plugin: str) -> bool:
    return (key or "").startswith("SEC_UPDATE|") or \
        (plugin or "").lower() == "agent_security_vulnerability_scan"


def schedule_update(host: str, trigger: str = "") -> bool:
    """Adds a host to the batch. Returns True if it was added."""
    global _batch_timer
    if not updates_enabled() or not host:
        return False
    if any(fnmatch.fnmatch(host.lower(), str(v).lower()) for v in _updates_cfg().get("exclude_hosts") or []):
        logger.info(f"autonomy: {host} is excluded from updates")
        return False
    cooldown = float(_updates_cfg().get("cooldown_hours", 6)) * 3600
    if time.time() - _last_success(host, "update") < cooldown:
        return False
    with _queue_lock:
        _queue.add((host, trigger))
        if _batch_timer is None:
            _batch_timer = threading.Timer(float(_updates_cfg().get("batch_delay_s", 120)), run_batch)
            _batch_timer.daemon = True
            _batch_timer.start()
    return True


def schedule_from_active() -> int:
    """After startup: active update findings (created before autonomy was
    enabled) are added to the batch. Returns the number of hosts."""
    if not updates_enabled():
        return 0
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT key, host, details FROM problems WHERE status='active' AND "
                             "(key LIKE 'SEC_UPDATE|%' OR key LIKE 'AGENT|%|agent_security_vulnerability_scan')"
                             ).fetchall()
        finally:
            c.close()
    except Exception as e:
        logger.error(f"autonomy: loading active findings: {e}")
        return 0
    n = 0
    for key, host, _ in rows:
        host = host or (key.split("|")[1] if key.count("|") >= 1 else "")
        n += 1 if schedule_update(host, trigger=key) else 0
    return n


def _parse_summary(out: str) -> dict:
    m = None
    for m in _SUMMARY_RE.finditer(out or ""):
        pass
    if not m:
        return {"status": "unknown", "upgraded": 0, "reboot": False, "pm": "?"}
    return {"status": m.group(1), "upgraded": int(m.group(2)),
            "reboot": m.group(3) == "yes", "pm": m.group(4)}


def update_host(host: str) -> dict:
    from . import actions
    ok, out = actions.run_ssh_command_real(host, UPDATE_CMD, timeout=1800, internal=True, node=host)
    r = _parse_summary(out)
    r["ok"] = bool(ok) and r["status"] == "ok"
    r["host"] = host
    r["out"] = out or ""
    return r


def run_batch() -> list:
    """Updates the queued hosts one by one and sends ONE summary message."""
    global _batch_timer
    with _queue_lock:
        items = sorted(_queue)
        _queue.clear()
        _batch_timer = None
    if not items or not updates_enabled():
        return []
    results = []
    deferred = []
    with _running:
        hosts = {}
        for h, t in items:
            hosts.setdefault(h, t)
        cap = int(_updates_cfg().get("max_hosts_per_run", 10))
        cooldown = float(_updates_cfg().get("cooldown_hours", 6)) * 3600
        order = list(hosts.items())
        for i, (host, trig) in enumerate(order):
            # The interval is checked right before running too: the host may have been
            # queued twice (two findings) or updated by the previous batch.
            if time.time() - _last_success(host, "update") < cooldown:
                continue
            # A machine that is off is not tried at all (no message), and a failed try waits
            # `failure_cooldown_hours` (default 12) before the next one.
            if host_offline(host):
                continue
            if time.time() - _last_attempt(host, "update") < float(_updates_cfg().get("failure_cooldown_hours", 12)) * 3600:
                continue
            if len([r for r in results]) >= cap:
                deferred = order[i:]
                break
            try:
                r = update_host(host)
            except Exception as e:
                r = {"ok": False, "host": host, "status": "exception", "upgraded": 0,
                     "reboot": False, "out": str(e)}
            write_log("update", host, UPDATE_CMD, r["ok"],
                  f"status={r['status']} upgraded={r['upgraded']} reboot={r['reboot']}\n{r['out'][-3000:]}",
                  trig)
            if not r["ok"] and unreachable(r.get("out")):
                continue            # went off while we tried: logged, but no message about a machine that is simply off
            results.append(r)
    _announce_batch(results, deferred_count=len(deferred))
    # Deferred hosts (over the batch cap) go into the next batch — they used to be lost.
    for host, trig in deferred:
        schedule_update(host, trigger=trig)
    return results


def _announce_batch(results: list, deferred_count: int = 0) -> None:
    if not results:
        return
    ok = [r for r in results if r["ok"]]
    failed = [r for r in results if not r["ok"]]
    restart = [r["host"] for r in results if r.get("reboot")]
    lines = []
    for r in ok:
        lines.append(f"✓ {r['host']}: {r['upgraded']} balíčků" + (" · chce restart" if r.get("reboot") else ""))
    for r in failed:
        lines.append(f"✗ {r['host']}: {readable_reason(r.get('out'), r.get('status'))}")
    if restart:
        lines.append(f"Restart (neprovádí se automaticky): {', '.join(restart)}")
    if deferred_count:
        lines.append(f"Odloženo do další dávky: {deferred_count}")
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_update_{int(time.time())}", "autonomy",
                    ", ".join(r["host"] for r in results[:5]), "\n".join(lines),
                    severity="high" if failed else "medium",
                    title=f"🤖 [{instance}] Autonomie: aktualizace {len(ok)}/{len(results)} serverů")


def announce_action(host: str, action: str, success: bool, detail: str = "", trigger: str = "") -> None:
    """Another autonomous intervention (e.g. a service restart) — log entry + notification."""
    write_log("remediation", host, action, success, detail, trigger)
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    from . import notifier
    notifier.notify(f"autonomy_rem_{trigger or host}_{int(time.time())}", "autonomy", host,
                    f"{'✓' if success else '✗'} {action}" + (f" — {detail[:200]}" if detail and not success else ""),
                    severity="medium" if success else "high",
                    title=f"🤖 [{instance}] Autonomie: {host}")
