"""Self-check of Sentinel's own health: the things that fail quietly until the day they matter.

Complements install_check (is the installation set up safely) and the detector self-check (are the detectors loaded and
getting data): this one watches the databases, the backups and the audit chain, the freshness of the data and of the
integrations, and the process itself.

Each problem is its own finding `SENTINEL|health|<id>` (infra), opened while the problem is there and resolved when it
is gone. It runs every hour next to the other self-checks. The limits are in the `selfcheck` section of the config.
"""
import json
import os
import shutil
import sqlite3
import time
import urllib.request
from datetime import datetime, timezone

from . import config

KEY = "SENTINEL|health"
# id -> default severity (a check can return another one with its detail)
SEVERITY = {
    "disk_low": "medium", "db_large": "low", "wal_large": "medium", "db_integrity": "high",
    "backup_old": "medium", "backup_unverified": "high", "audit_chain": "high",
    "vuln_data_old": "medium", "webhooks_failing": "low", "ai_gateway_down": "medium", "cert_expiring": "medium",
    "process_memory": "low", "process_threads": "low", "process_cpu": "low", "restart_loop": "medium", "queue_stuck": "medium",
    "agent_pending": "high", "agents_unsigned": "low",
}
DEFAULTS = {"disk_warn_pct": 15, "db_size_warn_mb": 4096, "wal_warn_mb": 256, "rss_warn_mb": 3072, "threads_warn": 400, "cpu_warn_pct": 150,
            "restarts_per_day": 5, "cert_days": 14, "queue_stuck_minutes": 30, "integrity_hours": 24, "backup_verify_days": 7}
_last = {"integrity": 0.0, "audit": 0.0, "backup_verify": 0.0}
_verify_cache = {"result": None}                  # the last verdict, kept between the weekly runs so the finding stays open


def _limit(name):
    c = getattr(config, "SELFCHECK", None)
    v = c.get(name) if isinstance(c, dict) else None
    try:
        return float(v) if v is not None else DEFAULTS[name]
    except (TypeError, ValueError):
        return DEFAULTS[name]


def _db_dir():
    from . import state
    return os.path.dirname(state.DB_FILE)


# ── databases ───────────────────────────────────────────────────────────
def _disk():
    u = shutil.disk_usage(_db_dir())
    pct = 100.0 * u.free / u.total if u.total else 100.0
    if pct < _limit("disk_warn_pct"):
        return ("high" if pct < 5 else "medium", "%.1f GB free (%.0f %%) on the disk of the databases" % (u.free / 1e9, pct))


def _db_large():
    from . import state
    base = os.path.splitext(state.DB_FILE)[0]
    names = [state.DB_FILE] + [base + s + ".db" for s in ("_vulns", "_audit", "_notify_log")]
    big = [(os.path.basename(p), os.path.getsize(p)) for p in names if os.path.exists(p) and os.path.getsize(p) > _limit("db_size_warn_mb") * 1048576]
    if big:
        return ("low", ", ".join("%s %.1f GB" % (n, s / 1e9) for n, s in big))


def _wal_large():
    from . import state
    wal = state.DB_FILE + "-wal"
    if os.path.exists(wal) and os.path.getsize(wal) > _limit("wal_warn_mb") * 1048576:
        return ("medium", "the write-ahead log is %.0f MB (it is not being checkpointed)" % (os.path.getsize(wal) / 1048576))


def _db_integrity():
    if time.time() - _last["integrity"] < _limit("integrity_hours") * 3600:
        return None
    _last["integrity"] = time.time()
    from . import state
    c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=60)
    try:
        r = c.execute("PRAGMA quick_check").fetchone()[0]
    finally:
        c.close()
    if r != "ok":
        return ("high", str(r)[:200])


# ── backups and audit ───────────────────────────────────────────────────
def _backup_old():
    b = getattr(config, "BACKUP", None)
    if not (isinstance(b, dict) and b.get("enabled")):
        return None
    from . import backup
    rows = backup.listing()
    every = max(1.0, float(b.get("interval_hours", 24) or 24))
    if not rows:
        return ("medium", "scheduled backups are on, but there is no backup yet")
    newest = datetime.fromisoformat(rows[0]["created"])
    age_h = (datetime.now(timezone.utc) - newest).total_seconds() / 3600
    if age_h > 2 * every + 1:
        return ("medium", "the newest backup is %.0f h old (every %.0f h is set)" % (age_h, every))


MAX_VERIFY_BYTES = 2 * 1024 ** 3


def _backup_unverified():
    """Once a week the newest backup is checked the way a restore would read it (every file's checksum, SQLite integrity_check),
    without touching the live data. A backup that does not verify is worth nothing on the day it is needed."""
    b = getattr(config, "BACKUP", None)
    if not (isinstance(b, dict) and b.get("enabled")):
        return None
    if time.time() - _last["backup_verify"] < _limit("backup_verify_days") * 86400:
        return _verify_cache["result"]
    from . import backup
    rows = backup.listing()
    if not rows or rows[0].get("size", 0) > MAX_VERIFY_BYTES:       # no backup at all is backup_old's business
        _verify_cache["result"] = None
        return None
    _last["backup_verify"] = time.time()
    name = rows[0]["name"]
    r = backup.verify(backup.path_of(name))
    if r.get("ok"):
        _verify_cache["result"] = None
    else:
        bad = [f["name"] + " (" + str(f.get("detail")) + ")" for f in r.get("files", []) if not f.get("ok")]
        _verify_cache["result"] = ("high", "the newest backup %s does not verify: %s" % (name, r.get("error") or ", ".join(bad) or "unknown error"))
    return _verify_cache["result"]


def _audit_chain():
    if time.time() - _last["audit"] < 6 * 3600:
        return None
    _last["audit"] = time.time()
    from . import audit
    r = audit.verify()
    if not r.get("ok"):
        return ("high", "%s (record #%s)" % (r.get("reason") or "broken", r.get("bad_id")))


# ── freshness of data and integrations ──────────────────────────────────
def _vuln_data_old():
    if not getattr(config, "VULN_ENABLED", True):
        return None
    from . import vulndb
    m = vulndb.meta()
    upd = (m or {}).get("updated")
    every = float(getattr(config, "VULN_REFRESH_HOURS", 24) or 24)
    if not upd:
        return ("medium", "the vulnerability data have never been downloaded")
    try:
        age = (datetime.now(timezone.utc) - datetime.strptime(upd, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() / 3600
    except ValueError:
        return None
    if age > 3 * every:
        return ("medium", "the vulnerability data are %.0f h old (refresh every %.0f h)" % (age, every))


def _webhooks_failing():
    from . import state
    c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=30)
    try:
        rows = c.execute("SELECT ok, url FROM webhook_deliveries WHERE created_at > datetime('now', '-6 hours') ORDER BY id DESC LIMIT 20").fetchall()
    finally:
        c.close()
    if len(rows) >= 5 and not any(r[0] for r in rows):
        return ("low", "the last %d outgoing webhook deliveries all failed" % len(rows))


def _ai_gateway_down():
    if not getattr(config, "AI_GATEWAY_ENABLED", False) or not str(getattr(config, "AI_GATEWAY_URL", "")).startswith(("http://", "https://")):
        return None
    base = str(config.AI_GATEWAY_URL).rstrip("/")
    base = base[:-3] if base.endswith("/v1") else base
    try:
        urllib.request.urlopen(base + "/health", timeout=5).read(100)
    except Exception as e:                                   # noqa: BLE001
        return ("medium", "%s does not answer (%s)" % (base, type(e).__name__))


def _cert_expiring():
    path = getattr(config, "HTTPS_CERT_FILE", "")
    if not (getattr(config, "HTTPS_ENABLED", False) and path and os.path.exists(str(path))):
        return None
    try:
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(open(str(path), "rb").read())
        end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    except Exception:                                        # noqa: BLE001 - not a PEM, or no library: say nothing
        return None
    left = (end - datetime.now(timezone.utc)).days
    if left < _limit("cert_days"):
        return ("high" if left < 3 else "medium", "the web certificate %s (%s)" % ("expired" if left < 0 else "expires in %d days" % left, end.date()))


# ── the process ─────────────────────────────────────────────────────────
def _proc_status():
    out = {}
    try:
        for line in open("/proc/self/status"):
            k, _, v = line.partition(":")
            if k in ("VmRSS", "Threads"):
                out[k] = int(v.split()[0])
    except (OSError, ValueError):
        pass
    return out


def _process_memory():
    kb = _proc_status().get("VmRSS")
    if kb and kb / 1024 > _limit("rss_warn_mb"):
        return ("low", "the process holds %.0f MB of memory" % (kb / 1024))


def _process_threads():
    n = _proc_status().get("Threads")
    if n and n > _limit("threads_warn"):
        return ("low", "the process runs %d threads" % n)


_cpu_prev = None


def _process_cpu():
    """CPU share of this process since the previous look (percent of one core); the first look only remembers."""
    global _cpu_prev
    now, t = time.monotonic(), os.times()
    cpu, prev = t.user + t.system, _cpu_prev
    _cpu_prev = (now, cpu)
    if prev and now > prev[0]:
        pct = 100.0 * (cpu - prev[1]) / (now - prev[0])
        if pct > _limit("cpu_warn_pct"):
            return ("low", "the process used %.0f %% of one core since the last check" % pct)


def _starts_file():
    return os.path.join(_db_dir(), "starts.json")


def _read_starts():
    """[(time, version, after_upgrade)] of the last runs; a file written by an older version holds plain times."""
    try:
        raw = json.load(open(_starts_file()))
    except (OSError, ValueError):
        return []
    out = []
    for e in raw if isinstance(raw, list) else []:
        if isinstance(e, (int, float)):
            out.append((float(e), "", False))
        elif isinstance(e, list) and len(e) == 3 and isinstance(e[0], (int, float)):
            out.append((float(e[0]), str(e[1]), bool(e[2])))
    return out


def note_start():
    """Called once at start; keeps the starts of the last two days with the version, so that the restart a deployment
    causes (the version differs from the previous start) is not taken for a restart loop."""
    now = time.time()
    old = [e for e in _read_starts() if now - e[0] < 2 * 86400]
    version = str(getattr(config, "VERSION", ""))
    upgrade = bool(old) and old[-1][1] != "" and old[-1][1] != version
    keep = [list(e) for e in old] + [[now, version, upgrade]]
    try:
        with open(_starts_file(), "w") as f:
            json.dump(keep[-50:], f)
    except OSError:
        pass


def _restart_loop():
    starts = [e for e in _read_starts() if time.time() - e[0] < 86400 and not e[2]]
    if len(starts) >= _limit("restarts_per_day"):
        return ("medium", "%d starts in the last 24 hours" % len(starts))


def _queue_stuck():
    from . import state
    c = sqlite3.connect("file:%s?mode=ro" % state.DB_FILE, uri=True, timeout=30)
    try:
        n = c.execute("SELECT COUNT(*) FROM task_queue WHERE status IN ('pending','processing','running') AND created_at < datetime('now', ?)",
                      ("-%d minutes" % int(_limit("queue_stuck_minutes")),)).fetchone()[0]
    finally:
        c.close()
    if n:
        return ("medium", "%d task(s) have waited or run for more than %d minutes" % (n, _limit("queue_stuck_minutes")))


def _agent_pending():
    from . import state
    names = state.pending_agents()
    if names:
        return ("high", "%d new machine(s) registered themselves and wait for approval: %s" % (len(names), ", ".join(names[:10])))


def _agents_unsigned():
    from . import agent_protocol, state
    if agent_protocol.mode() == "off":
        return None
    unsigned = agent_protocol.unsigned_hosts()
    if not unsigned:
        return None
    # only machines that exist and can sign: Alert and the hardware sensors send the token as it is
    names = [a["hostname"] for a in state.get_all_agents()
             if a["hostname"] in unsigned and a.get("category") not in ("alert", "hw")]
    if names:
        return ("low", "%d machine(s) report without signing their requests: %s" % (len(names), ", ".join(names[:10])))


CHECKS = {
    "disk_low": _disk, "db_large": _db_large, "wal_large": _wal_large, "db_integrity": _db_integrity,
    "backup_old": _backup_old, "backup_unverified": _backup_unverified, "audit_chain": _audit_chain,
    "vuln_data_old": _vuln_data_old, "webhooks_failing": _webhooks_failing, "ai_gateway_down": _ai_gateway_down, "cert_expiring": _cert_expiring,
    "process_memory": _process_memory, "process_threads": _process_threads, "process_cpu": _process_cpu, "restart_loop": _restart_loop, "queue_stuck": _queue_stuck,
    "agent_pending": _agent_pending, "agents_unsigned": _agents_unsigned,
}


def check():
    """The problems found now: {id: (severity, detail)}. A check that itself fails says nothing (the others still run)."""
    if isinstance(getattr(config, "SELFCHECK", None), dict) and config.SELFCHECK.get("enabled") is False:
        return {}
    found = {}
    for cid, fn in CHECKS.items():
        try:
            r = fn()
        except Exception:                                    # noqa: BLE001
            continue
        if r:
            found[cid] = r
    return found


def report():
    """Opens the findings for what is wrong and resolves the others. Returns what was found."""
    from . import state
    found = check()
    for cid in SEVERITY:
        key = "%s|%s" % (KEY, cid)
        if cid in found:
            sev, detail = found[cid]
            state.save_problem(key, {
                "status": "active", "channel_type": "infra", "plugin_name": "sentinel_self_check", "host": "sentinel",
                "severity": sev,
                # matched by finding_text: keep the beginning of the text as it is
                "last_line": "Sentinel health [%s]: %s" % (cid, detail),
            })
            state.set_issue_severity(key, sev)
        else:
            state.resolve_problem(key, reason="fixed")
    return found


def refresh_pending():
    """Opens or closes only the finding about machines waiting for approval, at once (not at the next hourly run)."""
    from . import state
    key = "%s|agent_pending" % KEY
    try:
        found = _agent_pending()
    except Exception:                                        # noqa: BLE001
        return
    if found:
        state.save_problem(key, {"status": "active", "channel_type": "infra", "plugin_name": "sentinel_self_check",
                                 "host": "sentinel", "severity": found[0], "last_line": "Sentinel health [agent_pending]: %s" % found[1]})
        state.set_issue_severity(key, found[0])
    else:
        state.resolve_problem(key, reason="fixed")
