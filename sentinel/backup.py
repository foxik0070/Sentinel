"""Backups of Sentinel's databases (and optionally its config), listed and made from the UI.

A backup is one .tar.gz holding a consistent copy of each SQLite file (taken with SQLite's online backup API, so the
service keeps running), plus manifest.json with the sha256 of every member. Restoring is deliberately NOT done from
inside the running service (the databases are open, in WAL mode, with a permanent keeper connection): stop the service
and run `python -m sentinel --restore-backup FILE`, which verifies the archive first and keeps the replaced files as
`*.pre-restore`.

The config is left out unless `backup.include_config` is true: it holds secrets, and the archive is then as sensitive
as the config itself.
"""
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone

logger = logging.getLogger("sentinel.backup")
_lock = threading.Lock()
NAME_RE = re.compile(r"^sentinel_backup_\d{8}_\d{6}\.tar\.gz$")


def _cfg():
    from . import config
    d = getattr(config, "BACKUP", None)
    return d if isinstance(d, dict) else {}


def directory():
    from . import state
    d = _cfg().get("dir") or os.path.join(os.path.dirname(state.DB_FILE), "backups")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _members():
    """(archive name, live file) of every database that exists."""
    from . import state
    base = os.path.splitext(state.DB_FILE)[0]
    out = [("sentinel_state.db", state.DB_FILE)]
    for suffix in ("_vulns", "_audit", "_notify_log"):
        if os.path.exists(base + suffix + ".db"):
            out.append(("sentinel_state%s.db" % suffix, base + suffix + ".db"))
    return [(n, p) for n, p in out if os.path.exists(p)]


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def create(include_config=None):
    """Writes a new backup and applies `keep`. -> its file name."""
    from . import config
    if include_config is None:
        include_config = bool(_cfg().get("include_config"))
    name = "sentinel_backup_%s.tar.gz" % datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = os.path.join(directory(), name)
    with _lock, tempfile.TemporaryDirectory(dir=directory()) as tmp:
        files = []
        for arc, src in _members():
            copy = os.path.join(tmp, arc)
            s, d = sqlite3.connect(src, timeout=60), sqlite3.connect(copy)
            try:
                s.backup(d)
            finally:
                d.close(); s.close()
            files.append((arc, copy))
        if include_config and os.path.exists(str(config.CONFIG_PATH)):
            cp = os.path.join(tmp, "config.yaml")
            shutil.copyfile(str(config.CONFIG_PATH), cp)
            files.append(("config.yaml", cp))
        manifest = {"version": config.VERSION, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "files": {arc: _sha(p) for arc, p in files}}
        part = dest + ".part"
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            blob = json.dumps(manifest, indent=1).encode()
            ti = tarfile.TarInfo("manifest.json"); ti.size = len(blob); ti.mtime = int(time.time())
            tar.addfile(ti, io.BytesIO(blob))
            for arc, p in files:
                tar.add(p, arcname=arc)
        os.replace(part, dest)
    prune()
    logger.info("backup written: %s", name)
    return name


def prune():
    keep = max(1, int(_cfg().get("keep", 7) or 7))
    names = sorted((n for n in os.listdir(directory()) if NAME_RE.match(n)), reverse=True)
    for n in names[keep:]:
        try:
            os.unlink(os.path.join(directory(), n))
        except OSError:
            pass


def listing():
    d = directory()
    rows = []
    for n in sorted((n for n in os.listdir(d) if NAME_RE.match(n)), reverse=True):
        st = os.stat(os.path.join(d, n))
        rows.append({"name": n, "size": st.st_size, "created": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds")})
    return rows


def path_of(name):
    """Full path of a backup by name; None for anything that is not one of ours (no path tricks)."""
    if not NAME_RE.match(name or ""):
        return None
    p = os.path.join(directory(), name)
    return p if os.path.isfile(p) else None


def delete(name):
    p = path_of(name)
    if not p:
        return False
    os.unlink(p)
    return True


def verify(path):
    """Checks the archive without touching the live data: every member's sha256 and SQLite's integrity_check.
    -> {ok, version, created, files:[{name, ok, detail}]}"""
    res = {"ok": False, "version": "", "created": "", "files": []}
    try:
        with tempfile.TemporaryDirectory() as tmp, tarfile.open(path, "r:gz") as tar:
            names = tar.getnames()
            if "manifest.json" not in names or any(n.startswith("/") or ".." in n.split("/") for n in names):
                res["error"] = "not a Sentinel backup"
                return res
            manifest = json.loads(tar.extractfile("manifest.json").read())
            res["version"], res["created"] = manifest.get("version", ""), manifest.get("created", "")
            good = True
            for arc, want in manifest.get("files", {}).items():
                if arc not in names or "/" in arc:
                    res["files"].append({"name": arc, "ok": False, "detail": "missing"}); good = False; continue
                out = os.path.join(tmp, arc)
                with open(out, "wb") as f:
                    shutil.copyfileobj(tar.extractfile(arc), f)
                ok, detail = _sha(out) == want, "sha256"
                if ok:
                    detail = "ok"
                else:
                    detail = "checksum differs"
                if ok and arc.endswith(".db"):
                    c = sqlite3.connect(out)
                    try:
                        r = c.execute("PRAGMA integrity_check").fetchone()[0]
                    finally:
                        c.close()
                    ok, detail = r == "ok", "ok" if r == "ok" else r
                good = good and ok
                res["files"].append({"name": arc, "ok": ok, "detail": detail})
            res["ok"] = good and bool(res["files"])
    except Exception as e:                      # noqa: BLE001
        res["error"] = str(e)
    return res


def restore(path, target_dir=None):
    """Offline restore. The caller must have stopped the service. -> list of restored files."""
    from . import state
    v = verify(path)
    if not v["ok"]:
        raise ValueError("the backup does not verify: %s" % (v.get("error") or [f for f in v["files"] if not f["ok"]]))
    target = target_dir or os.path.dirname(state.DB_FILE)
    base = os.path.splitext(os.path.basename(state.DB_FILE))[0]
    done = []
    with tarfile.open(path, "r:gz") as tar:
        for arc in json.loads(tar.extractfile("manifest.json").read())["files"]:
            if not arc.endswith(".db"):
                continue                         # a config in the archive is restored by hand, never silently
            dest = os.path.join(target, arc.replace("sentinel_state", base, 1))
            if os.path.exists(dest):
                os.replace(dest, dest + ".pre-restore")
            for ext in ("-wal", "-shm"):
                if os.path.exists(dest + ext):
                    os.replace(dest + ext, dest + ext + ".pre-restore")
            with open(dest, "wb") as f:
                shutil.copyfileobj(tar.extractfile(arc), f)
            os.chmod(dest, 0o600)
            done.append(dest)
    return done


def run_if_due():
    """Hourly hook: a scheduled backup when `backup.enabled` and the newest one is older than `interval_hours`."""
    c = _cfg()
    if not c.get("enabled"):
        return None
    rows = listing()
    age_h = 1e9
    if rows:
        age_h = (time.time() - os.stat(os.path.join(directory(), rows[0]["name"])).st_mtime) / 3600
    if age_h >= max(1, float(c.get("interval_hours", 24) or 24)):
        return create()
    return None


# Retention overview: (label key, table, date column, config attribute or fixed days, database)
RETENTION = (
    ("telemetry", "telemetry", "timestamp", "DB_RETENTION_DAYS"),
    ("problems", "problems", "last_seen", "PROBLEM_RETENTION_DAYS"),
    ("issue_history", "issue_history", "resolved_at", "ISSUE_HISTORY_RETENTION_DAYS"),
    ("ai_audit", "ai_audit", "created_at", 90),
    ("api_audit", "api_audit", "ts", "API_AUDIT_RETENTION_DAYS"),
    ("root_audit", "root_audit", "connected_at", 30),
)


# Overview key -> config key the window may change (superadmin; written to config.yaml by /api/config/update)
EDITABLE = {"telemetry": "db_retention_days", "problems": "problem_retention_days", "issue_history": "issue_history_retention_days"}


def retention_overview():
    from . import config, state
    out = []
    c = sqlite3.connect(state.DB_FILE, timeout=30)
    try:
        for key, table, col, days in RETENTION:
            d = days if isinstance(days, int) else getattr(config, days, None)
            try:
                n, oldest = c.execute("SELECT COUNT(*), MIN(%s) FROM %s" % (col, table)).fetchone()
            except sqlite3.Error:
                continue
            out.append({"key": key, "table": table, "days": d, "configurable": key in EDITABLE,
                        "config_key": None if isinstance(days, int) else EDITABLE.get(key, "api_audit.retention_days"), "rows": n, "oldest": oldest or ""})
    finally:
        c.close()
    return out
