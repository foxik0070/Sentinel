"""Offline vulnerability data (OSV advisories, CISA KEV, EPSS) and matching of package inventories against it.

The data lives in its OWN SQLite file next to the state database (like notify_log): an import writes hundreds of
thousands of rows and must never compete with the state database for its write lock. Importing runs in a background
thread with its own connection, one transaction per ecosystem, so readers always see a complete data set.

Matching rules:
  - an advisory affects a package when installed >= introduced (or introduced is 0) and installed < fixed;
  - a range with no fixed version means "affected, no fix yet";
  - rpm names are binary names, deb names are SOURCE names (the inventory carries the source package and version);
  - only the RUNNING kernel is judged, and kernel headers are never matched.
"""
import csv
import gzip
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
import urllib.request
import zipfile

from . import vercmp

USER_AGENT = "sentinel-vuln-sync"
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
OSV_API = "https://api.osv.dev"
_lock = threading.Lock()
_status = {"running": False, "last": None, "error": "", "progress": ""}
_SKIP_ID = re.compile(r'^(RHBA|RHEA|ALBA|ALEA|RLBA|RLEA)-')          # bug-fix and enhancement advisories
_SEV = re.compile(r'^(Critical|Important|Moderate|Low)\b', re.I)
_KERNEL_BIN = re.compile(r'^(kernel|kernel-(core|modules|modules-core|modules-extra|rt|rt-core|rt-modules|debug|debug-core|debug-modules|uek.*))$')
_NEVER = re.compile(r'^(linux-headers|linux-libc-dev|linux-kbuild|linux-source|kernel-headers|kernel-devel|kernel-tools|kernel-doc|kernel-srpm)')


def path():
    from . import state
    return os.path.splitext(state.DB_FILE)[0] + "_vulns.db"


def _conn():
    c = sqlite3.connect(path(), timeout=30)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA synchronous=NORMAL")
    c.execute("CREATE TABLE IF NOT EXISTS adv (id TEXT PRIMARY KEY, summary TEXT, severity TEXT, published TEXT, cves TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS adv_pkg (eco TEXT, pkg TEXT, adv TEXT, introduced TEXT, fixed TEXT, sev TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_adv_pkg2 ON adv_pkg(pkg, eco)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_adv_pkg_adv ON adv_pkg(adv)")
    c.execute("CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, ransomware INTEGER, name TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL, pct REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS cve_text (id TEXT PRIMARY KEY, details TEXT, refs TEXT, aliases TEXT, source TEXT, fetched TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS inventory (host TEXT PRIMARY KEY, os_id TEXT, os_version TEXT, kernel TEXT, kind TEXT, "
              "hash TEXT, packages INTEGER, updated TEXT, seen TEXT, items TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS host_vulns (host TEXT, cve TEXT, advisory TEXT, package TEXT, installed TEXT, fixed TEXT, "
              "severity TEXT, kev INTEGER, ransomware INTEGER, epss REAL, summary TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_host_vulns ON host_vulns(host)")
    c.execute("CREATE TABLE IF NOT EXISTS posture (host TEXT PRIMARY KEY, hash TEXT, updated TEXT, seen TEXT, data TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS posture_flags (host TEXT PRIMARY KEY, flags TEXT, updated TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS posture_history (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, ts TEXT, added TEXT, removed TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_posture_history ON posture_history(host, id)")
    c.execute("CREATE TABLE IF NOT EXISTS risk_accepted (host TEXT, flag TEXT, note TEXT, until TEXT, by TEXT, created TEXT, PRIMARY KEY (host, flag))")
    return c


# ── which ecosystem a host belongs to ───────────────────────────────────────────
def ecosystem_for(os_id, os_version):
    """-> (kind, ecosystem pattern) or None. The pattern is used with LIKE ('%' as the repository suffix)."""
    oid = str(os_id or "").lower()
    ver = str(os_version or "")
    major = re.match(r'(\d+)', ver)
    major = major.group(1) if major else ""
    if oid == "debian" and major:
        return "deb", "Debian:%s" % major
    if oid == "ubuntu":
        m = re.match(r'(\d+\.\d+)', ver)
        if m:
            return "deb", "Ubuntu:%s:LTS" % m.group(1)
    if oid == "rocky" and major:
        return "rpm", "Rocky Linux:%s" % major
    if oid in ("rhel", "redhat") and major:
        return "rpm", "Red Hat:enterprise_linux:%s::%%" % major
    if oid == "almalinux" and major:
        return "rpm", "AlmaLinux:%s" % major
    return None


def _zip_name(eco):
    """OSV download file for an ecosystem string."""
    if eco.startswith("Debian:") or eco.startswith("Ubuntu:"):
        return eco
    if eco.startswith("Rocky"):
        return "Rocky Linux"
    if eco.startswith("AlmaLinux"):
        return "AlmaLinux"
    if eco.startswith("Red Hat"):
        return "Red Hat"
    return eco


# ── import ──────────────────────────────────────────────────────────────────────
def _cves(d):
    out = []
    for k in ("aliases", "related", "upstream"):
        out += [x for x in (d.get(k) or []) if isinstance(x, str) and x.startswith("CVE-")]
    if str(d.get("id", "")).startswith("CVE-"):
        out.append(d["id"])
    return sorted(set(out))


_CVSS3 = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
          "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0.0}}


def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def cvss3_score(vector):
    """Base score of a CVSS 3.0/3.1 vector, or None (CVSS 4 and malformed vectors are not judged)."""
    try:
        parts = dict(p.split(":", 1) for p in str(vector).split("/")[1:])
        if not str(vector).startswith(("CVSS:3.0/", "CVSS:3.1/")):
            return None
        changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[parts["PR"]]
        iss = 1 - (1 - _CVSS3["C"][parts["C"]]) * (1 - _CVSS3["C"][parts["I"]]) * (1 - _CVSS3["C"][parts["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _CVSS3["AV"][parts["AV"]] * _CVSS3["AC"][parts["AC"]] * pr * _CVSS3["UI"][parts["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10))
    except (KeyError, ValueError, IndexError):
        return None


def cvss_severity(d):
    """critical / high / medium / low from the CVSS 3.x vector of a record (the highest of several), or ''."""
    best = None
    for sv in d.get("severity") or []:
        if isinstance(sv, dict) and str(sv.get("type", "")).upper().startswith("CVSS_V3"):
            sc = cvss3_score(sv.get("score"))
            if sc is not None and (best is None or sc > best):
                best = sc
    if best is None or best <= 0:
        return ""
    return "critical" if best >= 9 else "high" if best >= 7 else "medium" if best >= 4 else "low"


def _severity(d):
    m = _SEV.match(str(d.get("summary") or ""))
    if m:
        return m.group(1).lower()
    ds = d.get("database_specific") or {}
    s = str(ds.get("severity") or ds.get("urgency") or "").lower()
    if s in ("critical", "high", "important", "medium", "moderate", "low"):
        return s
    return cvss_severity(d)


def _ranges(aff):
    """(introduced, fixed|None) pairs of one affected entry."""
    out = []
    for r in aff.get("ranges") or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        intro = None
        for ev in r.get("events") or []:
            if "introduced" in ev:
                intro = str(ev["introduced"])
            elif "fixed" in ev and intro is not None:
                out.append((intro, str(ev["fixed"]))); intro = None
        if intro is not None:
            out.append((intro, None))
    return out


def parse_record(d, wanted):
    """OSV record -> (adv row, [adv_pkg rows]) for the wanted ecosystems, or None."""
    if not isinstance(d, dict) or _SKIP_ID.match(str(d.get("id", ""))):
        return None
    cves = _cves(d)
    if not cves:
        return None
    rows = []
    for aff in d.get("affected") or []:
        pkg = aff.get("package") or {}
        eco, name = str(pkg.get("ecosystem") or ""), pkg.get("name")
        if not name or not wanted(eco):
            continue
        urgency = str((aff.get("ecosystem_specific") or {}).get("urgency") or "").lower()     # Debian rates per release
        if urgency in ("", "not yet assigned", "end-of-life"):
            urgency = cvss_severity(d)                    # no rating of the distribution: the CVSS score decides
        for intro, fixed in _ranges(aff):
            rows.append((eco, name, d["id"], intro, fixed, urgency))
    if not rows:
        return None
    return (d["id"], str(d.get("summary") or "")[:200], _severity(d), str(d.get("published") or "")[:10], ",".join(cves)), rows


def import_zip(zpath, wanted, replace_eco):
    """Streams one OSV zip into the database. `replace_eco(eco)` says which ecosystems this zip replaces."""
    seen_eco, adv_rows, pkg_rows = set(), [], []
    with zipfile.ZipFile(zpath) as z:
        for nm in z.namelist():
            if not nm.endswith(".json"):
                continue
            try:
                rec = parse_record(json.loads(z.read(nm)), wanted)
            except (ValueError, KeyError):
                continue
            if rec:
                adv_rows.append(rec[0]); pkg_rows.extend(rec[1])
                seen_eco.update(r[0] for r in rec[1])
    c = _conn()
    try:
        with c:                                                       # ONE transaction: readers never see half a data set
            for eco in seen_eco:
                c.execute("DELETE FROM adv_pkg WHERE eco = ?", (eco,))
            c.executemany("INSERT OR REPLACE INTO adv VALUES (?,?,?,?,?)", adv_rows)
            c.executemany("INSERT INTO adv_pkg VALUES (?,?,?,?,?,?)", pkg_rows)
            c.execute("DELETE FROM adv WHERE id NOT IN (SELECT DISTINCT adv FROM adv_pkg)")
    finally:
        c.close()
    return len(adv_rows), len(pkg_rows)


def import_kev(data):
    j = json.loads(data) if not isinstance(data, dict) else data
    rows = [(v["cveID"], v.get("dateAdded", ""), 1 if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known" else 0,
             str(v.get("vulnerabilityName", ""))[:120]) for v in j.get("vulnerabilities", []) if v.get("cveID")]
    c = _conn()
    try:
        with c:
            c.execute("DELETE FROM kev")
            c.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?)", rows)
    finally:
        c.close()
    return len(rows)


def import_epss(raw):
    """CSV (optionally gzipped) with `#model_version` comment line, header cve,epss,percentile."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    lines = [l for l in raw.decode("utf-8", "replace").splitlines() if l and not l.startswith("#")]
    rows = []
    for r in csv.DictReader(lines):
        try:
            rows.append((r["cve"], float(r["epss"]), float(r["percentile"])))
        except (KeyError, ValueError):
            continue
    c = _conn()
    try:
        with c:
            c.execute("DELETE FROM epss")
            c.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", rows)
    finally:
        c.close()
    return len(rows)


def _download(url, dest, timeout=300):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:     # redirects are followed
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            f.write(b)


def status():
    return dict(_status)


def meta():
    c = _conn()
    try:
        m = dict(c.execute("SELECT k, v FROM meta").fetchall())
        m["advisories"] = c.execute("SELECT COUNT(*) FROM adv").fetchone()[0]
        m["kev"] = c.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
        m["epss"] = c.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
        return m
    finally:
        c.close()


def refresh(ecosystems, urls=None, kev=True, epss=True):
    """Downloads and imports data for the given ecosystem patterns. Blocking: call from a background thread."""
    urls = urls or {}
    if not _lock.acquire(blocking=False):
        return False
    _status.update(running=True, error="")
    try:
        wanted_pats = [e.replace("%", "") for e in ecosystems]
        wanted = lambda eco: any(eco.startswith(p) for p in wanted_pats)             # noqa: E731
        zips = {}
        for e in ecosystems:
            zips.setdefault(_zip_name(e.replace("%", "").rstrip(":")), []).append(e)
        done = []
        for zname in zips:
            _status["progress"] = zname
            base = (urls.get("osv_base") or OSV_BASE).rstrip("/")
            with tempfile.TemporaryDirectory() as td:
                zp = os.path.join(td, "x.zip")
                _download("%s/%s/all.zip" % (base, urllib.request.quote(zname)), zp)
                a, p = import_zip(zp, wanted, None)
                done.append("%s: %d advisories" % (zname, a))
        if kev:
            _status["progress"] = "kev"
            req = urllib.request.Request(urls.get("kev_url") or KEV_URL, headers={"User-Agent": USER_AGENT})
            done.append("kev: %d" % import_kev(urllib.request.urlopen(req, timeout=120).read()))
        if epss:
            _status["progress"] = "epss"
            req = urllib.request.Request(urls.get("epss_url") or EPSS_URL, headers={"User-Agent": USER_AGENT})
            done.append("epss: %d" % import_epss(urllib.request.urlopen(req, timeout=300).read()))
        import datetime
        c = _conn()
        try:
            with c:
                c.execute("INSERT OR REPLACE INTO meta VALUES ('updated', ?)", (datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z",))
                c.execute("INSERT OR REPLACE INTO meta VALUES ('ecosystems', ?)", (",".join(ecosystems),))
                c.execute("INSERT OR REPLACE INTO meta VALUES ('schema', ?)", (SCHEMA,))
        finally:
            c.close()
        _status["last"] = "; ".join(done)
        return True
    except Exception as e:                                           # noqa: BLE001 - reported in the status, never fatal
        _status["error"] = "%s: %s" % (type(e).__name__, str(e)[:200])
        return False
    finally:
        _status.update(running=False, progress="")
        _lock.release()


def _module_applies(installed, fixed):
    """RHEL 8 module packages share names with ordinary ones, and each module stream has its own advisories.
    The inventory does not say which stream is installed, so an advisory fixed in a MODULE build applies only to a
    module build with the same leading version number; anything else would flag every plain package of that name
    against another stream's fix. (Streams that differ only in the second number, perl 5.26 and 5.30, are not told apart:
    a few false positives are accepted over missing a fix.)"""
    if ".module+" not in fixed and ".module_" not in fixed:
        return True
    if ".module+" not in installed and ".module_" not in installed:
        return False
    series = lambda v: re.findall(r"\d+", vercmp.split_evr(v)[1])[:1]          # noqa: E731
    return series(installed) == series(fixed)


# ── matching ────────────────────────────────────────────────────────────────────
def _running_kernel_pkg(items, kernel):
    """Names of installed kernel packages that are NOT the running one (to be skipped)."""
    skip = set()
    if not kernel:
        return skip
    k = re.sub(r'\.(x86_64|aarch64|ppc64le|s390x|i686|noarch)$', '', kernel)
    for it in items:
        name, ver = it[0], it[1]
        if it[0].startswith("linux-image-") or it[0].startswith("linux-modules"):
            if k not in name:
                skip.add((name, ver))
        elif _KERNEL_BIN.match(name):
            if k not in ver and ver not in k:
                skip.add((name, ver))
    return skip


def match(items, os_id, os_version, kernel=""):
    """Inventory items [name, version, arch, source, source_version] -> list of findings.

    Each finding: {cve, advisory, package, installed, fixed (None = no fix yet), severity, kev, ransomware, epss}.
    """
    eco = ecosystem_for(os_id, os_version)
    if not eco or not os.path.exists(path()):
        return []
    kind, pattern = eco
    skip = _running_kernel_pkg(items, kernel)
    lo = pattern.replace("%", "")                       # a prefix range uses the index, LIKE would scan the table
    hi = lo + ("\uffff" if "%" in pattern else "\x00")
    c = _conn()
    try:
        out, seen = [], set()
        for it in items:
            name, ver = it[0], it[1]
            if (name, ver) in skip or _NEVER.match(name):
                continue
            src = (it[3] if kind == "deb" and len(it) > 3 and it[3] else name)
            sver = (it[4] if kind == "deb" and len(it) > 4 and it[4] else ver)
            key = (src, sver)
            if key in seen:
                continue
            seen.add(key)
            for adv, intro, fixed, summary, sev, cves, apkg in c.execute(
                    "SELECT p.adv, p.introduced, p.fixed, a.summary, COALESCE(NULLIF(p.sev, ''), a.severity), a.cves, p.pkg FROM adv_pkg p JOIN adv a ON a.id = p.adv "
                    "WHERE p.eco >= ? AND p.eco < ? AND p.pkg = ?", (lo, hi, src)):
                if intro and intro != "0" and vercmp.compare(kind, sver, intro) < 0:
                    continue
                if fixed is not None and vercmp.compare(kind, sver, fixed) >= 0:
                    continue
                if kind == "rpm" and fixed and not _module_applies(sver, fixed):
                    continue
                for cve in cves.split(","):
                    out.append({"cve": cve, "advisory": adv, "package": src, "installed": sver, "fixed": fixed,
                                "severity": sev, "summary": summary})
        # one entry per (cve, package): several advisories (repository streams) must not repeat it
        best = {}
        for f in out:
            k = (f["cve"], "kernel" if _KERNEL_BIN.match(f["package"]) else f["package"])
            if k not in best or (f["fixed"] and (not best[k]["fixed"] or vercmp.compare(kind, f["fixed"], best[k]["fixed"]) > 0)):
                best[k] = f
        res = list(best.values())
        ids = [f["cve"] for f in res]
        kev, epss = {}, {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            q = ",".join("?" * len(chunk))
            kev.update({r[0]: r[1] for r in c.execute("SELECT cve, ransomware FROM kev WHERE cve IN (%s)" % q, chunk)})
            epss.update({r[0]: r[1] for r in c.execute("SELECT cve, score FROM epss WHERE cve IN (%s)" % q, chunk)})
        for f in res:
            f["kev"] = f["cve"] in kev
            f["ransomware"] = bool(kev.get(f["cve"]))
            f["epss"] = epss.get(f["cve"])
        return res
    finally:
        c.close()


# ── inventories and their results ───────────────────────────────────────────────
MAX_ITEMS = 20000
_SEV_RANK = {"critical": 4, "high": 3, "important": 3, "medium": 2, "moderate": 2, "low": 1, "unimportant": 0, "": 0}


def norm_severity(sev):
    """Advisory severity as it is written by the distribution -> critical / high / medium / low / unknown."""
    sev = str(sev or "").lower()
    return {"critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium",
            "low": "low", "unimportant": "low", "end-of-life": "low"}.get(sev, "unknown")


def _clean_items(items):
    out = []
    for it in items[:MAX_ITEMS] if isinstance(items, list) else []:
        if isinstance(it, list) and len(it) >= 2 and all(isinstance(x, str) for x in it[:5]):
            out.append([str(x)[:200] for x in (it + ["", "", "", ""])[:5]])
    return out


def save_inventory(host, pkg):
    """Stores an inventory sent by an agent and re-matches the host. `pkg` is the agent's `packages` object."""
    import datetime
    if not isinstance(pkg, dict) or not host:
        return False
    now = datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z"
    c = _conn()
    try:
        row = c.execute("SELECT hash FROM inventory WHERE host = ?", (host,)).fetchone()
        if "items" not in pkg:                                      # hash only: the machine is unchanged
            if row and row[0] == pkg.get("hash"):
                with c:
                    c.execute("UPDATE inventory SET seen = ? WHERE host = ?", (now, host))
            return False
        items = _clean_items(pkg.get("items"))
        if not items:
            return False
        with c:
            c.execute("INSERT OR REPLACE INTO inventory VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (host, str(pkg.get("os_id") or "")[:40], str(pkg.get("os_version") or "")[:40], str(pkg.get("kernel") or "")[:100],
                       "deb" if pkg.get("kind") == "deb" else "rpm", str(pkg.get("hash") or "")[:64], len(items), now, now, json.dumps(items)))
    finally:
        c.close()
    rematch(host)
    return True


def rematch(host):
    """Recomputes the stored results of one host from its inventory and the current data."""
    c = _conn()
    try:
        row = c.execute("SELECT os_id, os_version, kernel, items FROM inventory WHERE host = ?", (host,)).fetchone()
    finally:
        c.close()
    if not row:
        return 0
    res = match(json.loads(row[3]), row[0], row[1], row[2])
    c = _conn()
    try:
        with c:
            c.execute("DELETE FROM host_vulns WHERE host = ?", (host,))
            c.executemany("INSERT INTO host_vulns VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                          [(host, f["cve"], f["advisory"], f["package"], f["installed"], f["fixed"], norm_severity(f["severity"]),
                            1 if f["kev"] else 0, 1 if f["ransomware"] else 0, f["epss"], f["summary"]) for f in res])
    finally:
        c.close()
    return len(res)


def rematch_all():
    c = _conn()
    try:
        hosts = [r[0] for r in c.execute("SELECT host FROM inventory")]
    finally:
        c.close()
    for h in hosts:
        try:
            rematch(h)
        except Exception:                                           # noqa: BLE001 - one broken inventory must not stop the rest
            pass
    return len(hosts)


def needed_ecosystems():
    """Ecosystem patterns of all hosts that sent an inventory."""
    c = _conn()
    try:
        rows = c.execute("SELECT DISTINCT os_id, os_version FROM inventory").fetchall()
    finally:
        c.close()
    return sorted({e[1] for e in (ecosystem_for(a, b) for a, b in rows) if e})


SCHEMA = "2"          # 2: severity from CVSS when the distribution gives none


def due(hours):
    """True when data are missing or older than `hours` and there is at least one host to judge."""
    import datetime
    m = meta()
    if not needed_ecosystems():
        return False
    if m.get("schema") != SCHEMA:
        return True                                                 # data imported by an older version rate fewer entries
    if sorted(needed_ecosystems()) != sorted([e for e in (m.get("ecosystems") or "").split(",") if e]):
        return True                                                 # a new kind of system appeared
    try:
        t = datetime.datetime.strptime(m["updated"], "%Y-%m-%dT%H:%M:%SZ")
    except (KeyError, ValueError):
        return True
    return (datetime.datetime.utcnow() - t).total_seconds() > hours * 3600


def refresh_in_background(hours=24, urls=None):
    """Starts a refresh when one is due and none is running. Returns True when a thread was started."""
    if _status["running"] or not due(hours):
        return False

    def run():
        if refresh(needed_ecosystems(), urls):
            rematch_all()
    threading.Thread(target=run, daemon=True, name="vulndb-refresh").start()
    return True


def overview(allow=None):
    """Per host: counts by severity, how many are in KEV, how many have a fix; plus the data status.
    `allow(host)` limits it to the machines a user may see (None = all)."""
    c = _conn()
    try:
        hosts = []
        for h, osid, osv, kern, n, upd in c.execute("SELECT host, os_id, os_version, kernel, packages, updated FROM inventory ORDER BY host"):
            if allow and not allow(h):
                continue
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
            kev = fixable = 0
            for sv, k, fx, in c.execute("SELECT severity, kev, fixed IS NOT NULL FROM host_vulns WHERE host = ?", (h,)):
                sev[sv if sv in sev else "unknown"] += 1
                kev += k
                fixable += fx
            hosts.append({"host": h, "os_id": osid, "os_version": osv, "kernel": kern, "packages": n, "inventory_updated": upd,
                          "supported": ecosystem_for(osid, osv) is not None, "severity": sev, "total": sum(sev.values()),
                          "kev": kev, "fixable": fixable})
        return {"hosts": hosts, "data": meta(), "refresh": status()}
    finally:
        c.close()


def host_findings(host, limit=2000):
    c = _conn()
    try:
        rows = c.execute("SELECT cve, advisory, package, installed, fixed, severity, kev, ransomware, epss, summary FROM host_vulns "
                         "WHERE host = ?", (host,)).fetchall()
    finally:
        c.close()
    keys = ("cve", "advisory", "package", "installed", "fixed", "severity", "kev", "ransomware", "epss", "summary")
    out = [dict(zip(keys, r)) for r in rows]
    for f in out:
        f["kev"], f["ransomware"] = bool(f["kev"]), bool(f["ransomware"])
    # KEV first, then severity, then the exploit probability: what to fix first
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), f["cve"]))
    return out[:limit]


# ── one CVE: everything known about it, for its page ─────────────
CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,9}$')
ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$')
_fetch_fail = {}                      # id -> time of the last failed fetch: do not hammer the API from every click
MAX_DETAILS = 20000


def valid_id(x):
    return bool(ID_RE.match(x or ""))


def _fetch_details(ids, cve):
    """Long description from the OSV API (the advisories we hold first, then the CVE id); cached in cve_text.
    -> {details, refs, aliases, source} or None. Never raises."""
    import json as _json
    from . import config
    if not getattr(config, "VULN_FETCH_DETAILS", True):
        return None
    base = (getattr(config, "VULN_URLS", {}) or {}).get("osv_api") or OSV_API
    for vid in list(ids)[:4] + ([cve] if CVE_RE.match(cve or "") else []):
        if time.time() - _fetch_fail.get(vid, 0) < 3600 or not valid_id(vid):
            continue
        try:
            req = urllib.request.Request("%s/v1/vulns/%s" % (base.rstrip("/"), urllib.request.quote(vid)), headers={"User-Agent": USER_AGENT})
            d = _json.loads(urllib.request.urlopen(req, timeout=10).read(2_000_000))
        except Exception:                 # noqa: BLE001 - offline, 404, rate limit: all mean "not now"
            _fetch_fail[vid] = time.time()
            continue
        text = str(d.get("details") or d.get("summary") or "").strip()
        if not text:
            continue
        refs = [{"type": str(r.get("type") or ""), "url": str(r.get("url"))} for r in (d.get("references") or [])
                if isinstance(r, dict) and str(r.get("url") or "").startswith("https://")][:25]
        return {"details": text[:MAX_DETAILS], "refs": refs, "aliases": [str(a) for a in (d.get("aliases") or [])][:30], "source": vid}
    return None


def cve_detail(ident, fetch=True, allow=None):
    """-> dict for the CVE page. `ident` is a CVE id or an advisory id. With `allow(host)` only those machines are listed."""
    import json as _json
    c = _conn()
    try:
        like = "%%,%s,%%" % ident if CVE_RE.match(ident) else None
        advs = c.execute("SELECT id, summary, severity, published, cves FROM adv WHERE id = ?" + (" OR ',' || cves || ',' LIKE ?" if like else ""),
                         (ident, like) if like else (ident,)).fetchall()
        ids = [a[0] for a in advs]
        pkgs = []
        if ids:
            q = ",".join("?" * len(ids))
            pkgs = c.execute("SELECT eco, pkg, introduced, fixed, adv FROM adv_pkg WHERE adv IN (%s) ORDER BY eco, pkg LIMIT 400" % q, ids).fetchall()
        kev = c.execute("SELECT added, ransomware, name FROM kev WHERE cve = ?", (ident,)).fetchone()
        epss = c.execute("SELECT score, pct FROM epss WHERE cve = ?", (ident,)).fetchone()
        hosts = c.execute("SELECT host, package, installed, fixed, severity, advisory FROM host_vulns WHERE cve = ? ORDER BY host", (ident,)).fetchall()
        row = c.execute("SELECT details, refs, aliases, source, fetched FROM cve_text WHERE id = ?", (ident,)).fetchone()
        text = {"details": row[0], "refs": _json.loads(row[1] or "[]"), "aliases": _json.loads(row[2] or "[]"), "source": row[3], "fetched": row[4]} if row else None
    finally:
        c.close()
    if text is None and fetch:
        got = _fetch_details(ids, ident)
        if got:
            c = _conn()
            try:
                with c:
                    c.execute("INSERT OR REPLACE INTO cve_text (id, details, refs, aliases, source, fetched) VALUES (?,?,?,?,?,?)",
                              (ident, got["details"], _json.dumps(got["refs"]), _json.dumps(got["aliases"]), got["source"], time.strftime("%Y-%m-%d")))
            finally:
                c.close()
            text = dict(got, fetched=time.strftime("%Y-%m-%d"))
    _norm = {"important": "high", "moderate": "medium", "negligible": "low"}
    sevs = [_norm.get(str(a[2]).lower(), str(a[2]).lower()) for a in advs if a[2]]
    sevs = [s for s in sevs if s in _SEV_RANK]
    best = max(sevs, key=lambda s: _SEV_RANK.get(s, 0)) if sevs else ""
    return {
        "id": ident, "is_cve": bool(CVE_RE.match(ident)), "severity": best or (hosts[0][4] if hosts else "unknown"),
        "summary": next((a[1] for a in advs if a[1]), ""), "text": text, "known": bool(advs or kev or epss or hosts),
        "advisories": [{"id": a[0], "summary": a[1], "severity": _norm.get(str(a[2]).lower(), a[2]), "published": a[3]} for a in advs[:30]],
        "packages": [{"eco": p[0], "pkg": p[1], "introduced": p[2], "fixed": p[3], "advisory": p[4]} for p in pkgs],
        "kev": {"added": kev[0], "ransomware": bool(kev[1]), "name": kev[2]} if kev else None,
        "epss": {"score": epss[0], "pct": epss[1]} if epss else None,
        "hosts": [{"host": h[0], "package": h[1], "installed": h[2], "fixed": h[3], "severity": h[4], "advisory": h[5]} for h in hosts if not allow or allow(h[0])],
    }


def cve_list(limit=2000, allow=None):
    """Every CVE that affects at least one machine here, with how many machines: the view 'by CVE'.
    With `allow(host)` only the machines a user may see are counted (and a CVE none of them has is left out)."""
    if allow:
        return _cve_list_scoped(limit, allow)
    c = _conn()
    try:
        rows = c.execute("SELECT cve, COUNT(DISTINCT host), MAX(kev), MAX(ransomware), MAX(epss), "
                         "MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END), "
                         "COUNT(DISTINCT package), MAX(CASE WHEN fixed != '' AND fixed IS NOT NULL THEN 1 ELSE 0 END), MAX(summary) "
                         "FROM host_vulns GROUP BY cve").fetchall()
    finally:
        c.close()
    names = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
    out = [{"cve": r[0], "hosts": r[1], "kev": bool(r[2]), "ransomware": bool(r[3]), "epss": r[4], "severity": names[r[5]], "packages": r[6], "fixable": bool(r[7]), "summary": r[8] or ""} for r in rows]
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), -f["hosts"], f["cve"]))
    return out[:limit]


def _cve_list_scoped(limit, allow):
    c = _conn()
    try:
        rows = c.execute("SELECT host, cve, package, fixed, severity, kev, ransomware, epss, summary FROM host_vulns").fetchall()
    finally:
        c.close()
    agg = {}
    for host, cve, pkg, fixed, sev, kev, ransom, epss, summary in rows:
        if not allow(host):
            continue
        a = agg.setdefault(cve, {"hosts": set(), "pkgs": set(), "kev": 0, "ransom": 0, "epss": None, "rank": 0, "fixable": False, "summary": ""})
        a["hosts"].add(host); a["pkgs"].add(pkg); a["kev"] |= int(bool(kev)); a["ransom"] |= int(bool(ransom))
        if epss is not None:
            a["epss"] = max(a["epss"] or 0, epss)
        a["rank"] = max(a["rank"], {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev, 0))
        a["fixable"] = a["fixable"] or bool(fixed)
        a["summary"] = a["summary"] or (summary or "")
    names = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}
    out = [{"cve": k, "hosts": len(v["hosts"]), "kev": bool(v["kev"]), "ransomware": bool(v["ransom"]), "epss": v["epss"], "severity": names[v["rank"]],
            "packages": len(v["pkgs"]), "fixable": v["fixable"], "summary": v["summary"]} for k, v in agg.items()]
    out.sort(key=lambda f: (not f["kev"], -_SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), -f["hosts"], f["cve"]))
    return out[:limit]
