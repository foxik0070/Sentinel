"""CycloneDX 1.5 (JSON) export of the package inventories the agents sent and the vulnerabilities matched against them.

Every machine is a component of type `device` that depends on its packages; a package is one component however many
machines carry it, identified by a package URL. Read-only, built from what the vulnerability database already holds.
"""
import json
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from . import config, vulndb

SPEC = "1.5"
_SAFE = "~.-_"                  # kept as is in a package URL; everything else (":" of an epoch, "+") is escaped


def _purl(kind, os_id, name, version, arch, os_version):
    typ = "deb" if kind == "deb" else "rpm"
    ns = quote(str(os_id or "unknown").lower(), safe=_SAFE)
    q = []
    if arch:
        q.append("arch=" + quote(arch, safe=_SAFE))
    if os_id and os_version:
        q.append("distro=" + quote("%s-%s" % (os_id, os_version), safe=_SAFE))
    return "pkg:%s/%s/%s@%s%s" % (typ, ns, quote(name, safe=_SAFE), quote(version, safe=_SAFE), ("?" + "&".join(q)) if q else "")


def bom(hosts=None, allow=None):
    """The document as a dict. `hosts`: only these machines (None = all with an inventory); `allow(host)`: a machine
    scope of the caller (None = no restriction)."""
    c = vulndb._conn()
    try:
        inv = c.execute("SELECT host, os_id, os_version, kernel, kind, updated, items FROM inventory ORDER BY host").fetchall()
        vulns = c.execute("SELECT host, cve, advisory, package, installed, fixed, severity, kev, ransomware, epss, summary "
                          "FROM host_vulns ORDER BY cve, host").fetchall()
    finally:
        c.close()
    want = set(hosts) if hosts is not None else None
    components, seen, deps, lookup = [], set(), [], {}
    for host, os_id, os_version, kernel, kind, updated, items in inv:
        if (want is not None and host not in want) or (allow is not None and not allow(host)):
            continue
        ref = "host:" + host
        components.append({"type": "device", "bom-ref": ref, "name": host, "version": "%s %s" % (os_id or "", os_version or ""),
                           "properties": [{"name": "sentinel:kernel", "value": kernel or ""}, {"name": "sentinel:inventory-updated", "value": updated or ""}]})
        depends = []
        by_name = {}
        for it in json.loads(items or "[]"):
            name, version, arch = it[0], it[1], it[2]
            src, srcver = (it[3] or name), (it[4] or version)
            purl = _purl(kind, os_id, name, version, arch, os_version)
            if purl not in seen:
                seen.add(purl)
                components.append({"type": "library", "bom-ref": purl, "name": name, "version": version, "purl": purl})
            depends.append(purl)
            by_name.setdefault((name, version), []).append(purl)
            by_name.setdefault((src, srcver), []).append(purl)
        lookup[host] = by_name
        deps.append({"ref": ref, "dependsOn": depends})
    vul = {}
    for host, cve, advisory, package, installed, fixed, severity, kev, ransomware, epss, summary in vulns:
        if host not in lookup:
            continue
        v = vul.setdefault(cve, {
            "id": cve, "source": {"name": "NVD" if str(cve).startswith("CVE-") else "advisory"},
            "ratings": [{"severity": severity if severity in ("critical", "high", "medium", "low") else "unknown", "method": "other"}],
            "description": summary or "", "affects": [], "_refs": set(),
            "properties": [{"name": "sentinel:advisory", "value": advisory or ""}, {"name": "sentinel:kev", "value": "true" if kev else "false"},
                           {"name": "sentinel:epss", "value": "" if epss is None else str(epss)}]})
        if fixed and "recommendation" not in v:
            v["recommendation"] = "Update %s to %s or newer." % (package, fixed)
        for purl in lookup[host].get((package, installed), []):
            if purl not in v["_refs"]:
                v["_refs"].add(purl)
                v["affects"].append({"ref": purl})
    out = []
    for v in vul.values():
        v.pop("_refs")
        if not v["affects"]:
            continue
        out.append(v)
    return {"bomFormat": "CycloneDX", "specVersion": SPEC, "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
            "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "Sentinel", "version": str(getattr(config, "VERSION", ""))}]}},
            "components": components, "dependencies": deps, "vulnerabilities": out}
