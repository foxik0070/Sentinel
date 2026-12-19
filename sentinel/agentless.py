"""Network view of machines that have no agent: which TCP ports answer, with the banner of a few of them.

Nothing is logged into and nothing is sent but a TCP connect: no SSH, no credentials, no packages. Off unless configured
(`agentless_scan`), and only addresses inside `allowed_ranges` are ever touched. The result is stored next to the other
derived data and shown in the Security Center window as machines "without an agent".
"""
import errno
import fnmatch
import ipaddress
import json
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import config, vulndb

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 139, 143, 443, 445, 515, 631, 873, 993, 995, 1883, 2049, 3306, 3389, 5000, 5001, 5432,
                 5900, 6379, 8000, 8080, 8123, 8443, 8888, 9000, 9090, 9100, 27017, 32400]
BANNER_PORTS = {21, 22, 25, 110, 143}                  # the server speaks first on these
# Ports that are a weakness in themselves on a LAN: key -> short reason (shown, never acted on).
RISKY = {21: "ftp", 23: "telnet", 111: "rpcbind", 139: "smb", 445: "smb", 2049: "nfs", 3306: "database", 3389: "rdp", 5432: "database",
         5900: "vnc", 6379: "database", 27017: "database", 1883: "mqtt"}
MAX_HOSTS, MAX_PORTS = 64, 100
_lock = threading.Lock()
_last = {"ts": 0.0, "running": False}


def _cfg():
    c = getattr(config, "AGENTLESS_SCAN", None) or {}
    return c if isinstance(c, dict) else {}


def _ranges(cfg):
    out = []
    for r in cfg.get("allowed_ranges") or []:
        try:
            out.append(ipaddress.ip_network(str(r), strict=False))
        except ValueError:
            continue
    return out


def _agent_hosts():
    """(names, addresses) of machines that have an agent: those are not scanned here."""
    from . import state
    names, ips = set(), set()
    c = state._get_conn()
    try:
        for host, addrs in c.execute("SELECT hostname, ip_addresses FROM agents"):
            names.add(str(host).lower())
            try:
                ips.update(json.loads(addrs or "[]"))
            except ValueError:
                pass
    finally:
        c.close()
    return names, ips


def targets(cfg=None):
    """[{name, ip}] to scan: the listed hosts and the hosts file, inside the allowed ranges, minus agents and `ignore`."""
    cfg = cfg if cfg is not None else _cfg()
    nets = _ranges(cfg)
    if not nets:
        return []                                       # without an allowed range nothing is ever touched
    cand = []
    for h in cfg.get("hosts") or []:
        if isinstance(h, dict):
            cand.append((str(h.get("name") or h.get("ip") or ""), str(h.get("ip") or "")))
        elif isinstance(h, str) and "=" in h:
            n, _, ip = h.partition("=")
            cand.append((n.strip(), ip.strip()))
        elif isinstance(h, str):
            cand.append((h.strip(), h.strip()))
    hf = cfg.get("hosts_file")
    if hf:
        try:
            with open(str(hf)) as f:
                for line in f:
                    p = line.split("#")[0].split()
                    if len(p) >= 2:
                        cand.append((p[1], p[0]))
        except OSError:
            pass
    names, aips = _agent_hosts()
    ignore = [str(x) for x in (cfg.get("ignore") or [])]
    out, seen = [], set()
    for name, ip in cand:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_loopback or a.is_multicast or a.is_unspecified or ip in seen or ip in aips or name.lower() in names:
            continue
        if not any(a in n for n in nets) or any(fnmatch.fnmatchcase(name, g) or g == ip for g in ignore):
            continue
        seen.add(ip)
        out.append({"name": name[:80], "ip": ip})
    return out[:MAX_HOSTS]


def _banner(sock):
    try:
        sock.settimeout(1.0)
        raw = sock.recv(160)
    except (OSError, socket.timeout):
        return ""
    return re.sub(r"[^\x20-\x7e]", "", raw.decode("latin-1", "replace"))[:120]


def scan_host(ip, ports, timeout=1.0):
    """{up, ports: [{port, banner}]}. A refused connection means the machine is there (it answered with a reset)."""
    up, found = False, []
    for port in ports:
        s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            rc = s.connect_ex((ip, port))
            if rc == 0:
                up = True
                found.append({"port": port, "banner": _banner(s) if port in BANNER_PORTS else ""})
            elif rc == errno.ECONNREFUSED:
                up = True
        except OSError:
            pass
        finally:
            s.close()
    return {"up": up, "ports": found}


def _ports(cfg):
    p = [int(x) for x in (cfg.get("ports") or DEFAULT_PORTS) if str(x).isdigit() and 0 < int(x) < 65536]
    return (p or DEFAULT_PORTS)[:MAX_PORTS]


def run(cfg=None):
    """Scans every target once and stores the result. Blocking; returns the number of machines scanned."""
    cfg = cfg if cfg is not None else _cfg()
    tg = targets(cfg)
    if not tg or not cfg.get("enabled"):
        return 0
    ports = _ports(cfg)
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(lambda t: scan_host(t["ip"], ports), tg))
    now = vulndb._now() if hasattr(vulndb, "_now") else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    c = vulndb._conn()
    try:
        with c:
            c.execute("CREATE TABLE IF NOT EXISTS netscan (ip TEXT PRIMARY KEY, name TEXT, up INTEGER, ports TEXT, scanned TEXT, last_up TEXT)")
            keep = {t["ip"] for t in tg}
            for t, r in zip(tg, res):
                prev = c.execute("SELECT last_up FROM netscan WHERE ip = ?", (t["ip"],)).fetchone()
                last_up = now if r["up"] else (prev[0] if prev else "")
                c.execute("INSERT OR REPLACE INTO netscan VALUES (?,?,?,?,?,?)", (t["ip"], t["name"], 1 if r["up"] else 0, json.dumps(r["ports"]), now, last_up))
            for (ip,) in c.execute("SELECT ip FROM netscan").fetchall():
                if ip not in keep:
                    c.execute("DELETE FROM netscan WHERE ip = ?", (ip,))
    finally:
        c.close()
    return len(tg)


def run_if_due():
    """Called every hour; starts a background scan when `interval_hours` have passed."""
    cfg = _cfg()
    if not cfg.get("enabled"):
        return False
    try:
        every = max(1, int(cfg.get("interval_hours", 6))) * 3600
    except (TypeError, ValueError):
        every = 6 * 3600
    with _lock:
        if _last["running"] or time.time() - _last["ts"] < every:
            return False
        _last["running"] = True

    def work():
        try:
            run(cfg)
        finally:
            with _lock:
                _last.update(running=False, ts=time.time())
    threading.Thread(target=work, daemon=True, name="agentless-scan").start()
    return True


def listing(allow=None):
    """Rows for the window: machines without an agent with their open ports; empty when the scan is off. `allow(name)` limits it to a user's machines."""
    c = vulndb._conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS netscan (ip TEXT PRIMARY KEY, name TEXT, up INTEGER, ports TEXT, scanned TEXT, last_up TEXT)")
        rows = c.execute("SELECT ip, name, up, ports, scanned, last_up FROM netscan ORDER BY name").fetchall()
    finally:
        c.close()
    out = []
    for ip, name, up, ports, scanned, last_up in rows:
        if allow and not allow(name):
            continue
        try:
            pl = json.loads(ports)
        except ValueError:
            pl = []
        out.append({"ip": ip, "name": name, "up": bool(up), "ports": pl, "risky": sorted({RISKY[p["port"]] for p in pl if p["port"] in RISKY}),
                    "scanned": scanned, "last_up": last_up})
    return out
