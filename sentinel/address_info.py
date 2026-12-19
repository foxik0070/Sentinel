"""IP address information: DNS name (PTR), VPN user, address type, country and ISP.

A bare address does not say who or from where. This module looks it up:

- DNS name (PTR), verified by a forward lookup (the name must resolve back
  to the same address), otherwise marked "PTR mismatch";
- VPN user from the name by pattern (default `vpn-<login>.…`);
- type: internal / VPN / public; for public ones country and ISP from a LOCAL GeoLite2.

By default PTR is looked up only for internal addresses. A reverse lookup of a
public address ends at its owner's DNS server — an attacker would learn that
someone is looking at them (can be enabled with `ip_info.ptr_public`).

The UI must not wait for DNS: `info(ip)` without `wait` returns only what is
already in memory and starts the lookup in the background; the next refresh shows it.
"""
import ipaddress
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import config

_TTL_S = 3600
_cache: dict = {}
_lock = threading.Lock()
_pending: set = set()
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="addrinfo")

# IPv4 not already followed by a parenthesised description (added by the source).
_IP_RE = re.compile(r'(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])(?!\s*\()')

_LABELS = {
    "cs": {"internal": "interní", "vpn": "VPN", "public": "veřejná", "ptr_bad": "PTR nesouhlasí"},
    "en": {"internal": "internal", "vpn": "VPN", "public": "public", "ptr_bad": "PTR mismatch"},
}


def _settings() -> dict:
    s = getattr(config, "IP_INFO", None) or {}
    return {
        "enabled": s.get("enabled", True),
        "ptr_public": bool(s.get("ptr_public", False)),
        "vpn_user_pattern": s.get("vpn_user_pattern") or r"^vpn-([A-Za-z0-9_.-]+?)\.",
        "vpn_networks": s.get("vpn_networks") or [],
    }


def _is_public(a) -> bool:
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def _ptr(ip: str):
    """(name, verified) — verified = the name resolves back to the same address."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        return "", False
    try:
        addrs = socket.gethostbyname_ex(name)[2]
    except Exception:
        addrs = []
    return name, ip in addrs


def _geo(ip: str) -> dict:
    out = {}
    try:
        import maxminddb
    except ImportError:
        return out
    for path, kind in ((getattr(config, "GEOIP_DB", ""), "city"),
                        (getattr(config, "GEOIP_ASN_DB", ""), "asn")):
        if not path or not os.path.isfile(path):
            continue
        try:
            with maxminddb.open_database(path) as rdr:
                d = rdr.get(ip) or {}
            if kind == "city":
                out["country"] = ((d.get("country") or {}).get("names") or {}).get("en", "")
            else:
                out["isp"] = d.get("autonomous_system_organization", "")
        except Exception:
            continue
    return out


def _lookup(ip: str) -> dict:
    cfg = _settings()
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    info = {"ip": ip, "type": "public" if _is_public(a) else "internal"}
    if a.is_loopback:
        info["type"] = "internal"
    for net in cfg["vpn_networks"]:
        try:
            if a in ipaddress.ip_network(str(net), strict=False):
                info["type"] = "vpn"
        except ValueError:
            continue
    if info["type"] != "public" or cfg["ptr_public"]:
        name, ok = _ptr(ip)
        if name:
            info["ptr"], info["ptr_ok"] = name, ok
            try:
                m = re.search(cfg["vpn_user_pattern"], name, re.I)
            except re.error:
                m = None
            if m and ok:
                info["vpn_user"] = m.group(1)
                info["type"] = "vpn"
    if info["type"] == "public":
        info.update({k: v for k, v in _geo(ip).items() if v})
    return info


def _resolve_and_store(ip: str):
    try:
        info = _lookup(ip)
    except Exception:
        info = {}
    with _lock:
        _cache[ip] = (time.time(), info)
        _pending.discard(ip)


def info(ip: str, wait: bool = False):
    """Address information, or None (lookup still running). wait=True looks it up now."""
    if not ip or not _settings()["enabled"]:
        return None
    ip = str(ip).strip()
    with _lock:
        z = _cache.get(ip)
        if z and time.time() - z[0] < _TTL_S:
            return z[1]
        if not wait:
            if ip not in _pending:
                _pending.add(ip)
                _pool.submit(_resolve_and_store, ip)
            return None
    _resolve_and_store(ip)
    with _lock:
        return _cache.get(ip, (0, None))[1]


def describe(ip: str, lang: str = "cs", wait: bool = False) -> str:
    """Short description for the parentheses after the address, e.g. 'vpn-jnovak.example.com · VPN jnovak',
    or '' (nothing known / lookup still running)."""
    i = info(ip, wait=wait)
    if not i:
        return ""
    p = _LABELS["en" if str(lang).startswith("en") else "cs"]
    parts = []
    if i.get("ptr"):
        parts.append(i["ptr"] if i.get("ptr_ok") else f"{i['ptr']} — {p['ptr_bad']}")
    if i.get("vpn_user"):
        parts.append(f"VPN {i['vpn_user']}")
    elif i.get("type") == "vpn":
        parts.append("VPN")
    if i.get("type") == "public":
        parts.append(p["public"])
        parts += [i[k] for k in ("country", "isp") if i.get(k)]
    elif i.get("type") == "internal" and not i.get("ptr"):
        parts.append(p["internal"])
    return " · ".join(parts)


def enrich(text: str, lang: str = "cs", wait: bool = False) -> str:
    """Append '(description)' after every IPv4 in the text unless the source already has one."""
    if not text or not _settings()["enabled"]:
        return text
    def _replace(m):
        ip = m.group(1)
        d = describe(ip, lang, wait=wait)
        return f"{ip} ({d})" if d else ip
    try:
        return _IP_RE.sub(_replace, text)
    except Exception:
        return text
