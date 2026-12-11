"""Informace o IP adrese: jmeno z DNS (PTR), uzivatel VPN, typ adresy, zeme a ISP.

Holá adresa nerika, kdo nebo odkud. Tady se k ni dohleda:

- jmeno z DNS (PTR), overene zpetnym dotazem (jmeno se musi prelozit zpet
  na tutez adresu), jinak oznaceni "PTR nesouhlasi";
- uzivatel VPN ze jmena podle vzoru (vychozi `vpn-<login>.…`);
- typ: interni / VPN / verejna; u verejne zeme a ISP z LOKALNI GeoLite2.

PTR se ve vychozim stavu hleda jen u interních adres. Reverzni dotaz na
verejnou adresu skonci na DNS serveru jejiho vlastnika — utocnik by se tak
dozvedel, ze se na nej nekdo diva (zapnout jde `ip_info.ptr_public`).

UI nesmi cekat na DNS: `info(ip)` bez `cekat` vrati jen to, co uz je v pameti,
a dohledani spusti na pozadi; dalsi obnova uz informaci ukaze.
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
_bezi: set = set()
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="adresy")

# IPv4, za kterou uz nenasleduje zavorka s popisem (ten ji doplnil zdroj).
_IP_RE = re.compile(r'(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])(?!\s*\()')

_POPISKY = {
    "cs": {"internal": "interní", "vpn": "VPN", "public": "veřejná", "ptr_bad": "PTR nesouhlasí"},
    "en": {"internal": "internal", "vpn": "VPN", "public": "public", "ptr_bad": "PTR mismatch"},
}


def _nastaveni() -> dict:
    s = getattr(config, "IP_INFO", None) or {}
    return {
        "enabled": s.get("enabled", True),
        "ptr_public": bool(s.get("ptr_public", False)),
        "vpn_user_pattern": s.get("vpn_user_pattern") or r"^vpn-([A-Za-z0-9_.-]+?)\.",
        "vpn_networks": s.get("vpn_networks") or [],
    }


def _verejna(a) -> bool:
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def _ptr(ip: str):
    """(jmeno, overeno) — overeno = jmeno se prelozi zpet na tutez adresu."""
    try:
        jmeno = socket.gethostbyaddr(ip)[0]
    except Exception:
        return "", False
    try:
        adresy = socket.gethostbyname_ex(jmeno)[2]
    except Exception:
        adresy = []
    return jmeno, ip in adresy


def _geo(ip: str) -> dict:
    out = {}
    try:
        import maxminddb
    except ImportError:
        return out
    for cesta, druh in ((getattr(config, "GEOIP_DB", ""), "city"),
                        (getattr(config, "GEOIP_ASN_DB", ""), "asn")):
        if not cesta or not os.path.isfile(cesta):
            continue
        try:
            with maxminddb.open_database(cesta) as rdr:
                d = rdr.get(ip) or {}
            if druh == "city":
                out["country"] = ((d.get("country") or {}).get("names") or {}).get("en", "")
            else:
                out["isp"] = d.get("autonomous_system_organization", "")
        except Exception:
            continue
    return out


def _zjisti(ip: str) -> dict:
    nast = _nastaveni()
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    info = {"ip": ip, "type": "public" if _verejna(a) else "internal"}
    if a.is_loopback:
        info["type"] = "internal"
    for sit in nast["vpn_networks"]:
        try:
            if a in ipaddress.ip_network(str(sit), strict=False):
                info["type"] = "vpn"
        except ValueError:
            continue
    if info["type"] != "public" or nast["ptr_public"]:
        jmeno, ok = _ptr(ip)
        if jmeno:
            info["ptr"], info["ptr_ok"] = jmeno, ok
            try:
                m = re.search(nast["vpn_user_pattern"], jmeno, re.I)
            except re.error:
                m = None
            if m and ok:
                info["vpn_user"] = m.group(1)
                info["type"] = "vpn"
    if info["type"] == "public":
        info.update({k: v for k, v in _geo(ip).items() if v})
    return info


def _uloz(ip: str):
    try:
        info = _zjisti(ip)
    except Exception:
        info = {}
    with _lock:
        _cache[ip] = (time.time(), info)
        _bezi.discard(ip)


def info(ip: str, cekat: bool = False):
    """Informace o adrese, nebo None (jeste se dohledava). cekat=True dohleda hned."""
    if not ip or not _nastaveni()["enabled"]:
        return None
    ip = str(ip).strip()
    with _lock:
        z = _cache.get(ip)
        if z and time.time() - z[0] < _TTL_S:
            return z[1]
        if not cekat:
            if ip not in _bezi:
                _bezi.add(ip)
                _pool.submit(_uloz, ip)
            return None
    _uloz(ip)
    with _lock:
        return _cache.get(ip, (0, None))[1]


def popis(ip: str, lang: str = "cs", cekat: bool = False) -> str:
    """Kratky popis do zavorky za adresu, napr. 'vpn-jnovak.example.com · VPN jnovak',
    nebo '' (nic neznamo / jeste se dohledava)."""
    i = info(ip, cekat=cekat)
    if not i:
        return ""
    p = _POPISKY["en" if str(lang).startswith("en") else "cs"]
    casti = []
    if i.get("ptr"):
        casti.append(i["ptr"] if i.get("ptr_ok") else f"{i['ptr']} — {p['ptr_bad']}")
    if i.get("vpn_user"):
        casti.append(f"VPN {i['vpn_user']}")
    elif i.get("type") == "vpn":
        casti.append("VPN")
    if i.get("type") == "public":
        casti.append(p["public"])
        casti += [i[k] for k in ("country", "isp") if i.get(k)]
    elif i.get("type") == "internal" and not i.get("ptr"):
        casti.append(p["internal"])
    return " · ".join(casti)


def obohat(text: str, lang: str = "cs", cekat: bool = False) -> str:
    """Za kazdou IPv4 v textu doplni '(popis)', pokud ho uz zdroj nema."""
    if not text or not _nastaveni()["enabled"]:
        return text
    def _nahrad(m):
        ip = m.group(1)
        d = popis(ip, lang, cekat=cekat)
        return f"{ip} ({d})" if d else ip
    try:
        return _IP_RE.sub(_nahrad, text)
    except Exception:
        return text
