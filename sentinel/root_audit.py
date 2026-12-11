"""Root audit: relace roota obohacene o to, kdo to byl a odkud.

Agent (041+) posila k relaci zpusob prihlaseni a klic s vlastnikem podle
authorized_keys. Tady se k tomu pridaji udaje o adrese (jmeno z DNS,
uzivatel VPN, interni/verejna) a jestli prisel pres skokovy stroj.

"Osoba" se urcuje v poradi: vlastnik klice -> uzivatel VPN z adresy ->
neznamy klic / heslo / nezname. Pres skok s klicem roota skoku je osoba
nezjistitelna — to se rika, nevymysli.
"""
import fnmatch
import ipaddress

from . import adresy, config

SLOUPCE = ("id, server, ip, tty, connected_at, is_active, disconnected_at, origin, last_seen, "
           "auth_method, key_type, key_fp, key_owner, key_account")


def _skok(ip, info):
    """Jmeno skokoveho stroje, kdyz relace prisla z nej, jinak ''."""
    vzory = getattr(config, 'ROOT_AUDIT_JUMP_HOSTS', None) or []
    ptr = (info or {}).get("ptr") or ""
    for v in vzory:
        v = str(v).strip()
        if not v:
            continue
        try:
            if ip and ipaddress.ip_address(ip) in ipaddress.ip_network(v, strict=False):
                return ptr or ip
        except ValueError:
            if ptr and fnmatch.fnmatch(ptr.lower(), v.lower()):
                return ptr
    return ""


def _osoba(r, info):
    if r.get("key_owner"):
        return {"kind": "key", "label": r["key_owner"]}
    if (info or {}).get("vpn_user"):
        return {"kind": "vpn", "label": info["vpn_user"]}
    if r.get("key_fp"):
        return {"kind": "unknown_key", "label": r["key_fp"]}
    if (r.get("auth_method") or "") == "password":
        return {"kind": "password", "label": ""}
    return {"kind": "unknown", "label": ""}


def obohat(r: dict, cekat: bool = False) -> dict:
    """Radek root_audit (dict) + ip_info, jump, osoba, external."""
    ip = r.get("ip") or ""
    try:
        a = ipaddress.ip_address(ip)
        info = adresy.info(ip, cekat=cekat)
        if info is None:
            # Jmeno z DNS se dohledava na pozadi; typ adresy je znam hned.
            info = {"type": "public" if a.is_global else "internal", "pending": True}
    except ValueError:
        info = None
    r["ip_info"] = info
    r["jump"] = _skok(ip, info)
    r["osoba"] = _osoba(r, info)
    r["external"] = bool(info and info.get("type") == "public")
    return r


def radek(row) -> dict:
    k = [s.strip() for s in SLOUPCE.split(",")]
    d = dict(zip(k, row))
    d["is_active"] = bool(d["is_active"])
    d["origin"] = d.get("origin") or "agent"
    return d
