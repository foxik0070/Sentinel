"""Root audit: root sessions enriched with who it was and from where.

The agent (041+) sends the login method with the session and the key with its
owner from authorized_keys. Here address details are added (DNS name, VPN user,
internal/public) and whether the session came through a jump host.

The "person" is determined in this order: key owner -> VPN user from the address ->
unknown key / password / unknown. Through a jump host using the jump host's root
key the person cannot be determined — that is stated, not invented.
"""
import fnmatch
import ipaddress

from . import address_info, config

COLUMNS = ("id, server, ip, tty, connected_at, is_active, disconnected_at, origin, last_seen, "
           "auth_method, key_type, key_fp, key_owner, key_account")


def _jump_host(ip, info):
    """Name of the jump host when the session came from it, otherwise ''."""
    patterns = getattr(config, 'ROOT_AUDIT_JUMP_HOSTS', None) or []
    ptr = (info or {}).get("ptr") or ""
    for v in patterns:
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


def match_known_external(session):
    """The configured rule a root session matches (owner AND source), or None."""
    ip = str(session.get("ip") or "")
    owner = str(session.get("key_owner") or "").lower()
    if not owner:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for rule in getattr(config, "ROOT_KNOWN_EXTERNAL", None) or []:
        if fnmatch.fnmatch(owner, str(rule["owner"]).lower()) and any(addr in ipaddress.ip_network(n) for n in rule["source"]):
            return rule
    return None


def all_known_external(sessions):
    """True when there is at least one session and EVERY one is a known external access: a single other session on the
    machine keeps the finding open, because it is the one somebody must look at."""
    sessions = list(sessions or [])
    return bool(sessions) and all(match_known_external(s) for s in sessions)


_ANNOUNCED = set()


def new_announcements(host, sessions):
    """Known external sessions not announced yet in this process: [(key, text)]. One notice per session."""
    out = []
    for s in sessions or []:
        rule = match_known_external(s)
        k = (host, s.get("tty"), s.get("since"), s.get("key_fp"))
        if rule and k not in _ANNOUNCED:
            if len(_ANNOUNCED) > 2000:
                _ANNOUNCED.clear()
            _ANNOUNCED.add(k)
            out.append(("ROOT_KNOWN|%s|%s|%s" % (host, s.get("tty"), s.get("since")),
                        "🔑 Známý externí přístup: root na %s — %s z %s%s. Relace je v Root auditu; nález se nezakládá."
                        % (host, s.get("key_owner"), s.get("ip"), (" (%s)" % rule["note"]) if rule.get("note") else "")))
    return out


def _person(r, info):
    if r.get("key_owner"):
        return {"kind": "key", "label": r["key_owner"]}
    if (info or {}).get("vpn_user"):
        return {"kind": "vpn", "label": info["vpn_user"]}
    if r.get("key_fp"):
        return {"kind": "unknown_key", "label": r["key_fp"]}
    if (r.get("auth_method") or "") == "password":
        return {"kind": "password", "label": ""}
    return {"kind": "unknown", "label": ""}


def person_key(person: dict) -> str:
    """Stable identity of a person for grouping and the exact history filter."""
    person = person or {}
    return "%s|%s" % (person.get("kind") or "unknown", person.get("label") or "")


def session_people(host: str) -> dict:
    """{tty: person} of the host's active root sessions — who is behind each terminal."""
    from .state_base import _get_conn
    conn = _get_conn()
    try:
        rows = conn.execute("SELECT tty, ip, key_owner, key_fp, auth_method FROM root_audit "
                            "WHERE server = ? AND is_active = 1", (host,)).fetchall()
    finally:
        conn.close()
    out = {}
    for tty, ip, owner, fp, auth in rows:
        try:
            info = address_info.info(ip, wait=False) if ip else None
        except Exception:
            info = None
        out[tty] = _person({"key_owner": owner, "key_fp": fp, "auth_method": auth}, info)
    return out


def enrich(r: dict, wait: bool = False) -> dict:
    """A root_audit row (dict) + ip_info, jump, osoba, external."""
    ip = r.get("ip") or ""
    try:
        a = ipaddress.ip_address(ip)
        info = address_info.info(ip, wait=wait)
        if info is None:
            # The DNS name is looked up in the background; the address type is known immediately.
            info = {"type": "public" if a.is_global else "internal", "pending": True}
    except ValueError:
        info = None
    r["ip_info"] = info
    r["jump"] = _jump_host(ip, info)
    r["osoba"] = _person(r, info)
    r["external"] = bool(info and info.get("type") == "public")
    return r


def row_to_dict(row) -> dict:
    k = [s.strip() for s in COLUMNS.split(",")]
    d = dict(zip(k, row))
    d["is_active"] = bool(d["is_active"])
    d["origin"] = d.get("origin") or "agent"
    return d
