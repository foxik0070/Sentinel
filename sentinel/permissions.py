"""Permissions and machine scope of a user (what they may see, and on which machines).

Two axes, both set by a superadmin per user (table `user_perms`):
  * permissions: which windows and functions (PERMS below). `None` = everything (the behaviour before this feature).
  * scope: patterns of machine names (`login*`) and clusters (`cluster:alpha`). `None` = every machine.

Resolution (resolve):
  switched off (user_scope.enabled false)                -> everything, for everybody: nothing changes
  superadmin                                            -> everything, always
  a row in user_perms                                   -> what the row says (admin: no scope = every machine; others: no scope = no machine)
  no row, any role                                      -> everything (users that existed before the feature keep their behaviour)
New users get a minimal row at their first login (ensure_minimal) when `user_scope.new_users` is "minimal" (the default).
Personal things (own notifications, 2FA, theme, language, own sessions) never depend on any of this.
"""
import fnmatch
import json
import sqlite3
from datetime import datetime, timezone

from . import config

PERMS = ("overview", "incidents.read", "incidents.act", "agents", "vulns", "root", "infra", "reports", "ai", "export", "reactions", "forensics")
MINIMAL = ("overview", "incidents.read")
# Named sets to start from in the window of a user
SETS = {
    "minimal": MINIMAL,
    "cluster_admin": ("overview", "incidents.read", "incidents.act", "agents", "vulns", "reports"),
    "everything": PERMS,
}


def enabled():
    """Switched on by `user_scope.enabled`. Until every route is filtered (scope_policy.COMPLETE) it also needs
    `allow_incomplete: true`, so that a half-finished protection cannot be mistaken for a complete one."""
    c = getattr(config, "USER_SCOPE", None)
    if not (isinstance(c, dict) and c.get("enabled") is True):
        return False
    from . import scope_policy
    return scope_policy.COMPLETE or c.get("allow_incomplete") is True


def new_users_minimal():
    c = getattr(config, "USER_SCOPE", None)
    return not (isinstance(c, dict) and c.get("new_users") == "legacy")


class Access:
    """What one request may see. perms/scope `None` mean "everything"."""
    __slots__ = ("perms", "scope", "role")

    def __init__(self, perms=None, scope=None, role=""):
        self.perms, self.scope, self.role = perms, scope, role

    @property
    def unrestricted(self):
        return self.perms is None and self.scope is None

    def has(self, perm):
        return self.perms is None or perm in self.perms

    def allows_host(self, host, cluster=None):
        if self.scope is None:
            return True
        h = str(host or "").lower()
        if not h:
            return False
        for p in self.scope:
            p = str(p).lower()
            if p.startswith("cluster:"):
                c = cluster if cluster is not None else cluster_of(host)
                if c and fnmatch.fnmatchcase(str(c).lower(), p[8:]):
                    return True
            elif fnmatch.fnmatchcase(h, p):
                return True
        return False


FULL = Access()


def cluster_of(host):
    try:
        from . import api as _api
        return _api.get_cluster_from_host(host, fallback="") or ""
    except Exception:                                      # noqa: BLE001
        return ""


# ── storage ─────────────────────────────────────────────────────────────
def _conn():
    from . import state
    return state._get_conn()


def get(username):
    """-> {perms: [..], scope: [..], updated_at, updated_by} or None."""
    try:
        c = _conn()
        try:
            r = c.execute("SELECT perms, scope, updated_at, updated_by FROM user_perms WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        finally:
            c.close()
    except sqlite3.Error:
        return None
    if not r:
        return None
    try:
        return {"perms": [p for p in json.loads(r[0] or "[]") if p in PERMS], "scope": [str(x)[:120] for x in json.loads(r[1] or "[]")][:100],
                "updated_at": r[2], "updated_by": r[3]}
    except ValueError:
        return {"perms": [], "scope": [], "updated_at": r[2], "updated_by": r[3]}


def put(username, perms, scope, by=""):
    perms = [p for p in dict.fromkeys(perms or []) if p in PERMS]
    scope = [str(x).strip()[:120] for x in (scope or []) if str(x).strip()][:100]
    c = _conn()
    try:
        with c:
            c.execute("INSERT INTO user_perms (username, perms, scope, updated_at, updated_by) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(username) DO UPDATE SET perms=excluded.perms, scope=excluded.scope, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                      (username, json.dumps(perms), json.dumps(scope), datetime.now(timezone.utc).isoformat(timespec="seconds"), str(by)[:64]))
    finally:
        c.close()
    return {"perms": perms, "scope": scope}


def delete(username):
    c = _conn()
    try:
        with c:
            return c.execute("DELETE FROM user_perms WHERE username = ? COLLATE NOCASE", (username,)).rowcount
    finally:
        c.close()


def listing():
    try:
        c = _conn()
        try:
            rows = c.execute("SELECT username FROM user_perms ORDER BY username").fetchall()
        finally:
            c.close()
    except sqlite3.Error:
        return {}
    return {r[0]: get(r[0]) for r in rows}


def ensure_minimal(username):
    """First login of a new user: the minimal set and no machines, until a superadmin adds some. Only when switched on."""
    if not (enabled() and new_users_minimal()) or get(username) is not None:
        return False
    put(username, MINIMAL, [], by="system")
    return True


# ── resolution ──────────────────────────────────────────────────────────
def resolve(username, role):
    if not enabled() or role == "superadmin":
        return Access(role=role)
    row = get(username)
    if row is None:
        return Access(role=role)                           # existed before the feature (or the feature is not set for them)
    scope = row["scope"]
    if not scope:
        scope = None if role == "admin" else []            # admin: no scope = every machine; others: no machine
    return Access(perms=frozenset(row["perms"]), scope=scope, role=role)


def role_allows_restriction(role):
    """A superadmin cannot be restricted: it would protect nothing (they can lift it)."""
    return role != "superadmin"
