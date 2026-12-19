"""Access to and erasure of what Sentinel holds about one of its own users (GDPR requests).

Which tables hold a person's name is found by looking at the actual schema (columns such as username, author,
created_by, acknowledged_by…), so a table added later is covered without remembering to list it here.

  * export: everything attributed to the person, secrets (hashes, 2FA seeds, tokens, webhooks) masked.
  * erase:  the personal records are DELETED (roles, sessions, 2FA, notification settings, login audit, ordering,
            local account) and the name in every other place (comments, who resolved or created something…) is
            replaced by one random pseudonym, so history stays readable but no longer points at the person.

Not touched on purpose: the tamper-evident audit log (a chain of hashes cannot be edited, that is its point; it
records the pseudonym of an erasure, never the name), names of people on MONITORED servers (root sessions, AI
sessions: those are the machines' users, not Sentinel's), and API keys the person created (they keep working,
only the "created by" is replaced).
"""
import re
import secrets
import sqlite3

NAME_COLS = re.compile(r"^(username|user|author|created_by|acknowledged_by|resolved_by|approved_by|reviewed_by|changed_by|"
                       r"executed_by|ignored_by|snoozed_by|owner|actor|requested_by|decided_by)$")
SECRET_COLS = re.compile(r"pass|hash|secret|token|key|webhook|seed|totp", re.I)
OWN_TABLES = ("user_roles", "user_audit", "active_sessions", "user_notify", "notify_digest", "user_totp", "issue_user_order", "local_users")
SKIP_TABLES = ("ai_sessions", "root_audit", "overwatch_nodes")
LIMIT = 5000


class Refused(Exception):
    pass


def _conn():
    from . import state
    c = sqlite3.connect(state.DB_FILE, timeout=60)
    c.row_factory = sqlite3.Row
    return c


def _where(c):
    """[(table, [name columns])] for every table in the schema that can name a Sentinel user."""
    out = []
    for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
        if t in SKIP_TABLES:
            continue
        cols = [r[1] for r in c.execute('PRAGMA table_info("%s")' % t.replace('"', '')) if NAME_COLS.match(r[1])]
        if cols:
            out.append((t, cols))
    return out


def known_users():
    c = _conn()
    try:
        names = set()
        for t, col in (("user_roles", "username"), ("user_audit", "username"), ("local_users", "username")):
            try:
                names.update(r[0] for r in c.execute("SELECT %s FROM %s" % (col, t)) if r[0])
            except sqlite3.Error:
                pass
        return sorted(names, key=str.lower)
    finally:
        c.close()


def export(username):
    c = _conn()
    try:
        data = {}
        for t, cols in _where(c):
            cond = " OR ".join('"%s" = ? COLLATE NOCASE' % col for col in cols)
            rows = c.execute('SELECT * FROM "%s" WHERE %s LIMIT %d' % (t, cond, LIMIT), [username] * len(cols)).fetchall()
            if rows:
                data[t] = [{k: ("<redacted>" if SECRET_COLS.search(k) and r[k] not in (None, "") else r[k]) for k in r.keys()} for r in rows]
        return {"username": username, "tables": data}
    finally:
        c.close()


def _guard(username, by):
    from . import config
    if not username or len(username) > 128:
        raise Refused("username required")
    if username.lower() == str(getattr(config, "WEB_USER", "")).lower():
        raise Refused("the account from config.yaml cannot be erased here")
    if by and username.lower() == by.lower():
        raise Refused("you cannot erase your own account")
    c = _conn()
    try:
        row = c.execute("SELECT role FROM user_roles WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        if row and row[0] == "superadmin":
            n = c.execute("SELECT COUNT(*) FROM user_roles WHERE role='superadmin'").fetchone()[0]
            if n <= 1:
                raise Refused("this is the last superadmin")
    finally:
        c.close()


def erase(username, by=""):
    """-> {pseudonym, deleted: {table: n}, anonymized: {table.column: n}}"""
    _guard(username, by)
    pseudo = "deleted-" + secrets.token_hex(4)
    deleted, anonymized = {}, {}
    c = _conn()
    try:
        with c:
            for t, cols in _where(c):
                if t in OWN_TABLES:
                    n = c.execute('DELETE FROM "%s" WHERE "%s" = ? COLLATE NOCASE' % (t, cols[0] if "username" not in cols else "username"), (username,)).rowcount
                    if n:
                        deleted[t] = n
                    cols = [x for x in cols if x not in ("username",)]
                for col in cols:
                    n = c.execute('UPDATE "%s" SET "%s" = ? WHERE "%s" = ? COLLATE NOCASE' % (t, col, col), (pseudo, username)).rowcount
                    if n:
                        anonymized["%s.%s" % (t, col)] = n
    finally:
        c.close()
    return {"pseudonym": pseudo, "deleted": deleted, "anonymized": anonymized}
