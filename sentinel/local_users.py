"""Lokalni ucty spravovane v UI (vedle LDAP a uctu z config.yaml).

Heslo se uklada jen jako bcrypt hash. Role se vede v `user_roles` — stejne
jako u uzivatelu z LDAPu, takze ji ukazuje i meni stavajici sprava roli.

Ucet z config.yaml (web.username) je povinny superadmin a nouzovy pristup:
neni v teto tabulce, z UI ho nejde smazat ani mu zmenit roli, a lokalni ucet
se stejnym jmenem nejde zalozit (prihlaseni by bylo nejednoznacne).
"""
import re
from datetime import datetime, timezone

from . import config
from .state_base import _get_conn, db_lock, logger

ROLE = ("viewer", "operator", "admin", "superadmin")
_JMENO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
MIN_DELKA = 12


def _nyni():
    return datetime.now(timezone.utc).isoformat()


def vyhrazena_jmena():
    return {x for x in (config.WEB_USER, getattr(config, 'WEB_VIEWER_USER', '')) if x}


def kontrola_jmena(jmeno):
    """None = v poradku, jinak duvod odmitnuti."""
    if not jmeno or not _JMENO.match(jmeno):
        return "jméno: 2–64 znaků, písmena, číslice, . _ - (nezačíná znakem)"
    if jmeno in vyhrazena_jmena():
        return "jméno patří účtu z config.yaml"
    return None


def kontrola_hesla(heslo, jmeno=""):
    """None = dost silne, jinak duvod. Aspon 12 znaku a 3 ze 4 trid
    (mala, velka, cislice, ostatni); heslo nesmi obsahovat jmeno uctu."""
    if not heslo or len(heslo) < MIN_DELKA:
        return "heslo musí mít aspoň %d znaků" % MIN_DELKA
    tridy = sum(bool(re.search(v, heslo)) for v in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if tridy < 3 and len(heslo) < 20:
        return "heslo musí obsahovat aspoň 3 ze 4: malá, velká písmena, číslice, jiné znaky (nebo mít 20+ znaků)"
    if jmeno and jmeno.lower() in heslo.lower():
        return "heslo nesmí obsahovat jméno účtu"
    return None


def _hash(heslo):
    import bcrypt
    return bcrypt.hashpw(heslo.encode(), bcrypt.gensalt(rounds=12)).decode()


def overit(jmeno, heslo):
    """True, kdyz lokalni ucet existuje, je povoleny a heslo sedi."""
    if not jmeno or not heslo:
        return False
    with db_lock:
        conn = _get_conn()
        try:
            r = conn.execute("SELECT password_hash, enabled FROM local_users WHERE username = ?",
                             (jmeno,)).fetchone()
        finally:
            conn.close()
    if not r or not r[1]:
        return False
    try:
        import bcrypt
        ok = bcrypt.checkpw(heslo.encode(), str(r[0]).encode())
    except Exception as e:
        logger.error("local_users: overeni hesla selhalo: %s", e)
        return False
    if ok:
        with db_lock:
            conn = _get_conn()
            try:
                conn.execute("UPDATE local_users SET last_login = ? WHERE username = ?", (_nyni(), jmeno))
                conn.commit()
            finally:
                conn.close()
    return ok


def seznam():
    with db_lock:
        conn = _get_conn()
        try:
            radky = conn.execute(
                "SELECT u.username, COALESCE(r.role, 'viewer'), u.enabled, u.created_at, u.created_by, "
                "u.password_changed_at, u.last_login, u.note FROM local_users u "
                "LEFT JOIN user_roles r ON r.username = u.username ORDER BY u.username").fetchall()
        finally:
            conn.close()
    k = ("username", "role", "enabled", "created_at", "created_by", "password_changed_at", "last_login", "note")
    return [dict(zip(k, x), enabled=bool(x[2])) for x in radky]


def _nastav_roli(conn, jmeno, role, kdo):
    conn.execute("INSERT INTO user_roles (username, role) VALUES (?, ?) "
                 "ON CONFLICT(username) DO UPDATE SET role = excluded.role, updated_at = datetime('now')",
                 (jmeno, role))


def zalozit(jmeno, heslo, role, kdo, poznamka=""):
    duvod = kontrola_jmena(jmeno) or kontrola_hesla(heslo, jmeno)
    if duvod:
        raise ValueError(duvod)
    if role not in ROLE:
        raise ValueError("neznámá role")
    h = _hash(heslo)
    with db_lock:
        conn = _get_conn()
        try:
            if conn.execute("SELECT 1 FROM local_users WHERE username = ?", (jmeno,)).fetchone():
                raise ValueError("účet už existuje")
            nyni = _nyni()
            conn.execute("INSERT INTO local_users (username, password_hash, enabled, created_at, created_by, "
                         "password_changed_at, note) VALUES (?, ?, 1, ?, ?, ?, ?)",
                         (jmeno, h, nyni, kdo, nyni, (poznamka or "")[:200]))
            _nastav_roli(conn, jmeno, role, kdo)
            conn.commit()
        finally:
            conn.close()


def zmenit_heslo(jmeno, heslo):
    duvod = kontrola_hesla(heslo, jmeno)
    if duvod:
        raise ValueError(duvod)
    h = _hash(heslo)
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE local_users SET password_hash = ?, password_changed_at = ? WHERE username = ?",
                             (h, _nyni(), jmeno)).rowcount
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("účet neexistuje")


def povolit(jmeno, zapnout):
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("UPDATE local_users SET enabled = ? WHERE username = ?",
                             (1 if zapnout else 0, jmeno)).rowcount
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("účet neexistuje")


def smazat(jmeno):
    with db_lock:
        conn = _get_conn()
        try:
            n = conn.execute("DELETE FROM local_users WHERE username = ?", (jmeno,)).rowcount
            conn.execute("DELETE FROM user_roles WHERE username = ?", (jmeno,))
            conn.commit()
        finally:
            conn.close()
    if not n:
        raise LookupError("účet neexistuje")
