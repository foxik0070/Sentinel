"""Historie odeslanych notifikaci — co komu kdy prislo a jestli to proslo.

Bez ni neslo zpetne overit, jestli notifikace davaly smysl ani proc nejaka
neprisla. Zaznamenava se skutecne odeslani (vcetne seskupenych zprav a kazdeho
pokusu fronty opakovani), ne jen zamer. Drzi se 30 dni.
"""
import logging
import os
import sqlite3
import threading

logger = logging.getLogger(__name__)
_zapisu = {"n": 0}
_zamek = threading.Lock()
UCHOVAT_DNI = 30


def _conn():
    """Vlastni soubor vedle hlavni DB: zapis historie nesmi soupeřit o zamek
    s ukladanim nalezu (a naopak)."""
    from . import state
    cesta = os.path.splitext(state.DB_FILE)[0] + "_notify_log.db"
    c = sqlite3.connect(cesta, timeout=10)
    c.execute("CREATE TABLE IF NOT EXISTS notify_log (id INTEGER PRIMARY KEY AUTOINCREMENT, "
              "ts TEXT DEFAULT (datetime('now')), username TEXT, target TEXT, kind TEXT, channel TEXT, "
              "severity TEXT, title TEXT, body TEXT, ok INTEGER, error TEXT)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_notify_log_user ON notify_log(username, id)")
    return c


def zapis(username, target, kind, channel, severity, title, body, ok, error=""):
    from . import state
    if not os.path.exists(state.DB_FILE):
        return   # hlavni DB neexistuje (smazana DB skonceneho testu) — nezakladat osirely soubor
    try:
        with _zamek:
            c = _conn()
            try:
                c.execute("INSERT INTO notify_log (username, target, kind, channel, severity, title, body, ok, error) "
                          "VALUES (?,?,?,?,?,?,?,?,?)",
                          (username or "*", target or "", kind or "", channel or "", severity or "",
                           str(title or "")[:300], str(body or "")[:2000], 1 if ok else 0, str(error or "")[:300]))
                _zapisu["n"] += 1
                uklid = _zapisu["n"] % 200 == 1
                if uklid:
                    c.execute("DELETE FROM notify_log WHERE ts < datetime('now', ?)", ("-%d days" % UCHOVAT_DNI,))
                c.commit()
            finally:
                c.close()
    except Exception as e:
        logger.debug(f"notify_log: zapis selhal: {e}")


def obal(fn, username, target, kind, channel, severity):
    """fn(title, body, ...) — zaznamena kazde volani; vyjimku propusti dal (fronta opakovani)."""
    def _logovane(*a, **k):
        title = a[0] if a else k.get("title", "")
        body = a[1] if len(a) > 1 else k.get("body", "")
        try:
            fn(*a, **k)
        except Exception as e:
            zapis(username, target, kind, channel, severity, title, body, False, e)
            raise
        zapis(username, target, kind, channel, severity, title, body, True)
    _logovane.__name__ = getattr(fn, "__name__", "send")
    return _logovane


def vypis(username=None, jen_chyby=False, limit=200):
    """Posledni zaznamy; username=None = vsechny (superadmin)."""
    q = "SELECT id, ts, username, target, kind, channel, severity, title, body, ok, error FROM notify_log"
    cond, arg = [], []
    if username is not None:
        cond.append("(username=? OR username='*')"); arg.append(username)
    if jen_chyby:
        cond.append("ok=0")
    if cond:
        q += " WHERE " + " AND ".join(cond)
    q += " ORDER BY id DESC LIMIT ?"; arg.append(max(1, min(int(limit), 500)))
    c = _conn()
    try:
        cols = ("id", "ts", "username", "target", "kind", "channel", "severity", "title", "body", "ok", "error")
        return [dict(zip(cols, r)) for r in c.execute(q, arg).fetchall()]
    finally:
        c.close()
