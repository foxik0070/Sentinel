"""Notifikace per uzivatel: kazdy admin/superadmin si nastavi vlastni cile
(Home Assistant, e-mail) a filtry (kategorie, zavaznost, tiche hodiny,
hosty/clustery, odber reportu).

Driv byl jeden Home Assistant pro celou instanci a globalni prepinace
kategorii — kdyz si je kdokoli prepnul, prepnul je vsem.

Token Home Assistantu se uklada sifrovane (Fernet, klic odvozeny ze
SECRET_KEY instance) a API ho nikdy nevraci zpet.
"""
import base64
import fnmatch
import hashlib
import json
import re
import logging
from datetime import datetime, timezone

import requests

from . import config

logger = logging.getLogger("sentinel.user_notify")

KATEGORIE = ("security", "root", "agent", "infra", "autonomy", "maintenance", "prediction")
# Kategorie, ktere jdou ve vychozim stavu jen do denniho souhrnu (dokud je
# uzivatel vyslovne nezapne v "categories"): udrzba neni duvod k notifikaci.
SOUHRN_KATEGORIE = ("maintenance", "prediction")
JAZYKY = ("cs", "en")
ZAVAZNOSTI = ("low", "medium", "high", "critical")
REPORTY = ("daily", "weekly", "ai_digest")
ROLE_S_NOTIFIKACEMI = ("admin", "superadmin")

_SEV = {s: i for i, s in enumerate(ZAVAZNOSTI, start=1)}

VYCHOZI = {
    "ha_on": False, "ha_url": "", "ha_webhook_set": False,
    "email_on": False, "email": "",
    "categories": ["security", "autonomy"], "min_severity": "low",
    "quiet_from": "", "quiet_to": "", "quiet_allow_critical": True,
    "hosts": [], "reports": [],
    "mute": [],          # jen critical: ["security:agent_root_session_monitor", ...]
    "off": [],           # detektor vypnuty uplne, i critical: ["infra:detector_icinga"]
    "digest": [],        # bezna hlaseni do denniho souhrnu, critical hned
    "categories_off": [],  # kategorie vypnuta uplne, i critical
    "lang": "cs",          # jazyk notifikaci (texty nalezu, kategorie, zavaznost)
    # Moje servery: pravidla s vlastnim vyberem kategorii a minimalni zavaznosti,
    # maji prednost pred vychozim nastavenim. [{pattern, categories, min_severity}]
    "servers": [],
    # Ostatni servery (mimo "Moje servery"): potlacit vse pod touto zavaznosti
    # ("" = jen vychozi nastaveni).
    "others_min_severity": "",
}


# ── uloziste ────────────────────────────────────────────────────────────────

def _conn():
    # Tabulku zaklada state_base.init_db — tady se nezapisuje, protoze se to
    # vola z vlakna notifikaci pri kazdem novem issue.
    from .state_base import _get_conn
    return _get_conn()


def _fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    klic = hashlib.sha256(("user_notify:" + str(config.SECRET_KEY)).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(klic))


def _sifruj(token: str) -> str:
    f = _fernet()
    if f is None:
        raise RuntimeError("chybi knihovna cryptography — token nelze bezpecne ulozit")
    return f.encrypt(token.encode()).decode()


def _desifruj(enc: str) -> str:
    if not enc:
        return ""
    f = _fernet()
    if f is None:
        return ""
    try:
        return f.decrypt(enc.encode()).decode()
    except Exception:
        logger.warning("user_notify: token nelze desifrovat (zmenil se SECRET_KEY?)")
        return ""


def _normalizuj(s: dict) -> dict:
    out = dict(VYCHOZI)
    s = s or {}
    out["ha_on"] = bool(s.get("ha_on"))
    out["ha_url"] = str(s.get("ha_url") or "").strip().rstrip("/")
    out["email_on"] = bool(s.get("email_on"))
    out["email"] = str(s.get("email") or "").strip()
    out["categories"] = [k for k in (s.get("categories") or []) if k in KATEGORIE]
    sev = str(s.get("min_severity") or "low").lower()
    out["min_severity"] = sev if sev in _SEV else "low"
    for k in ("quiet_from", "quiet_to"):
        v = str(s.get(k) or "").strip()
        try:
            datetime.strptime(v, "%H:%M")
        except ValueError:
            v = ""
        out[k] = v
    out["quiet_allow_critical"] = bool(s.get("quiet_allow_critical", True))
    out["hosts"] = [str(h).strip() for h in (s.get("hosts") or []) if str(h).strip()][:50]
    out["reports"] = [r for r in (s.get("reports") or []) if r in REPORTY]
    def _detektory(seznam):
        return sorted({str(m).strip().lower() for m in (seznam or [])
                       if ":" in str(m) and str(m).split(":", 1)[0].strip().lower() in KATEGORIE})[:300]
    out["mute"] = _detektory(s.get("mute"))
    out["off"] = _detektory(s.get("off"))
    # Detektor ma jeden stav; prednost: vypnuto > jen critical > souhrn.
    out["mute"] = [m for m in out["mute"] if m not in out["off"]]
    out["digest"] = [m for m in _detektory(s.get("digest"))
                     if m not in out["off"] and m not in out["mute"]]
    out["categories_off"] = [k for k in (s.get("categories_off") or [])
                             if k in KATEGORIE and k not in out["categories"]]
    lang = str(s.get("lang") or "cs").lower()
    out["lang"] = lang if lang in JAZYKY else "cs"
    servery = []
    for r in (s.get("servers") or [])[:50]:
        if not isinstance(r, dict):
            continue
        vzor = str(r.get("pattern") or "").strip()[:100]
        if not vzor:
            continue
        sev_r = str(r.get("min_severity") or "low").lower()
        servery.append({"pattern": vzor,
                        "categories": [k for k in (r.get("categories") or []) if k in KATEGORIE],
                        "min_severity": sev_r if sev_r in _SEV else "low"})
    out["servers"] = servery
    ost = str(s.get("others_min_severity") or "").lower()
    out["others_min_severity"] = ost if ost in _SEV else ""
    return out


def chyby(s: dict) -> list:
    """Validace pred ulozenim — vraci seznam hlasek (prazdny = OK)."""
    e = []
    if s.get("ha_on"):
        if not str(s.get("ha_url", "")).startswith(("http://", "https://")):
            e.append("Adresa Home Assistantu musí začínat http:// nebo https://")
    if s.get("email_on") and "@" not in str(s.get("email", "")):
        e.append("Neplatná e-mailová adresa")
    return e


def nacti(username: str) -> dict:
    """Nastaveni pro UI. ID webhooku se nevraci, jen priznak ha_webhook_set."""
    c = _conn()
    try:
        r = c.execute("SELECT settings, ha_token_enc FROM user_notify WHERE username=?",
                      (username,)).fetchone()
    finally:
        c.close()
    if not r:
        return dict(VYCHOZI)
    s = _normalizuj(json.loads(r[0] or "{}"))
    s["ha_webhook_set"] = bool(r[1])
    return s


def uloz(username: str, role: str, data: dict) -> dict:
    """Ulozi nastaveni. ha_webhook: neprazdny = nove ID, chybi = ponechat,
    ha_webhook_clear = smazat."""
    s = _normalizuj(data)
    c = _conn()
    try:
        r = c.execute("SELECT ha_token_enc FROM user_notify WHERE username=?",
                      (username,)).fetchone()
        enc = r[0] if r else ""
        if data.get("ha_webhook_clear"):
            enc = ""
        elif str(data.get("ha_webhook") or "").strip():
            tajne = str(data["ha_webhook"]).strip()
            if not _WEBHOOK_RE.match(tajne):
                raise ValueError("ID webhooku smí obsahovat jen písmena, číslice, - a _ (aspoň 16 znaků)")
            enc = _sifruj(tajne)
        if s["ha_on"] and not enc:
            raise ValueError("Pro Home Assistant je potřeba ID webhooku")
        s.pop("ha_webhook_set", None)
        c.execute("""INSERT INTO user_notify (username, role, settings, ha_token_enc, updated_at)
                     VALUES (?, ?, ?, ?, datetime('now'))
                     ON CONFLICT(username) DO UPDATE SET role=excluded.role,
                       settings=excluded.settings, ha_token_enc=excluded.ha_token_enc,
                       updated_at=excluded.updated_at""",
                  (username, role or "", json.dumps(s, ensure_ascii=False), enc))
        c.commit()
    finally:
        c.close()
    out = dict(s)
    out["ha_webhook_set"] = bool(enc)
    return out


def _vsichni():
    try:
        c = _conn()
    except Exception:
        return
    try:
        rows = c.execute("SELECT username, role, settings, ha_token_enc FROM user_notify").fetchall()
    except Exception:
        rows = []   # tabulka jeste neni (stara DB pred init) — nikomu nic
    finally:
        c.close()
    for u, role, s, enc in rows:
        yield u, role, _normalizuj(json.loads(s or "{}")), enc


def _aktualni_role(username: str, ulozena: str) -> str:
    try:
        from .auth import _role_for_user
        r = _role_for_user(username)
        if r:
            return r
    except Exception:
        pass
    if username == getattr(config, "WEB_USER", None):
        return "superadmin"
    return ulozena or ""


# ── filtry ──────────────────────────────────────────────────────────────────

def kategorie_kanalu(channel: str) -> str:
    ch = (channel or "").lower()
    if ch in KATEGORIE:
        return ch
    return "infra"   # info, clusters, general, … jako dosud


def odvod_zavaznost(channel: str, severity=None, status=None) -> str:
    s = str(severity or "").lower()
    if s in _SEV:
        return s
    if str(status or "").upper() == "CRITICAL":
        return "critical"
    if kategorie_kanalu(channel) in ("security", "root"):
        return "high"
    if kategorie_kanalu(channel) == "maintenance":
        return "low"
    return "medium"


def _v_tichych_hodinach(s: dict, ted: datetime) -> bool:
    od, do = s.get("quiet_from"), s.get("quiet_to")
    if not od or not do:
        return False
    t = ted.strftime("%H:%M")
    return (od <= t < do) if od < do else (t >= od or t < do)


def _host_sedi(s: dict, host: str, cluster: str) -> bool:
    vzory = s.get("hosts") or []
    if not vzory:
        return True
    kandidati = [x.lower() for x in (host, cluster) if x]
    return any(fnmatch.fnmatch(k, v.lower()) for v in vzory for k in kandidati)


def _pravidlo_serveru(s: dict, host: str, cluster: str = ""):
    """Prvni pravidlo z "Moje servery", ktere na stroj (nebo cluster) sedi."""
    kandidati = [x.lower() for x in (host, cluster) if x]
    for r in s.get("servers") or []:
        vzor = str(r.get("pattern") or "").lower()
        if vzor and any(fnmatch.fnmatch(k, vzor) for k in kandidati):
            return r
    return None


def chce_incident(s: dict, role: str, channel: str, severity: str,
                  host: str, cluster: str = "", ted: datetime = None, plugin: str = "") -> bool:
    """Ma uzivatel dostat incident?

    Vzdy plati viditelnost (ROOT jen admin a superadmin) a omezeni na hosty — to je
    rozsah, za ktery uzivatel odpovida. Kazda kategorie i detektor ma tri
    stavy: zapnuto / jen critical / vypnuto. "Jen critical" je vychozi pro
    nezvolenou kategorii a ztlumeny detektor — critical tak nezapadne. Uplne
    vypnuti (i critical) musi uzivatel zvolit vyslovne u konkretni kategorie
    nebo detektoru: napr. Icinga s vlastnim alertingem by jinak chodila
    porad, protoze jeji CRITICAL prochazel kazdym filtrem.
    """
    if role not in ROLE_S_NOTIFIKACEMI:
        return False
    kat = kategorie_kanalu(channel)
    if kat == "root" and role not in ("admin", "superadmin"):
        return False
    if not _host_sedi(s, host, cluster):
        return False
    if kat in s.get("categories_off", []):
        return False
    if plugin and f"{kat}:{plugin.lower()}" in s.get("off", []):
        return False
    if severity == "critical":
        return True
    if plugin and f"{kat}:{plugin.lower()}" in s.get("digest", []):
        return False   # jde do denniho souhrnu (chce_do_souhrnu)
    pravidlo = _pravidlo_serveru(s, host, cluster)
    if pravidlo:
        # Muj server: vlastni kategorie (prazdne = jako vychozi) a zavaznost.
        if kat not in (pravidlo.get("categories") or s.get("categories", [])):
            return False
        if plugin and f"{kat}:{plugin.lower()}" in s.get("mute", []):
            return False
        if _SEV.get(severity, 2) < _SEV.get(pravidlo.get("min_severity", "low"), 1):
            return False
        return not _v_tichych_hodinach(s, ted or datetime.now())
    ost = s.get("others_min_severity")
    if ost and _SEV.get(severity, 2) < _SEV.get(ost, 1):
        return False   # ostatni servery: jen od zvolene zavaznosti
    if kat in SOUHRN_KATEGORIE and kat not in s.get("categories", []):
        return False   # udrzba ve vychozim stavu jen do souhrnu
    if kat not in s.get("categories", []):
        return False
    if plugin and f"{kat}:{plugin.lower()}" in s.get("mute", []):
        return False
    if _SEV.get(severity, 2) < _SEV.get(s.get("min_severity", "low"), 1):
        return False
    if _v_tichych_hodinach(s, ted or datetime.now()):
        return False
    return True


def chce_do_souhrnu(s: dict, role: str, channel: str, severity: str,
                    host: str, cluster: str = "", plugin: str = "") -> bool:
    """Patri hlaseni do denniho souhrnu uzivatele? Jen bezna (ne critical)
    hlaseni detektoru, ktery si uzivatel prepnul na "Denni souhrn"."""
    if role not in ROLE_S_NOTIFIKACEMI or not plugin or severity == "critical":
        return False
    kat = kategorie_kanalu(channel)
    if kat == "root" and role not in ("admin", "superadmin"):
        return False
    if not _host_sedi(s, host, cluster) or kat in s.get("categories_off", []):
        return False
    pravidlo = _pravidlo_serveru(s, host, cluster)
    if pravidlo and kat in (pravidlo.get("categories") or s.get("categories", [])):
        return False   # muj server tuhle kategorii chce hned, ne v souhrnu
    vychozi_souhrn = kat in SOUHRN_KATEGORIE and kat not in s.get("categories", [])
    if f"{kat}:{plugin.lower()}" not in s.get("digest", []) and not vychozi_souhrn:
        return False
    return _SEV.get(severity, 2) >= _SEV.get(s.get("min_severity", "low"), 1)


def do_souhrnu(channel: str, severity: str, host: str, cluster: str, plugin: str,
               title: str, body: str, lok=None) -> int:
    """Zaradi hlaseni do denniho souhrnu vsem, kdo ho tam chteji. Vraci pocet.
    lok: volitelna funkce lang -> (titulek, text) — text se ulozi v jazyce uzivatele."""
    n = 0
    zaznamy = []
    for u, ulozena_role, s, _ in _vsichni():
        if chce_do_souhrnu(s, _aktualni_role(u, ulozena_role), channel, severity, host, cluster, plugin):
            t_u, b_u = title or "", body or ""
            if lok:
                try:
                    t_u, b_u = lok(s.get("lang", "cs"))
                except Exception:
                    pass
            zaznamy.append((u, plugin, t_u[:200], b_u[:500]))
    if not zaznamy:
        return 0
    c = _conn()
    try:
        c.executemany("INSERT INTO notify_digest (username, plugin, title, body) VALUES (?,?,?,?)", zaznamy)
        c.commit()
        n = len(zaznamy)
    finally:
        c.close()
    return n


def odesli_souhrny() -> int:
    """Kazdemu uzivateli jedna zprava s nasbiranymi hlasenimi (podle detektoru).
    E-mail ma prednost (delsi text), jinak Home Assistant. Vraci pocet zprav."""
    c = _conn()
    try:
        rows = c.execute("SELECT id, username, plugin, ts, body FROM notify_digest ORDER BY id").fetchall()
    finally:
        c.close()
    if not rows:
        return 0
    po_uzivatelich = {}
    for rid, u, pl, ts, bo in rows:
        po_uzivatelich.setdefault(u, []).append((rid, pl, ts, bo))
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    odeslano, hotove = 0, []
    nastaveni = {u: (s, enc) for u, _, s, enc in _vsichni()}
    for u, polozky in po_uzivatelich.items():
        s, enc = nastaveni.get(u, (None, ""))
        hotove += [p[0] for p in polozky]
        if not s:
            continue
        skupiny = {}
        for _, pl, ts, bo in polozky:
            g = skupiny.setdefault(pl or "?", {"n": 0, "posledni": ""})
            g["n"] += 1
            g["posledni"] = (bo or "").strip().splitlines()[0][:140] if (bo or "").strip() else g["posledni"]
        from . import nalezy_text
        lang = s.get("lang", "cs")
        radky = [f"• {nalezy_text.nazev(pl, lang)} ×{g['n']}" + (f"\n  {g['posledni']}" if g["posledni"] else "")
                 for pl, g in sorted(skupiny.items(), key=lambda x: -x[1]["n"])]
        title = (f"📋 [{instance}] Daily digest — {len(polozky)} reports" if lang == "en"
                 else f"📋 [{instance}] Denní souhrn — {len(polozky)} hlášení")
        body = "\n".join(radky)[:3500]
        try:
            if not _posli_zaznamenane(u, s, enc, title, body, "digest"):
                continue
            odeslano += 1
        except Exception as e:
            logger.warning(f"user_notify: denni souhrn pro {u} se neodeslal: {e}")
            hotove = [h for h in hotove if h not in {p[0] for p in polozky}]   # zkusit priste
    if hotove:
        c = _conn()
        try:
            c.executemany("DELETE FROM notify_digest WHERE id=?", [(h,) for h in hotove])
            c.commit()
        finally:
            c.close()
    return odeslano


def pripominka_ignorovanych(dni: int = 30) -> int:
    """Jednou mesicne: ignorovane nalezy, ktere jsou ignorovane dele nez `dni`
    a za posledni tyden se porad hlasily. Ignorace skutecneho problemu
    (vadny disk, vypadla sluzba) jinak zmizi navzdy. Vraci pocet zprav."""
    from . import nalezy_text, state
    ted = datetime.now(timezone.utc)
    polozky = []
    for row in state.list_ignored():
        try:
            vznik = datetime.fromisoformat(str(row.get("created_at") or "").replace(" ", "T"))
            vznik = vznik if vznik.tzinfo else vznik.replace(tzinfo=timezone.utc)
            zasah = datetime.fromisoformat(str(row.get("last_hit") or ""))
        except ValueError:
            continue
        if (ted - vznik).days >= dni and (ted - zasah).days < 7:
            polozky.append(row)
    if not polozky:
        return 0
    instance = getattr(config, "INSTANCE_NAME", "Sentinel")
    odeslano = 0
    for u, ulozena_role, s, enc in _vsichni():
        role = _aktualni_role(u, ulozena_role)
        if role not in ROLE_S_NOTIFIKACEMI:
            continue
        lang = s.get("lang", "cs")
        vidi = [r for r in polozky if not (str(r["key"]).upper().startswith("ROOT") and role not in ("admin", "superadmin"))]
        if not vidi:
            continue
        radky = []
        for r in vidi[:30]:
            casti = str(r["key"]).split("|")
            plugin = casti[-1] if len(casti) >= 3 else ""
            host = casti[1] if len(casti) >= 3 else ""
            radky.append("• %s%s: %s" % (nalezy_text.nazev(plugin, lang) if plugin else r["key"],
                                          (" · " + host) if host else "",
                                          nalezy_text.text(r.get("last_line") or "", lang, plugin=plugin, key=r.get("key"))[:160]))
        if lang == "en":
            title = f"🙈 [{instance}] Ignored but still reported: {len(vidi)}"
            body = "Ignored for over %d days and still reported in the last week — is ignoring still right?\n" % dni
        else:
            title = f"🙈 [{instance}] Ignorované a stále hlášené: {len(vidi)}"
            body = "Ignorováno déle než %d dní a za poslední týden se pořád hlásí — platí ignorování ještě?\n" % dni
        body = (body + "\n".join(radky))[:3500]
        try:
            if not _posli_zaznamenane(u, s, enc, title, body, "reminder"):
                continue
            odeslano += 1
        except Exception as e:
            logger.warning(f"user_notify: pripominka ignorovanych pro {u} se neodeslala: {e}")
    return odeslano


def _posli_zaznamenane(u, s, enc, title, body, kind):
    """Souhrn / pripominka: e-mail ma prednost, jinak HA. Zaznam v notify_log.
    Vraci False, kdyz uzivatel nema zadny cil; vyjimku propusti."""
    from . import notify_log
    if s["email_on"] and s["email"]:
        notify_log.obal(lambda ti, bo: posli_email(s["email"], ti, bo), u, "email", kind, "", "")(title, body)
        return True
    if s["ha_on"] and s["ha_url"] and _desifruj(enc):
        notify_log.obal(lambda ti, bo: posli_ha(s["ha_url"], _desifruj(enc), ti, bo), u, "ha", kind, "", "")(title, body)
        return True
    return False


def detektory(role: str, dni: int = 30) -> dict:
    """Detektory, ktere za poslednich `dni` neco hlasily, po kategoriich
    (pro prepinace v UI). {kategorie: [{"plugin", "count"}]}"""
    out = {k: {} for k in KATEGORIE}
    try:
        c = _conn()
        try:
            od = f"-{int(dni)} days"
            rows = c.execute("SELECT channel_type, plugin_name, COUNT(*) FROM problems "
                             "WHERE plugin_name IS NOT NULL AND plugin_name != '' GROUP BY 1,2").fetchall()
            rows += c.execute("SELECT channel_type, plugin_name, COUNT(*) FROM issue_history "
                              "WHERE plugin_name IS NOT NULL AND plugin_name != '' "
                              "AND resolved_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY 1,2",
                              (od,)).fetchall()
        finally:
            c.close()
    except Exception:
        rows = []
    for ch, pl, n in rows:
        k = kategorie_kanalu(ch)
        if k == "root" and role not in ("admin", "superadmin"):
            continue
        pl = str(pl).lower()
        out[k][pl] = out[k].get(pl, 0) + int(n or 0)
    from . import nalezy_text
    return {k: [{"plugin": p, "count": n, "name_cs": nalezy_text.nazev(p, "cs"), "name_en": nalezy_text.nazev(p, "en")}
                for p, n in sorted(v.items(), key=lambda x: -x[1])]
            for k, v in out.items() if v}


# ── odeslani ────────────────────────────────────────────────────────────────

_WEBHOOK_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def posli_ha(url: str, webhook_id: str, title: str, body: str, extra: dict = None) -> None:
    """POST na /api/webhook/<id> — bez tokenu. Kdo ID ziska, umi jen spustit
    tu jednu automatizaci (notifikaci). Long-lived token Home Assistantu se
    zamerne nepouziva: nejde omezit a ma plna prava sveho uzivatele, takze
    by kompromitace serveru Sentinelu znamenala vladu nad celym HA.
    `extra` adds fields to the payload (e.g. notification actions)."""
    if not _WEBHOOK_RE.match(webhook_id or ""):
        raise RuntimeError("Neplatné ID webhooku")
    # Bez presmerovani: adresu zadava uzivatel, server nema skakat jinam.
    r = requests.post(f"{url.rstrip('/')}/api/webhook/{webhook_id}",
                      json=dict(extra or {}, title=title, message=body),
                      headers={"Content-Type": "application/json"},
                      timeout=8, allow_redirects=False)
    if r.status_code >= 300:
        raise RuntimeError(f"Home Assistant HTTP {r.status_code}")


def posli_email(adresa: str, title: str, body: str) -> None:
    host = getattr(config, "SMTP_HOST", "")
    if not host:
        raise RuntimeError("SMTP server instance není nastavený (admin: Nastavení → SMTP)")
    import smtplib
    from email.mime.text import MIMEText
    m = MIMEText(f"{body}\n\n-- Sentinel ({getattr(config, 'INSTANCE_NAME', 'Sentinel')})", "plain", "utf-8")
    m["Subject"] = title
    m["From"] = getattr(config, "SMTP_FROM", "") or "sentinel@localhost"
    m["To"] = adresa
    port = int(getattr(config, "SMTP_PORT", 587) or 587)
    u, p = getattr(config, "SMTP_USER", ""), getattr(config, "SMTP_PASS", "")
    if port == 465:
        srv = smtplib.SMTP_SSL(host, port, timeout=15)
    else:
        srv = smtplib.SMTP(host, port, timeout=15)
    with srv:
        srv.ehlo()
        if port == 587:
            srv.starttls()
        if u and p:
            srv.login(u, p)
        srv.sendmail(m["From"], [adresa], m.as_string())


def prijemci(kind: str, channel: str, severity: str, host: str, cluster: str = "", plugin: str = ""):
    """Cile k odeslani: [(username, typ, callable(title, body))]."""
    out = []
    for u, ulozena_role, s, enc in _vsichni():
        role = _aktualni_role(u, ulozena_role)
        if kind.startswith("report:"):
            if role not in ROLE_S_NOTIFIKACEMI or kind[7:] not in s["reports"]:
                continue
            # Report je delsi text — e-mail ma prednost, HA jen kdyz e-mail neni.
            cile = ["email"] if (s["email_on"] and s["email"]) else (["ha"] if s["ha_on"] else [])
        else:
            if not chce_incident(s, role, channel, severity, host, cluster, plugin=plugin):
                continue
            cile = [t for t, zap in (("ha", s["ha_on"]), ("email", s["email_on"] and s["email"])) if zap]
        for t in cile:
            if t == "ha":
                if plugin == "aegis_ids":
                    from . import aegis_block
                    if aegis_block.ha_takes_over(role):
                        continue   # sent by aegis_block with the Block / Analyze actions
                wid = _desifruj(enc)
                if not (wid and s["ha_url"]):
                    continue
                out.append((u, "ha", lambda ti, bo, s=s, wid=wid: posli_ha(s["ha_url"], wid, ti, bo)))
            else:
                out.append((u, "email", lambda ti, bo, a=s["email"]: posli_email(a, ti, bo)))
    return out


def test(username: str, cil: str) -> str:
    """Testovaci zprava na jeden cil uzivatele. Vraci popis, pri chybe vyjimka."""
    s = nacti(username)
    ti = "✅ Sentinel — test notifikace"
    bo = f"Osobní notifikace účtu {username} fungují ({getattr(config, 'INSTANCE_NAME', 'Sentinel')})."
    if cil == "ha":
        c = _conn()
        try:
            r = c.execute("SELECT ha_token_enc FROM user_notify WHERE username=?", (username,)).fetchone()
        finally:
            c.close()
        wid = _desifruj(r[0] if r else "")
        if not (wid and s["ha_url"]):
            raise RuntimeError("Home Assistant není kompletně nastavený (adresa, ID webhooku)")
        posli_ha(s["ha_url"], wid, ti, bo)
        return "Odesláno na webhook Home Assistantu"
    if cil == "email":
        if not s["email"]:
            raise RuntimeError("Chybí e-mailová adresa")
        posli_email(s["email"], ti, bo)
        return f"Odesláno na {s['email']}"
    raise ValueError("neznámý cíl")


def pridej_autonomii() -> int:
    """Jednorazove: kdo ma zapnutou bezpecnost, dostane i novou kategorii
    autonomy — automaticke zasahy jsou jejim dusledkem. Vraci pocet uctu."""
    from .state_agents import get_setting, set_setting
    if get_setting("user_notify.autonomy_added") == "1":
        return 0
    n = 0
    c = _conn()
    try:
        rows = c.execute("SELECT username, settings FROM user_notify").fetchall()
        for u, s in rows:
            d = json.loads(s or "{}")
            kat = d.get("categories") or []
            if "security" in kat and "autonomy" not in kat:
                d["categories"] = kat + ["autonomy"]
                c.execute("UPDATE user_notify SET settings=? WHERE username=?",
                          (json.dumps(d, ensure_ascii=False), u))
                n += 1
        c.commit()
    except Exception as e:
        logger.warning(f"user_notify: pridani autonomie selhalo: {e}")
    finally:
        c.close()
    set_setting("user_notify.autonomy_added", "1")
    return n


# ── odchod od tokenu Home Assistantu ────────────────────────────────────────

def zahod_tokeny() -> int:
    """Jednorazove: drive se do HA posilalo s long-lived tokenem (ulozenym ve
    stejnem sloupci). Ten se smaze a HA se vypne, dokud uzivatel nezada ID
    webhooku. Vraci pocet zasazenych uctu."""
    from .state_agents import get_setting, set_setting
    if getattr(config, "HA_TOKEN", ""):
        logger.warning("user_notify: config.yaml obsahuje homeassistant.token — Sentinel ho "
                       "nepouziva, smazte ho (notifikace do HA jdou pres webhook)")
    if get_setting("user_notify.ha_tokens_dropped") == "1":
        return 0
    n = 0
    c = _conn()
    try:
        for u, nast, enc in c.execute("SELECT username, settings, ha_token_enc FROM user_notify").fetchall():
            if not enc:
                continue
            s = json.loads(nast or "{}")
            s["ha_on"] = False
            c.execute("UPDATE user_notify SET ha_token_enc='', settings=? WHERE username=?",
                      (json.dumps(s, ensure_ascii=False), u))
            n += 1
        c.commit()
    finally:
        c.close()
    set_setting("user_notify.ha_tokens_dropped", "1")
    if n:
        logger.warning(f"user_notify: smazano {n} tokenu Home Assistantu — HA je u techto uctu "
                       "vypnute, dokud nezadaji ID webhooku")
    return n
