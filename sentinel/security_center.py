"""Security Center: the security posture of every machine with an agent, in one picture.

The agent (checks/posture.py) reads and sends the posture: operating system and its end of life, firewall, fail2ban,
effective SSH settings, accounts without a password, restart waiting. Here it is stored (in the derived-data file
next to the vulnerability data), joined with the vulnerability results and given a risk level. No findings are
created from it; the window and the API are the place to look.
"""
import datetime
import json

from . import vulndb

# What each flag costs. Together they decide the level: 6 and more high, 3 to 5 medium, 1 to 2 low, 0 fine.
POINTS = {"uid0": 4, "kev": 4, "no_pw": 3, "empty_ssh": 3, "root_ssh": 3, "eol": 3, "critical_cve": 2,
          "no_firewall": 2, "eol_soon": 1, "pw_ssh": 1, "reboot": 1, "no_fail2ban": 1}


def _now():
    return datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z"


def save_posture(host, p):
    """Stores the posture an agent sent ({hash[, data]}). A hash alone only says the machine is unchanged."""
    if not host or not isinstance(p, dict):
        return False
    c = vulndb._conn()
    try:
        row = c.execute("SELECT hash FROM posture WHERE host = ?", (host,)).fetchone()
        now = _now()
        data = p.get("data")
        if not isinstance(data, dict):
            if row and row[0] == p.get("hash"):
                with c:
                    c.execute("UPDATE posture SET seen = ? WHERE host = ?", (now, host))
            return False
        raw = json.dumps(data)
        if len(raw) > 20000:
            return False
        with c:
            c.execute("INSERT OR REPLACE INTO posture VALUES (?,?,?,?,?)", (host, str(p.get("hash") or "")[:64], now, now, raw))
    finally:
        c.close()
    return True


def flags(data, vulns=None):
    """List of flag names for one machine. `vulns` = {critical, kev, fixable} from the vulnerability results."""
    out = []
    d = data or {}
    eol = (d.get("os") or {}).get("eol")
    if eol == "eol":
        out.append("eol")
    elif eol == "ending":
        out.append("eol_soon")
    ssh = d.get("ssh") or {}
    if str(ssh.get("permit_root_login", "")).lower() == "yes":
        out.append("root_ssh")
    if str(ssh.get("password_auth", "")).lower() == "yes":
        out.append("pw_ssh")
    if str(ssh.get("empty_passwords", "")).lower() == "yes":
        out.append("empty_ssh")
    acc = d.get("accounts") or {}
    if acc.get("no_password"):
        out.append("no_pw")
    if acc.get("uid0"):
        out.append("uid0")
    if d.get("firewall") == "none":
        out.append("no_firewall")
    if not (d.get("fail2ban") or {}).get("running"):
        out.append("no_fail2ban")
    if d.get("reboot_required") is True:
        out.append("reboot")
    v = vulns or {}
    if v.get("kev"):
        out.append("kev")
    if v.get("critical"):
        out.append("critical_cve")
    return out


def level(fl):
    score = sum(POINTS.get(f, 0) for f in fl)
    return score, ("high" if score >= 6 else "medium" if score >= 3 else "low" if score >= 1 else "ok")


def _cluster(host):
    try:
        from . import api as _api
        return _api.get_cluster_from_host(host, fallback="")
    except Exception:
        return ""


def accepted_flags(host):
    """{flag: {note, until, by}} of weak spots a person accepted for this machine and that have not expired."""
    c = vulndb._conn()
    try:
        rows = c.execute("SELECT flag, note, until, by FROM risk_accepted WHERE host = ?", (host,)).fetchall()
    finally:
        c.close()
    today = datetime.date.today().isoformat()
    return {f: {"note": n, "until": u, "by": b} for f, n, u, b in rows if not u or u >= today}


def accept(hosts, flag, note, days, by):
    """Accept a weak spot on machines for `days` days (0 = until revoked), with a note. Returns how many were set."""
    if flag not in SPEC and flag not in POINTS:
        return 0
    until = (datetime.date.today() + datetime.timedelta(days=int(days))).isoformat() if int(days) > 0 else ""
    n = 0
    c = vulndb._conn()
    try:
        with c:
            for h in hosts[:500]:
                if isinstance(h, str) and h and len(h) <= 255:
                    c.execute("INSERT OR REPLACE INTO risk_accepted VALUES (?,?,?,?,?,?)", (h, flag, str(note or "")[:300], until, str(by or "")[:64], _now()))
                    n += 1
    finally:
        c.close()
    return n


def revoke(host, flag):
    c = vulndb._conn()
    try:
        with c:
            return c.execute("DELETE FROM risk_accepted WHERE host = ? AND flag = ?", (host, flag)).rowcount
    finally:
        c.close()


def overview(allow=None):
    """{hosts: [...], tiles: {...}} for the window. `allow(host)` limits it to the machines a user may see (None = all)."""
    c = vulndb._conn()
    try:
        rows = c.execute("SELECT host, updated, data FROM posture ORDER BY host").fetchall()
        vul = {h: (cr, kev, fx) for h, cr, kev, fx in c.execute(
            "SELECT host, SUM(severity='critical'), SUM(kev), SUM(fixed IS NOT NULL) FROM host_vulns GROUP BY host")}
    finally:
        c.close()
    hosts, tiles = [], {}
    for host, updated, raw in rows:
        if allow and not allow(host):
            continue
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        cr, kev, fx = vul.get(host, (0, 0, 0))
        v = {"critical": int(cr or 0), "kev": int(kev or 0), "fixable": int(fx or 0)}
        acc = accepted_flags(host)
        fl_all = flags(d, v)
        fl = [f for f in fl_all if f not in acc]
        score, lv = level(fl)
        for f in fl:
            tiles[f] = tiles.get(f, 0) + 1
        hosts.append({"host": host, "cluster": _cluster(host), "accepted": sorted(set(fl_all) & set(acc)), "updated": updated, "os": d.get("os") or {}, "kernel": d.get("kernel", ""),
                      "uptime_s": d.get("uptime_s"), "firewall": d.get("firewall", ""), "fail2ban": d.get("fail2ban") or {},
                      "ssh": d.get("ssh") or {}, "accounts": d.get("accounts") or {}, "reboot_required": d.get("reboot_required"),
                      "vulns": v, "flags": fl, "score": score, "level": lv})
    hosts.sort(key=lambda h: (-h["score"], h["host"]))
    return {"hosts": hosts, "tiles": tiles, "total": len(hosts), "levels": {k: sum(1 for h in hosts if h["level"] == k) for k in ("high", "medium", "low", "ok")}}


# ── findings (notifications) ────────────────────────────────────────────────────
# flag -> (severity, channel). Critical ones go to the Security channel (immediately); the rest to the Security Center
# category, which by default arrives in the daily summary. A restart waiting is left out: the agent reports it itself.
SPEC = {"uid0": ("critical", "SECURITY"), "no_pw": ("critical", "SECURITY"),
        "empty_ssh": ("high", "SECCENTER"), "root_ssh": ("high", "SECCENTER"), "eol": ("high", "SECCENTER"), "kev": ("high", "SECCENTER"),
        "eol_soon": ("medium", "SECCENTER"), "critical_cve": ("medium", "SECCENTER"),
        "pw_ssh": ("low", "SECCENTER"), "no_firewall": ("low", "SECCENTER"), "no_fail2ban": ("low", "SECCENTER")}
STALE_DAYS = 3                  # a machine silent for longer is not judged (its findings age out by themselves)


def _texts(flag, d, v):
    os_ = d.get("os") or {}
    name = os_.get("name") or os_.get("id") or "?"
    acc = d.get("accounts") or {}
    cs, en = {
        "uid0": ("Jiný účet než root má UID 0: {x}.", "An account other than root has UID 0: {x}."),
        "no_pw": ("Účet s prázdným heslem: {x}.", "Account with an empty password: {x}."),
        "empty_ssh": ("sshd povoluje přihlášení s prázdným heslem.", "sshd allows logins with an empty password."),
        "root_ssh": ("sshd povoluje přihlášení roota heslem (PermitRootLogin yes).", "sshd allows root to log in with a password (PermitRootLogin yes)."),
        "eol": ("Systém {n} už nedostává opravy (konec podpory {x}).", "{n} no longer gets fixes (end of support {x})."),
        "eol_soon": ("Podpora systému {n} končí {x}.", "Support of {n} ends {x}."),
        "kev": ("{x} zneužívaných zranitelností (CISA KEV) s dostupnou opravou.", "{x} exploited vulnerabilities (CISA KEV) with a fix available."),
        "critical_cve": ("{x} kritických zranitelností s dostupnou opravou.", "{x} critical vulnerabilities with a fix available."),
        "pw_ssh": ("sshd povoluje přihlášení heslem.", "sshd allows password logins."),
        "no_firewall": ("Na stroji neplatí žádný firewall.", "No firewall is in force on the machine."),
        "no_fail2ban": ("fail2ban neběží.", "fail2ban is not running."),
    }[flag]
    x = {"uid0": ", ".join(acc.get("uid0") or []), "no_pw": ", ".join(acc.get("no_password") or []),
         "eol": os_.get("eol_date", ""), "eol_soon": os_.get("eol_date", ""),
         "kev": v.get("kev_fix", 0), "critical_cve": v.get("critical_fix", 0)}.get(flag, "")
    return cs.format(n=name, x=x), en.format(n=name, x=x)


def desired(host, data, vfix=None):
    """{key: (severity, channel, text_cs, text_en)} the findings this machine should have right now."""
    v = vfix or {}
    out = {}
    fl = set(flags(data, {"kev": v.get("kev_fix", 0), "critical": v.get("critical_fix", 0)}))
    for f, (sev, ch) in SPEC.items():
        if f in fl:
            cs, en = _texts(f, data or {}, v)
            out["SECCENTER|%s|%s" % (host, f)] = (sev, ch, cs, en)
    return out


def _record_history(host, now_flags):
    """Remembers when a weak spot appeared or went away (a row per change; the first sighting is the baseline)."""
    c = vulndb._conn()
    try:
        row = c.execute("SELECT flags FROM posture_flags WHERE host = ?", (host,)).fetchone()
        before = set(json.loads(row[0])) if row else None
        if before == now_flags:
            return
        added, removed = (sorted(now_flags), []) if before is None else (sorted(now_flags - before), sorted(before - now_flags))
        with c:
            c.execute("INSERT OR REPLACE INTO posture_flags VALUES (?,?,?)", (host, json.dumps(sorted(now_flags)), _now()))
            c.execute("INSERT INTO posture_history (host, ts, added, removed) VALUES (?,?,?,?)", (host, _now(), json.dumps(added), json.dumps(removed)))
            c.execute("DELETE FROM posture_history WHERE host = ? AND id NOT IN (SELECT id FROM posture_history WHERE host = ? ORDER BY id DESC LIMIT 200)", (host, host))
    finally:
        c.close()


def _excluded(host):
    import fnmatch
    from . import config
    return any(fnmatch.fnmatchcase(host, str(p)) for p in (getattr(config, "SECCENTER_EXCLUDE", None) or []))


def evaluate():
    """Opens the findings of the Security Center and closes the ones that no longer apply. Hourly. Returns (open, closed)."""
    from . import config, state
    if not getattr(config, "SECCENTER_ENABLED", True):
        return 0, 0
    c = vulndb._conn()
    try:
        rows = c.execute("SELECT host, seen, data FROM posture").fetchall()
        vfix = {h: {"kev_fix": int(k or 0), "critical_fix": int(cr or 0)} for h, k, cr in c.execute(
            "SELECT host, SUM(kev=1 AND fixed IS NOT NULL), SUM(severity='critical' AND fixed IS NOT NULL) FROM host_vulns GROUP BY host")}
    finally:
        c.close()
    now = datetime.datetime.utcnow()
    want, judged = {}, set()
    for host, seen, raw in rows:
        try:
            if _excluded(host) or (now - datetime.datetime.strptime(seen, "%Y-%m-%dT%H:%M:%SZ")).days >= STALE_DAYS:
                continue
            data_h = json.loads(raw)
            _record_history(host, set(flags(data_h, {"kev": (vfix.get(host) or {}).get("kev_fix", 0), "critical": (vfix.get(host) or {}).get("critical_fix", 0)})))
            acc = accepted_flags(host)
            want.update({k: v for k, v in desired(host, data_h, vfix.get(host)).items() if k.split("|")[2] not in acc})
            judged.add(host)
        except (ValueError, TypeError):
            continue
    opened = 0
    for key, (sev, ch, cs, en) in want.items():
        state.save_problem(key, {"status": "active", "channel_type": ch, "host": key.split("|")[1], "plugin_name": "seccenter", "severity": sev,
                                 "last_line": cs, "last_seen": now.replace(tzinfo=datetime.timezone.utc).isoformat(),
                                 "details": {"code": "seccenter", "params": {"text_cs": cs, "text_en": en}}})
        state.set_issue_severity(key, sev)
        opened += 1
    closed = 0
    for i in state.get_active_issues():
        k = str(i.get("key") or "")
        parts = k.split("|")
        if k.startswith("SECCENTER|") and len(parts) == 3 and k not in want and (parts[1] in judged or _excluded(parts[1])):
            state.resolve_problem(k, reason="auto_recovered")
            closed += 1
    return opened, closed


# ── one machine, in detail ──────────────────────────────────────────────────────
def fix_commands(flag, data, host=""):
    """Commands that fix a weak spot, as TEXT for a person to read and run: nothing here is ever executed."""
    fam = str(((data or {}).get("os") or {}).get("id", "")).lower()
    deb = fam in ("debian", "ubuntu", "raspbian")
    acc = " ".join((data.get("accounts") or {}).get("no_password") or []) if data else ""
    cmds = {
        "uid0": ["# Find out how the account got UID 0 before changing anything", "awk -F: '($3 == 0) {print}' /etc/passwd"],
        "no_pw": ["# lock the accounts that have an empty password", *["passwd -l %s" % a for a in acc.split()[:10]]],
        "empty_ssh": ["sed -i 's/^#\\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config", "sshd -t && systemctl reload sshd"],
        "root_ssh": ["sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config", "sshd -t && systemctl reload sshd"],
        "pw_ssh": ["# only after keys work for everybody who logs in", "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config", "sshd -t && systemctl reload sshd"],
        "no_firewall": (["apt-get install -y ufw", "ufw allow OpenSSH", "ufw --force enable"] if deb else ["systemctl enable --now firewalld", "firewall-cmd --permanent --add-service=ssh", "firewall-cmd --reload"]),
        "no_fail2ban": (["apt-get install -y fail2ban"] if deb else ["dnf install -y fail2ban"]) + ["systemctl enable --now fail2ban"],
        "kev": (["apt-get update && apt-get upgrade"] if deb else ["dnf upgrade --refresh"]) + ["# then restart the services or the machine for kernel and libc fixes"],
        "critical_cve": (["apt-get update && apt-get upgrade"] if deb else ["dnf upgrade --refresh"]),
        "reboot": ["systemctl reboot   # when the machine may be restarted"],
        "eol": ["# the system no longer gets fixes: plan an upgrade to a supported release or a replacement"],
        "eol_soon": ["# plan the upgrade to a supported release before the end of support"],
        "no_fail2ban_note": [],
    }
    return cmds.get(flag, [])


def host_detail(host, limit_vulns=3000):
    """Everything about one machine for its window; None when the machine has no posture."""
    c = vulndb._conn()
    try:
        row = c.execute("SELECT updated, data FROM posture WHERE host = ?", (host,)).fetchone()
        inv = c.execute("SELECT os_id, os_version, kernel, kind, packages, updated, items FROM inventory WHERE host = ?", (host,)).fetchone()
        hist = c.execute("SELECT ts, added, removed FROM posture_history WHERE host = ? ORDER BY id DESC LIMIT 100", (host,)).fetchall()
    finally:
        c.close()
    if not row:
        return None
    data = json.loads(row[1])
    vf = vulndb.host_findings(host, limit_vulns)
    v = {"critical": sum(1 for x in vf if x["severity"] == "critical" and x["fixed"]), "kev": sum(1 for x in vf if x["kev"] and x["fixed"])}
    acc = accepted_flags(host)
    fl_all = flags(data, {"kev": v["kev"], "critical": v["critical"]})
    fl = [f for f in fl_all if f not in acc]
    score, lv = level(fl)
    packages = []
    if inv:
        try:
            packages = [{"name": i[0], "version": i[1], "arch": i[2], "source": i[3]} for i in json.loads(inv[6])]
        except ValueError:
            packages = []
    findings = _host_findings(host)
    return {"host": host, "cluster": _cluster(host), "updated": row[0], "posture": data, "flags": fl, "accepted": {f: acc[f] for f in fl_all if f in acc},
            "score": score, "level": lv, "fixes": {f: fix_commands(f, data, host) for f in set(fl_all)},
            "vulns": vf, "packages": packages, "inventory": {"os_id": inv[0], "os_version": inv[1], "kernel": inv[2], "kind": inv[3], "updated": inv[5]} if inv else None,
            "history": [{"ts": t, "added": json.loads(a), "removed": json.loads(r)} for t, a, r in hist], "findings": findings}


def _host_findings(host):
    """Active findings of the machine (any kind) and the ones resolved lately, as plain rows."""
    from . import state
    out = []
    try:
        for i in state.get_active_issues():
            if str(i.get("host") or "").lower() == host.lower() or str(i.get("key", "")).split("|")[1:2] == [host]:
                out.append({"key": i.get("key"), "state": "active", "severity": i.get("severity") or "", "channel": i.get("channel_type") or "",
                            "text": str(i.get("last_line") or "")[:300], "since": i.get("first_seen") or ""})
    except Exception:
        pass
    try:
        conn = state._get_conn()
        try:
            for k, ch, ll, fs, ra in conn.execute("SELECT key, channel_type, last_line, first_seen, resolved_at FROM issue_history WHERE host = ? ORDER BY resolved_at DESC LIMIT 30", (host,)):
                out.append({"key": k, "state": "resolved", "severity": "", "channel": ch or "", "text": str(ll or "")[:300], "since": fs or "", "resolved_at": ra or ""})
        finally:
            conn.close()
    except Exception:
        pass
    return out[:120]


def analysis_prompt(detail):
    """The text handed to the language model. What came from the machine is marked as untrusted data."""
    from . import ai_guard
    p = detail["posture"]
    lines = ["Machine: %s" % detail["host"], "System: %s (support: %s %s)" % ((p.get("os") or {}).get("name"), (p.get("os") or {}).get("eol"), (p.get("os") or {}).get("eol_date")),
             "Kernel: %s" % p.get("kernel"), "Firewall: %s" % p.get("firewall"), "fail2ban: %s" % (p.get("fail2ban") or {}),
             "SSH: %s" % (p.get("ssh") or {}), "Accounts without a password: %s; extra UID 0: %s" % ((p.get("accounts") or {}).get("no_password"), (p.get("accounts") or {}).get("uid0")),
             "Restart waiting: %s" % p.get("reboot_required"), "Weak spots: %s" % ", ".join(detail["flags"])]
    top = [v for v in detail["vulns"] if v["fixed"]][:15]
    lines.append("Vulnerabilities with a fix (most urgent first):")
    lines += ["- %s %s in %s %s -> fixed in %s%s" % (v["cve"], v["severity"], v["package"], v["installed"], v["fixed"], " [exploited in the wild]" if v["kev"] else "") for v in top]
    return ("You are a senior system administrator. Below is the security picture of one machine. Give a short prioritized plan: what to fix "
            "first and why, with concrete commands for this system, then what can wait. Do not invent facts that are not in the data. "
            "Maximum 250 words.\n\n" + ai_guard.untrusted("\n".join(lines), "security picture of a machine", max_len=6000))
