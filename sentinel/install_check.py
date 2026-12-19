"""Self-check of the installation: settings that leave the instance open although nothing is "broken".

Each problem is its own finding `SENTINEL|insecure_install|<id>` (infra, with its own text and a concrete fix in
finding_text), opened when the problem is there and resolved when it is gone. It runs at start and every hour.
"""
import os
import stat

from . import config

KEY = "SENTINEL|insecure_install"
SEVERITY = {
    "initial_password": "medium",
    "plaintext_password": "low",
    "plain_http": "medium",
    "config_readable": "high",
    "secret_files": "high",
    "data_dir_open": "medium",
    "ldap_plain": "medium",
}
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _mode(path):
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None


def _secret_files():
    """Files with secrets that must not be readable by anyone but their owner."""
    names = ("client_api_key", "secret_key", config.INITIAL_PASSWORD_FILE)
    out = []
    for d in {config.DATA_DIR, "/var/lib/sentinel"}:
        for n in names:
            p = os.path.join(d, n)
            m = _mode(p)
            if m is not None and m & 0o077:
                out.append(f"{p} ({m:04o})")
    return sorted(out)


def check():
    """The problems found now: {id: detail}. Pure reading, changes nothing."""
    found = {}
    if getattr(config, "INITIAL_PASSWORD_ACTIVE", False):
        found["initial_password"] = os.path.join(config.DATA_DIR, config.INITIAL_PASSWORD_FILE)

    pw = str(config.WEB_PASS or "")
    if pw and not pw.startswith(("$2a$", "$2b$", "$2y$")) and "initial_password" not in found:
        found["plaintext_password"] = config.WEB_USER

    host = str(config.WEB_HOST if not isinstance(config.WEB_HOST, (list, tuple)) else (config.WEB_HOST or [""])[0])
    behind_proxy = any(p not in _LOOPBACK for p in (config.TRUSTED_PROXIES or []))
    if host not in _LOOPBACK and not config.HTTPS_ENABLED and not behind_proxy:
        found["plain_http"] = f"{host}:{config.WEB_PORT}"

    cfg = str(config.CONFIG_PATH)
    m = _mode(cfg)
    if m is not None and m & 0o004:
        found["config_readable"] = f"{cfg} ({m:04o})"

    bad = _secret_files()
    if bad:
        found["secret_files"] = ", ".join(bad)

    m = _mode(config.DATA_DIR)
    if m is not None and m & 0o005:
        found["data_dir_open"] = f"{config.DATA_DIR} ({m:04o})"

    if config.LDAP_ENABLED and not config.LDAP_USE_SSL and not str(config.LDAP_HOST).lower().startswith("ldaps://"):
        found["ldap_plain"] = str(config.LDAP_HOST)
    return found


def report():
    """Opens the findings for what is wrong and resolves the others. Returns what was found."""
    from . import state
    found = check()
    for cid, severity in SEVERITY.items():
        key = f"{KEY}|{cid}"
        if cid in found:
            state.save_problem(key, {
                "status": "active", "channel_type": "infra", "plugin_name": "sentinel_self_check",
                "host": "sentinel",
                # matched by finding_text: keep the beginning of the text as it is
                "last_line": f"Insecure installation [{cid}]: {found[cid]}",
            })
            state.set_issue_severity(key, severity)
        else:
            state.resolve_problem(key, reason="fixed")
    return found
