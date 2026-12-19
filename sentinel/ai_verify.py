"""
516: Hallucination detection in AI answers.

The model commonly makes up a hostname or a service that does not exist in the
infrastructure — it sounds plausible and a person starts looking for a non-existent machine.

DELIBERATELY CAUTIOUS: we do not flag "false", but "I do not know this, verify it".
Falsely accusing a correct answer is worse than a missed hallucination,
because it undermines trust in the whole warning.

What can and cannot be verified:
  - hostnames  → hard truth (agents, infra map, issues) — reported reliably
  - services   → only "we have seen it before"; a new service may be legitimate,
                 hence lower severity
  - paths      → NOT VERIFIED, that would require going to the machine; reporting them
                 as suspicious would generate nothing but noise
"""
import logging
import re

logger = logging.getLogger(__name__)

# Hostname: alphanumeric groups separated by a dot/hyphen. Inside code
# and URLs it is not matched, that is handled below.
# Letters are taken as unicode — the model writes Czech and a hallucinated name may
# well carry diacritics ("vymyslený-stroj-9"). With [a-z] such a token would fall
# apart into pieces and not match at all.
_HOST_RE = re.compile(r'\b([^\W\d_][^\W_]*(?:[-.][^\W_]+)+)\b', re.UNICODE)
_SERVICE_RE = re.compile(r'\b([a-z][a-z0-9_-]{2,40}\.service)\b', re.I)

# A single-word name (without dot and hyphen) cannot be told apart from an ordinary noun
# — we match it only where the model introduced it with a word like "stroj/host/…".
_INTRODUCED_RE = re.compile(
    r'\b(?:stroj[iíe]?|hostitel[ie]?|host|node|nodu|server(?:u|y)?|uzl[uy]|uzel)\s+'
    r'([a-z][a-z0-9._-]{2,40})\b', re.I)

# Words that commonly follow "stroj/server" and are not machines (Czech model output).
_STOPWORDS = {
    'je', 'není', 'neni', 'byl', 'byla', 'bylo', 'má', 'ma', 'nemá', 'nema',
    'se', 'si', 'na', 'do', 'od', 'ale', 'a', 'i', 'v', 've', 'za', 'po',
    'pro', 'jako', 'kde', 'který', 'ktery', 'která', 'ktera', 'jsou', 'byly',
    'nefunguje', 'funguje', 'běží', 'bezi', 'spadl', 'spadla', 'restart',
    'restartu', 'této', 'teto', 'tohoto', 'toho', 'tom', 'tomto', 'jeho',
    'nebo', 'takže', 'takze', 'protože', 'protoze', 'zřejmě', 'zrejme',
}

# Words that look like a hostname but are not — without this, domains from links,
# file extensions and common technical terms would be reported.
_NOT_HOSTS = {
    'e.g', 'i.e', 'atd.tak', 'apod.a',
    'localhost', 'example.com', 'foo.bar',
}
_COMMON_SUFFIX = (
    '.service', '.socket', '.timer', '.target', '.mount', '.conf', '.log',
    '.json', '.yaml', '.yml', '.txt', '.sh', '.py', '.db', '.gz', '.md',
    '.io', '.com', '.org', '.net', '.cz', '.local', '.sh', '.tar',
)
# Technical terms with a dot/hyphen that are not machines
_TECH_WORDS = {
    'read-only', 'auto-execute', 'dry-run', 'root-cause', 'self-signed',
    'open-webui', 'systemd-journal', 'out-of-memory', 'disk-full',
    'timeout-s', 'non-free', 'log-rotate', 'e-mail', 'on-line', 'off-line',
}


_KNOWN_COMMANDS = {
    'apt-get', 'apt-cache', 'apt-key', 'dpkg-reconfigure', 'dpkg-deb',
    'fail2ban-client', 'fail2ban-server', 'fail2ban-regex',
    'systemd-analyze', 'systemd-resolve', 'systemd-run', 'systemd-tmpfiles',
    'systemd-escape', 'systemd-cat', 'systemd-journal',
    'ip-link', 'ip-addr', 'ip-route',
    'ssh-keygen', 'ssh-copy-id', 'ssh-agent', 'ssh-add',
    'update-alternatives', 'update-grub', 'update-rc.d',
    'timedatectl', 'hostnamectl', 'localectl', 'loginctl', 'resolvectl',
    'ansible-playbook', 'ansible-vault', 'ansible-galaxy',
    'docker-compose', 'git-lfs', 'pip-compile',
    'certbot', 'ufw',
}


def _looks_like_host(token: str) -> bool:
    """Filters out what merely resembles a hostname."""
    t = token.lower().strip('.')
    if t in _NOT_HOSTS or t in _TECH_WORDS or t in _KNOWN_COMMANDS:
        return False
    if t.endswith(_COMMON_SUFFIX):
        return False
    if t.replace('.', '').replace('-', '').isdigit():   # versions, IP fragments
        return False
    if len(t) < 4 or len(t) > 63:
        return False
    # A token with a hyphen and no dot is more likely a command (apt-get, dry-run,
    # read-only) than a machine. The exception is a numbered segment — "db-master-01",
    # "cache-node-7": that is how machines are named, not commands. Without this exception
    # a hallucinated name would pass only when the model introduces it with the word
    # "stroj/server", which does not hold for a bare "Zkontroluj db-master-01".
    if '.' not in t and '-' in t:
        return any(seg.isdigit() for seg in t.split('-'))
    return True


def known_entities(state) -> dict:
    """Collects what really exists in the infrastructure.

    Failure of one source must not declare the whole world unknown — that would
    flag even correct answers as hallucinations, so errors are swallowed
    individually and the result is built from whatever succeeded.
    """
    hosts, services = set(), set()
    try:
        for a in state.get_all_agents() or []:
            if a.get('hostname'):
                hosts.add(str(a['hostname']).lower())
    except Exception as e:
        logger.debug(f"ai_verify: agents unavailable: {e}")
    try:
        from . import config
        for m in getattr(config, 'INFRASTRUCTURE_MAPPING', []) or []:
            for field in ('name', 'mgmt_node'):
                if m.get(field):
                    hosts.add(str(m[field]).lower())
    except Exception as e:
        logger.debug(f"ai_verify: infra map unavailable: {e}")
    try:
        for i in state.get_active_issues() or []:
            if i.get('host'):
                hosts.add(str(i['host']).lower())
            line = str(i.get('last_line') or '')
            for m in _SERVICE_RE.finditer(line):
                services.add(m.group(1).lower())
    except Exception as e:
        logger.debug(f"ai_verify: issues unavailable: {e}")
    return {"hosts": hosts, "services": services}


def _strip_noise(text: str) -> str:
    """Removes parts where hostname-like tokens legitimately occur —
    URLs and code blocks. Without this every domain from a link would be reported."""
    text = re.sub(r'```.*?```', ' ', text or '', flags=re.S)
    text = re.sub(r'`[^`]*`', ' ', text)
    text = re.sub(r'https?://\S+', ' ', text)
    return text


def check(text: str, known: dict) -> dict:
    """Finds entities in the answer that the system does not know.

    Returns {"unknown_hosts": [...], "unknown_services": [...], "suspicious": bool}.
    """
    clean = _strip_noise(text)
    kh = {h.lower() for h in (known or {}).get('hosts', set())}
    ks = {s.lower() for s in (known or {}).get('services', set())}

    unknown_hosts, unknown_services = [], []

    def _consider(tok: str, require_separator: bool):
        if require_separator and not _looks_like_host(tok):
            return
        low = tok.lower().strip('.')
        if not require_separator:
            if low in _STOPWORDS or low.endswith(_COMMON_SUFFIX) or len(low) < 3:
                return
        # A short machine name inside an FQDN counts as a match (rpi vs rpi.local)
        if low in kh or low.split('.')[0] in kh:
            return
        if low not in [u.lower() for u in unknown_hosts]:
            unknown_hosts.append(tok)

    for m in _HOST_RE.finditer(clean):
        _consider(m.group(1), require_separator=True)
    # Single-word names only where the model explicitly called them a machine
    for m in _INTRODUCED_RE.finditer(clean):
        _consider(m.group(1), require_separator=False)

    for m in _SERVICE_RE.finditer(clean):
        low = m.group(1).lower()
        if low in ks or low.replace('.service', '') in kh:
            continue
        if low not in [u.lower() for u in unknown_services]:
            unknown_services.append(m.group(1))

    return {
        "unknown_hosts": unknown_hosts,
        "unknown_services": unknown_services,
        # Only an unknown MACHINE is considered suspicious. An unknown service is
        # common (the model suggests installing something new) and reporting it
        # as a hallucination would be misleading.
        "suspicious": bool(unknown_hosts),
    }


def verify(state, text: str) -> dict:
    """Verifies the answer against the infrastructure state."""
    return check(text, known_entities(state))


def warning_html(result: dict) -> str:
    """Warning for the UI. The wording deliberately does not judge — the model may be right
    and we just have not heard of that machine yet."""
    import html as _html
    if not (result or {}).get("unknown_hosts"):
        return ""
    names = ", ".join(_html.escape(h) for h in result["unknown_hosts"][:5])
    return (
        "<div style='background:rgba(255,193,7,0.12);border:1px solid #ffc107;"
        "border-radius:4px;padding:7px 10px;margin-top:8px;font-size:0.8em;color:#ffc107;'>"
        f"⚠️ V odpovědi jsou stroje, které Sentinel nezná: <b>{names}</b> — ověř si je."
        "</div>"
    )
