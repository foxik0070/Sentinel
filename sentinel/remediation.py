"""
488: Gradual remediation — the smallest intervention first, a bigger one only on failure.

Previously the AI proposed whatever came to mind — often a restart or reboot, even
when reloading the configuration would do. Here the order is fixed: it starts with
observation, then the smallest possible intervention, and only when it is shown
not to have worked does it move one step up.

WHAT IT RELIES ON:

1. The ladders are a FIXED CATALOG. The model picks only the situation, not the
   commands — the same as for diagnostics (462). So it cannot "skip" to reboot.

2. A higher step is offered only when the previous one VERIFIABLY failed (486).
   Not "the command ran", but "the problem keeps coming back" — otherwise it
   would escalate because of an intervention that had no time to take effect.

3. Destructive steps have `requires_human` and must never run on their own,
   no matter how many times the lower ones failed.
"""
import logging

logger = logging.getLogger(__name__)

# Step 1 is always observation — often the "problem" disappears by itself and
# the only thing a restart would cause is an extra outage.
LADDERS: dict[str, dict] = {
    "service_failed": {
        "desc": "Služba neběží nebo spadla",
        "param": "service",
        "steps": [
            {"level": 1, "cmd": "systemctl status {service} --no-pager -n 30",
             "desc": "Zjistit stav a důvod selhání", "readonly": True},
            {"level": 2, "cmd": "journalctl -u {service} -n 100 --no-pager",
             "desc": "Přečíst log služby", "readonly": True},
            {"level": 3, "cmd": "systemctl reload {service}",
             "desc": "Znovu načíst konfiguraci bez výpadku"},
            {"level": 4, "cmd": "systemctl restart {service}",
             "desc": "Restartovat službu (krátký výpadek)"},
            {"level": 5, "cmd": "reboot",
             "desc": "Restart celého stroje", "requires_human": True},
        ],
    },
    "disk_full": {
        "desc": "Došlo místo na disku",
        "steps": [
            {"level": 1, "cmd": "df -h", "desc": "Kde přesně došlo místo", "readonly": True},
            {"level": 2, "cmd": "du -sh /var/* /tmp/* 2>/dev/null | sort -rh | head -20",
             "desc": "Co místo zabírá", "readonly": True},
            {"level": 3, "cmd": "journalctl --disk-usage",
             "desc": "Kolik zabírá journal", "readonly": True},
            {"level": 4, "cmd": "journalctl --vacuum-time=7d",
             "desc": "Zkrátit journal na 7 dní"},
            {"level": 5, "cmd": "systemctl restart rsyslog",
             "desc": "Uvolnit smazané soubory držené logovací službou"},
        ],
    },
    "high_memory": {
        "desc": "Dochází paměť",
        "steps": [
            {"level": 1, "cmd": "free -m", "desc": "Stav paměti a swapu", "readonly": True},
            {"level": 2, "cmd": "ps -eo pmem,pcpu,pid,comm --sort=-pmem | head -12",
             "desc": "Kdo paměť drží", "readonly": True},
            {"level": 3, "cmd": "dmesg | grep -i -m5 'out of memory'",
             "desc": "Zabíjel už kernel procesy?", "readonly": True},
            {"level": 4, "cmd": "systemctl restart {service}",
             "desc": "Restartovat službu, která paměť drží", "param": "service"},
            {"level": 5, "cmd": "reboot", "desc": "Restart stroje", "requires_human": True},
        ],
    },
    "host_unreachable": {
        "desc": "Stroj neodpovídá",
        "steps": [
            {"level": 1, "cmd": "ping -c3 {host}", "desc": "Odpovídá na ICMP?",
             "readonly": True, "param": "host", "run_locally": True},
            {"level": 2, "cmd": "ip -brief addr", "desc": "Stav síťových rozhraní",
             "readonly": True},
            {"level": 3, "cmd": "systemctl restart networking",
             "desc": "Restart síťování (riskuje ztrátu spojení)", "requires_human": True},
            {"level": 4, "cmd": "reboot", "desc": "Restart stroje", "requires_human": True},
        ],
    },
}

_PARAM_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-")


def normalize_situation(value) -> str:
    """Clean up the category ID from the model.

    Small models copy the format from the prompt and return `id="host_unreachable"`
    instead of a bare `host_unreachable` (verified on llama3.2) — the same issue as
    with ordinal numbers in diagnostics (462). Only a catalog item still gets
    through; this just normalises the notation.
    """
    v = str(value or '').strip().lower()
    if v.startswith('id='):
        v = v[3:]
    return v.strip('\'"` \t')


def _safe_param(value) -> str | None:
    v = str(value or "").strip()
    if not v or len(v) > 64:
        return None
    return v if set(v) <= _PARAM_OK else None


def catalog_for_prompt() -> str:
    """Situations the model chooses from. It does not see the commands — it must not choose them."""
    return "\n".join(f'- id="{k}" — {v["desc"]}' for k, v in LADDERS.items())


def plan_prompt(host: str, plugin: str, message: str) -> str:
    from .ai_guard import untrusted
    return (
        "Jsi zkušený SRE. Zařaď následující problém do jedné z kategorií.\n\n"
        f"PROBLÉM:\n[{plugin}] {host}:\n{untrusted(message)}\n\n"
        f"KATEGORIE:\n{catalog_for_prompt()}\n\n"
        'Odpověz POUZE JSON: {"situation": "<id>", "service": "<jméno služby, '
        'pokud je z problému zřejmé, jinak prázdné>"}'
    )


def next_step(situation: str, attempts: list, params: dict | None = None) -> dict | None:
    """488: What the next step of the ladder is.

    `attempts` are the attempts so far on this issue (486) — they tell what
    has already been tried and whether it verifiably failed.

    Returns None when the ladder is exhausted or a running attempt awaits verification.
    """
    ladder = LADDERS.get(normalize_situation(situation))
    if not ladder:
        return None

    tried, pending = set(), False
    for a in attempts or []:
        if not isinstance(a, dict):
            continue
        cmd = a.get('command') or ''
        status = a.get('status')
        if status == 'pending':
            # We do not know whether the last intervention worked — escalating now
            # would mean restarting something that may be recovering right now.
            pending = True
        if status in ('failed', 'worked', 'uncertain', 'pending'):
            tried.add(cmd)
        if status == 'worked':
            return None            # it worked, no reason to go higher
    if pending:
        return None

    for step in ladder['steps']:
        cmd = step['cmd']
        need = step.get('param') or (ladder.get('param') if '{' in cmd else None)
        if need:
            val = _safe_param((params or {}).get(need))
            if not val:
                # STOP, do not skip. Skipping would fall through to higher
                # steps — and since `reboot` has no parameter, a missing service
                # name would lead straight to a host reboot. Exactly what the
                # ladder is meant to prevent.
                return None
            cmd = cmd.replace('{' + need + '}', val)
        if cmd in tried:
            continue
        return {
            "situation": situation,
            "level": step['level'],
            "command": cmd,
            "desc": step['desc'],
            "readonly": bool(step.get('readonly')),
            "requires_human": bool(step.get('requires_human')),
            "run_locally": bool(step.get('run_locally')),
            "is_last": step is ladder['steps'][-1],
        }
    return None


def plan(situation: str, params: dict | None = None) -> list:
    """The whole ladder for the UI overview — what happens if nothing works."""
    ladder = LADDERS.get(normalize_situation(situation))
    if not ladder:
        return []
    out = []
    for step in ladder['steps']:
        cmd = step['cmd']
        need = step.get('param') or (ladder.get('param') if '{' in cmd else None)
        if need:
            val = _safe_param((params or {}).get(need))
            if not val:
                continue
            cmd = cmd.replace('{' + need + '}', val)
        out.append({"level": step['level'], "command": cmd, "desc": step['desc'],
                    "readonly": bool(step.get('readonly')),
                    "requires_human": bool(step.get('requires_human'))})
    return out
