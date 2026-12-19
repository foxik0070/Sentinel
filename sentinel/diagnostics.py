"""
462: Diagnostic plan — the AI fetches the data itself instead of guessing.

SECURITY DESIGN: the model DOES NOT GENERATE shell. It only picks IDs from the
fixed catalogue of read-only commands below. That removes the whole surface for
injection and for "creative" destructive commands — anything outside the
catalogue is discarded.

Flow:
  1. plan_prompt()      → the AI gets the issue + catalogue, returns a list of IDs
  2. resolve_steps()    → IDs are mapped to real commands (unknown ones are dropped)
  3. (caller runs them) → via actions.run_ssh_command_real(internal=True)
  4. interpret_prompt() → the outputs go back to the model for evaluation
"""

# Catalogue — STRICTLY read-only. Nothing that writes, restarts or deletes.
# The key is a stable ID the AI refers to; the value is never taken
# from user or model input.
DIAG_CATALOG: dict[str, dict] = {
    "disk_usage":      {"cmd": "df -h",
                        "desc": "Zaplnění disků"},
    "disk_inodes":     {"cmd": "df -i",
                        "desc": "Vyčerpání inodů (disk hlásí plno i s volným místem)"},
    "big_dirs":        {"cmd": "du -sh /var/* /home/* /tmp/* 2>/dev/null | sort -rh | head -20",
                        "desc": "Největší adresáře — co disk zabírá"},
    "memory":          {"cmd": "free -m",
                        "desc": "Volná paměť a swap"},
    "load":            {"cmd": "uptime",
                        "desc": "Load average a doba běhu"},
    "top_cpu":         {"cmd": "ps -eo pcpu,pmem,pid,comm --sort=-pcpu | head -12",
                        "desc": "Procesy podle CPU"},
    "top_mem":         {"cmd": "ps -eo pmem,pcpu,pid,comm --sort=-pmem | head -12",
                        "desc": "Procesy podle paměti"},
    "failed_units":    {"cmd": "systemctl --failed --no-pager",
                        "desc": "Selhané systemd jednotky"},
    "service_status":  {"cmd": "systemctl status {service} --no-pager -n 20",
                        "desc": "Stav konkrétní služby", "param": "service"},
    "journal_errors":  {"cmd": "journalctl -p err -n 40 --no-pager",
                        "desc": "Poslední chyby v journalu"},
    "journal_service": {"cmd": "journalctl -u {service} -n 40 --no-pager",
                        "desc": "Log konkrétní služby", "param": "service"},
    "listening_ports": {"cmd": "ss -tlnp",
                        "desc": "Naslouchající porty a procesy"},
    "network_ifaces":  {"cmd": "ip -brief addr",
                        "desc": "Stav síťových rozhraní"},
    "dmesg_tail":      {"cmd": "dmesg | tail -40",
                        "desc": "Kernel hlášky (OOM, I/O chyby, hardware)"},
    "mounts":          {"cmd": "mount | grep -vE '^(proc|sysfs|cgroup|tmpfs|devpts)'",
                        "desc": "Připojené souborové systémy"},
    "uptime_reboot":   {"cmd": "who -b",
                        "desc": "Čas posledního startu (nečekaný reboot?)"},
}

# Allowed characters in the parameter — a systemd unit name. No spaces or
# metacharacters, so nothing can be smuggled into the command even if the model hallucinates.
_PARAM_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-")

MAX_STEPS = 5


def _safe_param(value: str) -> str | None:
    """Validates the parameter (service name). None = unusable."""
    v = str(value or "").strip()
    if not v or len(v) > 64:
        return None
    return v if set(v) <= _PARAM_OK else None


def catalog_for_prompt() -> str:
    """The catalogue in the form the model receives.

    The ID is quoted so it is clear what the model should return — without that
    small models returned the line number (verified on qwen2.5-coder:1.5b).
    """
    lines = []
    for cid, item in DIAG_CATALOG.items():
        suffix = "  (vyžaduje parametr 'service')" if item.get("param") else ""
        lines.append(f'- id="{cid}" — {item["desc"]}{suffix}')
    return "\n".join(lines)


def plan_prompt(host: str, plugin: str, message: str, telemetry_note: str = "") -> str:
    """Prompt with which the AI picks diagnostic steps.

    543: `message` comes from a log, i.e. an untrusted source — it goes into
    the prompt delimited as data. The main safeguard remains that the model
    only picks IDs from the catalogue, but relying on a single layer is not enough.
    """
    from .ai_guard import wrap_untrusted
    safe_message, _ = wrap_untrusted(message, "hláška z logu")
    return (
        "Jsi zkušený SRE. K následujícímu problému vyber diagnostické příkazy, "
        "které pomohou potvrdit nebo vyvrátit příčinu.\n\n"
        f"PROBLÉM:\n[{plugin}] {host}:\n{safe_message}\n"
        f"{telemetry_note}\n"
        f"DOSTUPNÉ PŘÍKAZY (vybírej POUZE z tohoto seznamu, podle ID):\n"
        f"{catalog_for_prompt()}\n\n"
        f"Vyber maximálně {MAX_STEPS} nejrelevantnějších. Nevymýšlej vlastní příkazy.\n"
        'Odpověz POUZE JSON: {"hypothesis": "<příčina, 1 krátká věta>", '
        '"steps": [{"id": "<id z katalogu>", "service": "<jen u příkazů s parametrem>", '
        '"why": "<max 8 slov>"}]}\n'
        "Pole \"why\" musí být VELMI krátké, jinak se odpověď nevejde."
    )


def resolve_steps(raw_steps) -> list[dict]:
    """Maps IDs from the model to runnable commands.

    Unknown IDs, missing or dangerous parameters and duplicates are DROPPED —
    only what is in the catalogue can run.
    """
    out, seen = [], set()
    for step in (raw_steps or [])[:MAX_STEPS * 2]:
        if not isinstance(step, dict):
            continue
        # Tolerant to the ID format (spaces, case) — models like to format them
        # "nicely". Small models also often return the item's ORDINAL NUMBER
        # instead of its ID, so we accept that too. Still, only an item from
        # the catalogue gets through — nothing else can run.
        cid = str(step.get("id") or "").strip().lower()
        item = DIAG_CATALOG.get(cid)
        if not item and cid.isdigit():
            ids = list(DIAG_CATALOG)
            pos = int(cid) - 1                    # the catalogue is numbered from 1
            item = DIAG_CATALOG[ids[pos]] if 0 <= pos < len(ids) else None
            if item:
                cid = ids[pos]
        if not item:
            continue
        cmd = item["cmd"]
        param_name = item.get("param")
        param_value = None
        if param_name:
            param_value = _safe_param(step.get(param_name))
            if not param_value:
                continue           # without a valid parameter the step makes no sense
            cmd = cmd.replace("{" + param_name + "}", param_value)
        if cmd in seen:
            continue
        seen.add(cmd)
        out.append({
            "id": cid,
            "command": cmd,
            "desc": item["desc"],
            "param": param_value,
            "why": str(step.get("why") or "")[:200],
        })
        if len(out) >= MAX_STEPS:
            break
    return out


def interpret_prompt(host: str, message: str, hypothesis: str, results: list) -> str:
    """Prompt with which the AI evaluates the diagnostic outputs."""
    from .ai_guard import wrap_untrusted
    blocks = []
    from .rag_utils import compress_lines
    for r in results:
        output = (r.get("output") or "").strip()
        # 509: fifty identical lines carry the same information as one, they just
        # eat the window. Collapse BEFORE truncating so more of substance fits.
        if output.count("\n") > 5:
            output = compress_lines(output.splitlines())
        if len(output) > 1500:                       # so it fits into the context
            output = output[:1500] + "\n…(zkráceno)"
        status = "" if r.get("ok") else "  [PŘÍKAZ SELHAL]"
        # 543: command output is another machine's content — into the prompt only as data.
        safe_out, _ = wrap_untrusted(output or '(prázdný výstup)', "výstup příkazu")
        blocks.append(f"$ {r.get('command')}{status}\n{safe_out}")
    return (
        "Jsi zkušený SRE. Níže je problém, tvá původní hypotéza a skutečné "
        "výstupy diagnostických příkazů z daného stroje.\n\n"
        f"PROBLÉM: {host}:\n{wrap_untrusted(message, 'hláška z logu')[0]}\n"
        f"PŮVODNÍ HYPOTÉZA: {hypothesis or '(žádná)'}\n\n"
        f"VÝSTUPY:\n" + "\n\n".join(blocks) + "\n\n"
        "Vyhodnoť, co data ukazují. Pokud hypotézu vyvracejí, řekni to.\n"
        'Odpověz POUZE JSON: {"confirmed": <true/false/null>, '
        '"finding": "<co data ukázala, 1-3 věty česky>", '
        '"next_step": "<co udělat dál, 1 věta>", "confidence": <0-100>}'
    )
