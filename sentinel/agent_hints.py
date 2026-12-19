"""Suggests a permanent agent config change for a recurring finding (501).

When the same agent finding keeps recurring, a one-off command does not help — it comes back.
The permanent fix is a change of `agent_config.yaml`, i.e. role variables in Ansible.
This module suggests it as a YAML snippet under `checks:`.

The rules are DETERMINISTIC, based on the agent's message format, no AI: the suggestion
must exactly match the options the agent supports. The suggestion is only an aid —
nothing changes by itself, and a human decides whether the finding is noise or a
real problem.
"""
import re

MIN_REPEATS = 3      # from how many occurrences (active + resolved) a finding counts as "recurring"
WINDOW_DAYS = 30

# The agent's default list (checks/system.py). The systemd_ignore_units option
# REPLACES it, so the suggestion must contain it — otherwise units that are
# suppressed today would start being reported.
_SYSTEMD_DEFAULTS = ["session-*.scope", "user@*.service", "user-*.slice"]


def _yaml_list(values, numeric=False):
    return "[" + ", ".join(str(h) if numeric else "'%s'" % h for h in values) + "]"


def _ports(text):
    ports = sorted({int(p) for p in re.findall(r"'(?:tcp|udp):(\d+)'", text)})
    if not ports:
        return None
    return "ports", "checks:\n  security:\n    allowed_ports: %s   # doplnit k dosavadnim" % _yaml_list(ports, True)


def _root_ip(text):
    ips = sorted(set(re.findall(r"from (\d{1,3}(?:\.\d{1,3}){3})", text)))
    if not ips:
        return None
    return "root_ips", "checks:\n  security:\n    root_login_ignore_ips: %s   # doplnit k dosavadnim" % _yaml_list(ips)


def _service_transient(text):
    m = re.search(r"Systemd service '([^']+)' shifted to unexpected state: (activating|deactivating|reloading)", text)
    if not m:
        return None
    return "service_transient", ("checks:\n  services:\n    # odebrat polozku sluzby, ktera bezi jen z casovace:\n"
                                 "    # - {name: %s, ...}" % m.group(1))


def _systemd_units(text):
    units = []
    for line in re.findall(r"Failed units detected:\s*(.+)", text):
        units += [u.strip() for u in line.split(",") if u.strip() and u.strip() not in units]
    if not units:
        return None
    items = _SYSTEMD_DEFAULTS + [u for u in units if u not in _SYSTEMD_DEFAULTS]
    return "systemd_units", ("checks:\n  system:\n    # nahrazuje vychozi seznam — vychozi polozky musi zustat\n"
                             "    systemd_ignore_units: %s" % _yaml_list(items))


def _ssh_keys(text):
    m = re.search(r"~/\.ssh/authorized_keys:\s*(.+)", text)
    if not m:
        return None
    accounts = [u.strip() for u in re.sub(r"\s*\(\+\d+\)\s*$", "", m.group(1)).split(",") if u.strip()]
    if not accounts:
        return None
    return "ssh_keys", "checks:\n  security:\n    forbid_user_ssh_keys_allow: %s   # jen sluzebni ucty" % _yaml_list(accounts)


def _dns(text):
    if "Unable to resolve test target domain" not in text:
        return None
    return "dns", "checks:\n  network:\n    dns_test_domain: <jmeno, na kterem stroj opravdu zavisi>"


def _temperature(text):
    m = re.search(r"Current temperature:\s*([\d.]+)", text)
    if not m:
        return None
    t = float(m.group(1))
    warning = (int(t) // 5 + 1) * 5
    return "temperature", ("checks:\n  temperature:\n    # jen pokud je tahle teplota pro stroj normalni\n"
                           "    warning: %.1f\n    critical: %.1f" % (warning, warning + 5))


RULES = {
    "agent_network_port_security": _ports,
    "agent_security_root_monitor": _root_ip,
    "agent_services_monitor": _service_transient,
    "agent_systemd_global_monitor": _systemd_units,
    "agent_security_user_ssh_keys": _ssh_keys,
    "agent_network_dns_monitor": _dns,
    "agent_temperature_monitor": _temperature,
}


def suggest_config_change(plugin: str, text: str, repeats: int):
    """{'reason': code, 'yaml': snippet, 'repeats': n} or None."""
    if repeats < MIN_REPEATS:
        return None
    rule = RULES.get(plugin or "")
    if not rule:
        return None
    result = rule(text or "")
    if not result:
        return None
    reason, yaml = result
    return {"reason": reason, "yaml": yaml, "repeats": repeats}
