"""Navrh trvale upravy configu agenta u opakovaneho nalezu (501).

Kdyz se tentyz nalez agenta opakuje, jednorazovy prikaz nepomuze — vrati se.
Trvala oprava je zmena `agent_config.yaml`, tedy promenne role v Ansiblu.
Tenhle modul ji navrhne jako YAML vyrez pod `checks:`.

Pravidla jsou DETERMINISTICKA podle formatu zprav agenta, zadna AI: navrh
musi presne odpovidat volbam, ktere agent umi. Navrh je jen pomucka —
nic se samo nemeni a o tom, jestli je nalez sum nebo skutecny problem,
rozhoduje clovek.
"""
import re

MIN_OPAKOVANI = 3      # od kolika vyskytu (aktivni + vyresene) je nalez "opakovany"
OKNO_DNI = 30

# Vychozi seznam agenta (checks/system.py). Volba systemd_ignore_units ho
# NAHRAZUJE, takze navrh ho musi obsahovat — jinak by se zacaly hlasit
# jednotky, ktere jsou dnes potlacene.
_SYSTEMD_VYCHOZI = ["session-*.scope", "user@*.service", "user-*.slice"]


def _yaml_seznam(hodnoty, cisla=False):
    return "[" + ", ".join(str(h) if cisla else "'%s'" % h for h in hodnoty) + "]"


def _porty(text):
    porty = sorted({int(p) for p in re.findall(r"'(?:tcp|udp):(\d+)'", text)})
    if not porty:
        return None
    return "ports", "checks:\n  security:\n    allowed_ports: %s   # doplnit k dosavadnim" % _yaml_seznam(porty, True)


def _root_ip(text):
    ips = sorted(set(re.findall(r"from (\d{1,3}(?:\.\d{1,3}){3})", text)))
    if not ips:
        return None
    return "root_ips", "checks:\n  security:\n    root_login_ignore_ips: %s   # doplnit k dosavadnim" % _yaml_seznam(ips)


def _sluzba_prechodna(text):
    m = re.search(r"Systemd service '([^']+)' shifted to unexpected state: (activating|deactivating|reloading)", text)
    if not m:
        return None
    return "service_transient", ("checks:\n  services:\n    # odebrat polozku sluzby, ktera bezi jen z casovace:\n"
                                 "    # - {name: %s, ...}" % m.group(1))


def _systemd_jednotky(text):
    jednotky = []
    for radek in re.findall(r"Failed units detected:\s*(.+)", text):
        jednotky += [u.strip() for u in radek.split(",") if u.strip() and u.strip() not in jednotky]
    if not jednotky:
        return None
    seznam = _SYSTEMD_VYCHOZI + [u for u in jednotky if u not in _SYSTEMD_VYCHOZI]
    return "systemd_units", ("checks:\n  system:\n    # nahrazuje vychozi seznam — vychozi polozky musi zustat\n"
                             "    systemd_ignore_units: %s" % _yaml_seznam(seznam))


def _ssh_klice(text):
    m = re.search(r"~/\.ssh/authorized_keys:\s*(.+)", text)
    if not m:
        return None
    ucty = [u.strip() for u in re.sub(r"\s*\(\+\d+\)\s*$", "", m.group(1)).split(",") if u.strip()]
    if not ucty:
        return None
    return "ssh_keys", "checks:\n  security:\n    forbid_user_ssh_keys_allow: %s   # jen sluzebni ucty" % _yaml_seznam(ucty)


def _dns(text):
    if "Unable to resolve test target domain" not in text:
        return None
    return "dns", "checks:\n  network:\n    dns_test_domain: <jmeno, na kterem stroj opravdu zavisi>"


def _teplota(text):
    m = re.search(r"Current temperature:\s*([\d.]+)", text)
    if not m:
        return None
    t = float(m.group(1))
    varovani = (int(t) // 5 + 1) * 5
    return "temperature", ("checks:\n  temperature:\n    # jen pokud je tahle teplota pro stroj normalni\n"
                           "    warning: %.1f\n    critical: %.1f" % (varovani, varovani + 5))


PRAVIDLA = {
    "agent_network_port_security": _porty,
    "agent_security_root_monitor": _root_ip,
    "agent_services_monitor": _sluzba_prechodna,
    "agent_systemd_global_monitor": _systemd_jednotky,
    "agent_security_user_ssh_keys": _ssh_klice,
    "agent_network_dns_monitor": _dns,
    "agent_temperature_monitor": _teplota,
}


def navrh(plugin: str, text: str, opakovani: int):
    """{'reason': kod, 'yaml': vyrez, 'repeats': n} nebo None."""
    if opakovani < MIN_OPAKOVANI:
        return None
    pravidlo = PRAVIDLA.get(plugin or "")
    if not pravidlo:
        return None
    vysledek = pravidlo(text or "")
    if not vysledek:
        return None
    duvod, yaml = vysledek
    return {"reason": duvod, "yaml": yaml, "repeats": opakovani}
