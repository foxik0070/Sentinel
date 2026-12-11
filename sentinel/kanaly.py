"""Do ktereho seznamu nalez patri — JEDINE misto, kde se to rozhoduje.

Lista (status_check), prehled (overview) i okna incidentu (modal_issues)
tridily kazde po svem: prehled pocital RT tikety mezi incidenty, lista
pocitala Udrzbu z agentu mezi "hlaseni z agentu", okno je nezobrazovalo.
V hlavicce pak svitilo jine cislo, nez ukazalo okno (123 kritickych, nic videt;
13 hlaseni, v okne 4). Kdyz vsichni ctou tuto funkci, rozejit se nemohou.

Seznamy: rt, root, security, agent (vc. udrzby a predikci z agentu), infra.
"""

SEZNAMY = ("security", "root", "agent", "infra", "rt")


def seznam(issue: dict) -> str:
    key = str(issue.get("key") or "")
    ch = str(issue.get("channel_type") or "").lower()
    if key.startswith("RT|"):
        return "rt"
    if not ch and key.startswith("AGENT|"):
        if any(x in key for x in ("agent_root_monitor", "agent_security_root_monitor")):
            return "root"
        if any(x in key for x in ("agent_port_security", "agent_vulnerability_scan", "agent_fail2ban")):
            return "security"
        return "agent"
    if ch in ("root", "security"):
        return ch
    if key.startswith(("PRED_SENS|", "PRED_SAL|")):
        return "infra"          # predpovedi senzoru nejsou z agentu
    if ch in ("agent", "maintenance", "prediction") or key.startswith(("AGENT|", "HW_TREND|")):
        return "agent"
    return "infra"


def pocty(issues, root=True):
    """Pocty nalezu podle seznamu — JEDINY vypocet pro listu v UI i pro
    Home Assistant (MQTT), aby se cisla nerozesla. ROOT jen kdyz ho
    prijemce smi videt."""
    out = {"infra": 0, "agent": 0, "root": 0, "rt": 0, "security": 0}
    for i in issues:
        sz = seznam(i)
        if sz == "root":
            if root:
                out["root"] += 1
        elif sz in out:
            out[sz] += 1
        else:
            out["infra"] += 1
    return out
