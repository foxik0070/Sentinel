import re
from datetime import datetime, timezone
from sentinel import api, config

_RX_CACHE: dict = {}


def _compiled(cfg_name: str, default: list):
    """Compiled regexes from the config, cached by the current content.

    The config can be reloaded at runtime, so the cache is keyed by value, not just by name.
    """
    patterns = getattr(config, cfg_name, None) or default
    ck = (cfg_name, tuple(patterns))
    hit = _RX_CACHE.get(ck)
    if hit is None:
        compiled = []
        for p in patterns:
            try:
                compiled.append(re.compile(p, re.IGNORECASE))
            except re.error:
                api.log(f"system_detector: invalid regex in {cfg_name}, skipped: {p!r}")
        _RX_CACHE.clear()
        _RX_CACHE[ck] = compiled
        hit = compiled
    return hit


class Detector(api.BaseDetector):
    def __init__(self, name, config_params=None):
        super().__init__(name, config_params)

    def process(self, lines, file_path):
        if not file_path.endswith("system.log") or not lines: 
            return

        active_server = None
        infra_label = api.get_infrastructure_label(file_path)
        
        # Agregator pro dany beh detektoru
        incidents = {}

        for line in lines:
            line = line.strip()
            if not line or line.startswith("--"): 
                continue

            if line.startswith("SERVER:"):
                active_server = line.split("SERVER:")[1].strip()
                continue
                
            if line.startswith("Checking node:") or line.startswith("---"): 
                continue

            if not active_server: 
                continue

            line_lower = line.lower()

            # 1. Whitelist + known benign noise (SSH scanners, pam/systemd messages
            #    from containers, boot-time timeouts). Without this filter they made up
            #    most of all SYS_ERR and real failures got lost among them.
            if "nas326" in line_lower:
                continue
            if any(rx.search(line) for rx in _compiled('SYS_ERR_IGNORE_PATTERNS', [])):
                continue

            # Rozrazeni typu problemu
            issue_type = None
            severity_prefix = ""
            channel = "infra"

            if "out of memory" in line_lower or "killed process" in line_lower:
                issue_type = "OOM_KILL"
                severity_prefix = "CRITICAL: OOM Killer invoked:"
                channel = "clusters"
            elif "kernel panic" in line_lower or "softlockup" in line_lower or "hard lockup" in line_lower:
                issue_type = "KERNEL_PANIC"
                severity_prefix = "CRITICAL: Kernel event:"
                channel = "root"
            elif any(rx.search(line) for rx in _compiled('SYS_ERR_KEYWORDS', [])):
                issue_type = "SYS_ERR"
                severity_prefix = "System anomaly detected:"
                channel = "infra"

            # Agregace
            if issue_type:
                key = f"{issue_type}|{active_server}"
                if key not in incidents:
                    incidents[key] = {
                        "count": 1,
                        "line": line,
                        "prefix": severity_prefix,
                        "channel": channel,
                        "host": active_server
                    }
                else:
                    incidents[key]["count"] += 1
                    incidents[key]["line"] = line # Keep the last recorded error on the server

        # 2. Batch send only at the end (1 event = 1 server = 1 API call)
        for key, data in incidents.items():
            count = data["count"]
            raw_msg = data["line"]
            
            if count > 1:
                # Message format is matched by finding_text — keep as is.
                final_msg = f"{data['prefix']} ({count}x událostí) Poslední: {raw_msg}"
            else:
                final_msg = f"{data['prefix']} {raw_msg}"

            api.report_problem(key, {
                "status": "active",
                "last_value": count,
                "last_line": final_msg,
                "channel_type": data["channel"],
                "host": data["host"],
                "cluster": infra_label,
                "log_file": file_path,
                "last_seen": datetime.now(timezone.utc).isoformat(),
                "missing_count": 0
            })
