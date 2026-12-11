import os
import re
import hmac
import hashlib
import logging
import requests
import json
import tempfile
import time
import mmap
import urllib.request
import threading
from datetime import datetime, timezone
from collections import defaultdict, deque
from . import config

# --- Logging Setup ---
def _writable_log_file(path: str) -> str:
    """Non-root běh (CI, testy): /var/log/sentinel nemusí být zapisovatelný —
    spadni zpět do systémového tempu místo pádu při importu."""
    log_dir = os.path.dirname(path)
    try:
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
        with open(path, "a"):
            pass
        return path
    except (PermissionError, OSError):
        return os.path.join(tempfile.gettempdir(), os.path.basename(path))

logging.basicConfig(filename=_writable_log_file(config.MAIN_LOG_FILE), level=logging.INFO, format='[%(asctime)s] %(message)s')

ollama_logger = logging.getLogger("ollama")
ollama_handler = logging.FileHandler(_writable_log_file(config.OLLAMA_LOG_FILE))
ollama_handler.setFormatter(logging.Formatter('[%(asctime)s] %(message)s'))
ollama_logger.addHandler(ollama_handler)
ollama_logger.setLevel(logging.INFO)
ollama_logger.propagate = False

def log_message(msg: str):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S,%f")[:-3]
    print(f"[+] [{timestamp}] {str(msg).strip()}")
    logging.info(msg)

def read_file_mmap(file_path: str) -> str:
    """Reads the entire file efficiently using memory mapping."""
    if not os.path.exists(file_path): 
        return ""
    try:
        file_size = os.path.getsize(file_path)
        if file_size == 0: 
            return ""
        with open(file_path, "rb") as f:
            with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                return mm.read().decode('utf-8', errors='replace')
    except Exception:
        try:
            with open(file_path, "r", errors="replace") as f: 
                return f.read()
        except: 
            return ""

def send_to_teams(message: str, channel_type: str = "general"):
    if not getattr(config, "TEAMS_ENABLED", False):
        return

    if not getattr(config, "TEAMS_CHANNELS", None): 
        return

    webhook_url = config.TEAMS_CHANNELS.get(channel_type)
    if not webhook_url:
        return

    formatted_message = message.replace(";", "<br>")
    
    replacements = {
        "Target:": "🎯 <b>Target:</b>", "target:": "🎯 <b>Target:</b>",
        "Source:": "📡 <b>Source:</b>", "source:": "📡 <b>Source:</b>",
        "Target Node:": "🎯 <b>Target Node:</b>", "Source IP:": "📡 <b>Source IP:</b>",
        "Node:": "🖥️ <b>Node:</b>", "node:": "🖥️ <b>Node:</b>",
        "Cluster:": "🗄️ <b>Cluster:</b>", "cluster:": "🗄️ <b>Cluster:</b>",
        "Problem:": "🐛 <span style='color:black; font-weight:bold'>Problem:</span>",
        "problem:": "🐛 <span style='color:black; font-weight:bold'>Problem:</span>",
        "Command:": "⌨️ <span style='color:black; font-weight:bold; font-family:monospace'>Command:</span>",
        "command:": "⌨️ <span style='color:black; font-weight:bold; font-family:monospace'>Command:</span>",
        "Description": "📝 <span style='color:black; font-weight:bold'>Description</span>",
        "Severity": "🌡️ <span style='color:black; font-weight:bold'>Severity</span>",
        "Status": "🚦 <b>Status</b>",
        "Warning:": "⚠️ <span style='color:orange; font-weight:bold'>Warning:</span>",
        "[!]": "⚠️",
        "Critical:": "🚨 <span style='color:red; font-weight:bold'>Critical:</span>",
        "PROBLEM": "🚨 <span style='color:red; font-weight:bold'>PROBLEM</span>",
        "Error:": "❌ <span style='color:red; font-weight:bold'>Error:</span>",
        "FAILED": "🔥 <span style='color:red; font-weight:bold'>FAILED</span>",
        "UNREACHABLE": "🔴 <span style='color:red; font-weight:bold'>UNREACHABLE</span>",
        "Resolved:": "✅ <span style='color:green; font-weight:bold'>Resolved:</span>",
    }
 
    for keyword, replacement in replacements.items():
        formatted_message = formatted_message.replace(keyword, replacement)

    payload = {
        "poster": "Sentinel",
        "location": "Channel",
        "body": { "messageBody": formatted_message }
    }

    if getattr(config, "ARGS", {}).get("DEBUG_MODE"):
        print(f"[DEBUG] Teams Payload ({channel_type}): {webhook_url}")
        return

    headers = {"Content-Type": "application/json; charset=utf-8"}
    
    def _teams_post(*_):
        response = requests.post(webhook_url, json=payload, headers=headers, timeout=10)
        response.raise_for_status()

    # Driv se zprava pri chybe zalogovala a zahodila (4. 12. tak pri 7min vypadku
    # zmizelo 32 hlaseni detektoru). Ted stejna fronta opakovani jako hlavni
    # cesta notifikaci: dalsi pokusy po 30 s, 2 min a 5 min.
    from . import notify_log
    _teams_post = notify_log.obal(_teams_post, "*", "teams", "detector", channel_type, "")
    try:
        _teams_post(message.split("\n")[0][:200], message)
    except Exception as e:
        log_message(f"[!] Error sending to Teams ({channel_type}): {e} — zkusim znovu")
        from . import notifier
        with notifier._retry_lock:
            notifier._retry_queue.append((_teams_post, (message.split("\n")[0][:200], message), {}, 1,
                                          time.time() + notifier._RETRY_BACKOFF[0]))

# --- GENERIC WEBHOOK ---
# --- HOME ASSISTANT NOTIFICATIONS ---
# --- SECURITY MANAGER ---
class SecurityManager:
    def __init__(self):
        self.login_attempts = defaultdict(list)
        self.banned_ips = {}
        self.request_history = defaultdict(lambda: defaultdict(deque))
        # 103: API key brute-force tracking {key_prefix: [timestamps]}
        self._api_key_attempts: dict = defaultdict(list)
    
    def _get_whitelist(self): return config.SECURITY.get("whitelist", ["127.0.0.1"])
    def _get_max_login(self): return config.SECURITY.get("login_max_attempts", 5)
    def _get_ban_time(self): return config.SECURITY.get("login_ban_time", 300)
    def _get_limit(self, atype):
        defaults = {'chat': 60, 'upload': 10, 'ingest': 120}
        return config.SECURITY.get(f"rate_limit_{atype}", defaults.get(atype, 30))

    def _cleanup_attempts(self, ip):
        now = time.time()
        self.login_attempts[ip] = [t for t in self.login_attempts[ip] if t > now - self._get_ban_time()]

    def is_ip_banned(self, ip):
        if ip in self._get_whitelist(): return False
        if ip in self.banned_ips:
            if time.time() > self.banned_ips[ip]:
                del self.banned_ips[ip]
                return False
            return True
        return False

    def register_failed_login(self, ip):
        if ip in self._get_whitelist(): return
        now = time.time()
        self._cleanup_attempts(ip)
        self.login_attempts[ip].append(now)
        count = len(self.login_attempts[ip])
        max_attempts = self._get_max_login()
        log_message(f"Security: Failed login from {ip}. Attempt {count}/{max_attempts}")
        if count >= max_attempts:
            self.banned_ips[ip] = now + self._get_ban_time()
            log_message(f"Security Warning: IP {ip} BANNED for {self._get_ban_time()}s.")

    def check_rate_limit(self, ip, action_type):
        if ip in self._get_whitelist(): return True
        limit = self._get_limit(action_type)
        history = self.request_history[ip][action_type]
        now = time.time()
        while history and history[0] < now - 60: 
            history.popleft()
        if len(history) >= limit:
            log_message(f"Security: Rate limit exceeded for {ip} on {action_type}.")
            return False
        history.append(now)
        return True

    def check_api_key_rate_limit(self, key_prefix: str, ip: str) -> bool:
        """103: Rate-limit failed API key attempts per IP. Max 20 failed attempts/min → 5min block."""
        now = time.time()
        attempts = self._api_key_attempts[ip]
        # Prune entries older than 60s
        self._api_key_attempts[ip] = [t for t in attempts if now - t < 60]
        if len(self._api_key_attempts[ip]) >= 20:
            log_message(f"Security: API key brute-force detected from {ip} ({len(self._api_key_attempts[ip])} attempts/min)")
            return False
        self._api_key_attempts[ip].append(now)
        return True

security = SecurityManager()

def extract_recommended_command(llm_response: str) -> str:
    code_blocks = re.findall(r"\x60\x60\x60(?:bash|sh)?\n(.*?)\x60\x60\x60", llm_response, re.DOTALL)
    if code_blocks: return code_blocks[-1].strip()
    pattern = r"\*\*Recommended Command:\*\*\s*(?:\x60\x60\x60(?:bash)?\s*)?((?:(?!\x60\x60\x60).)+)(?:\x60\x60\x60)?"
    match = re.search(pattern, llm_response, re.IGNORECASE | re.DOTALL)
    if match: return match.group(1).strip()
    return "N/A"

def extract_problem(llm_response: str) -> str:
    pattern = r'\*\*Problem:\*\*\s*"([^"]+)"'
    match = re.search(pattern, llm_response, re.IGNORECASE | re.DOTALL)
    if match: return match.group(1).strip()
    lines = llm_response.split('\n')
    for line in lines:
        if "Problem:" in line or "Issue:" in line: return line.split(':', 1)[1].strip()
    return "Unknown Issue"

# ==============================================================================
# MQTT & HOME ASSISTANT AUTO-DISCOVERY MANAGER
# ==============================================================================
try:
    import paho.mqtt.client as mqtt
    MQTT_AVAILABLE = True
except ImportError:
    MQTT_AVAILABLE = False

class SentinelMqttManager:
    def __init__(self):
        self.client = None
        self.connected = False
        self.ha_discovery_prefix = "homeassistant"
        
    def start(self):
        if not getattr(config, "MQTT_ENABLED", False):
            return
        if not MQTT_AVAILABLE:
            log_message("[!] MQTT povolen, ale chybi knihovna paho-mqtt. Zkuste pip install paho-mqtt.")
            return

        instance_id = getattr(config, "INSTANCE_NAME", "Sentinel").lower().replace(" ", "_")
        self.client = mqtt.Client(client_id=f"sentinel_core_{instance_id}")
        
        if config.MQTT_USER and config.MQTT_PASS:
            self.client.username_pw_set(config.MQTT_USER, config.MQTT_PASS)
            
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        
        try:
            log_message(f"Pripojovani k MQTT brokeru {config.MQTT_HOST}:{config.MQTT_PORT}...")
            self.client.connect_async(config.MQTT_HOST, config.MQTT_PORT, 60)
            self.client.loop_start()
        except Exception as e:
            log_message(f"[!] MQTT spojeni selhalo: {e}")

    def _on_connect(self, client, userdata, flags, rc):
        if rc == 0:
            self.connected = True
            log_message(f"[+] Uspesne pripojeno k MQTT brokeru na {config.MQTT_HOST}")
            self.publish("status", "online", retain=True)
            self._publish_ha_autodiscovery()
        else:
            log_message(f"[!] MQTT odmitlo pripojeni. Navratovy kod: {rc}")

    def _on_disconnect(self, client, userdata, rc):
        self.connected = False
        if rc != 0:
            log_message("[!] Ztrata spojeni s MQTT brokerem. Pokus o reconnect...")

    def publish(self, subtopic, payload, retain=False):
        if not self.connected or not self.client:
            return
        
        instance_id = getattr(config, "INSTANCE_NAME", "Sentinel").lower().replace(" ", "_")
        full_topic = f"{config.MQTT_TOPIC_PREFIX}/{instance_id}/{subtopic}"
        
        if isinstance(payload, dict):
            payload = json.dumps(payload)
            
        self.client.publish(full_topic, str(payload), retain=retain)

    def _publish_ha_autodiscovery(self):
        """Generates MQTT Auto-Discovery payloads so HA creates sensors instantly."""
        instance_name = getattr(config, "INSTANCE_NAME", "Sentinel")
        node_id = instance_name.lower().replace(" ", "_")
        device_info = {
            "identifiers": [f"sentinel_{node_id}"],
            "name": f"Sentinel ({instance_name})",
            "model": "Sentinel",
            "manufacturer": "FoxiK",
            "sw_version": getattr(config, "VERSION", "unknown")
        }

        # ROZŠÍŘENÝ SEZNAM SENZORŮ PRO PLNOHODNOTNÝ DASHBOARD V HA
        sensors = [
            # Pocty nalezu jako lista v UI (kanaly.pocty). Pocet muze klesat,
            # proto measurement, ne total_increasing.
            {"id": "active_issues", "name": "Active Issues", "icon": "mdi:alert-circle", "unit": "issues", "class": "measurement"},
            {"id": "infra_issues", "name": "Infra Issues", "icon": "mdi:server", "class": "measurement"},
            {"id": "agent_issues", "name": "Agent Issues", "icon": "mdi:server-network", "class": "measurement"},
            {"id": "root_issues", "name": "Root Sessions", "icon": "mdi:shield-account", "class": "measurement"},
            {"id": "security_issues", "name": "Security & CVEs", "icon": "mdi:security", "class": "measurement"},
            {"id": "rt_issues", "name": "RT Tickets", "icon": "mdi:ticket-outline", "class": "measurement"},
            {"id": "aegis_alerts_24h", "name": "Aegis Alerts 24h", "icon": "mdi:shield-alert", "class": "measurement"},
            {"id": "aegis_severe_24h", "name": "Aegis Severe Alerts 24h", "icon": "mdi:shield-alert-outline", "class": "measurement"},
            {"id": "aegis_muted_24h", "name": "Aegis Muted Alerts 24h", "icon": "mdi:volume-off", "class": "measurement"},
            {"id": "aegis_blocked", "name": "Aegis Blocked on Router", "icon": "mdi:cancel", "class": "measurement"},
            {"id": "cpu_load", "name": "CPU Load", "icon": "mdi:cpu-64-bit", "unit": "%", "class": "measurement"},
            {"id": "ram_usage", "name": "RAM Usage", "icon": "mdi:memory", "unit": "%", "class": "measurement"},
            {"id": "disk_usage", "name": "Log Disk Usage", "icon": "mdi:harddisk", "unit": "%", "class": "measurement"},
            {"id": "swap_usage", "name": "Swap Usage", "icon": "mdi:swap-horizontal", "unit": "MB", "class": "measurement"},
            {"id": "db_size", "name": "Database Size", "icon": "mdi:database"},
            {"id": "threads", "name": "Active Threads", "icon": "mdi:chart-timeline-variant", "unit": "threads"},
            {"id": "ai_requests", "name": "Total AI Requests", "icon": "mdi:robot-outline", "unit": "req", "class": "total_increasing"},
            {"id": "ai_latency", "name": "AI Avg Latency", "icon": "mdi:timer-outline", "unit": "s", "class": "measurement"},
            {"id": "queue_depth", "name": "AI Queue Depth", "icon": "mdi:tray-full", "unit": "tasks"},
            {"id": "active_clients", "name": "Connected Clients", "icon": "mdi:account-network", "unit": "clients"},
            {"id": "rag_status", "name": "RAG Status", "icon": "mdi:brain"},
            {"id": "uptime", "name": "Uptime", "icon": "mdi:clock-outline"}
        ]

        for s in sensors:
            topic = f"{self.ha_discovery_prefix}/sensor/sentinel_{node_id}/{s['id']}/config"
            state_topic = f"{config.MQTT_TOPIC_PREFIX}/{node_id}/telemetry"
            
            payload = {
                "name": f"{instance_name} {s['name']}",
                "unique_id": f"sentinel_{node_id}_{s['id']}",
                "state_topic": state_topic,
                "value_template": f"{{{{ value_json.{s['id']} }}}}",
                "icon": s['icon'],
                "device": device_info
            }
            if "unit" in s: payload["unit_of_measurement"] = s["unit"]
            if "class" in s: payload["state_class"] = s["class"]

            self.client.publish(topic, json.dumps(payload), retain=True)

mqtt_manager = SentinelMqttManager()


def stale_age_label(issue: dict) -> str | None:
    """Lifecycle: vrátí label stáří ('26h' / '3d') pokud issue překročil 50 %
    svého stale TTL (config STALE_TTL_BY_SEVERITY), jinak None.
    Sdíleno mezi rendererem hlavního view a modal view."""
    try:
        ttl_map = getattr(config, 'STALE_TTL_BY_SEVERITY', {}) or {}
        sev = (issue.get('severity') or '').lower()
        ttl_h = float(ttl_map.get(sev or 'default', ttl_map.get('default', 24)))
        if ttl_h <= 0:
            return None
        ls = datetime.fromisoformat(issue.get('last_seen', ''))
        if ls.tzinfo is None:
            ls = ls.replace(tzinfo=timezone.utc)
        age_h = (datetime.now(timezone.utc) - ls).total_seconds() / 3600
        if age_h <= ttl_h * 0.5:
            return None
        return f"{age_h:.0f}h" if age_h < 48 else f"{age_h/24:.0f}d"
    except Exception:
        return None


def channel_for_plugin(plugin: str) -> str:
    """Kanal podle jmena pluginu, podle config.CHANNEL_MAP.

    Vyhodnocuje se v poradi CHANNEL_MAP_ORDER a vyhrava PRVNI shoda, protoze
    vzory se prekryvaji: agent_security_root_monitor odpovida i vzoru
    agent_security_*, a ma patrit do kanalu root.

    Driv tuto logiku nesly dve natvrdo vypsane mnoziny jmen ve dvou cestach
    ingestu, s rozdilnym obsahem — tataz detekce tedy mohla skoncit v jinem
    kanale podle toho, kudy prisla.
    """
    import fnmatch
    name = (plugin or '').strip()
    if not name:
        return getattr(config, 'CHANNEL_DEFAULT', 'agent')
    mapa = getattr(config, 'CHANNEL_MAP', {}) or {}
    poradi = getattr(config, 'CHANNEL_MAP_ORDER', None) or list(mapa.keys())
    for kanal in poradi:
        for vzor in mapa.get(kanal, []) or []:
            if name == vzor or fnmatch.fnmatchcase(name, vzor):
                return kanal
    return getattr(config, 'CHANNEL_DEFAULT', 'agent')
