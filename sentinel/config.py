import os
import yaml
import subprocess
import secrets
from pathlib import Path

# --- Technical Config ---
VERSION = "2026.12.151"

def get_git_commit():
    try:
        repo_path = os.path.dirname(os.path.realpath(__file__))
        commit = subprocess.check_output(
            ['git', '-c', 'safe.directory=*', 'rev-parse', '--short', 'HEAD'],
            cwd=repo_path, stderr=subprocess.DEVNULL
        ).decode('ascii').strip()
        return commit
    except Exception:
        import time
        return hex(int(time.time()))[2:]

SUBVERSION = get_git_commit()
SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
CONFIG_PATH = Path("/etc/sentinel/config.yaml")

# --- ASCII banner ---
BANNER = f"""
                   ##  
               ++########++  
              ++++###+++++++  
             +++++++++++-++-.  
            ++++++#++++++-+-  
             ++######+++++--  
             +++  ####+  -+-  
              ++++######++-  
              ++++#######+-#  
               ++++######++-+.-+  
              ++++++###+++##+---++#  
            +++++++++###+#######++++++++  
         -+++++++++++###+#####+#+++++----..-  
      ++-++++++++#######+######++++++++--..  .  
     ---++++##+++#####++####++++#++++---.....  
    --+++++############++###++++#+++---........  
   --++++++##++##########++++++++++----.........  
   --+++++#####++#####+#+++++++++++++-.-.........  
   --++++#####+########++++++-+++++-++--------.-..  
   ++++##########+####++++++-+++++++-+++---------.

              SENTINEL v{VERSION}
"""

# --- Global Default Variables ---
OLLAMA_URL = "http://localhost:11434/v1/chat/completions"
OLLAMA_MODEL = "athene-v2"
OLLAMA_API_KEY = ""
OLLAMA_NUM_CTX = 2048
# Extra fields for the body of an OpenAI /v1 request. Carries properties of a specific model,
# not of Sentinel — e.g. {"chat_template_kwargs": {"enable_thinking": false}}
# for qwen3, which otherwise sends <think> blocks straight in `content`, where they cannot
# be separated from the answer.
OLLAMA_EXTRA_BODY: dict = {}
LOG_DIR = "/var/log/sentinel/logs"
# Permanent history of the security channel. Deliberately OUTSIDE LOG_DIR and outside the database:
# issue_history is pruned after 90 days and an issue can be deleted from the UI; this stays.
# Rotation is handled by logrotate (/etc/logrotate.d/sentinel-security).
SECURITY_LOG_FILE = "/var/log/sentinel/security.log"
DATA_DIR = "/opt/Sentinel/data"
KB_FILE_PATH = "/opt/Sentinel/knowledge_base.txt"
MAIN_LOG_FILE = "/var/log/sentinel/sentinel.log"
OLLAMA_LOG_FILE = "/var/log/sentinel/sentinel-ollama.log"

# Default plugin directory.
# May also be a list of directories — Sentinel keeps only the base, the other detectors
# are deployed by the sentinel-plugins package and environments such as HPC add more.
PLUGIN_DIR = ["/opt/Sentinel/sentinel/plugins", "/opt/sentinel-plugins"]

INSTANCE_NAME = "Unknown"
# External link in the documentation window — only when set. The documentation is
# built in (docs_view.py, sentinel-docs package), there is no separate website.
DOCUMENTATION_URL = ""
# Address of Sentinel Alert as the BROWSER reaches it (for "Detail in Alert" links); empty = no link.
ALERT_URL = ""
# Single sign-on to Sentinel Alert (sso.py): off unless enabled, a secret of 32+ characters shared with Alert and alert_url are set.
SSO_ENABLED = False
SSO_SECRET = ""
SSO_TTL = 60
# Strict-Transport-Security max-age in seconds; 0 = off (the default). See chat_service._add_security_headers.
HSTS_SECONDS = 0
# Built-in documentation (docs_view.py): directory(ies) with Markdown from sentinel-docs.
# The first existing one with index.md wins. The second path is for development in the monorepo.
# Hour at which the daily digest of personal notifications is sent (detectors in the
# "Daily digest" state). config.yaml: notify_digest_hour.
NOTIFY_DIGEST_HOUR = 8
DOCS_DIR = ["/opt/sentinel-docs/docs",
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "sentinel-docs", "docs")]
TEAMS_ENABLED = False
# homeassistant.* from config.yaml is no longer sent — notifications are per user
# (user_notify.py). The values are read only for a one-off migration to a personal target.
HA_URL = ""
HA_TOKEN = ""
HA_NOTIFY_SERVICE = ""

MQTT_ENABLED = False
MQTT_HOST = "192.168.1.1"
MQTT_PORT = 1883
MQTT_USER = ""
MQTT_PASS = ""
MQTT_TOPIC_PREFIX = "sentinel"

WATCH_PATTERNS = ["*.log"]
IGNORE_PATTERNS = ["*.swp", "*.swpx", "sms.txt", "hpc-values.log"]
# Snapshot logs: the collector rewrites them entirely each time (`: > file`), so
# "what was appended is new" does not hold. They must be read whole and dispatched even when the file
# has the same size as last time — otherwise the detector's process() is not called and its
# resolve branch never gets to clean up an issue that has already left the snapshot.
SNAPSHOT_LOGS: list = []
WORKER_THREADS = 2

# Web Defaults
WEB_HOST = "0.0.0.0"
WEB_PORT = 5050
WEB_USER = "admin"
WEB_PASS = "admin"
WEB_VIEWER_USER = "viewer"
WEB_VIEWER_PASS = "viewer"

# Header Sentinel uses to mark its own calls to itself (watchdog
# self-check, security header check). Without it, it shows up among
# connected clients as a user from 127.0.0.1 — i.e. as an "SSH tunnel".
# Excluding the whole loopback is not possible: real people come through SSH tunnels too.
SELF_CHECK_HEADER = "X-Sentinel-Self-Check"

def _load_or_create_secret_key(path: str = "/var/lib/sentinel/secret_key") -> str:
    """235: Loads SECRET_KEY from a file, or generates and stores a new one. Survives a restart."""
    try:
        p = Path(path)
        if p.exists():
            key = p.read_text().strip()
            if len(key) >= 32:
                return key
        # Generate a new key and store it
        key = secrets.token_hex(32)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(key)
            os.chmod(path, 0o600)
        except Exception:
            pass  # Fallback — the key is valid only for this session
        return key
    except Exception:
        return secrets.token_hex(32)

SECRET_KEY = _load_or_create_secret_key()

# QW1: Persistent client API token — never hardcoded
def _load_or_create_client_api_key(path: str = "/var/lib/sentinel/client_api_key") -> str:
    try:
        p = Path(path)
        if p.exists():
            key = p.read_text().strip()
            if len(key) >= 32:
                return key
        key = secrets.token_hex(32)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(key)
            os.chmod(path, 0o600)
        except Exception:
            pass
        return key
    except Exception:
        return secrets.token_hex(32)

CLIENT_API_KEY = _load_or_create_client_api_key()

# Security Defaults
SECURITY = {
    "login_max_attempts": 5,
    "login_ban_time": 300,
    "rate_limit_chat": 60,
    "rate_limit_upload": 10,
    "whitelist": ["127.0.0.1"]
}
# 232: Trusted reverse proxies — IPs from which X-Forwarded-For is trusted
TRUSTED_PROXIES: list = ["127.0.0.1", "::1"]
# Allowed Socket.IO origins (Origin). Empty = only the same origin as the page
# (takes X-Forwarded-Proto/Host from the proxy into account). Read only at startup.
SOCKETIO_ALLOWED_ORIGINS: list = []
# Local GeoLite2-City database (.mmdb) for the agent map. Without it the map
# shows only a list without location — no IP is sent to a third party.
GEOIP_DB: str = "/var/lib/sentinel/GeoLite2-City.mmdb"
GEOIP_ASN_DB: str = "/var/lib/sentinel/GeoLite2-ASN.mmdb"
# Information about IP addresses (address_info.py): PTR, VPN user, type, country/ISP.
IP_INFO: dict = {}
# Aegis blocking on the router through sentinel-alert (alert_url, service_token, never_block).
AEGIS_BLOCKING: dict = {}
# 256: DB size alert threshold (MB)
DB_SIZE_ALERT_MB: int = 500
# 257: Synthetic HTTP health checks [ {name, url, timeout} ]
SYNTHETIC_CHECKS: list = []
S3_ENDPOINT: str = ""         # 330: S3/MinIO URL (e.g. http://minio:9000)
S3_BACKUP_BUCKET: str = ""    # 330: Bucket for backups
S3_ACCESS_KEY: str = ""
S3_SECRET_KEY: str = ""
# Instance SMTP server — only for users' personal e-mail notifications.
SMTP_HOST: str = ""
SMTP_PORT: int = 587
SMTP_USER: str = ""
SMTP_PASS: str = ""
SMTP_FROM: str = "sentinel@localhost"

# LDAP Defaults
LDAP_ENABLED = False
LDAP_HOST = "localhost"
LDAP_PORT = 389
LDAP_USE_SSL = False
LDAP_BASE_DN = ""
LDAP_USER_LOGIN_ATTR = "uid"
LDAP_SEARCH_USER_DN = ""
LDAP_BIND_DN = None
LDAP_BIND_PASSWORD = None
LDAP_VIEWERS = []
LDAP_OPERATORS = []
LDAP_ADMINS = []
LDAP_SUPERADMINS = []
LDAP_USER_OBJECT_FILTER = None

# Separate address for embeddings (OpenAI /v1/embeddings). Empty = OLLAMA_URL base.
EMBEDDING_OLLAMA_URL = ""

# AI gateway (sentinel-ai-gateway): when enabled, Sentinel sends ALL model calls
# (chat, analyses, embeddings) to it via the OpenAI API, and the gateway takes care of
# backend selection, fallback path, queue and backend quirks (Hailo…).
# Without it ollama_url is called directly (also OpenAI API).
AI_GATEWAY_ENABLED = False
AI_GATEWAY_URL = ""
AI_GATEWAY_API_KEY = ""

# Dynamic Containers
INFRASTRUCTURE_MAPPING = []
DETECTORS = []
PROMPTS = {}
TEAMS_CHANNELS = {}
# Channels from which a new finding sends a notification. The rest is only stored and
# visible in the UI. An empty list disables notifications from ingest entirely.
#
# ROOT is DELIBERATELY not here. The list used to be hardcoded ('security','root','clusters'),
# but root logins are routine operation on login nodes, not an incident — it produced
# dozens of messages a day for something nobody reads. The records are still stored
# and visible in the UI and the audit, they just do not ring.
NOTIFY_CHANNELS = ['security', 'clusters']

# Channel assignment by plugin name. It used to be two hardcoded
# name sets in two ingest paths, with DIFFERENT content, so the same
# detection could end up in a different channel depending on how it arrived. A new detector
# also fell into the default channel, even when it was a security finding.
#
# Evaluated in the ORDER given by CHANNEL_MAP_ORDER and the first match wins.
# That is why 'root' is first: agent_security_root_monitor also matches the pattern
# agent_security_*. Patterns are compared with fnmatch.
CHANNEL_MAP_ORDER = ['root', 'maintenance', 'security', 'clusters']
CHANNEL_MAP = {
    'root': ['root_monitor', 'agent_security_root_monitor'],
    # Maintenance: updates, restarts, certificates — not a security incident.
    # Ordered BEFORE security, because some names start with agent_security_*.
    'maintenance': ['agent_security_vulnerability_scan', 'agent_security_reboot_required',
                    'agent_security_needrestart', 'agent_security_unattended_upgrades',
                    'agent_security_kernel_cve', 'agent_ssl_cert_monitor',
                    'agent_process_zombie_monitor', 'agent_kernel_taint_monitor'],
    'security': ['agent_security_*', 'agent_network_port_security',
                 'detector_security', 'sentinel_alert_*', 'aegis_*'],
    'clusters': [],
}
CHANNEL_DEFAULT = 'agent'

LOG_GROUPS = {}
ARGS = {"DEBUG_MODE": False}
CHROMADB_PATH = ""

# Cluster detection — list of {"pattern": "...", "cluster": "NAME"}, matched against hostname
HOST_CLUSTER_RULES: list = []
DEFAULT_CLUSTER: str = "INFRA"

# Prometheus metrics scraping
PROMETHEUS_ENABLED = False
PROMETHEUS_SCRAPE_TOKEN = ""

# --- sentinel-overwatch (reporter from management nodes) ---
# A node nobody has reported for this many days is no longer in the cluster. The window is longer
# than for sessions on purpose: a node does not change every hour and a short retention would
# delete nodes just because overwatch was not running for a while.
OVERWATCH_NODE_RETENTION_DAYS = 14

# --- API call audit ---
# Previously nothing was logged, not even failed authentication. Without records a post-mortem says
# only "something broke" and there is no way to find out what the caller tried before and after.
API_AUDIT_ENABLED = False
API_AUDIT_RETENTION_DAYS = 30
# How many rejected authentications from one address already count as guessing.
API_AUDIT_AUTH_FAILS = 10
# How many successful reads from one address already look like scraping.
API_AUDIT_READ_BURST = 500
# How many DIFFERENT non-existent paths already count as path guessing.
API_AUDIT_PROBE_PATHS = 20

# --- watched paths, credentials and records in the API audit ---
# The lists belong EXCLUSIVELY in the configuration, there are none in the code. The default is
# empty and disabled.
#
#   paths        paths whose calls should be recorded
#   link_paths   paths given in the configuration as a link
#   credentials  credentials whose use should be recorded
#   records      identifiers of records left out of human-facing listings
#
# Whatever is not specified, the installation GENERATES itself on first start and stores,
# so it stays valid after a restart. The generated values differ for each
# installation, so they cannot be derived — only read from a running
# installation.
# How many characters from the end of the log go to the model during incident analysis. A small
# value on purpose: on a weak backend a longer prompt means minutes of
# waiting and the action looks broken.
ANALYZE_LOG_CHARS: int = 3000

API_WATCH: dict = {"enabled": True, "paths": [], "link_paths": [],
                   "credentials": [], "records": [], "alert_loopback": False}
PROMETHEUS_PUSHGATEWAY_URL = ""  # 148: POST metrics to Prometheus pushgateway
FIM_ENABLED = False  # 176: File integrity monitoring
FIM_PATHS: list = []  # 176: List of watched files (default in watcher.py)

# Database retention
DB_RETENTION_DAYS = 2          # retention of RAW telemetry (days)
# Retention of resolved/ignored problems. DB_RETENTION_DAYS used to be used,
# so raising the telemetry retention (for the anomaly baseline) unintentionally extended
# keeping problems — and conversely the default of 2 days deleted issue history almost immediately.
PROBLEM_RETENTION_DAYS: int = 30
TELEMETRY_AGGREGATE_AFTER_HOURS = 24  # aggregate raw telemetry older than N hours (0 = disabled)
ANALYTICS = {}  # runtime override from config.yaml analytics section
HA_THRESHOLDS = {}  # runtime override from config.yaml ha_thresholds section

# SSH execution settings (for run_ssh_command_real in actions.py)
SSH_KEY_PATH = "/opt/Sentinel/conf/.id_ed25519"
SSH_USER = "root"
SSH_JUMP_HOST = ""  # Empty = no jump host; "user@bastion.example.com" = ProxyJump
# 352: path to the ssh-agent socket — allows an encrypted SSH key (the key is unlocked
# in the agent, Sentinel only passes SSH_AUTH_SOCK into the ssh process environment)
SSH_AUTH_SOCK: str = ""

# 010: Customisable channel colours {channel_upper: hex_color}
CHANNEL_COLORS: dict = {
    'SECURITY': '#dc3545',
    'INFRA': '#17a2b8',
    'ICINGA': '#17a2b8',
    'ROOT': '#ffc107',
    'LOGIN': '#6f42c1',
    'AGENT': '#0078d4',
}

# Auto-tagging rules: list of {plugin, host, channel, tag} dicts
AUTO_TAGS: list = []

# Escalation rules: list of {after_hours, severity, channels} dicts (without Teams)
ESCALATION_RULES: list = []

# SLA rules: list of {channel, hours} — an issue active for N hours is an "SLA breach"
SLA_RULES: dict = {}  # {channel_lower: hours}

# Inbound webhook token for receiving alerts from external systems
INBOUND_WEBHOOK_TOKEN: str = ""
AUTO_REGISTER_TOKEN: str = ""  # Empty = disabled; agents with this token auto-register
# Agent protocol: signed requests (`off` | `verify` (default: checked when present) | `require` (no signature = 401)),
# token rotation (days, 0 = off) and the emergency switch that tells every agent not to act (see agent_protocol.py).
AGENT_SIGNATURE_MODE: str = "verify"
AGENT_TOKEN_ROTATE_DAYS: int = 0
AGENT_REACTIONS_PAUSED: bool = False
WINDOWS_INGEST_KEY: str = ""   # Empty = endpoint disabled; Bearer token for Windows agents

# Telemetry alerting rules: [{metric, above, below, channel}]
TELEMETRY_ALERTS: list = []
# Metrics (fnmatch) that σ anomaly detection is not run on. Activity counts
# such as ai_sessions fluctuate depending on who is working — a drop from 6 to 3
# sessions is not a fault, but it used to become a HIGH issue.
TELEMETRY_ANOMALY_IGNORE: list = ["ai_sessions"]
# Absolute normal ranges: a value inside is NOT an anomaly, even if it statistically
# jumps from the mean. Mains voltage 230 V +-10 % (CSN EN 50160) — previously 45 of 62
# anomalies in a week were a voltage of 215-225 V, i.e. completely normal.
TELEMETRY_NORMAL_RANGES: list = [{"metric": "*voltage*", "min": 207, "max": 253}]
# Hosts (fnmatch) whose temperature is taken seriously. LXC containers and VMs read the
# hypervisor's sensor, so one hot night on the hypervisor produced an anomaly for every
# host instead of one. Empty list = all hosts (original behaviour).
TEMPERATURE_HOSTS: list = []
INFLUXDB: dict = {}

# Self-monitoring webhook — POST own health status to an external URL
SELF_MONITOR_WEBHOOK: str = ""

# SNMP Trap receiver (081)
SNMP_TRAP_ENABLED: bool = False
SNMP_TRAP_CFG: dict = {"port": 1162, "host": "0.0.0.0", "community": "", "channel": "infra", "oid_map": {}}

# Network topology (120)
TOPOLOGY_CFG: dict = {"manual_links": [], "snmp_targets": [], "snmp_poll_interval": 300}

# 327: Active SNMP polling of OID values → telemetry (see sentinel/snmp_poll.py)
SNMP_POLL_CFG: dict = {"enabled": False, "interval": 300, "targets": []}

# HTTPS / HTTP2 (129)
HTTPS_ENABLED: bool = False
HTTPS_CERT_FILE: str = ""
HTTPS_KEY_FILE: str = ""
HTTPS_USE_HTTP2: bool = False  # Hypercorn instead of Werkzeug (requires pip install hypercorn)
SELF_MONITOR_INTERVAL: int = 300  # seconds

# Weekly digest report
WEEKLY_REPORT_DAY: int = 0    # 0=Monday … 6=Sunday
WEEKLY_REPORT_HOUR: int = 8

# Auto-resolve: issues from ONLINE agents not updated in N hours are auto-resolved
AUTO_RESOLVE_HOURS = 4
# Auto-resolve: issues missing from N consecutive agent reports are auto-resolved
AUTO_RESOLVE_MISSING_COUNT = 3
# Per-channel issue expiry (025): {channel: days} — resolved after N days even without agent
ISSUE_EXPIRY_DAYS: dict = {}
AGENT_HEARTBEAT_TIMEOUT = 180  # 037: global fallback (seconds)
# Root sessions not confirmed by the detector for longer than N minutes are closed as ended
ROOT_AUDIT_STALE_MINUTES = 30
# How many recent root sessions to show per cluster (a global limit pushed
# quiet clusters out with the listing of the busy one)
ROOT_AUDIT_HISTORY_PER_CLUSTER = 30
# Jump machines (IP, CIDR or DNS name pattern): sessions from them are marked "via jump"
# in the root audit — the person behind the jump is visible only by the key.
ROOT_AUDIT_JUMP_HOSTS: list = []
# Vulnerability data (vulndb.py): the inventory of agents is matched against OSV/KEV/EPSS downloaded here, never by the agents.
VULN_ENABLED = True
# Long description of one CVE, fetched on demand from the OSV API when its page is opened (cached); False = local data only
VULN_FETCH_DETAILS = True
VULN_REFRESH_HOURS = 24
VULN_URLS: dict = {}
# Security Center findings (security_center.py): machines whose findings are not opened (the window still shows them).
SECCENTER_ENABLED = True
SECCENTER_EXCLUDE: list = []
# Network view of machines without an agent (agentless.py): TCP connect only, off unless configured.
AGENTLESS_SCAN: dict = {}
# Backups from the UI / on a schedule: {enabled, interval_hours, keep, include_config, dir}
BACKUP: dict = {}
# Limits of the self-check of Sentinel's own health (selfcheck.py); {enabled: false} switches it off
SELFCHECK: dict = {}
# Permissions and machine scope per user (permissions.py): {enabled, new_users: minimal|legacy, allow_incomplete}. Off by default.
USER_SCOPE: dict = {}
# Known external access (a supplier, a contractor): [{owner: "name*@vendor.example", source: "10.0.17.0/24", note: ""}].
# A root session whose key owner matches AND that comes from the source is not an incident: it is recorded in the root
# audit and announced once, no finding is opened. Both must match; a rule that would match everybody is dropped.
ROOT_KNOWN_EXTERNAL: list = []
# Captured AI sessions: how long to keep ended ones and how many to show per machine.
AI_SESSIONS_RETENTION_DAYS = 30
AI_SESSIONS_HISTORY_PER_HOST = 30
# A session the agent has not confirmed for longer than N minutes is closed. Without this it stays
# active forever after a crashed agent and inflates the count in the header.
AI_SESSIONS_STALE_MINUTES = 30
# How many logs and how many of their last lines to send to the model as context.
# Only files tied to active issues are sent.
CHAT_LOGS_MAX_FILES = 5
CHAT_LOGS_LINES = 40
# 102: IP whitelist per role — {role: ["192.168.0.0/24", ...]}; empty = disabled
IP_WHITELIST: dict = {}
# 082: Syslog UDP receiver
SYSLOG_RECEIVER: dict = {"enabled": False, "port": 514, "host": "0.0.0.0", "channel": "infra", "min_severity": 4}

# Auto-remediation: automatically propose fix actions for detected issues
# (AI proposes actions for approval; when false, it is not even in the menu)
AUTO_REMEDIATION_ENABLED = True
# Fix proposals only for critical and security incidents ("critical"), or
# for all ("all"). Nobody approved proposals for ordinary incidents in production
# and all of them expired — only LLM work and noise in the action list.
AUTO_REMEDIATION_SCOPE = "critical"
# For the same issue a new proposal is not created sooner than after this many hours.
AUTO_REMEDIATION_REPEAT_HOURS = 24.0
# A detector none of whose input logs changed for this many hours is reported as
# blind (SENTINEL|stale_input). Per detector it can be overridden by `stale_hours`, 0 = do not check.
INPUT_STALE_HOURS = 24.0
# The agent is the primary source: findings of these detectors (collector via SSH) are not created
# for a machine with an agent that reported within the last AGENT_PRIMARY_MINUTES —
# the agent reports the same. When the agent goes silent, the collector reports again (fallback).
AGENT_PRIMARY_DETECTORS = ["audit_detector", "capacity_detector", "services_detector",
                           "temperature_detector", "port_detector"]
AGENT_PRIMARY_MINUTES = 30
# Sensor prediction (metrics outside agents): rules by metric name pattern.
#   metric_kinds:  [{match: <regex>, kind: drop_bad|rise_bad|trend|ignore, unit, change_abs, change_rel}]
#   metric_groups: [{match: <regex with a group>, label: "loop {0}"}]
# Without rules only the change is tracked and the group is the metric category.
METRIC_KINDS = []
METRIC_GROUPS = []
# Autonomous response (autonomy.py). Without enabled nothing runs autonomously
# and the "Autonomy" menu is not visible.
AUTONOMY_ENABLED = False
AUTONOMY_UPDATES: dict = {}
# Auto-severity: classify new issues severity via LLM (async, adds ~2-5s delay)
AUTO_SEVERITY_ENABLED = False
# Auto-duplicate: flag new issues that are suspiciously similar to active ones (string match)
AUTO_DUPLICATE_ENABLED = True
# SSH-based update check: periodically SSH each agent to check for pending apt upgrades
SSH_UPDATE_CHECK_ENABLED = False
SSH_UPDATE_CHECK_INTERVAL = 3600  # seconds between checks

# Services that are known to fail harmlessly and should not generate alerts or remediation proposals
IGNORED_FAILED_SERVICES = ["motd-news.service", "apt-news.service"]

# IPs that should never appear in the "connected clients" panel (automated devices, not humans)
EXCLUDED_CLIENT_IPS: list = []

# 366: Issue history retention (days) — prune issue_history older than this
ISSUE_HISTORY_RETENTION_DAYS: int = 90
# Lifecycle: per-severity stale TTL in hours (0 = never auto-resolve).
# An issue without severity falls under "default". Acknowledged issues live longer (multiplier).
STALE_TTL_BY_SEVERITY: dict = {"critical": 48, "high": 24, "medium": 12, "low": 6, "default": 24}
STALE_ACK_MULTIPLIER: float = 2.0
# Recheck endpoint: thresholds in minutes (fresh = still valid, agent/source = auto-resolve)
RECHECK_FRESH_MIN: int = 10
RECHECK_AGENT_SILENCE_MIN: int = 15
RECHECK_SOURCE_SILENCE_MIN: int = 45
# Lifecycle: event-type issues (an aggregate of log events, not a state) have an age cap.
# STALE_TTL_BY_SEVERITY does not apply to them — their last_seen is refreshed by every new
# event on the given host, so they would stay open forever and first_seen would
# show a months-old incident. Once the cap is exceeded they are archived; if
# the anomalies continue, the detector creates a fresh issue with a correct first_seen.
EVENT_ISSUE_MAX_AGE_HOURS: int = 48
EVENT_ISSUE_PREFIXES: list = ["SYS_ERR", "OOM_KILL", "KERNEL_PANIC"]
# Machines whose normal state is "off" — availability_detector inverts the logic
# for them (reports only an unexpected power-on). Complements the hardcoded list
# in the plugin; decommissioned machines belong here so they do not alert forever.
DEFAULT_DOWN_SERVERS: list = []
# system_detector: what to consider an anomaly. Regexes, case-insensitive.
# It used to be a substring match over ["crit","error","fail","timeout",...], so
# "crit" matched unrelated words and "fail" also "failover". Word boundaries prevent that.
SYS_ERR_KEYWORDS: list = [
    r"\bcrit(ical)?\b", r"\balert\b", r"\bemerg(ency)?\b",
    r"\berrors?\b", r"\bfail(ed|ure|s)?\b",
    r"\btime(d)?\s?out\b", r"\bdenied\b", r"\bnot permitted\b",
]
# Known benign noise — drop it before it becomes an issue. Without this,
# 80 % of SYS_ERR is SSH scanners and systemd/pam messages from containers.
SYS_ERR_IGNORE_PATTERNS: list = [
    r"kex_exchange_identification",
    r"pam_systemd\(.*session\): Failed to (create|release) session",
    r"Assertion failed for apparmor\.service",
    r"bgscan simple: Failed to enable signal strength monitoring",
    r"systemd-networkd-wait-online.*Timeout occurred",
    r"blkmapd.*failed: No such file or directory",
    r"activation of module imklog failed",
    # The same in newer rsyslog: an unprivileged LXC container has no access
    # to /proc/kmsg. Not a fault, just a property of the container.
    r"imklog: cannot open kernel log",
    # Package units have 0640 DELIBERATELY (a user on a login node must not read
    # what is watched and how). systemd warns about it on every reload —
    # it is a consequence of a deliberate setting, not a fault.
    r"Configuration file /usr/lib/systemd/system/sentinel[\w.-]*\.service is marked world-inaccessible",
    r"kauditd_printk_skb",
    # The uptime/port check opens TCP to the PBS port and closes it without
    # TLS — one line every 5 minutes, no fault.
    r"proxmox-backup-proxy.*failed to check for TLS handshake: couldn't peek into incoming TCP stream",
]
_SYS_ERR_IGNORE_DEFAULT = list(SYS_ERR_IGNORE_PATTERNS)  # for repeated config loading
# Periodic auto-recheck of long-open issues — the same deterministic
# rules as the manual recheck in the UI. Min age 0 = no lower age bound.
AUTO_RECHECK_ENABLED: bool = True
AUTO_RECHECK_MIN_AGE_HOURS: int = 6
# AI daily digest — send hour (see _generate_ai_daily_digest); -1 = disabled
AI_DIGEST_HOUR: int = 7
# HTTP timeout for AI calls (s) — on an RPi5 CPU a long prompt takes over 90 s
AI_TIMEOUT_SECONDS: int = 180
# 428: Auto-ingest of resolved issues into the RAG KB
RAG_LEARN_RESOLVED: bool = True
# 339: Display timezone for UI timestamps (pytz name, e.g. "Europe/Prague")
DISPLAY_TZ: str = ""
# 407: Heartbeat URL monitoring (list of {name, url, timeout_s})
HEARTBEAT_URLS: list = []
# 408: DNS monitoring — [{domain: "example.com", types: ["A","MX"]}]; checked hourly
DNS_CHECKS: list = []
# 404: SLO targets — {"default": 99.9, "hostname": 99.0} (% uptime over 30 days)
SLO_TARGETS: dict = {"default": 99.9}
# 292: at startup process fresh (.log.1/.log.1.gz) archives after log rotation
PROCESS_ROTATED_LOGS: bool = False
# 415: Gitea issue sync
GITEA_URL: str = ""
GITEA_TOKEN: str = ""
GITEA_REPO: str = ""  # e.g. "owner/repo"

# RT (Request Tracker) integration
RT_CONFIG: dict = {}
HW_WEB_USER: str = ""      # login the HW proxy uses on sentinel-hw devices (hw.web_user)
HW_WEB_PASS: str = ""

def _apply_ai_gateway(conf):
    """Switches model calls to the AI gateway. Called from load_config after loading
    ollama_url, so disabling the gateway restores the original values."""
    global AI_GATEWAY_ENABLED, AI_GATEWAY_URL, AI_GATEWAY_API_KEY
    global OLLAMA_URL, OLLAMA_API_KEY, EMBEDDING_OLLAMA_URL
    if not isinstance(conf, dict):
        conf = {}
    AI_GATEWAY_URL = str(conf.get("url") or "").strip().rstrip("/")
    if AI_GATEWAY_URL.endswith("/v1"):
        AI_GATEWAY_URL = AI_GATEWAY_URL[:-3]
    AI_GATEWAY_API_KEY = str(conf.get("api_key") or "")
    AI_GATEWAY_ENABLED = bool(conf.get("enabled")) and bool(AI_GATEWAY_URL)
    if AI_GATEWAY_ENABLED:
        OLLAMA_URL = AI_GATEWAY_URL + "/v1/chat/completions"
        OLLAMA_API_KEY = AI_GATEWAY_API_KEY
        EMBEDDING_OLLAMA_URL = AI_GATEWAY_URL


def _load_config_file():
    global OLLAMA_URL, OLLAMA_MODEL, OLLAMA_API_KEY, OLLAMA_NUM_CTX, OLLAMA_EXTRA_BODY, LOG_DIR, DATA_DIR, KB_FILE_PATH, CHROMADB_PATH, PLUGIN_DIR, SECURITY_LOG_FILE
    global WORKER_THREADS, WEB_HOST, WEB_PORT, WEB_USER, WEB_PASS, WEB_VIEWER_USER, WEB_VIEWER_PASS, SECRET_KEY
    global INFRASTRUCTURE_MAPPING, DETECTORS, TEAMS_CHANNELS, LOG_GROUPS, NOTIFY_CHANNELS, CHANNEL_MAP, CHANNEL_MAP_ORDER
    global LDAP_ENABLED, LDAP_HOST, LDAP_PORT, LDAP_USE_SSL, LDAP_BASE_DN, LDAP_USER_LOGIN_ATTR
    global LDAP_SEARCH_USER_DN, LDAP_BIND_DN, LDAP_BIND_PASSWORD, LDAP_VIEWERS, LDAP_OPERATORS, LDAP_ADMINS, LDAP_SUPERADMINS, LDAP_USER_OBJECT_FILTER
    global INSTANCE_NAME, TEAMS_ENABLED, HA_URL, HA_TOKEN, HA_NOTIFY_SERVICE
    global MQTT_ENABLED, MQTT_HOST, MQTT_PORT, MQTT_USER, MQTT_PASS, MQTT_TOPIC_PREFIX
    global EMBEDDING_OLLAMA_URL
    global DB_RETENTION_DAYS
    global AUTO_RESOLVE_HOURS, AUTO_RESOLVE_MISSING_COUNT
    global AUTO_REMEDIATION_ENABLED, AUTO_SEVERITY_ENABLED, AUTO_DUPLICATE_ENABLED
    global SSH_UPDATE_CHECK_ENABLED, SSH_UPDATE_CHECK_INTERVAL
    global IGNORED_FAILED_SERVICES, EXCLUDED_CLIENT_IPS, TRUSTED_PROXIES
    global HOST_CLUSTER_RULES, DEFAULT_CLUSTER

    global CONFIG_PATH
    # Prefer writable override in DATA_DIR over read-only /etc path
    _override = Path(DATA_DIR) / "config.yaml"
    if _override.exists() and not (CONFIG_PATH.exists() and CONFIG_PATH.samefile(_override)):
        CONFIG_PATH = _override

    if not CONFIG_PATH.exists():
        print(f"[!] Warning: Config file missing at {CONFIG_PATH}")
        return

    try:
        with open(CONFIG_PATH, "r") as f:
            data = yaml.safe_load(f) or {}
    except Exception as e:
        print(f"[!] Error reading config: {e}")
        return

    # 245+290: Recursively replaces "{SECRET:ENV_VAR}" values from environment variables
    # After substitution delete the var from environ (290: prevents leakage into child processes)
    _used_secret_vars: set = set()
    import re as _re_secret

    def _resolve_env_secrets(obj):
        if isinstance(obj, str):
            m = _re_secret.fullmatch(r'\{SECRET:([A-Za-z_][A-Za-z0-9_]*)\}', obj.strip())
            if m:
                _used_secret_vars.add(m.group(1))
                return os.environ.get(m.group(1), '')
            return obj
        if isinstance(obj, dict):
            return {k: _resolve_env_secrets(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_resolve_env_secrets(i) for i in obj]
        return obj

    data = _resolve_env_secrets(data)
    # 290: Delete used SECRET env variables from the process (prevents leakage)
    for _var in _used_secret_vars:
        os.environ.pop(_var, None)

    # Basic Settings
    OLLAMA_URL = data.get("ollama_url", OLLAMA_URL)
    OLLAMA_MODEL = data.get("ollama_model", OLLAMA_MODEL)
    OLLAMA_API_KEY = data.get("ollama_api_key", OLLAMA_API_KEY)
    OLLAMA_NUM_CTX = data.get("ollama_num_ctx", OLLAMA_NUM_CTX)
    _extra = data.get("ollama_extra_body", OLLAMA_EXTRA_BODY)
    OLLAMA_EXTRA_BODY = _extra if isinstance(_extra, dict) else {}
    LOG_DIR = data.get("log_dir", LOG_DIR)
    _nc = data.get("notify_channels", NOTIFY_CHANNELS)
    if isinstance(_nc, list) and all(isinstance(x, str) for x in _nc):
        NOTIFY_CHANNELS = [x.strip().lower() for x in _nc if x.strip()]
    elif _nc is not None and _nc != NOTIFY_CHANNELS:
        print("[!] notify_channels must be a list of strings, using the default",
              flush=True)
    SECURITY_LOG_FILE = data.get("security_log_file", SECURITY_LOG_FILE)
    _ch = data.get("channels")
    if isinstance(_ch, dict):
        _valid_map = {}
        for _k, _v in _ch.items():
            if isinstance(_v, list) and all(isinstance(x, str) for x in _v):
                _valid_map[str(_k).strip().lower()] = [x.strip() for x in _v if x.strip()]
            else:
                print(f"[!] channels.{_k} must be a list of strings, skipping", flush=True)
        if _valid_map:
            CHANNEL_MAP = _valid_map
            CHANNEL_MAP_ORDER = ([k for k in CHANNEL_MAP_ORDER if k in _valid_map]
                                 + [k for k in _valid_map if k not in CHANNEL_MAP_ORDER])
    elif _ch is not None:
        print("[!] channels must be a mapping, using the default", flush=True)
    _pd = data.get("plugin_dir", PLUGIN_DIR)
    # A wrong type would otherwise crash only later in the plugin manager at os.path.join.
    if isinstance(_pd, (str, os.PathLike)) or (
            isinstance(_pd, (list, tuple)) and all(isinstance(x, (str, os.PathLike)) for x in _pd)):
        PLUGIN_DIR = _pd 
    DATA_DIR = data.get("data_dir", DATA_DIR)
    KB_FILE_PATH = data.get("knowledge_base_file", KB_FILE_PATH)
    CHROMADB_PATH = os.path.join(DATA_DIR, "chroma_db")
    WORKER_THREADS = data.get("worker_threads", WORKER_THREADS)
    LOG_GROUPS = data.get("log_groups", {})

    # Web Config
    web_conf = data.get("web", {})
    WEB_HOST = web_conf.get("host", WEB_HOST)
    WEB_PORT = web_conf.get("port", WEB_PORT)
    WEB_USER = web_conf.get("username", WEB_USER)
    # 347: Prefer the bcrypt hash (password_hash) over plaintext (password)
    WEB_PASS = web_conf.get("password_hash") or web_conf.get("password", WEB_PASS)
    WEB_VIEWER_USER = web_conf.get("viewer_username", WEB_VIEWER_USER)
    WEB_VIEWER_PASS = web_conf.get("viewer_password_hash") or web_conf.get("viewer_password", WEB_VIEWER_PASS)
    SECRET_KEY = web_conf.get("secret_key", SECRET_KEY)

    # Security
    SECURITY.update(data.get("security", {}))
    # 232: Trusted proxies for X-Forwarded-For
    _tp = data.get("trusted_proxies")
    if isinstance(_tp, list):
        TRUSTED_PROXIES = _tp
    global SOCKETIO_ALLOWED_ORIGINS, GEOIP_DB
    if isinstance(data.get("geoip_db"), str):
        GEOIP_DB = data["geoip_db"]
    global GEOIP_ASN_DB, IP_INFO
    if isinstance(data.get("geoip_asn_db"), str):
        GEOIP_ASN_DB = data["geoip_asn_db"]
    IP_INFO = data.get("ip_info") if isinstance(data.get("ip_info"), dict) else {}
    global AEGIS_BLOCKING
    AEGIS_BLOCKING = data.get("aegis_blocking") if isinstance(data.get("aegis_blocking"), dict) else {}
    _so = data.get("socketio_allowed_origins")
    if isinstance(_so, list):
        SOCKETIO_ALLOWED_ORIGINS = [str(x) for x in _so]
    
    # LDAP Config
    ldap_conf = data.get("ldap", {})
    LDAP_ENABLED = ldap_conf.get("enabled", False)
    LDAP_HOST = ldap_conf.get("host", "localhost")
    LDAP_PORT = ldap_conf.get("port", 389)
    LDAP_USE_SSL = ldap_conf.get("use_ssl", False)
    LDAP_BASE_DN = ldap_conf.get("base_dn", "")
    LDAP_USER_LOGIN_ATTR = ldap_conf.get("user_login_attr", "uid")
    LDAP_SEARCH_USER_DN = ldap_conf.get("search_user_dn", "")
    LDAP_BIND_DN = ldap_conf.get("bind_dn", None)
    LDAP_BIND_PASSWORD = ldap_conf.get("bind_password", None)
    
    # Extended roles
    LDAP_VIEWERS = ldap_conf.get("viewer_users", [])
    LDAP_OPERATORS = ldap_conf.get("operator_users", [])
    LDAP_ADMINS = ldap_conf.get("admin_users", [])
    LDAP_SUPERADMINS = ldap_conf.get("superadmin_users", [])
    LDAP_USER_OBJECT_FILTER = ldap_conf.get("user_object_filter", None)

    # --- DYNAMIC AGNOSTIC LOGIC ---
    INFRASTRUCTURE_MAPPING = data.get("infrastructure_mapping", [])
    DETECTORS = data.get("detectors", [])
    TEAMS_CHANNELS = data.get("teams_channels", {})
    HOST_CLUSTER_RULES = data.get("host_cluster_rules", [])
    DEFAULT_CLUSTER = data.get("default_cluster", DEFAULT_CLUSTER)
    
    # Prompts loading (100% Agnostic)
    loaded_prompts = data.get("prompts", {})
    PROMPTS.clear()
    PROMPTS.update(loaded_prompts)

    # Teams, Home Assistant, Other
    INSTANCE_NAME = data.get("instance_name", INSTANCE_NAME)
    global DOCUMENTATION_URL, ALERT_URL, HSTS_SECONDS
    DOCUMENTATION_URL = data.get("documentation_url", DOCUMENTATION_URL)
    _au = str(data.get("alert_url") or "").strip().rstrip("/")
    try:
        HSTS_SECONDS = max(0, min(63072000, int(data.get("hsts_seconds", 0) or 0)))
    except (TypeError, ValueError):
        HSTS_SECONDS = 0
    ALERT_URL = _au if _au.lower().startswith(("http://", "https://")) and " " not in _au else ""
    if _au and not ALERT_URL:
        print(f"[!] alert_url must be an http(s) address, ignored: {_au[:60]!r}", flush=True)
    global SSO_ENABLED, SSO_SECRET, SSO_TTL
    _sso = data.get("sso") or {}
    SSO_ENABLED = _sso.get("enabled", False) is True
    SSO_SECRET = str(_sso.get("secret") or "")
    try:
        SSO_TTL = max(10, min(300, int(_sso.get("ttl_seconds", 60) or 60)))
    except (TypeError, ValueError):
        SSO_TTL = 60
    if SSO_ENABLED and len(SSO_SECRET) < 32:
        print("[!] sso.secret must have at least 32 characters, single sign-on stays off", flush=True)
    global DOCS_DIR, NOTIFY_DIGEST_HOUR
    try:
        NOTIFY_DIGEST_HOUR = max(0, min(23, int(data.get("notify_digest_hour", NOTIFY_DIGEST_HOUR))))
    except (TypeError, ValueError):
        pass
    _dd = data.get("docs_dir", DOCS_DIR)
    if isinstance(_dd, str) or (isinstance(_dd, list) and all(isinstance(x, str) for x in _dd)):
        DOCS_DIR = _dd

    teams_conf = data.get("teams_channels", {})
    TEAMS_ENABLED = teams_conf.get("enabled", False)
    TEAMS_CHANNELS = teams_conf
    
    ha_conf = data.get("homeassistant", {}) or {}
    HA_URL = ha_conf.get("url", HA_URL)
    HA_TOKEN = ha_conf.get("token", HA_TOKEN)
    HA_NOTIFY_SERVICE = ha_conf.get("notify_service", HA_NOTIFY_SERVICE)

    mqtt_conf = data.get("mqtt", {})
    MQTT_ENABLED = mqtt_conf.get("enabled", False)
    MQTT_HOST = mqtt_conf.get("host", MQTT_HOST)
    MQTT_PORT = mqtt_conf.get("port", MQTT_PORT)
    MQTT_USER = mqtt_conf.get("user", MQTT_USER)
    MQTT_PASS = mqtt_conf.get("pass", MQTT_PASS)
    MQTT_TOPIC_PREFIX = mqtt_conf.get("topic_prefix", MQTT_TOPIC_PREFIX)
    
    EMBEDDING_OLLAMA_URL = data.get("embedding_ollama_url", EMBEDDING_OLLAMA_URL)
    _apply_ai_gateway(data.get("ai_gateway") or {})

    # Instance SMTP server (users' personal e-mail notifications)
    global SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM
    smtp_conf = data.get("smtp", {}) or {}
    SMTP_HOST = smtp_conf.get("host", SMTP_HOST)
    SMTP_PORT = int(smtp_conf.get("port", SMTP_PORT))
    SMTP_USER = smtp_conf.get("user", SMTP_USER)
    SMTP_PASS = smtp_conf.get("pass", SMTP_PASS)
    SMTP_FROM = smtp_conf.get("from", SMTP_FROM)

    # Prometheus
    global PROMETHEUS_ENABLED, PROMETHEUS_SCRAPE_TOKEN, PROMETHEUS_PUSHGATEWAY_URL
    prom_conf = data.get("prometheus", {})
    PROMETHEUS_ENABLED = prom_conf.get("enabled", False)
    PROMETHEUS_SCRAPE_TOKEN = prom_conf.get("scrape_token", PROMETHEUS_SCRAPE_TOKEN)
    PROMETHEUS_PUSHGATEWAY_URL = prom_conf.get("pushgateway_url", "")  # 148

    # FIM (176)
    global FIM_ENABLED, FIM_PATHS
    fim_conf = data.get("fim", {})
    FIM_ENABLED = fim_conf.get("enabled", False)
    fim_paths = fim_conf.get("paths", [])
    if isinstance(fim_paths, list) and fim_paths:
        FIM_PATHS = fim_paths

    # 010: Channel colors
    cc = data.get("channel_colors", {})
    if isinstance(cc, dict):
        CHANNEL_COLORS.update({k.upper(): v for k, v in cc.items() if isinstance(v, str)})

    # Database retention
    DB_RETENTION_DAYS = int(data.get("db_retention_days", DB_RETENTION_DAYS))
    global PROBLEM_RETENTION_DAYS
    PROBLEM_RETENTION_DAYS = int(data.get("problem_retention_days", PROBLEM_RETENTION_DAYS))
    global TELEMETRY_AGGREGATE_AFTER_HOURS
    TELEMETRY_AGGREGATE_AFTER_HOURS = int(data.get("telemetry_aggregate_after_hours", TELEMETRY_AGGREGATE_AFTER_HOURS))
    global ANALYTICS, HA_THRESHOLDS, SSH_KEY_PATH, SSH_USER, SSH_JUMP_HOST
    ANALYTICS = data.get("analytics", {})
    HA_THRESHOLDS = data.get("ha_thresholds", {})
    ssh_conf = data.get("ssh_execution", {})
    SSH_KEY_PATH = ssh_conf.get("key_path", SSH_KEY_PATH)
    SSH_USER = ssh_conf.get("user", SSH_USER)
    SSH_JUMP_HOST = ssh_conf.get("jump_host", SSH_JUMP_HOST)
    global SSH_AUTH_SOCK
    SSH_AUTH_SOCK = str(ssh_conf.get("auth_sock", SSH_AUTH_SOCK))
    global AUTO_TAGS, ESCALATION_RULES
    AUTO_TAGS = data.get("auto_tags", [])
    ESCALATION_RULES = data.get("escalation_rules", [])
    global SLA_RULES, INBOUND_WEBHOOK_TOKEN
    # SLA rules: list [{channel, hours}] → dict {channel: hours}
    sla_list = data.get("sla_rules", [])
    SLA_RULES = {r['channel'].lower(): float(r['hours']) for r in sla_list if isinstance(r, dict) and 'channel' in r and 'hours' in r}
    INBOUND_WEBHOOK_TOKEN = data.get("inbound_webhook", {}).get("token", INBOUND_WEBHOOK_TOKEN)
    global AUTO_REGISTER_TOKEN, AGENT_SIGNATURE_MODE, AGENT_TOKEN_ROTATE_DAYS, AGENT_REACTIONS_PAUSED
    AUTO_REGISTER_TOKEN = data.get("auto_register_token", AUTO_REGISTER_TOKEN)
    _ap = data.get("agent_protocol") or {}
    AGENT_SIGNATURE_MODE = str(_ap.get("signature", "verify")).lower() if str(_ap.get("signature", "verify")).lower() in ("off", "verify", "require") else "verify"
    try:
        AGENT_TOKEN_ROTATE_DAYS = max(0, int(_ap.get("token_rotate_days", 0) or 0))
    except (TypeError, ValueError):
        AGENT_TOKEN_ROTATE_DAYS = 0
    AGENT_REACTIONS_PAUSED = _ap.get("pause_reactions", False) is True
    global VULN_ENABLED, VULN_REFRESH_HOURS, VULN_URLS, VULN_FETCH_DETAILS
    _vc = data.get("vulnerabilities") or {}
    VULN_ENABLED = _vc.get("enabled", True) is not False
    VULN_FETCH_DETAILS = _vc.get("fetch_details", True) is not False
    try:
        VULN_REFRESH_HOURS = max(1, int(_vc.get("refresh_hours", 24) or 24))
    except (TypeError, ValueError):
        VULN_REFRESH_HOURS = 24
    VULN_URLS = {k: str(_vc[k]) for k in ("osv_base", "kev_url", "epss_url", "osv_api") if isinstance(_vc.get(k), str) and _vc[k].startswith("https://")}
    global AGENTLESS_SCAN, BACKUP, SELFCHECK, USER_SCOPE
    _us = data.get("user_scope")
    USER_SCOPE = _us if isinstance(_us, dict) else {}
    _sc = data.get("selfcheck")
    SELFCHECK = _sc if isinstance(_sc, dict) else {}
    _bk = data.get("backup")
    BACKUP = _bk if isinstance(_bk, dict) else {}
    _as = data.get("agentless_scan")
    AGENTLESS_SCAN = _as if isinstance(_as, dict) else {}
    global SECCENTER_ENABLED, SECCENTER_EXCLUDE
    _sc = data.get("security_center") or {}
    SECCENTER_ENABLED = _sc.get("enabled", True) is not False
    SECCENTER_EXCLUDE = [str(x) for x in (_sc.get("exclude_hosts") or []) if isinstance(x, (str, int))]
    global WINDOWS_INGEST_KEY
    WINDOWS_INGEST_KEY = data.get("windows_ingest_key", WINDOWS_INGEST_KEY)
    global TELEMETRY_ALERTS, INFLUXDB, SELF_MONITOR_WEBHOOK, SELF_MONITOR_INTERVAL
    global WEEKLY_REPORT_DAY, WEEKLY_REPORT_HOUR
    TELEMETRY_ALERTS = data.get("telemetry_alerts", [])
    global TELEMETRY_ANOMALY_IGNORE, TEMPERATURE_HOSTS, TELEMETRY_NORMAL_RANGES
    _tnr = data.get("telemetry_normal_ranges")
    if isinstance(_tnr, list):
        TELEMETRY_NORMAL_RANGES = [x for x in _tnr if isinstance(x, dict) and "metric" in x]
    _th = data.get("temperature_hosts", TEMPERATURE_HOSTS)
    if isinstance(_th, list):
        TEMPERATURE_HOSTS = [str(x) for x in _th if str(x).strip()]
    _tai = data.get("telemetry_anomaly_ignore", TELEMETRY_ANOMALY_IGNORE)
    if isinstance(_tai, list):
        TELEMETRY_ANOMALY_IGNORE = [str(x) for x in _tai]
    INFLUXDB = data.get("influxdb", {})
    sm = data.get("self_monitor", {})
    SELF_MONITOR_WEBHOOK = sm.get("webhook_url", SELF_MONITOR_WEBHOOK)
    SELF_MONITOR_INTERVAL = int(sm.get("interval_seconds", SELF_MONITOR_INTERVAL))
    wr = data.get("weekly_report", {})
    WEEKLY_REPORT_DAY = int(wr.get("day", WEEKLY_REPORT_DAY))
    WEEKLY_REPORT_HOUR = int(wr.get("hour", WEEKLY_REPORT_HOUR))
    AUTO_RESOLVE_HOURS = int(data.get("auto_resolve_hours", AUTO_RESOLVE_HOURS))
    AUTO_RESOLVE_MISSING_COUNT = int(data.get("auto_resolve_missing_count", AUTO_RESOLVE_MISSING_COUNT))
    global ISSUE_EXPIRY_DAYS
    _expiry = data.get("issue_expiry_days", {})
    if isinstance(_expiry, dict):
        ISSUE_EXPIRY_DAYS = {k.lower(): float(v) for k, v in _expiry.items()}
    global AGENT_HEARTBEAT_TIMEOUT
    AGENT_HEARTBEAT_TIMEOUT = int(data.get("agent_heartbeat_timeout", AGENT_HEARTBEAT_TIMEOUT))
    global ROOT_AUDIT_STALE_MINUTES
    ROOT_AUDIT_STALE_MINUTES = int(data.get("root_audit_stale_minutes", ROOT_AUDIT_STALE_MINUTES))
    global ROOT_KNOWN_EXTERNAL
    ROOT_KNOWN_EXTERNAL = _clean_known_external(data.get("root_known_external"))
    global ROOT_AUDIT_HISTORY_PER_CLUSTER, ROOT_AUDIT_JUMP_HOSTS
    ROOT_AUDIT_HISTORY_PER_CLUSTER = int(data.get("root_audit_history_per_cluster", ROOT_AUDIT_HISTORY_PER_CLUSTER))
    _jh = data.get("root_audit_jump_hosts", [])
    ROOT_AUDIT_JUMP_HOSTS = [str(x) for x in _jh] if isinstance(_jh, list) else []
    global AI_SESSIONS_RETENTION_DAYS, AI_SESSIONS_HISTORY_PER_HOST
    AI_SESSIONS_RETENTION_DAYS = int(data.get("ai_sessions_retention_days", AI_SESSIONS_RETENTION_DAYS))
    AI_SESSIONS_HISTORY_PER_HOST = int(data.get("ai_sessions_history_per_host", AI_SESSIONS_HISTORY_PER_HOST))
    global AI_SESSIONS_STALE_MINUTES
    AI_SESSIONS_STALE_MINUTES = int(data.get("ai_sessions_stale_minutes", AI_SESSIONS_STALE_MINUTES))
    global OVERWATCH_NODE_RETENTION_DAYS
    OVERWATCH_NODE_RETENTION_DAYS = int(data.get("overwatch_node_retention_days",
                                                 OVERWATCH_NODE_RETENTION_DAYS))
    global API_AUDIT_ENABLED, API_AUDIT_RETENTION_DAYS, API_AUDIT_AUTH_FAILS
    global API_AUDIT_READ_BURST, API_AUDIT_PROBE_PATHS
    _aa = data.get("api_audit") or {}
    API_AUDIT_ENABLED = bool(_aa.get("enabled", API_AUDIT_ENABLED))
    API_AUDIT_RETENTION_DAYS = int(_aa.get("retention_days", API_AUDIT_RETENTION_DAYS))
    API_AUDIT_AUTH_FAILS = int(_aa.get("auth_fails", API_AUDIT_AUTH_FAILS))
    API_AUDIT_READ_BURST = int(_aa.get("read_burst", API_AUDIT_READ_BURST))
    API_AUDIT_PROBE_PATHS = int(_aa.get("probe_paths", API_AUDIT_PROBE_PATHS))

    global API_WATCH
    _aw = data.get("api_watch")
    if isinstance(_aw, dict):
        # Merged with the default so that a missing key does not mean an exception
        # in a place that is evaluated on EVERY request.
        API_WATCH = {"enabled": bool(_aw.get("enabled", True)),
                     "paths": list(_aw.get("paths") or []),
                     "link_paths": list(_aw.get("link_paths") or []),
                     "credentials": list(_aw.get("credentials") or []),
                     "records": list(_aw.get("records") or [])}
    global CHAT_LOGS_MAX_FILES, CHAT_LOGS_LINES
    CHAT_LOGS_MAX_FILES = int(data.get("chat_logs_max_files", CHAT_LOGS_MAX_FILES))
    CHAT_LOGS_LINES = int(data.get("chat_logs_lines", CHAT_LOGS_LINES))
    global IP_WHITELIST
    _ipwl = data.get("ip_whitelist", {})
    if isinstance(_ipwl, dict):
        IP_WHITELIST = {k.lower(): (v if isinstance(v, list) else [v]) for k, v in _ipwl.items()}
    _sl = data.get("syslog_receiver", {})
    if isinstance(_sl, dict):
        SYSLOG_RECEIVER.update(_sl)

    global SNMP_TRAP_ENABLED, SNMP_TRAP_CFG
    _snmp = data.get("snmp_trap", {})
    if isinstance(_snmp, dict) and _snmp:
        SNMP_TRAP_ENABLED = bool(_snmp.get("enabled", False))
        SNMP_TRAP_CFG = {**SNMP_TRAP_CFG, **_snmp}

    global TOPOLOGY_CFG
    _topo = data.get("topology", {})
    if isinstance(_topo, dict) and _topo:
        TOPOLOGY_CFG = {**TOPOLOGY_CFG, **_topo}

    global SNMP_POLL_CFG
    _snmp_poll = data.get("snmp_poll", {})
    if isinstance(_snmp_poll, dict) and _snmp_poll:
        SNMP_POLL_CFG = {**SNMP_POLL_CFG, **_snmp_poll}

    global HTTPS_ENABLED, HTTPS_CERT_FILE, HTTPS_KEY_FILE, HTTPS_USE_HTTP2
    _https = data.get("https", {})
    if isinstance(_https, dict) and _https:
        HTTPS_ENABLED = bool(_https.get("enabled", False))
        HTTPS_CERT_FILE = str(_https.get("cert_file", ""))
        HTTPS_KEY_FILE = str(_https.get("key_file", ""))
        HTTPS_USE_HTTP2 = bool(_https.get("use_http2", False))

    AUTO_REMEDIATION_ENABLED = bool(data.get("auto_remediation_enabled", AUTO_REMEDIATION_ENABLED))
    global AUTO_REMEDIATION_SCOPE, AUTO_REMEDIATION_REPEAT_HOURS
    _scope = str(data.get("auto_remediation_scope", AUTO_REMEDIATION_SCOPE)).strip().lower()
    AUTO_REMEDIATION_SCOPE = _scope if _scope in ("critical", "all") else "critical"
    try:
        AUTO_REMEDIATION_REPEAT_HOURS = float(data.get("auto_remediation_repeat_hours", AUTO_REMEDIATION_REPEAT_HOURS))
    except (TypeError, ValueError):
        pass
    global INPUT_STALE_HOURS, AGENT_PRIMARY_DETECTORS, AGENT_PRIMARY_MINUTES
    for _cfg_key, _target in (("metric_kinds", "METRIC_KINDS"), ("metric_groups", "METRIC_GROUPS")):
        _v = data.get(_cfg_key, [])
        globals()[_target] = [x for x in _v if isinstance(x, dict)] if isinstance(_v, list) else []
    _apd = data.get("agent_primary_detectors", AGENT_PRIMARY_DETECTORS)
    if isinstance(_apd, list):
        AGENT_PRIMARY_DETECTORS = [str(x) for x in _apd]
    try:
        AGENT_PRIMARY_MINUTES = int(data.get("agent_primary_minutes", AGENT_PRIMARY_MINUTES))
    except (TypeError, ValueError):
        pass
    try:
        INPUT_STALE_HOURS = float(data.get("input_stale_hours", INPUT_STALE_HOURS))
    except (TypeError, ValueError):
        pass
    global AUTONOMY_ENABLED, AUTONOMY_UPDATES
    _aut = data.get("autonomy") or {}
    AUTONOMY_ENABLED = bool(_aut.get("enabled", False)) if isinstance(_aut, dict) else False
    AUTONOMY_UPDATES = (_aut.get("updates") or {}) if isinstance(_aut, dict) else {}
    AUTO_SEVERITY_ENABLED = bool(data.get("auto_severity_enabled", AUTO_SEVERITY_ENABLED))
    AUTO_DUPLICATE_ENABLED = bool(data.get("auto_duplicate_enabled", AUTO_DUPLICATE_ENABLED))
    SSH_UPDATE_CHECK_ENABLED = bool(data.get("ssh_update_check_enabled", SSH_UPDATE_CHECK_ENABLED))
    SSH_UPDATE_CHECK_INTERVAL = int(data.get("ssh_update_check_interval", SSH_UPDATE_CHECK_INTERVAL))
    ignored = data.get("ignored_failed_services")
    if isinstance(ignored, list):
        IGNORED_FAILED_SERVICES = ignored
    excluded_ips = data.get("excluded_client_ips")
    if isinstance(excluded_ips, list):
        EXCLUDED_CLIENT_IPS = excluded_ips
    global SNAPSHOT_LOGS
    _snap = data.get("snapshot_logs")
    if isinstance(_snap, list):
        SNAPSHOT_LOGS = [str(p) for p in _snap]

    # 366/407/415: New integration vars
    global ISSUE_HISTORY_RETENTION_DAYS, DISPLAY_TZ, HEARTBEAT_URLS
    global GITEA_URL, GITEA_TOKEN, GITEA_REPO
    ISSUE_HISTORY_RETENTION_DAYS = int(data.get("issue_history_retention_days", ISSUE_HISTORY_RETENTION_DAYS))
    DISPLAY_TZ = str(data.get("display_tz", DISPLAY_TZ))
    _hb = data.get("heartbeat_urls")
    if isinstance(_hb, list):
        HEARTBEAT_URLS = _hb
    global DNS_CHECKS
    _dns = data.get("dns_checks")
    if isinstance(_dns, list):
        DNS_CHECKS = _dns
    global PROCESS_ROTATED_LOGS
    PROCESS_ROTATED_LOGS = bool(data.get("process_rotated_logs", PROCESS_ROTATED_LOGS))
    global SLO_TARGETS
    _slo = data.get("slo_targets")
    if isinstance(_slo, dict) and _slo:
        merged_slo = dict(SLO_TARGETS)
        for k, v in _slo.items():
            try:
                merged_slo[str(k)] = float(v)
            except (TypeError, ValueError):
                pass
        SLO_TARGETS = merged_slo
    gitea_conf = data.get("gitea", {})
    if isinstance(gitea_conf, dict) and gitea_conf:
        GITEA_URL = str(gitea_conf.get("url", GITEA_URL))
        GITEA_TOKEN = str(gitea_conf.get("token", GITEA_TOKEN))
        GITEA_REPO = str(gitea_conf.get("repo", GITEA_REPO))

    global RT_CONFIG
    rt_conf = data.get("rt", {})
    if isinstance(rt_conf, dict) and rt_conf:
        RT_CONFIG = rt_conf

    global HW_WEB_USER, HW_WEB_PASS
    hw_conf = data.get("hw", {})
    if isinstance(hw_conf, dict):
        HW_WEB_USER = str(hw_conf.get("web_user") or "")
        HW_WEB_PASS = str(hw_conf.get("web_pass") or "")

    # Lifecycle + AI digest + RAG learning
    global STALE_TTL_BY_SEVERITY, STALE_ACK_MULTIPLIER, AI_DIGEST_HOUR, RAG_LEARN_RESOLVED
    lc = data.get("lifecycle", {})
    # Ignored patterns are ALWAYS recomputed from the default set: otherwise, after
    # removing a pattern from the config it would stay in memory until a restart.
    global SYS_ERR_IGNORE_PATTERNS
    _lc = lc if isinstance(lc, dict) else {}
    _ign = _lc.get("sys_err_ignore_patterns")
    SYS_ERR_IGNORE_PATTERNS = ([str(p) for p in _ign if str(p).strip()] if isinstance(_ign, list)
                               else list(_SYS_ERR_IGNORE_DEFAULT))
    # Custom patterns IN ADDITION to the default set — overwriting the whole set for one
    # pattern would mean copying all the defaults into the config.
    _ign_extra = _lc.get("sys_err_ignore_patterns_extra")
    if isinstance(_ign_extra, list):
        SYS_ERR_IGNORE_PATTERNS += [str(p) for p in _ign_extra
                                    if str(p).strip() and str(p) not in SYS_ERR_IGNORE_PATTERNS]
    if isinstance(lc, dict) and lc:
        ttl_map = lc.get("stale_ttl_by_severity")
        if isinstance(ttl_map, dict):
            merged = dict(STALE_TTL_BY_SEVERITY)
            for k, v in ttl_map.items():
                try:
                    merged[str(k).lower()] = float(v)
                except (TypeError, ValueError):
                    pass
            STALE_TTL_BY_SEVERITY = merged
        try:
            STALE_ACK_MULTIPLIER = float(lc.get("stale_ack_multiplier", STALE_ACK_MULTIPLIER))
        except (TypeError, ValueError):
            pass
        global RECHECK_FRESH_MIN, RECHECK_AGENT_SILENCE_MIN, RECHECK_SOURCE_SILENCE_MIN
        RECHECK_FRESH_MIN = int(lc.get("recheck_fresh_min", RECHECK_FRESH_MIN))
        RECHECK_AGENT_SILENCE_MIN = int(lc.get("recheck_agent_silence_min", RECHECK_AGENT_SILENCE_MIN))
        RECHECK_SOURCE_SILENCE_MIN = int(lc.get("recheck_source_silence_min", RECHECK_SOURCE_SILENCE_MIN))
        global EVENT_ISSUE_MAX_AGE_HOURS, EVENT_ISSUE_PREFIXES
        global AUTO_RECHECK_ENABLED, AUTO_RECHECK_MIN_AGE_HOURS
        try:
            EVENT_ISSUE_MAX_AGE_HOURS = int(lc.get("event_issue_max_age_hours", EVENT_ISSUE_MAX_AGE_HOURS))
        except (TypeError, ValueError):
            pass
        _prefixes = lc.get("event_issue_prefixes")
        if isinstance(_prefixes, list):
            EVENT_ISSUE_PREFIXES = [str(p).strip().upper() for p in _prefixes if str(p).strip()]
        global SYS_ERR_KEYWORDS
        _kw = lc.get("sys_err_keywords")
        if isinstance(_kw, list) and _kw:
            SYS_ERR_KEYWORDS = [str(p) for p in _kw if str(p).strip()]
        global DEFAULT_DOWN_SERVERS
        _dds = lc.get("default_down_servers")
        if isinstance(_dds, list):
            DEFAULT_DOWN_SERVERS = [str(s).strip() for s in _dds if str(s).strip()]
        AUTO_RECHECK_ENABLED = bool(lc.get("auto_recheck_enabled", AUTO_RECHECK_ENABLED))
        try:
            AUTO_RECHECK_MIN_AGE_HOURS = int(lc.get("auto_recheck_min_age_hours", AUTO_RECHECK_MIN_AGE_HOURS))
        except (TypeError, ValueError):
            pass
    AI_DIGEST_HOUR = int(data.get("ai_digest_hour", AI_DIGEST_HOUR))
    RAG_LEARN_RESOLVED = bool(data.get("rag_learn_resolved", RAG_LEARN_RESOLVED))
    global AI_TIMEOUT_SECONDS
    AI_TIMEOUT_SECONDS = int(data.get("ai_timeout_seconds", AI_TIMEOUT_SECONDS))

    # Validation and the schema check are DIAGNOSTICS. An exception from here would take down
    # the import of sentinel.config, and with it the whole application — with systemd Restart=always
    # this creates a loop with no web UI and no ingest from agents. That is exactly what a list
    # in plugin_dir did before v2026.11.011: a typo in the config brought the service down.
    for _check in (_validate_config, _schema_validate):
        try:
            _check(data)
        except Exception as _e:
            import logging as _log
            _log.getLogger(__name__).warning(
                f"[config] {_check.__name__} failed ({_e}) — the configuration is used anyway")

    # Fallback if config is missing a default prompt
    if "default" not in PROMPTS:
        PROMPTS["default"] = "Analyze this log entry: {line}"

    _apply_db_overrides()

_CONFIG_SCHEMA = {
    "type": "object",
    "properties": {
        "web": {
            "type": "object",
            "properties": {
                "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                "username": {"type": "string", "minLength": 1},
                "password": {"type": "string"},
                "password_hash": {"type": "string"},
            }
        },
        "worker_threads": {"type": "integer", "minimum": 1, "maximum": 64},
        "db_retention_days": {"type": "integer", "minimum": 1},
        "auto_resolve_hours": {"type": "integer", "minimum": 1},
        "sla_rules": {"type": "array", "items": {"type": "object"}},
        "detectors": {"type": "array"},
        "auto_tags": {"type": "array"},
        "escalation_rules": {"type": "array"},
        "telemetry_alerts": {"type": "array"},
    }
}

def _schema_validate(data: dict) -> None:
    """331: Jsonschema validation of critical config.yaml fields."""
    import logging as _log
    _vlog = _log.getLogger(__name__)
    try:
        import jsonschema as _js
        errors = list(_js.Draft7Validator(_CONFIG_SCHEMA).iter_errors(data))
        for err in errors:
            path = " > ".join(str(p) for p in err.absolute_path) or "root"
            _vlog.warning(f"[config schema] {path}: {err.message}")
            VALIDATION_WARNINGS.append({"level": "error", "message": f"Schema: {path}: {err.message}"})
    except ImportError:
        pass  # jsonschema is not available — skip
    except Exception as e:
        _vlog.debug(f"_schema_validate: {e}")

_KNOWN_KEYS = {
    'instance_name', 'version', 'web', 'ldap', 'log_dir', 'notify_channels', 'channels', 'security_log_file', 'plugin_dir', 'data_dir',
    'knowledge_base_file', 'log_groups', 'ollama_model', 'ollama_url', 'ollama_api_key', 'ollama_extra_body',
    'ollama_num_ctx', 'embedding_ollama_url', 'hailo_ollama', 'ai_gateway', 'ai_hat', 'worker_threads',
    'detectors', 'teams_channels', 'homeassistant', 'mqtt', 'webhook', 'prometheus',
    'analytics', 'ha_thresholds', 'ssh_execution', 'db_retention_days', 'auto_resolve_hours',
    'auto_resolve_missing_count', 'auto_remediation_enabled', 'auto_remediation_scope', 'auto_remediation_repeat_hours', 'input_stale_hours', 'agent_primary_detectors', 'agent_primary_minutes', 'metric_kinds', 'metric_groups', 'autonomy', 'ssh_update_check_enabled',
    'ssh_update_check_interval', 'ignored_failed_services', 'excluded_client_ips', 'prompts',
    'infrastructure_mapping', 'chromadb', 'security', 'auto_tags', 'escalation_rules',
    'sla_rules', 'inbound_webhook', 'telemetry_alerts', 'telemetry_anomaly_ignore', 'temperature_hosts', 'influxdb', 'self_monitor',
    'weekly_report', 'auto_register_token', 'agent_protocol', 'vulnerabilities', 'security_center', 'agentless_scan', 'backup', 'selfcheck', 'user_scope', 'issue_expiry_days', 'slack', 'pagerduty', 'snmp_trap', 'https', 'topology',
    'telemetry_aggregate_after_hours', 'agent_heartbeat_timeout', 'root_audit_stale_minutes', 'root_audit_history_per_cluster', 'root_audit_jump_hosts', 'root_known_external',
    'ai_sessions_retention_days', 'api_audit', 'api_watch', 'overwatch_node_retention_days', 'ai_sessions_history_per_host', 'ai_sessions_stale_minutes',
    'chat_logs_max_files', 'chat_logs_lines',
    'channel_colors', 'ip_whitelist',
    'syslog_receiver', 'ntfy', 'gotify', 'smtp', 'matrix', 'discord', 'telegram', 'opsgenie',
    'grafana_annotations',
    'issue_history_retention_days', 'display_tz', 'heartbeat_urls', 'gitea',
    'windows_ingest_key', 'dns_checks', 'lifecycle', 'ai_digest_hour',
    'rag_learn_resolved', 'ai_timeout_seconds', 'slo_targets',
    'process_rotated_logs', 'snmp_poll', 'problem_retention_days', 'snapshot_logs',
    # The loader read them, but they were not in the whitelist — the setting in config.yaml was silently
    # dropped with the message "Unknown key". Guarded by test_every_read_key_is_in_known_keys.
    'auto_severity_enabled', 'auto_duplicate_enabled', 'fim', 'trusted_proxies', 'socketio_allowed_origins', 'geoip_db', 'geoip_asn_db', 'ip_info', 'aegis_blocking',
    'documentation_url', 'alert_url', 'sso', 'hsts_seconds',
    'docs_dir',
    'notify_digest_hour',
    'telemetry_normal_ranges',
    'host_cluster_rules', 'default_cluster',
    'rt', 'hw', 'analytics_noise_gate_abs', 'analytics_noise_gate_pct', 'correlation_map', 'poll_interval',
}

VALIDATION_WARNINGS: list = []   # populated by _validate_config(), readable via API

def _validate_config(data: dict):
    """Non-critical configuration validation — warns about problems but does not crash."""
    global VALIDATION_WARNINGS
    import logging as _log
    _vlog = _log.getLogger(__name__)
    warns = []

    def _w(msg: str, level: str = 'warning'):
        warns.append({'level': level, 'message': msg})
        _vlog.warning(f"[config] {msg}")

    # Unknown keys
    unknown = set(data.keys()) - _KNOWN_KEYS
    for k in sorted(unknown):
        _w(f"Unknown key: '{k}' — it will be ignored", 'info')
    # Default password
    _web = data.get('web', {}) or {}
    _pw = _web.get('password_hash') or _web.get('password')
    if not _pw or _pw == 'CHANGE_ME':
        _w("web.password is the default 'CHANGE_ME' — change it before deployment!", 'critical')
    # Port range
    try:
        port = int(data.get('web', {}).get('port', 5050))
        if not (1 <= port <= 65535):
            _w(f"Invalid web.port: {port}", 'error')
    except (TypeError, ValueError):
        _w("web.port is not a number", 'error')
    # Paths. plugin_dir may also be a list of directories (base in Sentinel + package
    # + sets for a given site); the others only a string. Anything else is a
    # typo — we say so and move on instead of crashing on it.
    for path_key in ('log_dir', 'plugin_dir', 'data_dir'):
        p = data.get(path_key)
        if p is None:
            continue
        if isinstance(p, (str, os.PathLike)):
            paths = [p]
        elif path_key == 'plugin_dir' and isinstance(p, (list, tuple)):
            paths = list(p)
        elif isinstance(p, (list, tuple)):
            _w(f"{path_key} musí být řetězec, ne seznam — použije se výchozí hodnota", 'error')
            continue
        else:
            _w(f"{path_key} musí být řetězec, ne {type(p).__name__} — použije se výchozí hodnota", 'error')
            continue
        for one in paths:
            if not isinstance(one, (str, os.PathLike)):
                _w(f"{path_key} contains an item that is not a path: {one!r}", 'error')
            elif one and not os.path.exists(one):
                _w(f"{path_key} neexistuje: '{one}'", 'warning')
    # Direct Hailo calls and the AI HAT+ card were removed — the model is called only
    # via the OpenAI API (ollama_url or ai_gateway), Hailo is handled by the AI gateway.
    for _legacy_key in ('hailo_ollama', 'ai_hat'):
        if _legacy_key in data:
            _w(f"{_legacy_key} is deprecated and ignored — Hailo is handled by the AI gateway (ai_gateway section)", 'warning')
    # SLA rules
    for rule in data.get('sla_rules', []):
        if not isinstance(rule, dict) or 'channel' not in rule or 'hours' not in rule:
            _w(f"Invalid sla_rule: {rule}", 'warning')
    # Escalation rules
    for rule in data.get('escalation_rules', []):
        if not isinstance(rule, dict) or 'after_hours' not in rule:
            _w(f"Invalid escalation_rule: {rule}", 'warning')
    # LDAP
    ldap = data.get('ldap', {})
    if isinstance(ldap, dict) and ldap.get('enabled'):
        if not ldap.get('host'):
            _w("LDAP enabled but ldap.host is not set", 'error')
        if not ldap.get('base_dn'):
            _w("LDAP enabled but ldap.base_dn is not set", 'error')
    # Detectors
    for det in data.get('detectors', []):
        if not isinstance(det, dict):
            _w(f"Invalid detector: {det}", 'warning')
        elif not det.get('plugin'):
            _w(f"Detector without a plugin name: {det}", 'warning')

    VALIDATION_WARNINGS = warns

def _apply_db_overrides():
    """Apply runtime integration toggles stored in DB (survive /etc read-only filesystem)."""
    try:
        # NOTE: read via state_base, NOT via the `state` facade.
        # load_config() runs during the import of config, so `from . import state`
        # here started importing the facade in the middle of initialising state_agents —
        # `from .state_agents import *` then copied only part of the names and
        # `state` lost ~60 functions. It showed only depending on import
        # order, so it went unnoticed in production for a long time.
        # state_base does not depend on state_agents, so there is no loop that way.
        from .state_base import _get_conn as _conn
        mapping = {
            'integration.teams': 'TEAMS_ENABLED',
            'integration.mqtt': 'MQTT_ENABLED',
        }
        g = globals()
        conn = _conn()
        try:
            rows = conn.execute(
                "SELECT key, value FROM kv_settings WHERE key IN (?,?)",
                tuple(mapping)).fetchall()
        finally:
            conn.close()
        for db_key, val in rows:
            if val is not None and db_key in mapping:
                g[mapping[db_key]] = (val == '1')
    except Exception:
        pass  # DB not ready yet during early boot — config.yaml values remain


# ── Secure defaults ──────────────────────────────────────────────────────────
# A fresh installation has no config.yaml, and the built-in defaults used to be admin/admin (and viewer/viewer)
# on every interface. Now: no config at all = loopback only; a password that is missing or is a well-known
# placeholder is replaced by a random one (kept in a root-only file), and a viewer account with a placeholder
# password does not exist.
PLACEHOLDER_PASSWORDS = {"", "admin", "viewer", "change_me", "changeme", "password", "secret", "test", "123456"}
INITIAL_PASSWORD_FILE = "initial_admin_password"
INITIAL_PASSWORD_ACTIVE = False
_INITIAL_PW = None


def _is_placeholder(value) -> bool:
    return str(value or "").strip().lower() in PLACEHOLDER_PASSWORDS


def _secure_defaults():
    global WEB_HOST, WEB_PASS, WEB_VIEWER_USER, WEB_VIEWER_PASS, INITIAL_PASSWORD_ACTIVE, _INITIAL_PW
    if not CONFIG_PATH.exists():
        WEB_HOST = "127.0.0.1"
    if _INITIAL_PW is not None and WEB_PASS == _INITIAL_PW:
        INITIAL_PASSWORD_ACTIVE = True          # loaded again (reload): still the generated one
    elif _is_placeholder(WEB_PASS):
        if _INITIAL_PW is None:
            _INITIAL_PW = secrets.token_urlsafe(18)
        WEB_PASS = _INITIAL_PW
        INITIAL_PASSWORD_ACTIVE = True
    else:
        INITIAL_PASSWORD_ACTIVE = False
    if _is_placeholder(WEB_VIEWER_PASS):
        WEB_VIEWER_USER, WEB_VIEWER_PASS = "", ""


def persist_initial_password(log=print):
    """Called by the service when it starts. The generated password is written once to a file that only root can
    read (so a restart does not change it and the administrator can find it); the log gets only the path. When a
    real password is configured, a stale file is removed."""
    global WEB_PASS, _INITIAL_PW
    path = os.path.join(DATA_DIR, INITIAL_PASSWORD_FILE)
    if not INITIAL_PASSWORD_ACTIVE:
        try:
            os.unlink(path)
        except OSError:
            pass
        return
    try:
        if os.path.exists(path):
            existing = open(path).read().strip()
            if existing:
                WEB_PASS = _INITIAL_PW = existing
        else:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(_INITIAL_PW + "\n")
        log(f"[!] No web password is configured. A random initial password for '{WEB_USER}' is in {path} "
            f"(readable by root only). Set web.password in config.yaml; the file is then removed.")
    except OSError as e:
        log(f"[!] No web password is configured and {path} cannot be written ({e}). "
            f"One-time password for '{WEB_USER}' until the next restart: {_INITIAL_PW}")


def ldap_server_host(host, use_ssl):
    """Host as ldap3 wants it. A host with the ldap:// prefix switches TLS OFF whatever use_ssl says (the client then
    speaks plain LDAP to a TLS port and fails with a bare KeyError), so the prefix follows use_ssl; an explicit
    scheme given in the config is kept."""
    h = str(host or "").strip()
    if h.lower().startswith(("ldap://", "ldaps://")):
        return h
    return ("ldaps://" if use_ssl else "ldap://") + h


def _clean_known_external(raw):
    """Valid rules only. A rule needs a key owner pattern with something other than wildcards and a source that is
    one address or network (or a list of them); anything else is dropped with a warning, never loosened."""
    import ipaddress
    out = []
    for r in (raw if isinstance(raw, list) else []):
        if not isinstance(r, dict):
            continue
        owner = str(r.get("owner") or "").strip()
        src = r.get("source")
        src = [src] if isinstance(src, str) else (src if isinstance(src, list) else [])
        nets = []
        for s in src:
            try:
                nets.append(str(ipaddress.ip_network(str(s).strip(), strict=False)))
            except ValueError:
                pass
        if not owner.strip("*?[] ") or not nets:
            print(f"[!] root_known_external: rule {owner!r} ignored (needs an owner and at least one valid source address or network)", flush=True)
            continue
        out.append({"owner": owner, "source": nets, "note": str(r.get("note") or "")[:120]})
    return out


def load_config():
    _load_config_file()
    _secure_defaults()


load_config()


def apply_extra_body(payload: dict) -> dict:
    """Mixes OLLAMA_EXTRA_BODY into the body of an OpenAI /v1 request.

    Extra fields for the backend (e.g. disabling <think> blocks). With the AI gateway it is
    better to set them there (extra_body on the backend).
    """
    if OLLAMA_EXTRA_BODY:
        payload.update(OLLAMA_EXTRA_BODY)
    return payload
