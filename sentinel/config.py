import os
import yaml
import subprocess
import secrets
from pathlib import Path

# --- Technical Config ---
VERSION = "2026.12.105"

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
# Extra pole do těla OpenAI /v1 požadavku. Nese vlastnosti konkrétního modelu,
# ne Sentinelu — např. {"chat_template_kwargs": {"enable_thinking": false}}
# u qwen3, který jinak posílá <think> bloky rovnou v `content`, kde je nejde
# oddělit od odpovědi.
OLLAMA_EXTRA_BODY: dict = {}
LOG_DIR = "/var/log/sentinel/logs"
# Trvala historie bezpecnostniho kanalu. Zamerne MIMO LOG_DIR a mimo databazi:
# issue_history se proreza po 90 dnech a issue jde z UI smazat, tohle zustava.
# Rotaci resi logrotate (/etc/logrotate.d/sentinel-security).
SECURITY_LOG_FILE = "/var/log/sentinel/security.log"
DATA_DIR = "/opt/Sentinel/data"
KB_FILE_PATH = "/opt/Sentinel/knowledge_base.txt"
MAIN_LOG_FILE = "/var/log/sentinel/sentinel.log"
OLLAMA_LOG_FILE = "/var/log/sentinel/sentinel-ollama.log"

# ---> ZDE JE KLÍČOVÁ ZMĚNA 1: Přidána výchozí složka pro pluginy
# Smi byt i seznam adresaru — v Sentinelu zustava jen zaklad, zbytek detektoru
# se nasazuje balickem sentinel-plugins a prostredi jako HPC maji dalsi.
PLUGIN_DIR = ["/opt/Sentinel/sentinel/plugins", "/opt/sentinel-plugins"]

INSTANCE_NAME = "Unknown"
# Externi odkaz v okne dokumentace — jen kdyz je nastaveny. Dokumentace je
# vestavena (docs_view.py, balicek sentinel-docs), samostatny web neni.
DOCUMENTATION_URL = ""
# Vestavena dokumentace (docs_view.py): adresar(e) s Markdownem ze sentinel-docs.
# Prvni existujici s index.md vyhrava. Druha cesta plati pro vyvoj v monorepu.
# Hodina, kdy odejde denni souhrn osobnich notifikaci (detektory ve stavu
# "Denni souhrn"). config.yaml: notify_digest_hour.
NOTIFY_DIGEST_HOUR = 8
DOCS_DIR = ["/opt/sentinel-docs/docs",
            os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "sentinel-docs", "docs")]
TEAMS_ENABLED = False
# homeassistant.* z config.yaml se uz neodesila — notifikace jsou per uzivatel
# (user_notify.py). Hodnoty se ctou jen pro jednorazovy prevod na osobni cil.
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
# Snapshot logy: sběrač je pokaždé přepíše celé (`: > file`), takže neplatí
# "co přibylo, to je nové". Musí se číst celé a dispatchovat i když má soubor
# stejnou velikost jako minule — jinak se detektoru nezavolá process() a jeho
# resolve větev nemá kdy uklidit issue, které už ze snapshotu zmizelo.
SNAPSHOT_LOGS: list = []
WORKER_THREADS = 2

# Web Defaults
WEB_HOST = "0.0.0.0"
WEB_PORT = 5050
WEB_USER = "admin"
WEB_PASS = "admin"
WEB_VIEWER_USER = "viewer"
WEB_VIEWER_PASS = "viewer"

# Hlavička, kterou si Sentinel značí vlastní volání na sebe (watchdog
# self-check, kontrola bezpečnostních hlaviček). Bez ní se objeví mezi
# připojenými klienty jako uživatel z 127.0.0.1 — tedy jako "SSH tunel".
# Vyřadit celý loopback nejde: přes SSH tunel chodí i skuteční lidé.
SELF_CHECK_HEADER = "X-Sentinel-Self-Check"

def _load_or_create_secret_key(path: str = "/var/lib/sentinel/secret_key") -> str:
    """235: Načte SECRET_KEY ze souboru, nebo vygeneruje a uloží nový. Přežije restart."""
    try:
        p = Path(path)
        if p.exists():
            key = p.read_text().strip()
            if len(key) >= 32:
                return key
        # Vygeneruj nový klíč a ulož
        key = secrets.token_hex(32)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(key)
            os.chmod(path, 0o600)
        except Exception:
            pass  # Fallback — klíč platí jen pro tuto session
        return key
    except Exception:
        return secrets.token_hex(32)

SECRET_KEY = _load_or_create_secret_key()

# QW1: Persistentní klientský API token — nikdy hardcoded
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
# 232: Trusted reverse proxies — IP odkud je X-Forwarded-For důvěryhodná
TRUSTED_PROXIES: list = ["127.0.0.1", "::1"]
# Povolene puvody Socket.IO (Origin). Prazdne = jen stejny puvod jako stranka
# (bere v uvahu X-Forwarded-Proto/Host od proxy). Nacita se jen pri startu.
SOCKETIO_ALLOWED_ORIGINS: list = []
# Lokalni databaze GeoLite2-City (.mmdb) pro mapu agentu. Bez ni mapa
# ukaze jen seznam bez polohy — zadna IP se neposila tretí strane.
GEOIP_DB: str = "/var/lib/sentinel/GeoLite2-City.mmdb"
GEOIP_ASN_DB: str = "/var/lib/sentinel/GeoLite2-ASN.mmdb"
# Informace k IP adresam (adresy.py): PTR, uzivatel VPN, typ, zeme/ISP.
IP_INFO: dict = {}
# Aegis blocking on the router through sentinel-alert (alert_url, service_token, never_block).
AEGIS_BLOCKING: dict = {}
# 256: DB size alert threshold (MB)
DB_SIZE_ALERT_MB: int = 500
# 257: Synthetic HTTP health checks [ {name, url, timeout} ]
SYNTHETIC_CHECKS: list = []
S3_ENDPOINT: str = ""         # 330: S3/MinIO URL (napr. http://minio:9000)
S3_BACKUP_BUCKET: str = ""    # 330: Bucket pro zálohy
S3_ACCESS_KEY: str = ""
S3_SECRET_KEY: str = ""
# SMTP server instance — jen pro osobni e-mailove notifikace uzivatelu.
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

# Zvlastni adresa pro embeddingy (OpenAI /v1/embeddings). Prazdne = zaklad OLLAMA_URL.
EMBEDDING_OLLAMA_URL = ""

# AI brana (sentinel-ai-gateway): kdyz je zapnuta, Sentinel posila VSECHNA volani
# modelu (chat, analyzy, embeddingy) na ni pres OpenAI API a o vyber backendu,
# zalozni cestu, frontu a zvlastnosti backendu (Hailo…) se stara brana.
# Bez ni se vola primo ollama_url (taky OpenAI API).
AI_GATEWAY_ENABLED = False
AI_GATEWAY_URL = ""
AI_GATEWAY_API_KEY = ""

# Dynamic Containers
INFRASTRUCTURE_MAPPING = []
DETECTORS = []
PROMPTS = {}
TEAMS_CHANNELS = {}
# Kanaly, ze kterych novy nalez posila notifikaci. Zbytek se jen ulozi a je
# videt v UI. Prazdny seznam notifikace z ingestu vypne uplne.
#
# ROOT tu ZAMERNE neni. Driv byl seznam natvrdo ('security','root','clusters'),
# ale prihlaseni roota je na login uzlech bezny provoz, ne incident — delalo
# to desitky zprav denne za neco, co nikdo necte. Zaznamy se dal ukladaji
# a jsou videt v UI i v auditu, jen se kvuli nim nezvoni.
NOTIFY_CHANNELS = ['security', 'clusters']

# Prirazeni kanalu podle jmena pluginu. Driv to byly dve natvrdo vypsane
# mnoziny jmen ve dvou cestach ingestu, s ROZDILNYM obsahem, takze tataz
# detekce mohla skoncit v jinem kanale podle toho, kudy prisla. Novy detektor
# navic propadl do vychoziho kanalu, i kdyz slo o bezpecnostni nalez.
#
# Vyhodnocuje se v PORADI danem CHANNEL_MAP_ORDER a vyhrava prvni shoda.
# Proto je 'root' prvni: agent_security_root_monitor odpovida i vzoru
# agent_security_*. Vzory se porovnavaji pres fnmatch.
CHANNEL_MAP_ORDER = ['root', 'maintenance', 'security', 'clusters']
CHANNEL_MAP = {
    'root': ['root_monitor', 'agent_security_root_monitor'],
    # Udrzba: aktualizace, restarty, certifikaty — ne bezpecnostni incident.
    # V poradi PRED security, protoze cast jmen zacina agent_security_*.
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

# --- sentinel-overwatch (hlasic z management uzlu) ---
# Uzel, o kterem nikdo nehlasil tolik dni, uz v clusteru neni. Okno je delsi
# nez u sezeni zamerne: uzel se nemeni kazdou hodinu a kratka retence by
# mazala uzly jen proto, ze overwatch chvili nebezel.
OVERWATCH_NODE_RETENTION_DAYS = 14

# --- audit volani API ---
# Dosud se nelogovalo nic, ani neuspesna autentizace. Bez zaznamu rekne past
# jen "neco spadlo" a nelze zjistit, co volajici zkousel pred tim a potom.
API_AUDIT_ENABLED = False
API_AUDIT_RETENTION_DAYS = 30
# Kolik odmitnutych autentizaci z jedne adresy uz je hadani.
API_AUDIT_AUTH_FAILS = 10
# Kolik uspesnych cteni z jedne adresy uz vypada jako vycitani.
API_AUDIT_READ_BURST = 500
# Kolik RUZNYCH neexistujicich cest uz je hadani cest.
API_AUDIT_PROBE_PATHS = 20

# --- sledovane cesty, udaje a zaznamy v auditu API ---
# Seznamy patri VYHRADNE do konfigurace, v kodu zadny neni. Vychozi stav je
# prazdny a vypnuty.
#
#   paths        cesty, jejichz volani se ma zaznamenat
#   link_paths   cesty uvedene v konfiguraci jako odkaz
#   credentials  pristupove udaje, jejichz pouziti se ma zaznamenat
#   records      identifikatory zaznamu vynechanych z vypisu pro cloveka
#
# Co neni urcene, instalace si pri prvnim spusteni VYGENERUJE sama a ulozi,
# aby to platilo i po restartu. Vygenerovane hodnoty jsou pro kazdou
# instalaci jine, takze je nelze dopocitat — jen precist z bezici
# instalace.
# Kolik znaku z konce logu jde modelu pri analyze incidentu. Mala
# hodnota zamerne: na slabem backendu delsi prompt znamena minuty
# cekani a akce pusobi jako nefunkcni.
ANALYZE_LOG_CHARS: int = 3000

API_WATCH: dict = {"enabled": True, "paths": [], "link_paths": [],
                   "credentials": [], "records": [], "alert_loopback": False}
PROMETHEUS_PUSHGATEWAY_URL = ""  # 148: POST metrics to Prometheus pushgateway
FIM_ENABLED = False  # 176: File integrity monitoring
FIM_PATHS: list = []  # 176: Seznam sledovaných souborů (default v watcher.py)

# Database retention
DB_RETENTION_DAYS = 2          # retence RAW telemetrie (dny)
# Retence vyřešených/ignorovaných problémů. Dřív se používalo DB_RETENTION_DAYS,
# takže zvýšení retence telemetrie (kvůli anomaly baseline) nechtěně prodloužilo
# držení problémů — a naopak default 2 dny mazal historii issues skoro okamžitě.
PROBLEM_RETENTION_DAYS: int = 30
TELEMETRY_AGGREGATE_AFTER_HOURS = 24  # aggregate raw telemetry older than N hours (0 = disabled)
ANALYTICS = {}  # runtime override from config.yaml analytics section
HA_THRESHOLDS = {}  # runtime override from config.yaml ha_thresholds section

# SSH execution settings (for run_ssh_command_real in actions.py)
SSH_KEY_PATH = "/opt/Sentinel/conf/.id_ed25519"
SSH_USER = "root"
SSH_JUMP_HOST = ""  # Prázdný = bez jump hostu; "user@bastion.example.com" = ProxyJump
# 352: cesta k socketu ssh-agenta — umožní šifrovaný SSH klíč (klíč se odemkne
# v agentovi, Sentinel jen předá SSH_AUTH_SOCK do prostředí ssh procesu)
SSH_AUTH_SOCK: str = ""

# 010: Přizpůsobitelné barvy kanálů {channel_upper: hex_color}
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

# Escalation rules: list of {after_hours, severity, channels} dicts (bez Teams)
ESCALATION_RULES: list = []

# SLA pravidla: list of {channel, hours} — po N hodinách aktivní issue je "SLA breach"
SLA_RULES: dict = {}  # {channel_lower: hours}

# Inbound webhook token pro příjem alertů z externích systémů
INBOUND_WEBHOOK_TOKEN: str = ""
AUTO_REGISTER_TOKEN: str = ""  # Prázdný = vypnuto; agenti s tímto tokenem se auto-registrují
WINDOWS_INGEST_KEY: str = ""   # Prázdný = endpoint zakázán; Bearer token pro Windows agenty

# Telemetry alerting rules: [{metric, above, below, channel}]
TELEMETRY_ALERTS: list = []
# Metriky (fnmatch), na které se nepouští σ-detekce anomálií. Počty aktivit
# jako ai_sessions kolísají podle toho, kdo zrovna pracuje — pokles ze 6 na 3
# sezení není porucha, ale dělal z ní HIGH issue.
TELEMETRY_ANOMALY_IGNORE: list = ["ai_sessions"]
# Absolutni normalni rozsahy: hodnota uvnitr NENI anomalie, i kdyz statisticky
# odskoci od prumeru. Napeti site 230 V +-10 % (CSN EN 50160) — drive 45 ze 62
# anomalii za tyden bylo napeti 215-225 V, tedy uplne normalni.
TELEMETRY_NORMAL_RANGES: list = [{"metric": "*voltage*", "min": 207, "max": 253}]
# Hosté (fnmatch), jejichž teplotu brát vážně. LXC kontejnery a VM čtou čidlo
# hypervizoru, takže jedna horká noc na hypervizoru dělala anomálii za každého
# hosta místo jedné. Prázdný seznam = všichni hosté (původní chování).
TEMPERATURE_HOSTS: list = []
INFLUXDB: dict = {}

# Self-monitoring webhook — POST vlastního health statusu na ext. URL
SELF_MONITOR_WEBHOOK: str = ""

# SNMP Trap receiver (081)
SNMP_TRAP_ENABLED: bool = False
SNMP_TRAP_CFG: dict = {"port": 1162, "host": "0.0.0.0", "community": "", "channel": "infra", "oid_map": {}}

# Network topology (120)
TOPOLOGY_CFG: dict = {"manual_links": [], "snmp_targets": [], "snmp_poll_interval": 300}

# 327: Aktivní SNMP polling OID hodnot → telemetrie (viz sentinel/snmp_poll.py)
SNMP_POLL_CFG: dict = {"enabled": False, "interval": 300, "targets": []}

# HTTPS / HTTP2 (129)
HTTPS_ENABLED: bool = False
HTTPS_CERT_FILE: str = ""
HTTPS_KEY_FILE: str = ""
HTTPS_USE_HTTP2: bool = False  # Hypercorn místo Werkzeug (vyžaduje pip install hypercorn)
SELF_MONITOR_INTERVAL: int = 300  # sekundy

# Weekly digest report
WEEKLY_REPORT_DAY: int = 0    # 0=Pondělí … 6=Neděle
WEEKLY_REPORT_HOUR: int = 8

# Auto-resolve: issues from ONLINE agents not updated in N hours are auto-resolved
AUTO_RESOLVE_HOURS = 4
# Auto-resolve: issues missing from N consecutive agent reports are auto-resolved
AUTO_RESOLVE_MISSING_COUNT = 3
# Per-channel issue expiry (025): {channel: days} — resolved after N days even without agent
ISSUE_EXPIRY_DAYS: dict = {}
AGENT_HEARTBEAT_TIMEOUT = 180  # 037: global fallback (seconds)
# Root relace bez potvrzení detektorem déle než N minut se uzavře jako ukončená
ROOT_AUDIT_STALE_MINUTES = 30
# Kolik posledních root relací ukázat na cluster (globální limit vytlačoval
# tiché clustery výpisem toho rušného)
ROOT_AUDIT_HISTORY_PER_CLUSTER = 30
# Skokove stroje (IP, CIDR nebo vzor jmena z DNS): relace z nich se v root auditu
# oznaci "pres skok" — clovek za skokem je videt jen podle klice.
ROOT_AUDIT_JUMP_HOSTS: list = []
# Zachycená AI sezení: jak dlouho držet ukončená a kolik jich ukázat na stroj.
AI_SESSIONS_RETENTION_DAYS = 30
AI_SESSIONS_HISTORY_PER_HOST = 30
# Sezení, které agent nepotvrdil déle než N minut, se uzavře. Bez toho zůstane
# po spadlém agentovi aktivní navždy a nafukuje počet v hlavičce.
AI_SESSIONS_STALE_MINUTES = 30
# Kolik logů a kolik jejich posledních řádků poslat modelu jako kontext.
# Posílají se jen soubory, ke kterým se vážou aktivní issues.
CHAT_LOGS_MAX_FILES = 5
CHAT_LOGS_LINES = 40
# 102: IP whitelist per-role — {role: ["192.168.0.0/24", ...]}; prázdný = vypnuto
IP_WHITELIST: dict = {}
# 082: Syslog UDP receiver
SYSLOG_RECEIVER: dict = {"enabled": False, "port": 514, "host": "0.0.0.0", "channel": "infra", "min_severity": 4}

# Auto-remediation: automatically propose fix actions for detected issues
# (AI navrhy akci ke schvaleni; kdyz false, neni ani v menu)
AUTO_REMEDIATION_ENABLED = True
# Navrhy oprav jen u kritickych a bezpecnostnich incidentu ("critical"), nebo
# u vsech ("all"). Navrhy u beznych incidentu v provozu nikdo neschvaloval
# a vsechny vyprsely — jen prace LLM a sum v seznamu akci.
AUTO_REMEDIATION_SCOPE = "critical"
# Pro tentyz issue se novy navrh nezalozi drive nez po tolika hodinach.
AUTO_REMEDIATION_REPEAT_HOURS = 24.0
# Detektor, jehoz zadny vstupni log se tolik hodin nezmenil, se hlasi jako
# slepy (SENTINEL|stale_input). U detektoru jde prebit `stale_hours`, 0 = nekontrolovat.
INPUT_STALE_HOURS = 24.0
# Hlavnim zdrojem je agent: nalez techto detektoru (collector pres SSH) se pro
# stroj s agentem, ktery hlasil za posledni AGENT_PRIMARY_MINUTES, nezaklada —
# agent hlasi totez. Kdyz agent zmlkne, collector zase hlasi (zaloha).
AGENT_PRIMARY_DETECTORS = ["audit_detector", "capacity_detector", "services_detector",
                           "temperature_detector", "port_detector"]
AGENT_PRIMARY_MINUTES = 30
# Predikce senzoru (metriky mimo agenty): pravidla podle vzoru nazvu metriky.
#   metric_kinds:  [{match: <regex>, kind: drop_bad|rise_bad|trend|ignore, unit, change_abs, change_rel}]
#   metric_groups: [{match: <regex se skupinou>, label: "loop {0}"}]
# Bez pravidel se jen sleduje zmena a skupinou je kategorie metriky.
METRIC_KINDS = []
METRIC_GROUPS = []
# Autonomni reakce (autonomy.py). Bez enabled se nic autonomne nespousti
# a menu "Autonomie" neni videt.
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
# Lifecycle: per-severity stale TTL v hodinách (0 = nikdy automaticky neresolvovat).
# Issue bez severity spadá pod "default". Acknowledged issues žijí déle (multiplier).
STALE_TTL_BY_SEVERITY: dict = {"critical": 48, "high": 24, "medium": 12, "low": 6, "default": 24}
STALE_ACK_MULTIPLIER: float = 2.0
# Recheck endpoint: prahy v minutách (fresh = ještě platí, agent/source = auto-resolve)
RECHECK_FRESH_MIN: int = 10
RECHECK_AGENT_SILENCE_MIN: int = 15
RECHECK_SOURCE_SILENCE_MIN: int = 45
# Lifecycle: event-typy issues (agregát log událostí, ne stav) mají strop stáří.
# STALE_TTL_BY_SEVERITY na ně nezabere — jejich last_seen osvěžuje každá nová
# událost na daném hostu, takže by zůstaly otevřené donekonečna a first_seen by
# ukazoval měsíce starý incident. Po překročení stropu se archivují; když
# anomálie pokračují, detektor založí čerstvý issue se správným first_seen.
EVENT_ISSUE_MAX_AGE_HOURS: int = 48
EVENT_ISSUE_PREFIXES: list = ["SYS_ERR", "OOM_KILL", "KERNEL_PANIC"]
# Stroje, u kterých je normální stav "vypnuto" — availability_detector u nich
# obrátí logiku (hlásí až neočekávaný náběh). Doplňuje zadrátovaný seznam
# v pluginu; sem patří vyřazené stroje, aby donekonečna nealertovaly.
DEFAULT_DOWN_SERVERS: list = []
# system_detector: co považovat za anomálii. Regexy, case-insensitive.
# Dřív to byl substring match nad ["crit","error","fail","timeout",...], takže
# "crit" chytlo i nesouvisející slova a "fail" i "failover". Hranice slov to drží.
SYS_ERR_KEYWORDS: list = [
    r"\bcrit(ical)?\b", r"\balert\b", r"\bemerg(ency)?\b",
    r"\berrors?\b", r"\bfail(ed|ure|s)?\b",
    r"\btime(d)?\s?out\b", r"\bdenied\b", r"\bnot permitted\b",
]
# Známý benigní šum — vyhodit dřív, než se z něj stane issue. Bez tohohle
# tvoří 80 % SYS_ERR skenery na SSH a hlášky systemd/pam z kontejnerů.
SYS_ERR_IGNORE_PATTERNS: list = [
    r"kex_exchange_identification",
    r"pam_systemd\(.*session\): Failed to (create|release) session",
    r"Assertion failed for apparmor\.service",
    r"bgscan simple: Failed to enable signal strength monitoring",
    r"systemd-networkd-wait-online.*Timeout occurred",
    r"blkmapd.*failed: No such file or directory",
    r"activation of module imklog failed",
    # Totez v novejsim rsyslogu: neprivilegovany LXC kontejner nema pristup
    # k /proc/kmsg. Neni to porucha, jen vlastnost kontejneru.
    r"imklog: cannot open kernel log",
    # Unity balicku maji 0640 ZAMERNE (uzivatel na login uzlu nema cist,
    # co a jak se hlida). systemd na to pri kazdem reloadu upozorni —
    # je to dusledek vedomeho nastaveni, ne porucha.
    r"Configuration file /usr/lib/systemd/system/sentinel[\w.-]*\.service is marked world-inaccessible",
    r"kauditd_printk_skb",
    # Uptime/port kontrola otevře TCP na port PBS a zavře ho bez
    # TLS — každých 5 minut jeden řádek, žádná porucha.
    r"proxmox-backup-proxy.*failed to check for TLS handshake: couldn't peek into incoming TCP stream",
]
_SYS_ERR_IGNORE_DEFAULT = list(SYS_ERR_IGNORE_PATTERNS)  # pro opakovane nacteni configu
# Periodický auto-recheck dlouho otevřených issues — stejná deterministická
# pravidla jako ruční recheck v UI. Min age 0 = bez spodní hranice stáří.
AUTO_RECHECK_ENABLED: bool = True
AUTO_RECHECK_MIN_AGE_HOURS: int = 6
# AI denní digest — hodina odeslání (viz _generate_ai_daily_digest); -1 = vypnuto
AI_DIGEST_HOUR: int = 7
# HTTP timeout pro AI volání (s) — na RPi5 CPU trvá dlouhý prompt i přes 90 s
AI_TIMEOUT_SECONDS: int = 180
# 428: Auto-ingest vyřešených issues do RAG KB
RAG_LEARN_RESOLVED: bool = True
# 339: Display timezone for UI timestamps (pytz name, e.g. "Europe/Prague")
DISPLAY_TZ: str = ""
# 407: Heartbeat URL monitoring (list of {name, url, timeout_s})
HEARTBEAT_URLS: list = []
# 408: DNS monitoring — [{domain: "example.com", types: ["A","MX"]}]; kontrola hodinově
DNS_CHECKS: list = []
# 404: SLO cíle — {"default": 99.9, "hostname": 99.0} (% uptime za 30 dní)
SLO_TARGETS: dict = {"default": 99.9}
# 292: při startu zpracovat čerstvé (.log.1/.log.1.gz) archivy po logrotaci
PROCESS_ROTATED_LOGS: bool = False
# 415: Gitea issue sync
GITEA_URL: str = ""
GITEA_TOKEN: str = ""
GITEA_REPO: str = ""  # e.g. "owner/repo"

# RT (Request Tracker) integration
RT_CONFIG: dict = {}

def _apply_ai_gateway(conf):
    """Prepne volani modelu na AI branu. Vola se z load_config po nacteni
    ollama_url, takze vypnuti brany vrati puvodni hodnoty."""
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


def load_config():
    global OLLAMA_URL, OLLAMA_MODEL, OLLAMA_API_KEY, OLLAMA_NUM_CTX, OLLAMA_EXTRA_BODY, LOG_DIR, DATA_DIR, KB_FILE_PATH, CHROMADB_PATH, PLUGIN_DIR, SECURITY_LOG_FILE
    global WORKER_THREADS, WEB_HOST, WEB_PORT, WEB_USER, WEB_PASS, WEB_VIEWER_USER, WEB_VIEWER_PASS, SECRET_KEY
    global SECURITY, INFRASTRUCTURE_MAPPING, DETECTORS, PROMPTS, TEAMS_CHANNELS, LOG_GROUPS, NOTIFY_CHANNELS, CHANNEL_MAP, CHANNEL_MAP_ORDER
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

    # 245+290: Rekurzivně nahradí "{SECRET:ENV_VAR}" hodnoty z env proměnných
    # Po substituci var smazat z environ (290: prevence leakage do child procesů)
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
    # 290: Smazat použité SECRET env proměnné z procesu (prevence leakage)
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
        print("[!] notify_channels musi byt seznam retezcu, pouzivam vychozi",
              flush=True)
    SECURITY_LOG_FILE = data.get("security_log_file", SECURITY_LOG_FILE)
    _ch = data.get("channels")
    if isinstance(_ch, dict):
        _platne = {}
        for _k, _v in _ch.items():
            if isinstance(_v, list) and all(isinstance(x, str) for x in _v):
                _platne[str(_k).strip().lower()] = [x.strip() for x in _v if x.strip()]
            else:
                print(f"[!] channels.{_k} musi byt seznam retezcu, preskakuji", flush=True)
        if _platne:
            CHANNEL_MAP = _platne
            CHANNEL_MAP_ORDER = ([k for k in CHANNEL_MAP_ORDER if k in _platne]
                                 + [k for k in _platne if k not in CHANNEL_MAP_ORDER])
    elif _ch is not None:
        print("[!] channels musi byt mapa, pouzivam vychozi", flush=True)
    _pd = data.get("plugin_dir", PLUGIN_DIR)
    # Spatny typ by jinak spadl az v plugin manageru pri os.path.join.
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
    # 347: Preferuj bcrypt hash (password_hash) před plaintextem (password)
    WEB_PASS = web_conf.get("password_hash") or web_conf.get("password", WEB_PASS)
    WEB_VIEWER_USER = web_conf.get("viewer_username", WEB_VIEWER_USER)
    WEB_VIEWER_PASS = web_conf.get("viewer_password_hash") or web_conf.get("viewer_password", WEB_VIEWER_PASS)
    SECRET_KEY = web_conf.get("secret_key", SECRET_KEY)

    # Security
    SECURITY.update(data.get("security", {}))
    # 232: Trusted proxies pro X-Forwarded-For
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
    
    # Rozšířené role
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
    global DOCUMENTATION_URL
    DOCUMENTATION_URL = data.get("documentation_url", DOCUMENTATION_URL)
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

    # SMTP server instance (osobni e-mailove notifikace uzivatelu)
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
    global CHANNEL_COLORS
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
    global AUTO_REGISTER_TOKEN
    AUTO_REGISTER_TOKEN = data.get("auto_register_token", AUTO_REGISTER_TOKEN)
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
        # Slucuje se s vychozim, aby chybejici klic neznamenal vyjimku
        # v miste, ktere se vyhodnocuje pri KAZDEM pozadavku.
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
    global SYSLOG_RECEIVER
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
    global INPUT_STALE_HOURS, AGENT_PRIMARY_DETECTORS, AGENT_PRIMARY_MINUTES, METRIC_KINDS, METRIC_GROUPS
    for _klic, _cil in (("metric_kinds", "METRIC_KINDS"), ("metric_groups", "METRIC_GROUPS")):
        _v = data.get(_klic, [])
        globals()[_cil] = [x for x in _v if isinstance(x, dict)] if isinstance(_v, list) else []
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

    # Lifecycle + AI digest + RAG learning
    global STALE_TTL_BY_SEVERITY, STALE_ACK_MULTIPLIER, AI_DIGEST_HOUR, RAG_LEARN_RESOLVED
    lc = data.get("lifecycle", {})
    # Ignorovane vzory se pocitaji VZDY znovu od vychozi sady: jinak by po
    # odebrani vzoru z configu zustal v pameti az do restartu.
    global SYS_ERR_IGNORE_PATTERNS
    _lc = lc if isinstance(lc, dict) else {}
    _ign = _lc.get("sys_err_ignore_patterns")
    SYS_ERR_IGNORE_PATTERNS = ([str(p) for p in _ign if str(p).strip()] if isinstance(_ign, list)
                               else list(_SYS_ERR_IGNORE_DEFAULT))
    # Vlastni vzory NAVIC k vychozi sade — prepsat celou sadu kvuli jednomu
    # vzoru by znamenalo kopirovat do configu vsechny vychozi.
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

    # Validace a kontrola schematu jsou DIAGNOSTIKA. Vyjimka odsud by sestrelila
    # import sentinel.config, a tim celou aplikaci — se systemd Restart=always
    # vznikne smycka bez webu a bez prijmu od agentu. Presne to udelal seznam
    # v plugin_dir pred v2026.11.011: preklep v configu shodil sluzbu.
    for _check in (_validate_config, _schema_validate):
        try:
            _check(data)
        except Exception as _e:
            import logging as _log
            _log.getLogger(__name__).warning(
                f"[config] {_check.__name__} selhala ({_e}) — konfigurace se pouzije dal")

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
    """331: Jsonschema validace kritických polí config.yaml."""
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
        pass  # jsonschema není dostupný — přeskočit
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
    'weekly_report', 'auto_register_token', 'issue_expiry_days', 'slack', 'pagerduty', 'snmp_trap', 'https', 'topology',
    'telemetry_aggregate_after_hours', 'agent_heartbeat_timeout', 'root_audit_stale_minutes', 'root_audit_history_per_cluster', 'root_audit_jump_hosts',
    'ai_sessions_retention_days', 'api_audit', 'api_watch', 'overwatch_node_retention_days', 'ai_sessions_history_per_host', 'ai_sessions_stale_minutes',
    'chat_logs_max_files', 'chat_logs_lines',
    'channel_colors', 'ip_whitelist',
    'syslog_receiver', 'ntfy', 'gotify', 'smtp', 'matrix', 'discord', 'telegram', 'opsgenie',
    'grafana_annotations',
    'issue_history_retention_days', 'display_tz', 'heartbeat_urls', 'gitea',
    'windows_ingest_key', 'dns_checks', 'lifecycle', 'ai_digest_hour',
    'rag_learn_resolved', 'ai_timeout_seconds', 'slo_targets',
    'process_rotated_logs', 'snmp_poll', 'problem_retention_days', 'snapshot_logs',
    # Loader je cetl, ale ve whitelistu nebyly — nastaveni v config.yaml se tise
    # zahodilo s hlaskou "Neznamy klic". Hlida test_every_read_key_is_in_known_keys.
    'auto_severity_enabled', 'auto_duplicate_enabled', 'fim', 'trusted_proxies', 'socketio_allowed_origins', 'geoip_db', 'geoip_asn_db', 'ip_info', 'aegis_blocking',
    'documentation_url',
    'docs_dir',
    'notify_digest_hour',
    'telemetry_normal_ranges',
    'host_cluster_rules', 'default_cluster',
    'rt', 'analytics_noise_gate_abs', 'analytics_noise_gate_pct', 'correlation_map', 'poll_interval',
}

VALIDATION_WARNINGS: list = []   # populated by _validate_config(), readable via API

def _validate_config(data: dict):
    """Nekritická validace konfigurace — varuje na problémy ale nepadá."""
    global VALIDATION_WARNINGS
    import logging as _log
    _vlog = _log.getLogger(__name__)
    warns = []

    def _w(msg: str, level: str = 'warning'):
        warns.append({'level': level, 'message': msg})
        _vlog.warning(f"[config] {msg}")

    # Neznámé klíče
    unknown = set(data.keys()) - _KNOWN_KEYS
    for k in sorted(unknown):
        _w(f"Neznámý klíč: '{k}' — bude ignorován", 'info')
    # Výchozí heslo
    if not data.get('web', {}).get('password') or data.get('web', {}).get('password') == 'CHANGE_ME':
        _w("web.password je výchozí 'CHANGE_ME' — změňte před nasazením!", 'critical')
    # Port rozsah
    try:
        port = int(data.get('web', {}).get('port', 5050))
        if not (1 <= port <= 65535):
            _w(f"Neplatný web.port: {port}", 'error')
    except (TypeError, ValueError):
        _w("web.port není číslo", 'error')
    # Cesty. plugin_dir smi byt i seznam adresaru (zaklad v Sentinelu + balicek
    # + sady pro dane pracoviste); ostatni jen retezec. Cokoliv jineho je
    # preklep — rekneme to a jdeme dal, misto abychom na tom spadli.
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
                _w(f"{path_key} obsahuje položku, která není cesta: {one!r}", 'error')
            elif one and not os.path.exists(one):
                _w(f"{path_key} neexistuje: '{one}'", 'warning')
    # Prime volani Hailo a karta AI HAT+ byly odstraneny — model se vola jen
    # pres OpenAI API (ollama_url nebo ai_gateway), Hailo obsluhuje AI brana.
    for _stary in ('hailo_ollama', 'ai_hat'):
        if _stary in data:
            _w(f"{_stary} je zastaralé a ignoruje se — Hailo obsluhuje AI brána (sekce ai_gateway)", 'warning')
    # SLA rules
    for rule in data.get('sla_rules', []):
        if not isinstance(rule, dict) or 'channel' not in rule or 'hours' not in rule:
            _w(f"Neplatné sla_rule: {rule}", 'warning')
    # Escalation rules
    for rule in data.get('escalation_rules', []):
        if not isinstance(rule, dict) or 'after_hours' not in rule:
            _w(f"Neplatné escalation_rule: {rule}", 'warning')
    # LDAP
    ldap = data.get('ldap', {})
    if isinstance(ldap, dict) and ldap.get('enabled'):
        if not ldap.get('host'):
            _w("LDAP enabled ale ldap.host není nastaven", 'error')
        if not ldap.get('base_dn'):
            _w("LDAP enabled ale ldap.base_dn není nastaven", 'error')
    # Detektory
    for det in data.get('detectors', []):
        if not isinstance(det, dict):
            _w(f"Neplatný detektor: {det}", 'warning')
        elif not det.get('plugin'):
            _w(f"Detektor bez plugin jména: {det}", 'warning')

    VALIDATION_WARNINGS = warns

def _apply_db_overrides():
    """Apply runtime integration toggles stored in DB (survive /etc read-only filesystem)."""
    global TEAMS_ENABLED, MQTT_ENABLED
    try:
        # POZOR: čte se přes state_base, NE přes fasádu `state`.
        # load_config() běží při importu config, takže `from . import state`
        # tady spustilo import fasády uprostřed inicializace state_agents —
        # `from .state_agents import *` pak zkopírovalo jen část jmen a
        # `state` přišel o ~60 funkcí. Projevilo se to jen podle pořadí
        # importů, takže to v produkci dlouho nebylo vidět.
        # state_base na state_agents nezávisí, takže tudy smyčka nevede.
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

load_config()


def apply_extra_body(payload: dict) -> dict:
    """Přimíchá OLLAMA_EXTRA_BODY do těla OpenAI /v1 požadavku.

    Pole navic pro backend (napr. vypnuti <think> bloku). Pri AI brane je
    lepsi je nastavit v ni (extra_body u backendu).
    """
    if OLLAMA_EXTRA_BODY:
        payload.update(OLLAMA_EXTRA_BODY)
    return payload
