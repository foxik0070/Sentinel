import threading
import logging
import sqlite3
import json
import os
import time
import secrets
from queue import Queue
from datetime import datetime, timezone, timedelta
from . import config
from . import utils

logger = logging.getLogger(__name__)

# DB musí ležet MIMO inotify-sledovaný LOG_DIR. Když je uvnitř, každý DB zápis
# (-wal/-shm) budí watcher a soutěží o disk I/O s log churnem (8 get-* timerů
# zapisuje logy každou minutu) → sqlite3.connect() tuhne → watchdog SIGABRT.
_DB_DIR = os.environ.get("SENTINEL_DB_DIR") or "/var/lib/sentinel"
try:
    os.makedirs(_DB_DIR, exist_ok=True)
except Exception:
    _DB_DIR = config.LOG_DIR  # fallback (zpětná kompatibilita)
DB_FILE = os.path.join(_DB_DIR, "sentinel_state.db")
_DEFAULT_DB_FILE = DB_FILE  # výchozí hodnota; slouží k rozpoznání test override
db_lock = threading.RLock()  # RLock: zabrání deadlocku při re-entrantním volání ze stejného vlákna

def _db_file():
    """Returns current DB_FILE, respecting overrides set by tests.

    Přepsat cestu jde na obou modulech — `sentinel.state` (fasáda) i zde.
    Fasáda si hodnotu kopíruje při importu, takže dokud ji nikdo nepřepsal,
    stíní pozdější změnu `state_base.DB_FILE`; proto ji bereme jen když se
    od výchozí liší. Jinak by patch na state_base tiše nic nedělal.
    """
    import sys
    m = sys.modules.get('sentinel.state')
    if m is not None:
        v = m.__dict__.get('DB_FILE')
        if v and v != _DEFAULT_DB_FILE:
            return v
    return DB_FILE

class _DBErrorHandler(logging.Handler):
    """Zapisuje ERROR+ záznamy z libovolného sentinel loggeru do tabulky sentinel_errors."""
    def emit(self, record):
        if record.levelno < logging.ERROR:
            return
        try:
            msg = self.format(record)
            tb = None
            if record.exc_info:
                import traceback as _tb
                tb = ''.join(_tb.format_exception(*record.exc_info))
            conn = sqlite3.connect(_db_file(), timeout=0.5, isolation_level=None)
            conn.execute(
                "INSERT INTO sentinel_errors (source, level, message, traceback) VALUES (?,?,?,?)",
                (record.name[:64], record.levelname, msg[:1000], (tb or '')[:2000])
            )
            conn.close()
        except Exception:
            pass  # Nesmí rekurzivně selhat

_db_error_handler = _DBErrorHandler()
_db_error_handler.setLevel(logging.ERROR)
logging.getLogger('sentinel').addHandler(_db_error_handler)

shutdown_event = threading.Event()

# 425: Issue lifecycle webhook callbacks — registered by ChatService
# Each callback: fn(event: str, issue: dict)
_issue_lifecycle_callbacks: list = []

def _get_conn():
    conn = sqlite3.connect(_db_file(), timeout=10.0, isolation_level=None,
                           check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=100")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn

_keeper_conn = None

def _ensure_keeper():
    """Otevře jedno trvalé spojení k DB a nechá ho otevřené po celý běh procesu.

    sqlite3.Connection.close() neuvolňuje GIL. Když je zavírané spojení to
    poslední, SQLite při něm provede WAL checkpoint — a ten na velké DB zmrazí
    celý proces: web server se nedostane k accept(), systemd watchdog nedostane
    ping → SIGABRT. Dokud je keeper otevřený, žádné per-request close() není
    poslední, takže checkpoint zůstává jen v execute(), kde se GIL uvolňuje.
    """
    global _keeper_conn
    if _keeper_conn is not None:
        try:
            _keeper_conn.close()
        except Exception:
            pass
    _keeper_conn = sqlite3.connect(_db_file(), timeout=10.0, isolation_level=None,
                                   check_same_thread=False)
    _keeper_conn.execute("PRAGMA busy_timeout=30000")
    # Samotný connect() DB reálně neotevře — SQLite k souboru sáhne až při
    # prvním dotazu. Bez něj nevznikne -wal/-shm a keeper by checkpoint
    # při cizím close() vůbec neblokoval.
    _keeper_conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()

def init_db():
    try:
        with db_lock:
            conn = sqlite3.connect(_db_file())
            conn.execute('PRAGMA journal_mode=WAL;')
            conn.execute('PRAGMA wal_autocheckpoint=500;')
            conn.execute('PRAGMA busy_timeout=15000;')
            c = conn.cursor()
            
            c.execute('''CREATE TABLE IF NOT EXISTS problems
                         (key TEXT PRIMARY KEY,
                          status TEXT,
                          channel_type TEXT,
                          last_seen TEXT,
                          missing_count INTEGER,
                          details TEXT,
                          snoozed_until TEXT DEFAULT NULL)''')

            # Idempotent migration for pre-existing DBs (problems)
            c.execute("PRAGMA table_info(problems)")
            _prob_cols = {r[1] for r in c.fetchall()}
            if 'snoozed_until' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN snoozed_until TEXT DEFAULT NULL")
            if 'plugin_name' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN plugin_name TEXT DEFAULT NULL")
                c.execute("UPDATE problems SET plugin_name = json_extract(details, '$.plugin_name') WHERE plugin_name IS NULL")
            if 'host' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN host TEXT DEFAULT NULL")
                c.execute("UPDATE problems SET host = json_extract(details, '$.host') WHERE host IS NULL")
            if 'last_line' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN last_line TEXT DEFAULT NULL")
                c.execute("UPDATE problems SET last_line = json_extract(details, '$.last_line') WHERE last_line IS NULL")
            if 'occurrence_count' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN occurrence_count INTEGER DEFAULT 1")
            if 'first_seen' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN first_seen TEXT DEFAULT NULL")
                c.execute("UPDATE problems SET first_seen = last_seen WHERE first_seen IS NULL")
            if 'severity' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN severity TEXT DEFAULT NULL")
            if 'acknowledged_by' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN acknowledged_by TEXT DEFAULT NULL")
            if 'acknowledged_at' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN acknowledged_at TEXT DEFAULT NULL")
            if 'label_color' not in _prob_cols:
                c.execute("ALTER TABLE problems ADD COLUMN label_color TEXT DEFAULT NULL")
            if 'cleared_at' not in _prob_cols:
                # Cas, kdy zdroj prestal nalez hlasit. U bezpecnostnich kanalu
                # se podle nej NEzavira — "utok prestal" neni "utok nebyl".
                # Zustava aktivni, dokud ho clovek nepotvrdi.
                c.execute("ALTER TABLE problems ADD COLUMN cleared_at TEXT DEFAULT NULL")

            c.execute('''CREATE TABLE IF NOT EXISTS actions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT,
                          cluster TEXT,
                          node TEXT,
                          command TEXT,
                          reason TEXT,
                          status TEXT,
                          created_at TEXT,
                          executed_at TEXT,
                          output TEXT,
                          executed_by TEXT,
                          mode TEXT NOT NULL DEFAULT 'dry_run',
                          dry_run_output TEXT,
                          risk_score INTEGER DEFAULT 0,
                          risk_reasons TEXT,
                          raw_line TEXT)''')

            # Idempotent migration for pre-existing DBs
            c.execute("PRAGMA table_info(actions)")
            _existing_cols = {r[1] for r in c.fetchall()}
            for _col, _ddl in (
                ("mode", "TEXT NOT NULL DEFAULT 'dry_run'"),
                ("dry_run_output", "TEXT"),
                ("risk_score", "INTEGER DEFAULT 0"),
                ("risk_reasons", "TEXT"),
                ("raw_line", "TEXT"),
            ):
                if _col not in _existing_cols:
                    c.execute(f"ALTER TABLE actions ADD COLUMN {_col} {_ddl}")
            # Akce "provedene" pravidlem auto_execute se ve skutecnosti jen
            # simulovaly (dry_run). Idempotentni: po prvnim behu nic nesedi.
            c.execute("UPDATE actions SET status='simulated' "
                      "WHERE executed_by='ai_auto' AND status='executed' "
                      "AND output LIKE '[DRY RUN%'")

            c.execute('''CREATE TABLE IF NOT EXISTS issue_user_order
                         (username TEXT NOT NULL,
                          channel TEXT NOT NULL,
                          issue_key TEXT NOT NULL,
                          position INTEGER NOT NULL,
                          PRIMARY KEY (username, channel, issue_key))''')

            c.execute('''CREATE TABLE IF NOT EXISTS task_queue
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          priority INTEGER DEFAULT 1,
                          payload TEXT,
                          status TEXT DEFAULT 'pending',
                          created_at TEXT,
                          processed_at TEXT,
                          worker_id TEXT)''')
            
            c.execute('''CREATE TABLE IF NOT EXISTS telemetry
                         (id INTEGER PRIMARY KEY, 
                          timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                          category TEXT, 
                          metric TEXT, 
                          value REAL)''')

            c.execute('''CREATE TABLE IF NOT EXISTS agents
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT UNIQUE,
                          token TEXT,
                          registered_at TEXT,
                          last_seen TEXT,
                          status TEXT,
                          ignore_offline INTEGER DEFAULT 0)''')

            # Idempotent migration for pre-existing DBs
            c.execute("PRAGMA table_info(agents)")
            _agent_cols = {r[1] for r in c.fetchall()}
            if 'ignore_offline' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN ignore_offline INTEGER DEFAULT 0")
            # 1 = agent se uz ohlasil VLASTNIM tokenem; sdileny registracni
            # token pak pro tento stroj neplati (jinak by se za nej mohl
            # vydavat kdokoli, kdo sdileny token zna).
            if 'token_issued' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN token_issued INTEGER DEFAULT 0")
            if 'notes' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN notes TEXT DEFAULT ''")
            if 'category' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN category TEXT")
                c.execute("UPDATE agents SET category='hw' WHERE hostname LIKE 'sentinel-hw-%'")
                c.execute("UPDATE agents SET category='alert' WHERE hostname LIKE 'sentinel-alert%'")
            # Backfill missing registered_at from last_seen for pre-existing agents
            c.execute("UPDATE agents SET registered_at=last_seen WHERE registered_at IS NULL AND last_seen IS NOT NULL")
            if 'ip_addresses' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN ip_addresses TEXT DEFAULT '[]'")
            if 'agent_group' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN agent_group TEXT DEFAULT NULL")
            if 'maintenance_until' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN maintenance_until TEXT DEFAULT NULL")
            # Agent pri SIGTERM ohlasi zastaveni — nalez "nehlasi se" pak rozlisi
            # rucni zastaveni od zmizeni bez rozlouceni.
            if 'stopped_at' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN stopped_at TEXT DEFAULT NULL")
            if 'stop_reason' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN stop_reason TEXT DEFAULT NULL")
            if 'agent_version' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN agent_version TEXT DEFAULT NULL")
            if 'last_data_lag_ms' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN last_data_lag_ms INTEGER DEFAULT NULL")
            if 'labels' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN labels TEXT DEFAULT '{}'")  # 038
            if 'heartbeat_timeout' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN heartbeat_timeout INTEGER DEFAULT NULL")  # 037
            if 'os_name' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN os_name TEXT DEFAULT NULL")
            if 'os_id' not in _agent_cols:
                c.execute("ALTER TABLE agents ADD COLUMN os_id TEXT DEFAULT NULL")

            c.execute('''CREATE TABLE IF NOT EXISTS issue_history
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          key TEXT NOT NULL,
                          channel_type TEXT,
                          host TEXT,
                          plugin_name TEXT,
                          last_line TEXT,
                          first_seen TEXT,
                          last_seen TEXT,
                          resolved_at TEXT NOT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_history_host ON issue_history(host)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_history_resolved ON issue_history(resolved_at)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_history_channel ON issue_history(channel_type)')

            # Lifecycle: proč a kým byl issue vyřešen
            c.execute("PRAGMA table_info(issue_history)")
            _hist_cols = {r[1] for r in c.fetchall()}
            if 'resolve_reason' not in _hist_cols:
                c.execute("ALTER TABLE issue_history ADD COLUMN resolve_reason TEXT DEFAULT ''")
            if 'resolved_by' not in _hist_cols:
                c.execute("ALTER TABLE issue_history ADD COLUMN resolved_by TEXT DEFAULT ''")

            c.execute('''CREATE TABLE IF NOT EXISTS root_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          server TEXT, ip TEXT, connected_at TEXT,
                          disconnected_at TEXT, is_active INTEGER)''')

            # last_seen: kdy detektor relaci naposled potvrdil. Bez toho nejde
            # poznat relaci, kterou detektor přestal hlásit, a záznam zůstane
            # is_active=1 navždy (pruning maže jen is_active=0).
            c.execute("PRAGMA table_info(root_audit)")
            _ra_cols = {r[1] for r in c.fetchall()}
            if 'origin' not in _ra_cols:
                # Odkud záznam přišel. Detektor do `server` píše rovnou název
                # clusteru ("CLUSTER-B2"), agent hostname ("node1.cluster-b2") —
                # bez rozlišení se ve výpisu tváří jako dva různé stroje.
                c.execute("ALTER TABLE root_audit ADD COLUMN origin TEXT")
                # Zpětně: detektor psal názvy clusterů velkými písmeny,
                # agent hostname malými.
                c.execute("UPDATE root_audit SET origin = "
                          "CASE WHEN server = upper(server) THEN 'detector' ELSE 'agent' END "
                          "WHERE origin IS NULL")
            if 'tty' not in _ra_cols:
                # Bez tty nejde odlišit dvě souběžné relace téhož roota ze
                # stejné IP (běžné: pts/0 i pts/3 z 10.0.0.14). Agent cesta by
                # je pak musela slučovat do jednoho záznamu.
                c.execute("ALTER TABLE root_audit ADD COLUMN tty TEXT")
            # Jak se root prihlasil (agent 041+): zpusob, klic a jeho vlastnik
            # podle authorized_keys. Bez toho audit rikal jen "root z IP".
            for _col in ('auth_method', 'key_type', 'key_fp', 'key_owner', 'key_account'):
                if _col not in _ra_cols:
                    c.execute(f"ALTER TABLE root_audit ADD COLUMN {_col} TEXT")
            if 'last_seen' not in _ra_cols:
                c.execute("ALTER TABLE root_audit ADD COLUMN last_seen TEXT")
                # Běžícím relacím dát jedno plné okno navíc. add_root_audit je
                # idempotentní — trvající relaci jen mlčky potvrdí, takže než
                # migrace proběhla, nebylo to potvrzení kam zapsat. Bez tohohle
                # by sweep spadl na connected_at a uzavřel i relace, které žijí
                # (typicky root přihlášený přes SSH už několik dní).
                c.execute("UPDATE root_audit SET last_seen = ? WHERE is_active = 1",
                          (datetime.now(timezone.utc).isoformat(),))

            c.execute('''CREATE TABLE IF NOT EXISTS action_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          action_id INTEGER NOT NULL,
                          event TEXT NOT NULL,
                          actor TEXT,
                          at TEXT NOT NULL,
                          risk_score INTEGER,
                          details TEXT)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_action_audit_action ON action_audit(action_id, at)')
            # Performance indexes
            c.execute('CREATE INDEX IF NOT EXISTS idx_problems_channel ON problems(channel_type)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_problems_last_seen ON problems(last_seen)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_problems_plugin ON problems(plugin_name)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_problems_host ON problems(host)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_actions_status ON actions(status)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_root_audit_server ON root_audit(server, is_active)')

            c.execute('''CREATE TABLE IF NOT EXISTS allowed_commands
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          pattern TEXT NOT NULL,
                          description TEXT DEFAULT '',
                          auto_execute INTEGER DEFAULT 0,
                          risk_max INTEGER DEFAULT 30,
                          note TEXT DEFAULT '',
                          created_at TEXT)''')

            c.execute('CREATE INDEX IF NOT EXISTS idx_telemetry_metric ON telemetry(metric, timestamp)')

            c.execute('''CREATE TABLE IF NOT EXISTS issue_comments
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          author TEXT NOT NULL,
                          text TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_comments_key ON issue_comments(problem_key)')

            c.execute('''CREATE TABLE IF NOT EXISTS snooze_rules
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          channels TEXT DEFAULT '*',
                          start_hour INTEGER NOT NULL,
                          end_hour INTEGER NOT NULL,
                          days TEXT DEFAULT '*',
                          hosts TEXT DEFAULT NULL,
                          enabled INTEGER DEFAULT 1,
                          created_at TEXT)''')
            # 207 — migrate existing snooze_rules tables that lack the hosts column
            _snooze_cols = {row[1] for row in c.execute("PRAGMA table_info(snooze_rules)").fetchall()}
            if 'hosts' not in _snooze_cols:
                c.execute("ALTER TABLE snooze_rules ADD COLUMN hosts TEXT DEFAULT NULL")

            # Lokalni ucty spravovane v UI (local_users.py). Jen bcrypt hash.
            c.execute('''CREATE TABLE IF NOT EXISTS local_users
                         (username TEXT PRIMARY KEY,
                          password_hash TEXT NOT NULL,
                          enabled INTEGER NOT NULL DEFAULT 1,
                          created_at TEXT, created_by TEXT,
                          password_changed_at TEXT, last_login TEXT, note TEXT)''')

            c.execute('''CREATE TABLE IF NOT EXISTS user_roles
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          username TEXT UNIQUE NOT NULL,
                          role TEXT NOT NULL,
                          updated_at TEXT DEFAULT (datetime('now')))''')

            # Audit uživatelů: kdo se kdy přihlásil a jak dlouho byl online.
            # `user_roles` drží jen roli a jen u těch, komu ji někdo nastavil —
            # uživatel z LDAPu, který se přihlásil, se tam neobjevil vůbec.
            c.execute('''CREATE TABLE IF NOT EXISTS user_audit
                         (username TEXT PRIMARY KEY,
                          auth_source TEXT DEFAULT 'local',
                          first_seen TEXT,
                          last_login TEXT,
                          last_ip TEXT DEFAULT '',
                          login_count INTEGER DEFAULT 0,
                          online_seconds INTEGER DEFAULT 0)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_user_audit_last ON user_audit(last_login)')

            c.execute('''CREATE TABLE IF NOT EXISTS kv_settings
                         (key TEXT PRIMARY KEY,
                          value TEXT NOT NULL,
                          updated_at TEXT DEFAULT (datetime('now')))''')

            # Trvale ignorovane issue. Drive to byl JSON soubor, ktery znal jen
            # chat_service a filtroval se az pri VYPISU — detektor tentyz klic
            # pri dalsim behu zalozil znovu a notifikace odesla. Ignorace proto
            # musi byt videt uz pri zapisu (save_problem), ne az pri cteni.
            c.execute('''CREATE TABLE IF NOT EXISTS ignored_issues
                         (key TEXT PRIMARY KEY,
                          reason TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')

            # Ignorovany nalez se dal hlasi, jen se zahazuje. Bez zaznamu
            # posledniho zasahu nebylo poznat, jestli je jeho ignorace jeste
            # potreba, ani co vlastne detektor hlasi.
            for _sl in ("last_hit TEXT", "hits INTEGER DEFAULT 0", "last_line TEXT DEFAULT ''"):
                try:
                    c.execute(f"ALTER TABLE ignored_issues ADD COLUMN {_sl}")
                except sqlite3.OperationalError:
                    pass

            c.execute('''CREATE TABLE IF NOT EXISTS suppress_rules
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host_pattern TEXT NOT NULL,
                          plugin_pattern TEXT NOT NULL,
                          reason TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          expires_at TEXT DEFAULT NULL)''')

            c.execute('''CREATE TABLE IF NOT EXISTS issue_tags
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          tag TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_tags_key ON issue_tags(problem_key)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_issue_tags_tag ON issue_tags(tag)')

            c.execute('''CREATE TABLE IF NOT EXISTS auto_remediation_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          command TEXT NOT NULL,
                          host TEXT,
                          attempted_at TEXT DEFAULT (datetime('now')),
                          success INTEGER DEFAULT 0,
                          output TEXT)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_autorem_key ON auto_remediation_log(problem_key)')

            c.execute('''CREATE TABLE IF NOT EXISTS api_keys
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          key_hash TEXT NOT NULL UNIQUE,
                          scope TEXT DEFAULT 'read',
                          expires_at TEXT DEFAULT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          last_used TEXT DEFAULT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)')

            c.execute('''CREATE TABLE IF NOT EXISTS comment_templates
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          text TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')

            c.execute('''CREATE TABLE IF NOT EXISTS sentinel_errors
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          source TEXT NOT NULL,
                          level TEXT DEFAULT 'ERROR',
                          message TEXT NOT NULL,
                          traceback TEXT DEFAULT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_sentinel_errors_ts ON sentinel_errors(timestamp)')

            c.execute('''CREATE TABLE IF NOT EXISTS agent_config_queue
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          config_json TEXT NOT NULL,
                          created_at TEXT DEFAULT (datetime('now')),
                          delivered_at TEXT DEFAULT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_agent_cfg_host ON agent_config_queue(hostname, delivered_at)')

            c.execute('''CREATE TABLE IF NOT EXISTS health_snapshots
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          score INTEGER NOT NULL,
                          issues_count INTEGER DEFAULT 0,
                          agents_online INTEGER DEFAULT 0,
                          agents_total INTEGER DEFAULT 0)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_health_snap_ts ON health_snapshots(timestamp)')

            # 219: Internal wiki
            c.execute('''CREATE TABLE IF NOT EXISTS wiki_pages
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          slug TEXT UNIQUE NOT NULL,
                          title TEXT NOT NULL,
                          content TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')),
                          updated_by TEXT DEFAULT '')''')

            c.execute('''CREATE TABLE IF NOT EXISTS custom_patterns
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          name TEXT NOT NULL,
                          plugin TEXT NOT NULL,
                          pattern TEXT NOT NULL,
                          channel TEXT DEFAULT 'agent',
                          enabled INTEGER DEFAULT 1,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')

            c.execute('''CREATE TABLE IF NOT EXISTS runbooks
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          issue_type TEXT NOT NULL UNIQUE,
                          plugin TEXT DEFAULT '',
                          channel TEXT DEFAULT '',
                          content TEXT NOT NULL,
                          created_by TEXT DEFAULT 'AI',
                          updated_at TEXT DEFAULT (datetime('now')))''')

            c.execute('''CREATE TABLE IF NOT EXISTS ssh_execute_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          command TEXT NOT NULL,
                          actor TEXT DEFAULT '',
                          executed_at TEXT DEFAULT (datetime('now')),
                          success INTEGER DEFAULT 0,
                          output TEXT DEFAULT '')''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ssh_log_host ON ssh_execute_log(hostname, executed_at)')

            c.execute('''CREATE TABLE IF NOT EXISTS agent_thresholds
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          hostname TEXT NOT NULL,
                          metric_pattern TEXT NOT NULL,
                          above REAL DEFAULT NULL,
                          below REAL DEFAULT NULL,
                          channel TEXT DEFAULT 'agent',
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_agent_thresh_host ON agent_thresholds(hostname)')

            c.execute('''CREATE TABLE IF NOT EXISTS config_history
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          timestamp TEXT DEFAULT (datetime('now')),
                          content TEXT NOT NULL,
                          content_hash TEXT NOT NULL)''')

            c.execute('''CREATE TABLE IF NOT EXISTS active_sessions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          session_uuid TEXT NOT NULL UNIQUE,
                          username TEXT NOT NULL,
                          role TEXT DEFAULT 'viewer',
                          ip TEXT DEFAULT '',
                          user_agent TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          last_seen TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_sessions_uuid ON active_sessions(session_uuid)')

            # merged_into column for issue merge
            c.execute("PRAGMA table_info(problems)")
            _prob_cols2 = {r[1] for r in c.fetchall()}
            if 'merged_into' not in _prob_cols2:
                c.execute("ALTER TABLE problems ADD COLUMN merged_into TEXT DEFAULT NULL")
            if 'assigned_to' not in _prob_cols2:
                c.execute("ALTER TABLE problems ADD COLUMN assigned_to TEXT DEFAULT NULL")
            if 'depends_on' not in _prob_cols2:
                c.execute("ALTER TABLE problems ADD COLUMN depends_on TEXT DEFAULT '[]'")

            # Seed výchozích allowed_commands pro auto-remediaci (jen pokud tabulka prázdná)
            existing_cmds = c.execute("SELECT COUNT(*) FROM allowed_commands").fetchone()[0]
            if existing_cmds == 0:
                _now = datetime.now(timezone.utc).isoformat()
                _defaults = [
                    ("systemctl restart *.service", "Restart systemd service (auto-remediation)", 1, 25, "Automatický restart selhaných služeb"),
                    ("mount -a", "Mount all filesystems from /etc/fstab", 1, 20, "Automatické připojení souborových systémů"),
                    ("systemctl restart *", "Restart any systemd unit", 0, 30, "Manuální restart — vyžaduje schválení"),
                    ("journalctl --rotate && journalctl --vacuum-time=7d", "Rotate and vacuum journal logs", 0, 10, "Údržba logů"),
                    ("df -h", "Disk usage overview", 1, 5, "Bezpečný diagnostický příkaz"),
                    ("systemctl status *.service", "Check service status", 1, 5, "Bezpečný diagnostický příkaz"),
                ]
                for pattern, desc, auto_ex, risk, note in _defaults:
                    c.execute(
                        "INSERT INTO allowed_commands (pattern, description, auto_execute, risk_max, note, created_at) VALUES (?,?,?,?,?,?)",
                        (pattern, desc, auto_ex, risk, note, _now)
                    )

            c.execute("UPDATE task_queue SET status='pending' WHERE status='processing'")

            c.execute('''CREATE TABLE IF NOT EXISTS false_positive_patterns
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          plugin_name TEXT NOT NULL,
                          host_pattern TEXT NOT NULL DEFAULT '*',
                          msg_pattern TEXT NOT NULL,
                          created_by TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')),
                          hit_count INTEGER DEFAULT 0)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_fp_plugin ON false_positive_patterns(plugin_name)')

            # 427: Prompt library table
            c.execute('''CREATE TABLE IF NOT EXISTS prompt_library
                         (name TEXT PRIMARY KEY,
                          template TEXT NOT NULL,
                          updated_by TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')))''')

            # 346: TOTP 2FA — per-user secret + enabled flag
            # Autonomni zasahy (autonomy.py)
            c.execute('''CREATE TABLE IF NOT EXISTS autonomy_log
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ts TEXT NOT NULL, kind TEXT, host TEXT, action TEXT,
                          success INTEGER, detail TEXT, trigger_key TEXT)''')

            # Notifikace per uzivatel (user_notify.py)
            c.execute('''CREATE TABLE IF NOT EXISTS user_notify
                         (username TEXT PRIMARY KEY,
                          role TEXT DEFAULT '',
                          settings TEXT NOT NULL DEFAULT '{}',
                          ha_token_enc TEXT DEFAULT '',
                          updated_at TEXT DEFAULT (datetime('now')))''')

            # Denni souhrn osobnich notifikaci: bezna hlaseni detektoru ve stavu
            # "Denni souhrn" se tu sbiraji a jednou denne odejdou jednou zpravou.
            c.execute('''CREATE TABLE IF NOT EXISTS notify_digest
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          username TEXT NOT NULL,
                          ts TEXT DEFAULT (datetime('now')),
                          plugin TEXT DEFAULT '',
                          title TEXT DEFAULT '',
                          body TEXT DEFAULT '')''')
            c.execute("CREATE INDEX IF NOT EXISTS idx_notify_digest_user ON notify_digest(username)")

            c.execute('''CREATE TABLE IF NOT EXISTS user_totp
                         (username TEXT PRIMARY KEY,
                          totp_secret TEXT NOT NULL,
                          enabled INTEGER DEFAULT 0,
                          created_at TEXT DEFAULT (datetime('now')))''')

            # 406: log outbound webhook doručení
            c.execute('''CREATE TABLE IF NOT EXISTS webhook_deliveries
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          url TEXT NOT NULL,
                          event TEXT DEFAULT '',
                          status_code INTEGER,
                          ok INTEGER DEFAULT 0,
                          latency_ms INTEGER,
                          error TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')

            # 545: audit stopa AI rozhodnutí — co model dostal, co vrátil a co
            # se z toho vykonalo. Bez toho nejde zpětně zjistit, proč systém
            # něco navrhl, a u automatického zásahu je to nutná dohledatelnost.
            c.execute('''CREATE TABLE IF NOT EXISTS ai_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          kind TEXT NOT NULL,          -- autofix|diagnose|escalation|analysis|...
                          model TEXT DEFAULT '',
                          problem_key TEXT DEFAULT '',
                          host TEXT DEFAULT '',
                          prompt TEXT DEFAULT '',
                          response TEXT DEFAULT '',
                          outcome TEXT DEFAULT '',     -- co se z toho stalo
                          executed INTEGER DEFAULT 0,  -- došlo na zásah?
                          suspicious INTEGER DEFAULT 0,-- 516: neznámé entity v odpovědi
                          username TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ai_audit_kind ON ai_audit(kind, created_at)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ai_audit_key ON ai_audit(problem_key)')

            # Zachycena AI sezeni z agentu (agent_ai_session_monitor). Identita
            # je (host, pid, started_at): samotny pid se po restartu stroje
            # recykluje, cas startu procesu se mezi polly nemeni. Bez toho by
            # kazdy poll zalozil novy radek -- presne tak root_audit narostl
            # na stovky tisic radku.
            # 483: denni souhrn metrik hardwaru pro dlouhodoby trend (telemetry
            # se drzi jen dny). Jeden radek na host+metriku+den.
            # 2026-12-05: udrzba (aktualizace, restarty, certifikaty) uz neni
            # bezpecnostni incident. Otevrene zaznamy prejit do nove kategorie,
            # jinak by v SECURITY visely, dokud je agent znovu neposle.
            try:
                c.execute("UPDATE problems SET channel_type='MAINTENANCE' WHERE upper(channel_type)='SECURITY' AND plugin_name IN "
                          "('agent_security_vulnerability_scan','agent_security_reboot_required','agent_security_needrestart',"
                          "'agent_security_unattended_upgrades','agent_security_kernel_cve','agent_ssl_cert_monitor')")
            except sqlite3.OperationalError:
                pass

            # 2026-12-05: "opakovany" se driv pocital z potvrzeni (agent potvrzuje
            # kazdou minutu), takze kazdy trvajici nalez dostal po 3 minutach
            # #recurring a zavaznost high. Nejdriv vratit zavaznost tem, ktere zvedl
            # jen tento omyl, pak smazat falesne tagy. Po smazani tagu uz UPDATE
            # nic nenajde — migrace probehne jen jednou.
            # Predpovedi hardwaru maji vlastni kategorii notifikaci (Predikce).
            try:
                c.execute("UPDATE problems SET channel_type='PREDICTION' WHERE key LIKE 'HW_TREND|%' "
                          "AND upper(channel_type)!='PREDICTION'")
            except sqlite3.OperationalError:
                pass
            # Starsi neobvykle teploty mely jako host kategorii "Hardware".
            try:
                for _pref in ("temp.", "temp:"):
                    c.execute("UPDATE problems SET host=substr(key, ?) WHERE host='Hardware' AND key LIKE ?",
                              (len("TELEMETRY_ANOMALY|Hardware|" + _pref) + 1, "TELEMETRY_ANOMALY|Hardware|" + _pref + "%"))
            except sqlite3.OperationalError:
                pass
            _NE_OPAKOVANY = ("(SELECT COUNT(*) FROM issue_history h WHERE h.key={k} "
                             "AND h.resolved_at > datetime('now','-1 day')) < 2")
            try:
                c.execute("UPDATE problems SET severity=NULL WHERE lower(severity)='high' AND EXISTS ("
                          "SELECT 1 FROM issue_tags t WHERE t.problem_key=problems.key AND lower(t.tag)='recurring' "
                          "AND t.created_by='system') AND " + _NE_OPAKOVANY.format(k="problems.key"))
                c.execute("DELETE FROM issue_tags WHERE lower(tag)='recurring' AND created_by='system' AND "
                          + _NE_OPAKOVANY.format(k="issue_tags.problem_key"))
            except sqlite3.OperationalError:
                pass

            c.execute('''CREATE TABLE IF NOT EXISTS hw_daily
                         (host TEXT NOT NULL, metric TEXT NOT NULL, day TEXT NOT NULL,
                          vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL,
                          PRIMARY KEY (host, metric, day))''')

            c.execute('''CREATE TABLE IF NOT EXISTS metric_daily
                         (category TEXT NOT NULL, metric TEXT NOT NULL, day TEXT NOT NULL,
                          vmin REAL, vmax REAL, vsum REAL, n INTEGER, vlast REAL,
                          PRIMARY KEY (category, metric, day))''')
            # Jednorazove doplneni z telemetrie, ktera uz je (surova data se drzi jen dny).
            try:
                if not c.execute("SELECT 1 FROM metric_daily LIMIT 1").fetchone():
                    c.execute("INSERT OR IGNORE INTO metric_daily (category, metric, day, vmin, vmax, vsum, n, vlast) "
                              "SELECT category, metric, substr(timestamp,1,10), min(value), max(value), sum(value), "
                              "count(*), avg(value) FROM telemetry WHERE category NOT IN ('sentinel','general') "
                              "AND category NOT IN (SELECT hostname FROM agents) AND abs(value) < 1e6 "
                              "GROUP BY category, metric, substr(timestamp,1,10)")
            except sqlite3.OperationalError:
                pass

            c.execute('''CREATE TABLE IF NOT EXISTS ai_sessions
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          username TEXT DEFAULT '',
                          tool TEXT DEFAULT '',
                          category TEXT DEFAULT '',   -- cli|runtime|mcp|api
                          model TEXT DEFAULT '',
                          pid INTEGER,
                          cwd TEXT DEFAULT '',
                          cmdline TEXT DEFAULT '',
                          remote TEXT DEFAULT '',     -- u category=api cil spojeni
                          started_at TEXT,
                          first_seen TEXT,
                          last_seen TEXT,
                          ended_at TEXT,
                          is_active INTEGER DEFAULT 1)''')
            c.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_sessions_ident '
                      'ON ai_sessions(host, pid, started_at)')

            # --- overwatch: inventar uzlu clusteru ---
            # Hlasi ho sentinel-overwatch z management uzlu. Je to INVENTAR,
            # ne seznam vad: radek tu je i pro zdravy uzel, takze je videt
            # stav celeho clusteru i kdyz nic nehori. Kdyby se stav posilal
            # jen jako issue, zdrave uzly by nikde nebyly — status ok projde
            # pres mark_resolved a nic po nem nezustane.
            c.execute('''CREATE TABLE IF NOT EXISTS overwatch_nodes
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          cluster TEXT NOT NULL DEFAULT '',
                          node TEXT NOT NULL DEFAULT '',
                          state TEXT DEFAULT '',
                          reason TEXT DEFAULT '',
                          unreachable INTEGER DEFAULT 0,
                          healthy INTEGER DEFAULT 1,
                          reported_by TEXT DEFAULT '',
                          first_seen TEXT,
                          last_seen TEXT)''')
            # cluster i node maji NOT NULL DEFAULT '' zamerne: dva NULL se
            # v UNIQUE indexu nerovnaji, takze by se uzel bez clusteru
            # nededuplikoval a kazde hlaseni by pridalo radek.
            c.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_overwatch_nodes_ident '
                      'ON overwatch_nodes(cluster, node)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_overwatch_nodes_seen '
                      'ON overwatch_nodes(last_seen)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_overwatch_nodes_zdravi '
                      'ON overwatch_nodes(cluster, healthy)')
            # Uzel mimo scheduler zamerne (mgmt, login): zdravy, ale oznaceny.
            c.execute("PRAGMA table_info(overwatch_nodes)")
            if 'ignored' not in {r[1] for r in c.fetchall()}:
                c.execute("ALTER TABLE overwatch_nodes ADD COLUMN ignored INTEGER DEFAULT 0")

            # --- Aegis: sitova sonda (Suricata na L2 bridge) ---
            # Sonda posila kazdou minutu souhrn (/api/aegis/ingest). Stav je
            # jeden radek na sondu, casove rady a alerty maji vlastni retenci
            # (state_aegis.prune). Toky a DNS jen jako souhrny, ne surove udalosti.
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_sensors
                         (host TEXT PRIMARY KEY,
                          version TEXT DEFAULT '',
                          status TEXT DEFAULT '{}',
                          ports TEXT DEFAULT '{}',
                          suricata TEXT DEFAULT '{}',
                          hw TEXT DEFAULT '{}',
                          first_seen TEXT,
                          last_seen TEXT)''')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_samples
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          ts TEXT NOT NULL,
                          data TEXT NOT NULL)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_samples_ts ON aegis_samples(host, ts)')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_alerts
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL,
                          ts TEXT NOT NULL,
                          sid INTEGER, gid INTEGER, rev INTEGER,
                          signature TEXT DEFAULT '',
                          category TEXT DEFAULT '',
                          severity INTEGER,
                          src_ip TEXT DEFAULT '', src_port INTEGER,
                          dest_ip TEXT DEFAULT '', dest_port INTEGER,
                          proto TEXT DEFAULT '', app_proto TEXT DEFAULT '',
                          flow_id INTEGER,
                          src_mac TEXT DEFAULT '', dest_mac TEXT DEFAULT '',
                          suppressed INTEGER DEFAULT 0,
                          data TEXT DEFAULT '{}')''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_alerts_ts ON aegis_alerts(ts)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_alerts_sid ON aegis_alerts(sid, ts)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_alerts_src ON aegis_alerts(src_ip)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_alerts_dst ON aegis_alerts(dest_ip)')
            # Zarizeni = adresa z domaci site videna v tocich. Souhrn za den.
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_devices
                         (host TEXT NOT NULL, ip TEXT NOT NULL,
                          mac TEXT DEFAULT '',
                          first_seen TEXT, last_seen TEXT,
                          PRIMARY KEY (host, ip))''')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_traffic
                         (host TEXT NOT NULL, day TEXT NOT NULL, ip TEXT NOT NULL,
                          peer TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 0,
                          proto TEXT NOT NULL DEFAULT '', app TEXT NOT NULL DEFAULT '',
                          bytes_out INTEGER DEFAULT 0, bytes_in INTEGER DEFAULT 0,
                          flows INTEGER DEFAULT 0, last_seen TEXT,
                          PRIMARY KEY (host, day, ip, peer, port, proto, app))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_traffic_peer ON aegis_traffic(peer)')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_names
                         (host TEXT NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL,
                          ip TEXT NOT NULL, name TEXT NOT NULL,
                          n INTEGER DEFAULT 0, last_seen TEXT,
                          PRIMARY KEY (host, day, kind, ip, name))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_names_name ON aegis_names(name)')
            # Ztlumene signatury: plati v Sentinelu (alert se ulozi oznaceny,
            # nezaklada nalez). Na sonde se nic nemeni — threshold.config by
            # vyzadoval preneceni pravidel, ktere se do 4 GB RAM nevejde.
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_suppress
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          sid INTEGER NOT NULL,
                          ip TEXT NOT NULL DEFAULT '',
                          note TEXT DEFAULT '',
                          created_by TEXT DEFAULT '',
                          created_at TEXT)''')
            c.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_aegis_suppress ON aegis_suppress(sid, ip)')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_commands
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          host TEXT NOT NULL, cmd TEXT NOT NULL,
                          status TEXT NOT NULL DEFAULT 'pending',
                          created_by TEXT DEFAULT '', created_at TEXT,
                          sent_at TEXT, done_at TEXT, output TEXT DEFAULT '')''')
            # Router blocks requested by Sentinel (executed by sentinel-alert),
            # one-time offers sent to Home Assistant and UI-controlled settings.
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_blocks
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ip TEXT NOT NULL, created_at TEXT, until TEXT,
                          source TEXT DEFAULT '', reason TEXT DEFAULT '', sid INTEGER,
                          created_by TEXT DEFAULT '', ok INTEGER DEFAULT 0, error TEXT DEFAULT '',
                          removed_at TEXT, removed_by TEXT DEFAULT '', target TEXT DEFAULT 'router')''')
            if "target" not in {r[1] for r in c.execute("PRAGMA table_info(aegis_blocks)").fetchall()}:
                # Where the block lives: router (sentinel-alert), sensor (bridge of an Aegis sensor), or both.
                c.execute("ALTER TABLE aegis_blocks ADD COLUMN target TEXT DEFAULT 'router'")
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_blocks_ip ON aegis_blocks(ip)')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_block_offers
                         (token_hash TEXT PRIMARY KEY, ip TEXT NOT NULL, reason TEXT DEFAULT '',
                          sid INTEGER, created_at TEXT, expires_at TEXT,
                          used_at TEXT, result TEXT DEFAULT '',
                          alert_id INTEGER, host TEXT DEFAULT '', analyzed_at TEXT)''')
            _off_cols = {r[1] for r in c.execute("PRAGMA table_info(aegis_block_offers)").fetchall()}
            for _col, _typ in (("alert_id", "INTEGER"), ("host", "TEXT DEFAULT ''"), ("analyzed_at", "TEXT")):
                if _col not in _off_cols:
                    c.execute("ALTER TABLE aegis_block_offers ADD COLUMN %s %s" % (_col, _typ))
            c.execute('CREATE INDEX IF NOT EXISTS idx_aegis_offers_ip ON aegis_block_offers(ip, created_at)')
            c.execute('''CREATE TABLE IF NOT EXISTS aegis_block_settings
                         (key TEXT PRIMARY KEY, value TEXT)''')

            # --- audit volani API ---
            # Bez nej neslo zjistit, kdo co na API delal: ani neuspesna
            # autentizace se nikam nelogovala. Je to zaklad pro rozpoznani
            # hromadneho vycitani a hadani klicu.
            #
            # `key_ref` je ODKAZ na klic, nikdy klic sam. Pristupovy udaj
            # nema lezet na vice mistech, nez je nezbytne.
            c.execute('''CREATE TABLE IF NOT EXISTS api_audit
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          ts TEXT NOT NULL,
                          method TEXT DEFAULT '',
                          path TEXT DEFAULT '',
                          status INTEGER,
                          ip TEXT DEFAULT '',
                          username TEXT DEFAULT '',
                          key_ref TEXT DEFAULT '',
                          user_agent TEXT DEFAULT '',
                          ms INTEGER DEFAULT 0)''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_api_audit_ts ON api_audit(ts)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_api_audit_ip ON api_audit(ip, ts)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_api_audit_stav '
                      'ON api_audit(status, ts)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ai_sessions_seen '
                      'ON ai_sessions(is_active, last_seen)')

            # 486: pokusy o opravu — po prodlevě se ověří, jestli zabraly.
            # Bez toho zásah končil tím, že příkaz nespadl, což o vyřešení
            # problému nevypovídá.
            c.execute('''CREATE TABLE IF NOT EXISTS fix_attempts
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          problem_key TEXT NOT NULL,
                          host TEXT DEFAULT '',
                          plugin_name TEXT DEFAULT '',
                          command TEXT DEFAULT '',
                          applied_by TEXT DEFAULT '',
                          applied_at TEXT DEFAULT (datetime('now')),
                          verify_after TEXT NOT NULL,
                          status TEXT DEFAULT 'pending',   -- pending|worked|failed|uncertain
                          verdict_detail TEXT DEFAULT '',
                          verified_at TEXT DEFAULT '')''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_fix_attempts_status ON fix_attempts(status, verify_after)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_fix_attempts_key ON fix_attempts(problem_key)')

            # 526/527: zpětná vazba na AI odpovědi a zamítnuté návrhy.
            # Bez ní se kvalita AI neměří a model opakuje totéž, co už
            # uživatel jednou odmítl.
            c.execute('''CREATE TABLE IF NOT EXISTS ai_feedback
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          kind TEXT NOT NULL,            -- autofix|analysis|diagnose|digest|other
                          rating TEXT NOT NULL,          -- up|down|rejected|applied
                          problem_key TEXT DEFAULT '',
                          plugin_name TEXT DEFAULT '',
                          host TEXT DEFAULT '',
                          suggestion TEXT DEFAULT '',    -- co AI navrhla (příkaz/závěr)
                          suggestion_hash TEXT DEFAULT '',
                          reason TEXT DEFAULT '',        -- proč uživatel odmítl
                          username TEXT DEFAULT '',
                          created_at TEXT DEFAULT (datetime('now')))''')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ai_feedback_hash ON ai_feedback(suggestion_hash)')
            c.execute('CREATE INDEX IF NOT EXISTS idx_ai_feedback_kind ON ai_feedback(kind, created_at)')

            # infra_jokes: log vtipu generovaného AI (dvouklik logo + hodinový)
            c.execute('''CREATE TABLE IF NOT EXISTS infra_jokes
                         (id INTEGER PRIMARY KEY AUTOINCREMENT,
                          joke TEXT NOT NULL,
                          source TEXT DEFAULT 'manual',
                          created_at TEXT DEFAULT (datetime('now')))''')

            conn.commit()
            conn.close()
    except Exception as e:
        logger.error(f"Failed to init DB: {e}")

init_db()
try:
    _ensure_keeper()
except Exception as _keeper_err:
    # Keeper je optimalizace, ne podminka funkcnosti. Bez osetreni shodil
    # uz IMPORT modulu vsude, kde adresar DB nejde zapsat — tedy i v CI,
    # kde pak kazdy test spadl pri sberu, protoze sentinel.state nesel
    # naimportovat. Cestu lze ridit pres SENTINEL_DB_DIR.
    logger.warning(f"DB keeper nezalozen ({_keeper_err}); beh pokracuje bez nej")

MAX_QUEUE_DEPTH = 50  # Maximální pending tasků — nejstarší s nízkou prioritou se zahazují

class DBQueueAdapter:
    def put(self, item):
        priority = 1
        if isinstance(item, dict):
            channel = item.get("channel", "general")
            if channel in ["security", "racks", "root", "infra"]:
                priority = 10
            elif item.get("type") == "ai_request":
                priority = 5

        try:
            json_payload = json.dumps(item)
            with db_lock:
                conn = _get_conn()
                # UTC — fetch_next_task/processed_at i watchdog srovnávají lexikálně
                now = datetime.now(timezone.utc).isoformat()

                # Dedup + rate limit per channel (max 3 pending na channel)
                if isinstance(item, dict):
                    ch = item.get("channel", "")
                    # 1. Stejný text v kanálu už čeká? Přeskočit.
                    txt_key = (item.get("text") or "")[:120]
                    if txt_key:
                        dup = conn.execute(
                            "SELECT 1 FROM task_queue WHERE status='pending' "
                            "AND json_extract(payload,'$.channel')=? "
                            "AND substr(json_extract(payload,'$.text'),1,120)=? LIMIT 1",
                            (ch, txt_key)
                        ).fetchone()
                        if dup:
                            conn.close()
                            return

                    # 2. Problem_key dedup pro remediation tasky
                    ctx = item.get("context") or {}
                    pkey = ctx.get("problem_key") or ""
                    if pkey:
                        dup2 = conn.execute(
                            "SELECT 1 FROM task_queue WHERE status='pending' "
                            "AND json_extract(payload,'$.context.problem_key')=? LIMIT 1",
                            (pkey,)
                        ).fetchone()
                        if dup2:
                            conn.close()
                            return

                    # 3. Rate limit per channel (security/racks max 10, ostatní max 5)
                    if ch:
                        limit = 10 if ch in ("security", "racks") else 5
                        ch_count = conn.execute(
                            "SELECT COUNT(*) FROM task_queue WHERE status='pending' "
                            "AND json_extract(payload,'$.channel')=?",
                            (ch,)
                        ).fetchone()[0]
                        if ch_count >= limit:
                            logger.warning(f"Queue rate-limit: dropped task for channel '{ch}' ({ch_count} pending >= {limit})")
                            conn.close()
                            return

                # Globální limit hloubky fronty
                depth = conn.execute(
                    "SELECT COUNT(*) FROM task_queue WHERE status='pending'"
                ).fetchone()[0]
                if depth >= MAX_QUEUE_DEPTH:
                    conn.execute(
                        "DELETE FROM task_queue WHERE id IN ("
                        "  SELECT id FROM task_queue WHERE status='pending' "
                        "  ORDER BY priority ASC, created_at ASC LIMIT 1)"
                    )

                conn.execute(
                    "INSERT INTO task_queue (priority, payload, status, created_at) VALUES (?, ?, 'pending', ?)",
                    (priority, json_payload, now)
                )
                conn.commit()
                conn.close()
        except Exception as e:
            logger.error(f"Failed to enqueue task: {e}")

ollama_queue = DBQueueAdapter()
frontend_queue = Queue() 

def fetch_next_task(worker_id):
    with db_lock:
        try:
            conn = _get_conn()
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute("""
                SELECT id, payload FROM task_queue 
                WHERE status='pending' 
                ORDER BY priority DESC, created_at ASC 
                LIMIT 1
            """)
            row = c.fetchone()
            if row:
                task_id = row['id']
                now = datetime.now(timezone.utc).isoformat()
                c.execute("UPDATE task_queue SET status='processing', processed_at=?, worker_id=? WHERE id=?",
                          (now, worker_id, task_id))
                conn.commit()
                conn.close()
                return {"id": task_id, "payload": json.loads(row['payload'])}
            conn.close()
            return None
        except Exception as e:
            logger.error(f"DB Error fetch_next_task: {e}")
            return None

def complete_task(task_id):
    with db_lock:
        try:
            conn = _get_conn()
            conn.execute("DELETE FROM task_queue WHERE id=?", (task_id,))
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"DB Error complete_task: {e}")

