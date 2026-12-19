import sys
from datetime import datetime

# --- CRITICAL FIX FOR CHROMADB ON RHEL/CENTOS ---
sqlite_fix_status = "N/A"
try:
    __import__('pysqlite3')
    sys.modules['sqlite3'] = sys.modules.pop('pysqlite3')
    sqlite_fix_status = "SUCCESS (Switched to pysqlite3)"
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {sqlite_fix_status}")
except ImportError:
    sqlite_fix_status = "WARNING (pysqlite3 not found, using system sqlite)"
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {sqlite_fix_status}")
# -----------------------------------------------

import argparse
import time
import signal
import os
import socket
import requests
import base64
import faulthandler
import traceback
import threading
import concurrent.futures
from watchdog.observers import Observer

from . import config
from . import utils
from . import state
from . import ollama_service
from . import watcher
from . import chat_service
from . import rag 
from . import plugin_manager

faulthandler.register(signal.SIGUSR1)
faulthandler.enable()  # dump all-thread tracebacks on SIGABRT (watchdog kill) -> journal

# --- SYSTEMD NOTIFICATION HELPER ---
def systemd_notify(msg):
    """Sends a notification to systemd watchdog socket."""
    notify_socket = os.getenv('NOTIFY_SOCKET')
    if not notify_socket:
        return False

    try:
        if notify_socket.startswith('@'):
            notify_socket = '\0' + notify_socket[1:]

        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(notify_socket)
            sock.sendall(msg.encode())
            return True
    except Exception:
        return False

def _make_watchdog_socket():
    """Opens and connects a persistent Unix DGRAM socket to NOTIFY_SOCKET. Returns (sock, addr) or (None, None)."""
    addr = os.getenv('NOTIFY_SOCKET')
    if not addr:
        return None, None
    if addr.startswith('@'):
        addr = '\0' + addr[1:]
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.settimeout(1.0)  # short timeout: send neither blocks nor drops the ping
        sock.connect(addr)
        return sock, addr
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        return None, None

# --- DIAGNOSTICS ---
def get_ram_usage():
    """Gets current RAM usage (Linux specific)."""
    try:
        with open('/proc/self/status') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return line.strip()
    except:
        return "RAM: N/A"

def dump_stack_traces():
    """Prints stack traces of all running threads."""
    utils.log_message(" --- DIAGNOSTIC THREAD DUMP START ---")
    utils.log_message(f"System State: {get_ram_usage()}")
    
    for thread_id, frame in sys._current_frames().items():
        t_name = "Unknown"
        for t in threading.enumerate():
            if t.ident == thread_id:
                t_name = t.name
                break
        
        utils.log_message(f"\n Thread ID: {thread_id} ({t_name})")
        utils.log_message("".join(traceback.format_stack(frame)))
        
    utils.log_message(" --- DIAGNOSTIC THREAD DUMP END ---")

def _check_config():
    """Print the config validation findings and return an exit code.

    Ansible used to check the config by importing sentinel.config, which is
    exactly what is not enough: validation is deliberately non-fatal, so the
    import passes even when the config is wrong. This tells WHAT is wrong,
    before a restart.
    """
    exists = config.CONFIG_PATH.exists()
    if not exists:
        print(f"[error] File {config.CONFIG_PATH} does not exist — running on default values.")
    warns = getattr(config, "VALIDATION_WARNINGS", []) or []
    bad = [w for w in warns if w.get("level") in ("error", "critical")] or (not exists)
    for w in warns:
        print(f"[{w.get('level', 'warning')}] {w.get('message', '')}")
    if exists and not warns:
        print(f"Configuration {config.CONFIG_PATH} is OK.")
    print(f"\nplugin_dir: {config.PLUGIN_DIR}")
    print(f"detectors in config: {len(config.DETECTORS or [])}")
    return 1 if bad else 0


def main():
    parser = argparse.ArgumentParser()
    # Kept for unit compatibility (`-m sentinel -e`); the model is always called via the OpenAI API.
    parser.add_argument("-e", "--external", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("-d", "--debug", action="store_true", help="Disable Teams sending")
    parser.add_argument("--restore-backup", metavar="FILE", help="Restore the databases from a backup archive (stop the service first)")
    parser.add_argument("--check-config", action="store_true",
                        help="Validate config.yaml and exit (0 = OK, 1 = errors found)")
    args = parser.parse_args()

    if args.check_config:
        raise SystemExit(_check_config())
    
    if args.restore_backup:
        from . import backup
        try:
            for f in backup.restore(args.restore_backup):
                print("restored", f)
        except Exception as e:
            print("restore failed:", e)
            raise SystemExit(1)
        raise SystemExit(0)

    if args.debug: config.ARGS["DEBUG_MODE"] = True
    try:
        from . import selfcheck
        selfcheck.note_start()                       # start times of the last two days: a restart loop is a finding
    except Exception:
        pass

    # --- Startup Info ---
    ollama_type = ollama_service.get_ollama_type()
    timestart = datetime.now().strftime("%Y-%m-%d %H:%M:%S,%f")[:-3]
    
    if hasattr(config, 'BANNER'):
        utils.log_message("\n" + config.BANNER)
    
    start_msg = (
        f"Sentinel started/restarted: {timestart}\n"
        f"Instance Name: [{config.INSTANCE_NAME}]\n"
        f"Use AI model: {config.OLLAMA_MODEL}\n"
        f"Using Backend: {ollama_type}\n"
        f"Version: v{config.VERSION}\n"
        f"Subversion: {config.SUBVERSION}\n"
        f"MS Teams: {'Active' if getattr(config, 'TEAMS_ENABLED', False) else 'Disabled'}\n"
        f"Config loaded from: {config.CONFIG_PATH}\n"
        f"SQLite Fix: {sqlite_fix_status}"
    )
    
    utils.log_message(start_msg)

    # Autonomy: queue active update reports into the batch; add the autonomy
    # category to existing users who have security.
    try:
        from . import autonomy as _aut, user_notify as _un
        _n = _un.add_autonomy_category()
        if _n:
            utils.log_message(f"Notification category 'autonomy' added to {_n} users")
        if _aut.is_enabled():
            utils.log_message(f"Autonomy enabled (updates: {'yes' if _aut.updates_enabled() else 'no'}); "
                              f"queued {_aut.schedule_from_active()} hosts into the batch")
    except Exception as e:
        utils.log_message(f"[!] Autonomy at startup: {e}")

    # Cleared non-critical security findings are resolved (manually only critical).
    try:
        from . import state as _st
        _resolved = _st.resolve_cleared_noncritical()
        if _resolved:
            utils.log_message(f"Resolved {len(_resolved)} cleared non-critical security findings")
    except Exception as e:
        utils.log_message(f"[!] Cleanup of cleared findings failed: {e}")

    # Home Assistant only via webhook: previously stored long-lived tokens are
    # deleted once (a token has full rights in HA, a webhook only one action).
    try:
        from . import user_notify
        _n = user_notify.drop_ha_tokens()
        if _n:
            utils.log_message(f"Home Assistant: deleted {_n} tokens, a webhook ID must be entered")
    except Exception as e:
        utils.log_message(f"[!] Deleting Home Assistant tokens failed: {e}")

    # --- LOAD PLUGINS ---
    utils.log_message("Loading Sentinel Plugins...")
    plugin_manager.load_plugins()

    # --- RAG INIT (Background) ---
    utils.log_message("Starting RAG Initialization Background Worker...")
    try:
        rag.rag_system.initialize_background()
        utils.log_message("RAG Background Worker started.")
    except Exception as e:
        utils.log_message(f" CRITICAL RAG FAILURE: {e}")

    # --- Minification of static files (see assets.py) ---
    from . import assets as _assets
    _n, _minified, _err = _assets.build()
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Static assets: {_n} "
          f"{'minified' if _minified else 'copied unminified'}{' (' + _err + ')' if _err else ''}")

    # --- Start Services ---
    state.init_db()
    # 092: Save a config snapshot at startup (first time or on change)
    try:
        with open(config.CONFIG_PATH, 'r') as _cf:
            state.save_config_snapshot(_cf.read())
    except Exception:
        pass
    threading.Thread(target=state._telemetry_flush_loop, daemon=True, name="TelemetryFlush").start()
    # 082: Syslog UDP receiver
    from . import syslog_receiver as _syslog
    _syslog.start_syslog_receiver()
    # 081: SNMP Trap receiver
    if config.SNMP_TRAP_ENABLED:
        from . import snmp_trap as _snmp
        from . import api as _api
        _snmp.start(config.SNMP_TRAP_CFG, _api.report_problem)
    # 120: Network topology SNMP poller
    from . import topology as _topology
    _topology.start_snmp_poller(config.TOPOLOGY_CFG)
    # 327: Active SNMP OID polling → telemetry
    from . import snmp_poll as _snmp_poll
    _snmp_poll.start_snmp_poll(config.SNMP_POLL_CFG)
    ollama_thread, monitor_thread = ollama_service.start_threads()
    chat_svc = chat_service.start_chat_service()

    observer = Observer()

    # 1. Log Watcher
    log_handler = watcher.LogHandler()
    # Positions from the previous run before observer.start() — otherwise the first
    # event of a not yet known file reads the log from zero and replays its history.
    log_handler._file_positions.update(watcher.seed_positions(config.LOG_DIR))
    observer.schedule(log_handler, config.LOG_DIR, recursive=True)

    # Initial scan — process the last lines of existing log files at startup
    def _initial_scan():
        import glob
        import gzip
        import time as _t
        _t.sleep(2)  # wait for the plugin manager to initialise
        from . import plugin_manager as _pm
        # 292: optionally process freshly rotated archives (.log.1 / .log.1.gz)
        # — lines written between rotation and service start would otherwise be lost.
        # Issue keys are idempotent, a duplicate dispatch only increments occurrence.
        if getattr(config, 'PROCESS_ROTATED_LOGS', False):
            _max_age = 24 * 3600
            for rpath in (glob.glob(os.path.join(config.LOG_DIR, "*.log.1"))
                          + glob.glob(os.path.join(config.LOG_DIR, "*.log.1.gz"))):
                try:
                    if _t.time() - os.path.getmtime(rpath) > _max_age:
                        continue
                    opener = gzip.open if rpath.endswith('.gz') else open
                    with opener(rpath, 'rt', errors='replace') as f:
                        rlines = f.readlines()[-500:]
                    if rlines:
                        # dispatch under the original log name so the patterns match
                        orig = rpath[:-3] if rpath.endswith('.gz') else rpath
                        orig = orig[:-2]  # strips ".1"
                        _pm.dispatch(orig, rlines)
                        utils.log_message(f"[292] Processed rotated log {os.path.basename(rpath)} ({len(rlines)} lines)")
                except Exception as e:
                    utils.log_message(f"[!] Rotated log {rpath}: {e}")
        # Only what arrived since the last run — log positions survive a restart.
        # Previously the last 200 lines of every log were replayed and long-stale
        # issues resurfaced after every restart with a fresh last_seen.
        for fpath in glob.glob(os.path.join(config.LOG_DIR, "*.log")):
            try:
                pos = log_handler._file_positions.get(fpath)
                lines, new_offset = watcher.read_new_lines(fpath, pos)
                log_handler._file_positions[fpath] = new_offset
                if lines:
                    _pm.dispatch(fpath, lines)
            except Exception:
                pass
        watcher.save_offsets(dict(log_handler._file_positions))
    threading.Thread(target=_initial_scan, daemon=True, name="InitialScan").start()
    
    # 2. Config Watcher (Hot-Reload)
    cfg_handler = watcher.ConfigHandler()
    cfg_dir = None
    if config.CONFIG_PATH and os.path.exists(config.CONFIG_PATH):
        cfg_dir = os.path.abspath(os.path.dirname(config.CONFIG_PATH) or ".")
        observer.schedule(cfg_handler, cfg_dir, recursive=False)
        utils.log_message(f"Starting Hot-Reload: {cfg_dir}")

    # 2b. KB Watcher — the KB typically lies outside the config directory (/opt/Sentinel vs
    #     /etc/sentinel); without a separate schedule the KB branch would never fire.
    kb_dir = os.path.abspath(os.path.dirname(config.KB_FILE_PATH)) if config.KB_FILE_PATH else ""
    if kb_dir and kb_dir != cfg_dir and os.path.isdir(kb_dir):
        observer.schedule(cfg_handler, kb_dir, recursive=False)
        utils.log_message(f"Starting KB Hot-Reload: {kb_dir}")

    observer.start()

    # --- INTERNAL WATCHDOG CONFIG ---
    web_failures = 0
    loop_counter = 0
    WEB_CHECK_INTERVAL = 30
    STALE_CHECK_INTERVAL = 3600  # resolve stale problems once per hour
    stale_counter = STALE_CHECK_INTERVAL - 60  # first sweep ~a minute after start
    # 486: fix verification — often, because attempts mature after ~15 min
    FIX_VERIFY_INTERVAL = 120
    fix_verify_counter = 0
    # Log positions: after SIGKILL at most the last minute is replayed
    OFFSET_SAVE_INTERVAL = 60
    offset_counter = 0
    # FIM: SHA-256 of watched files every minute (per documentation 11.7)
    FIM_CHECK_INTERVAL = 60
    fim_counter = 0
    _scheme = "https" if getattr(config, 'HTTPS_ENABLED', False) else "http"
    WEB_URL = f"{_scheme}://127.0.0.1:{config.WEB_PORT}/api/status_check"

    # --- Main Loop ---
    running = True
    def signal_handler(signum, frame):
        nonlocal running
        utils.log_message(f"[!] Received signal {signum}. Shutting down...")
        state.shutdown_event.set()
        running = False

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    systemd_notify("READY=1")

    # Watchdog ping in a dedicated thread — independent of the main loop.
    # Uses a persistent socket (does not open a new one per ping) and logs failures.
    def _watchdog_loop():
        sock, addr = _make_watchdog_socket()
        if sock is None:
            utils.log_message("[WATCHDOG] NOTIFY_SOCKET is not set — watchdog ping disabled")
            return
        utils.log_message(f"[WATCHDOG] Ping started, socket: {repr(os.getenv('NOTIFY_SOCKET'))}")
        fail_count = 0
        while True:
            try:
                sock.sendall(b"WATCHDOG=1")
                if fail_count > 0:
                    utils.log_message(f"[WATCHDOG] ping restored after {fail_count} failures")
                    fail_count = 0
            except BlockingIOError:
                pass  # must not happen with settimeout(1.0) — kept as a safety net
            except Exception as e:
                fail_count += 1
                utils.log_message(f"[WATCHDOG] ping failed ({fail_count}): {e} — restoring socket")
                try:
                    sock.close()
                except Exception:
                    pass
                sock, addr = _make_watchdog_socket()
                if sock is None:
                    utils.log_message("[WATCHDOG] CRITICAL: cannot restore the watchdog socket!")
            time.sleep(5)
    threading.Thread(target=_watchdog_loop, daemon=True, name="SystemdWatchdog").start()

    try:
        while running:
            time.sleep(1)
            loop_counter  += 1
            stale_counter += 1
            fix_verify_counter += 1
            offset_counter += 1
            fim_counter += 1

            if offset_counter >= OFFSET_SAVE_INTERVAL:
                offset_counter = 0
                watcher.save_offsets(dict(log_handler._file_positions))

            if fim_counter >= FIM_CHECK_INTERVAL:
                fim_counter = 0
                try:
                    _changed = watcher.fim_check()
                    if _changed:
                        utils.log_message(f"FIM: integrity change in {len(_changed)} files: {', '.join(_changed)}")
                except Exception as _e:
                    utils.log_message(f"[!] FIM check failed: {_e}")

            if not ollama_thread.is_alive():
                utils.log_message("CRITICAL: Ollama worker died!")
                running = False

            if not chat_svc.is_alive():
                utils.log_message("CRITICAL: Chat Service (Web GUI) thread died!")
                running = False

            if not observer.is_alive():
                utils.log_message("CRITICAL: Watcher (Log Monitor) thread died!")
                running = False

            if stale_counter >= STALE_CHECK_INTERVAL:
                stale_counter = 0
                try:
                    from . import predictions as _pred
                    _ps = _pred.evaluate_sensors()
                    if _ps:
                        utils.log_message(f"Sensor predictions: {_ps} active")
                except Exception as _e:
                    utils.log_message(f"[!] Sensor predictions failed: {_e}")
                try:
                    _dup = state.resolve_agent_duplicates()
                    if _dup:
                        utils.log_message(f"Collector duplicates on hosts with an agent: resolved {_dup}")
                except Exception as _e:
                    utils.log_message(f"[!] Duplicate cleanup failed: {_e}")
                try:
                    if getattr(config, "VULN_ENABLED", True):
                        from . import vulndb
                        if vulndb.refresh_in_background(config.VULN_REFRESH_HOURS, config.VULN_URLS):
                            utils.log_message("Vulnerability data: refresh started")
                except Exception as _e:
                    utils.log_message(f"[!] Vulnerability data refresh failed to start: {_e}")
                try:
                    from . import backup as _backup
                    _backup.run_if_due()
                except Exception as _e:
                    utils.log_message(f"[!] Scheduled backup failed: {_e}")
                try:
                    from . import audit as _audit
                    _audit.checkpoint()
                except Exception as _e:
                    utils.log_message(f"[!] Audit checkpoint failed: {_e}")
                try:
                    from . import agentless as _al
                    if _al.run_if_due():
                        utils.log_message("Agentless network view: scan started")
                except Exception as _e:
                    utils.log_message(f"[!] Agentless scan failed to start: {_e}")
                try:
                    from . import security_center as _scn
                    _o, _c = _scn.evaluate()
                    if _o or _c:
                        utils.log_message(f"Security Center: {_o} findings in force, {_c} closed")
                except Exception as _e:
                    utils.log_message(f"[!] Security Center evaluation failed: {_e}")
                try:
                    from . import selfcheck
                    _hl = selfcheck.report()
                    if _hl:
                        utils.log_message(f"[!] Sentinel health: {sorted(_hl)}")
                except Exception as _e:
                    utils.log_message(f"[!] Health self-check failed: {_e}")
                try:
                    from . import install_check
                    _ins = install_check.report()
                    if _ins:
                        utils.log_message(f"[!] Installation is not secure: {sorted(_ins)}")
                except Exception as _e:
                    utils.log_message(f"[!] Installation self-check failed: {_e}")
                try:
                    _stale = plugin_manager.report_stale_inputs()
                    if _stale:
                        utils.log_message(f"[!] Detectors without new data: {_stale}")
                except Exception as _e:
                    utils.log_message(f"[!] Detector input check failed: {_e}")
                try:
                    n = state.resolve_stale_problems()
                    if n:
                        utils.log_message(f"Stale cleanup: resolved {n} inactive problems (per-severity TTL)")
                except Exception as _e:
                    utils.log_message(f"[!] Stale cleanup failed: {_e}")
                # Event types (SYS_ERR/OOM/PANIC) always have a fresh last_seen, so the
                # stale cleanup above never catches them — they use a cap based on first_seen.
                try:
                    n = state.resolve_aged_event_issues()
                    if n:
                        utils.log_message(f"Event cleanup: archived {n} event issues over max age")
                except Exception as _e:
                    utils.log_message(f"[!] Event cleanup failed: {_e}")

            # 486: matured fix attempts — did it work, or did the problem come back?
            if fix_verify_counter >= FIX_VERIFY_INTERVAL:
                fix_verify_counter = 0
                try:
                    from . import fix_verify

                    def _notify_failed(attempt, detail):
                        pass

                    res = fix_verify.run_due_verifications(state, notify=_notify_failed)
                    if any(res.values()):
                        utils.log_message(
                            f"Fix verify: {res.get('worked', 0)} worked, "
                            f"{res.get('failed', 0)} failed, "
                            f"{res.get('uncertain', 0)} uncertain")
                except Exception as _e:
                    utils.log_message(f"[!] Fix verify failed: {_e}")

            if loop_counter >= WEB_CHECK_INTERVAL:
                loop_counter = 0
                try:
                    auth_str = f"{config.WEB_USER}:{config.WEB_PASS}"
                    b64_auth = base64.b64encode(auth_str.encode()).decode()
                    hdrs = {"Authorization": f"Basic {b64_auth}", "Connection": "close",
                            config.SELF_CHECK_HEADER: "1"}

                    # The HTTP check runs in a separate thread with a hard wall-clock limit.
                    # Prevents blocking the main thread on a hung TCP connection.
                    def _do_check():
                        # verify=False — self-signed cert on localhost. Deliberately,
                        # hence no InsecureRequestWarning: it otherwise filled the log
                        # every 30 s (~2,900 lines a day).
                        import warnings
                        from urllib3.exceptions import InsecureRequestWarning
                        with warnings.catch_warnings():
                            warnings.simplefilter("ignore", InsecureRequestWarning)
                            return requests.get(WEB_URL, headers=hdrs, timeout=10, verify=False)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as _ex:
                        _fut = _ex.submit(_do_check)
                        resp = _fut.result(timeout=20)

                    if resp.status_code == 200 or resp.status_code == 401:
                        if web_failures > 0:
                            utils.log_message(f"Watchdog: Web UI recovered after {web_failures} failures.")
                            web_failures = 0
                    else:
                        raise Exception(f"Status Code {resp.status_code}")

                except concurrent.futures.TimeoutError:
                    web_failures += 1
                    utils.log_message(f"Watchdog WARNING: Web UI check TIMED OUT (wall-clock 20s) ({web_failures}/10)")
                    if web_failures == 5:
                        utils.log_message(f"Watchdog Diag (5/10): {get_ram_usage()}")
                    if web_failures == 9:
                        utils.log_message("Watchdog Diag (9/10): Pre-kill thread dump initiated...")
                        try: dump_stack_traces()
                        except: pass
                    if web_failures >= 10:
                        utils.log_message("CRITICAL: Web UI is DEAD (10 strikes). Triggering self-restart.")
                        utils.send_to_teams("⚠️ <b>SELF-HEALING:</b> Web interface froze. Restarting service...", "general")
                        running = False
                except Exception as e:
                    web_failures += 1
                    utils.log_message(f"Watchdog WARNING: Web UI unresponsive ({web_failures}/10). Error: {str(e)[:100]}")
                    if web_failures == 5:
                        utils.log_message(f"Watchdog Diag (5/10): {get_ram_usage()}")
                    if web_failures == 9:
                        utils.log_message("Watchdog Diag (9/10): Pre-kill thread dump initiated...")
                        try: dump_stack_traces()
                        except: pass
                    if web_failures >= 10:
                        utils.log_message("CRITICAL: Web UI is DEAD (10 strikes). Triggering self-restart.")
                        utils.send_to_teams("⚠️ <b>SELF-HEALING:</b> Web interface froze. Restarting service...", "general")
                        running = False

    except Exception as e:
        utils.log_message(f"CRITICAL ERROR: {e}")
        try: dump_stack_traces()
        except: pass

    finally:
        utils.log_message("Stopping Sentinel services...")
        watcher.save_offsets(dict(log_handler._file_positions))
        state.shutdown_event.set()
        
        if observer.is_alive():
            observer.stop()
            observer.join()
        
        if ollama_thread.is_alive():
            ollama_thread.join(timeout=5) 
        
        utils.log_message("Sentinel stopped.")

if __name__ == "__main__":
    main()
