"""
327: Active SNMP polling — querying OID values and storing them in telemetry.

Complements the passive SNMP trap receiver (snmp_trap.py). Values are stored
via save_telemetry_snapshot(), so they go through anomaly detection (397) and
threshold alerts (telemetry_alerts) just like other telemetry.

Config (config.yaml):

    snmp_poll:
      enabled: true
      interval: 300            # seconds between cycles
      targets:
        - host: 192.168.2.1
          name: gateway        # metric prefix (default = host)
          community: public    # v1/v2c
          version: "2c"        # 1 | 2c | 3
          category: SNMP       # telemetry category
          oids:
            - { oid: 1.3.6.1.4.1.2021.10.1.3.1, metric: load1 }
            - { oid: 1.3.6.1.2.1.2.2.1.10.1, metric: if1_in_bytes, delta: true }

`delta: true` → instead of the raw counter value the per-second increment is stored
(Counter32/64 only ever grow and are useless for alerts on their own).

SNMPv3: version: "3" + secname/auth_protocol/auth_pass/priv_protocol/priv_pass
(passwords can be loaded from the environment via {SECRET:ENV_VAR}).

Requires the net-snmp client (`apt install snmp`). Without it polling is silently disabled.
"""
import logging
import re
import subprocess
import threading
import time

from . import state

logger = logging.getLogger("sentinel.snmp_poll")

_MISSING_BINARY_LOGGED = False
# (host, metric) → (timestamp, raw_value) for computing counter deltas
_last_counter: dict = {}
_counter_lock = threading.Lock()


def _build_auth_args(target: dict) -> list:
    """Returns SNMP authentication arguments by version (v1/v2c community, v3 USM)."""
    version = str(target.get("version", "2c"))
    if version == "3":
        args = ["-v3", "-u", str(target.get("secname", ""))]
        auth_p = target.get("auth_protocol")
        priv_p = target.get("priv_protocol")
        if auth_p and priv_p:
            args += ["-l", "authPriv"]
        elif auth_p:
            args += ["-l", "authNoPriv"]
        else:
            args += ["-l", "noAuthNoPriv"]
        if auth_p:
            args += ["-a", str(auth_p), "-A", str(target.get("auth_pass", ""))]
        if priv_p:
            args += ["-x", str(priv_p), "-X", str(target.get("priv_pass", ""))]
        return args
    return [f"-v{version}", "-c", str(target.get("community", "public"))]


def _snmpget(target: dict, oid: str, timeout: int = 5) -> str | None:
    """Reads one OID via snmpget. Returns the raw value or None."""
    global _MISSING_BINARY_LOGGED
    host = target.get("host", "")
    if not host or not oid:
        return None
    try:
        # -Oqv: value only without OID; -t timeout; -r 0: no retry (the cycle repeats)
        result = subprocess.run(
            ["snmpget", "-Oqv", *_build_auth_args(target),
             "-t", str(timeout), "-r", "0", host, oid],
            capture_output=True, text=True, timeout=timeout + 3
        )
        out = (result.stdout or "").strip()
        if result.returncode != 0 or not out:
            logger.debug(f"snmpget {host} {oid}: rc={result.returncode} {(result.stderr or out)[:120]}")
            return None
        return out
    except FileNotFoundError:
        if not _MISSING_BINARY_LOGGED:
            logger.warning("snmp_poll: snmpget not found — install net-snmp (apt install snmp). Polling disabled.")
            _MISSING_BINARY_LOGGED = True
        return None
    except subprocess.TimeoutExpired:
        logger.debug(f"snmpget {host} {oid}: timeout")
        return None
    except Exception as e:
        logger.debug(f"snmpget {host} {oid}: {e}")
        return None


_TIMETICKS_RE = re.compile(r'\((\d+)\)')
_NUM_RE = re.compile(r'-?\d+(?:\.\d+)?')


def _parse_snmp_value(raw: str) -> float | None:
    """Extracts a number from SNMP output. Also handles formats without -Oqv.

    '42' → 42.0 | '"1.23"' → 1.23 | 'INTEGER: 42' → 42.0
    'Timeticks: (123456) 0:20:34' → 123456.0 | '23.5 C' → 23.5
    """
    if raw is None:
        return None
    s = str(raw).strip().strip('"').strip()
    if not s:
        return None
    # Timeticks — raw ticks in parentheses take precedence over the formatted time
    if "Timeticks" in s or (s.startswith("(") and ")" in s):
        m = _TIMETICKS_RE.search(s)
        if m:
            return float(m.group(1))
    # 'INTEGER: 42', 'Gauge32: 42', 'Counter64: 42', 'STRING: 1.23'
    if ":" in s:
        s = s.split(":", 1)[1].strip().strip('"').strip()
    try:
        return float(s)
    except ValueError:
        pass
    m = _NUM_RE.search(s)          # '23.5 C', '42 %'
    return float(m.group(0)) if m else None


def _apply_delta(key: str, value: float, now: float) -> float | None:
    """For a counter OID returns the per-second increment. First sample → None."""
    with _counter_lock:
        prev = _last_counter.get(key)
        _last_counter[key] = (now, value)
    if not prev:
        return None
    prev_ts, prev_val = prev
    elapsed = now - prev_ts
    if elapsed <= 0:
        return None
    diff = value - prev_val
    if diff < 0:
        return None               # counter overflow / device restart
    return round(diff / elapsed, 3)


def poll_target(target: dict) -> dict:
    """Reads all OIDs of one target. Returns {metric: value} for telemetry."""
    host = target.get("host", "")
    prefix = str(target.get("name") or host).strip()
    timeout = int(target.get("timeout", 5))
    out: dict = {}
    now = time.time()

    for entry in target.get("oids") or []:
        if isinstance(entry, str):
            entry = {"oid": entry, "metric": entry.replace(".", "_")}
        oid = str(entry.get("oid", "")).strip()
        metric = str(entry.get("metric") or oid.replace(".", "_")).strip()
        if not oid or not metric:
            continue
        value = _parse_snmp_value(_snmpget(target, oid, timeout))
        if value is None:
            continue
        full_metric = f"{prefix}.{metric}" if prefix else metric
        if entry.get("delta"):
            value = _apply_delta(f"{prefix}|{metric}", value, now)
            if value is None:
                continue          # first counter sample — nothing to compare with
        out[full_metric] = value
    return out


def poll_once(cfg: dict) -> int:
    """One cycle over all targets. Returns the number of stored metrics."""
    saved = 0
    for target in cfg.get("targets") or []:
        if not isinstance(target, dict) or not target.get("host"):
            continue
        try:
            values = poll_target(target)
            if values:
                category = str(target.get("category", "SNMP"))
                state.save_telemetry_snapshot(category, values)
                saved += len(values)
        except Exception as e:
            logger.error(f"snmp_poll target {target.get('host')}: {e}")
    return saved


def _poll_loop(cfg: dict):
    interval = max(30, int(cfg.get("interval", 300)))
    logger.info(f"SNMP poller started: {len(cfg.get('targets') or [])} targets, interval {interval}s")
    while not state.shutdown_event.is_set():
        try:
            n = poll_once(cfg)
            if n:
                logger.debug(f"snmp_poll: stored {n} metrics")
        except Exception as e:
            logger.error(f"snmp_poll loop: {e}")
        # interruptible wait — shutdown does not wait for the whole interval
        for _ in range(interval):
            if state.shutdown_event.is_set():
                return
            time.sleep(1)


def start_snmp_poll(cfg: dict):
    """Starts polling in the background if enabled and it has targets."""
    if not cfg or not cfg.get("enabled"):
        return None
    if not (cfg.get("targets") or []):
        logger.info("snmp_poll: enabled, but no targets — skipped")
        return None
    t = threading.Thread(target=_poll_loop, args=(cfg,), daemon=True, name="SNMPPoller")
    t.start()
    return t
