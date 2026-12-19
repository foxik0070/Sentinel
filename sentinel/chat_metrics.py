"""System metrics, HTML rendering of the system monitor and small file helpers of ChatService."""
import logging
from datetime import datetime
from datetime import timedelta
import collections
import json
import os
import platform
import shutil
import subprocess
import threading
import time
import uuid
from flask import session
from werkzeug.utils import secure_filename
from . import config
from . import rag
from . import state

logger = logging.getLogger("sentinel.chat")


class MetricsMixin:
    """Methods of ChatService: metrics group (moved unchanged)."""

    def format_size(self, size_bytes):
        if size_bytes == 0: return "0 B"
        units = ("B", "KB", "MB", "GB", "TB")
        import math
        i = int(math.floor(math.log(size_bytes, 1024)))
        return f"{round(size_bytes / math.pow(1024, i), 2)} {units[i]}"

    _MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB

    def _safe_log_path(self, filename: str) -> str | None:
        """Return realpath of filename inside LOG_DIR, or None if it would escape."""
        safe_name = secure_filename(os.path.basename(filename))
        if not safe_name:
            return None
        real_root = os.path.realpath(config.LOG_DIR)
        candidate = os.path.realpath(os.path.join(real_root, safe_name))
        if not candidate.startswith(real_root + os.sep) and candidate != real_root:
            return None
        return candidate

    def get_sys_metrics(self):
        mem_info = "N/A"
        try:
            with open('/proc/meminfo', 'r') as f: lines = f.readlines()
            total = int([x for x in lines if 'MemTotal' in x][0].split()[1])
            avail = int([x for x in lines if 'MemAvailable' in x][0].split()[1])
            mem_info = f"{round((total - avail)/1024/1024, 1)} / {round(total/1024/1024, 1)} GB"
        except Exception as e:
            logger.debug(f"Failed to parse meminfo: {e}")

        open_files = "N/A"
        try:
            open_files = len(os.listdir('/proc/self/fd'))
        except Exception as e:
            logger.debug(f"Failed to count open files: {e}")

        avg_ai_latency = 0
        if self.metrics["ai_latency_history"]:
            avg_ai_latency = round(sum(self.metrics["ai_latency_history"]) / len(self.metrics["ai_latency_history"]), 2)

        rag_data = {}
        if hasattr(rag, 'rag_system'):
            rag_data = rag.rag_system.get_metrics()

        metrics = {
            "uptime": self.get_uptime(),
            "cpu_load": os.getloadavg() if hasattr(os, "getloadavg") else "N/A",
            "ram_usage": mem_info,
            "open_files_fd": open_files, 
            "active_threads": threading.active_count(),
            "python_ver": platform.python_version(),
            "ai_model_chat": config.OLLAMA_MODEL,
            "ai_avg_reply": f"{avg_ai_latency}s",
            "ai_requests": self.metrics["ai_requests"],
            "rag_status": rag.rag_system.get_status(),
        }
        metrics.update(rag_data)
        return metrics

    def get_detailed_metrics(self):
        # Cache (5s): dozens of concurrent dashboard polls (several users at once)
        # share one DB read instead of O(users) calls of get_all_agents + DB connects.
        import time as _t
        _c = getattr(self, '_dm_cache', None)
        if _c is not None and (_t.time() - getattr(self, '_dm_cache_ts', 0)) < 5:
            return _c
        _c = self._compute_detailed_metrics()
        self._dm_cache = _c
        self._dm_cache_ts = _t.time()
        return _c

    def _compute_detailed_metrics(self):
        # --- CPU ---
        load = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)
        cpu_count = os.cpu_count() or 4
        cpu_pct = int(min(100, (load[0] / cpu_count) * 100))
        cpu_color = "val-ok"
        if load[0] > cpu_count * 0.7: cpu_color = "val-warn"
        if load[0] > cpu_count: cpu_color = "val-crit"

        # CPU temperature
        cpu_temp = None
        for tz in range(5):
            try:
                raw = int(open(f'/sys/class/thermal/thermal_zone{tz}/temp').read().strip())
                cpu_temp = round(raw / 1000, 1)
                break
            except Exception: pass

        # CPU model & frequency
        cpu_model = "Unknown"
        try:
            with open('/proc/cpuinfo') as f:
                for line in f:
                    if line.startswith('Model name') or line.startswith('Hardware') or line.startswith('Model'):
                        cpu_model = line.split(':', 1)[1].strip()
                        break
        except Exception: pass
        if len(cpu_model) > 38: cpu_model = cpu_model[:36] + "…"

        cpu_freq_mhz = None
        try:
            raw = int(open('/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq').read().strip())
            cpu_freq_mhz = raw // 1000
        except Exception: pass

        # --- Memory ---
        mem = {"total": 0, "available": 0, "swap_total": 0, "swap_free": 0}
        try:
            with open('/proc/meminfo') as f:
                for line in f:
                    parts = line.split()
                    k = parts[0].rstrip(':')
                    v = int(parts[1])
                    if k == 'MemTotal': mem['total'] = v
                    elif k == 'MemAvailable': mem['available'] = v
                    elif k == 'SwapTotal': mem['swap_total'] = v
                    elif k == 'SwapFree': mem['swap_free'] = v
        except Exception: pass

        mem_used_gb  = round((mem['total'] - mem['available']) / 1024 / 1024, 2)
        mem_total_gb = round(mem['total'] / 1024 / 1024, 2)
        mem_pct = int(round((1 - mem['available'] / mem['total']) * 100)) if mem['total'] > 0 else 0
        mem_color = "val-crit" if mem_pct > 90 else ("val-warn" if mem_pct > 75 else "val-ok")
        swap_used_mb = round((mem['swap_total'] - mem['swap_free']) / 1024, 0)
        swap_total_mb = round(mem['swap_total'] / 1024, 0)

        # --- Disk ---
        def _disk(path):
            try:
                d = shutil.disk_usage(path)
                pct = int(round(d.used / d.total * 100))
                free_gb = round(d.free / (1024**3), 1)
                total_gb = round(d.total / (1024**3), 1)
                return {"pct": pct, "free": free_gb, "total": total_gb,
                        "color": "val-crit" if pct > 90 else ("val-warn" if pct > 75 else "val-ok")}
            except Exception:
                return {"pct": 0, "free": 0, "total": 0, "color": "val-ok"}

        disk_root = _disk('/')
        disk_log  = _disk(config.LOG_DIR)

        # --- Network ---
        net_ifaces = []
        try:
            result = subprocess.run(['ip', '-j', 'addr'], capture_output=True, text=True, timeout=3)
            ifaces_raw = json.loads(result.stdout)
            # Read traffic from /proc/net/dev
            traffic = {}
            with open('/proc/net/dev') as f:
                for line in f.readlines()[2:]:
                    parts = line.split()
                    name = parts[0].rstrip(':')
                    traffic[name] = {'rx': int(parts[1]), 'tx': int(parts[9])}
            for iface in ifaces_raw:
                name = iface.get('ifname', '')
                if name == 'lo' or iface.get('operstate', '') == 'DOWN':
                    continue
                ips = [a['local'] for a in iface.get('addr_info', []) if a.get('family') == 'inet']
                if not ips: continue
                t = traffic.get(name, {})
                rx_mb = round(t.get('rx', 0) / (1024**2), 1)
                tx_mb = round(t.get('tx', 0) / (1024**2), 1)
                net_ifaces.append({'name': name, 'ip': ips[0], 'rx_mb': rx_mb, 'tx_mb': tx_mb})
        except Exception: pass

        # --- OS / System identity ---
        hostname = platform.node()
        kernel   = platform.release().split('-')[0]   # short version
        os_name  = platform.system()
        try:
            with open('/etc/os-release') as f:
                for line in f:
                    if line.startswith('PRETTY_NAME'):
                        os_name = line.split('=', 1)[1].strip().strip('"')
                        break
        except Exception: pass

        hw_model = ""
        try:
            hw_model = open('/proc/device-tree/model').read().rstrip('\x00').strip()
        except Exception: pass

        # --- Agents ---
        agents_total = agents_online = 0
        try:
            agents = [a for a in state.get_all_agents()
                      if not a['hostname'].startswith('sentinel-hw-')
                      and not a['hostname'].startswith('sentinel-alert')]
            agents_total  = len(agents)
            agents_online = sum(1 for a in agents if a.get('status') == 'ONLINE')
        except Exception: pass

        # --- DB & runtime ---
        db_path  = state.DB_FILE
        db_size  = self.format_size(os.path.getsize(db_path)) if os.path.exists(db_path) else "N/A"
        threads  = threading.active_count()

        # --- AI & RAG ---
        rag_data = rag.rag_system.get_metrics() if hasattr(rag, 'rag_system') else {}
        ai_lat   = f"{round(sum(self.metrics['ai_latency_history'])/len(self.metrics['ai_latency_history']),2)}s" if self.metrics['ai_latency_history'] else "N/A"

        return {
            "cpu": f"{load[0]:.2f} {load[1]:.2f} {load[2]:.2f}",
            "cpu_pct": cpu_pct, "cpu_color": cpu_color,
            "cpu_count": cpu_count, "cpu_model": cpu_model,
            "cpu_temp": cpu_temp, "cpu_freq_mhz": cpu_freq_mhz,
            "ram": f"{mem_used_gb} / {mem_total_gb} GB",
            "ram_pct": mem_pct, "ram_color": mem_color,
            "swap": f"{int(swap_used_mb)} / {int(swap_total_mb)} MB",
            "disk_root": disk_root, "disk_log": disk_log,
            "net_ifaces": net_ifaces,
            "hostname": hostname, "kernel": kernel,
            "os_name": os_name, "hw_model": hw_model,
            "agents_total": agents_total, "agents_online": agents_online,
            "threads": threads, "uptime": self.get_uptime(), "db_size": db_size,
            "ai_req": self.metrics["ai_requests"], "ai_lat": ai_lat,
            "rag": rag_data,
        }

    def render_sys_monitor_html(self, role='viewer'):
        m = self.get_detailed_metrics()
        r = m.get('rag', {})
        def g(key, default="N/A"): return r.get(key, default)

        # Same computation as the bar (channels.list_counts). Previously channel_type was
        # compared in lower case, while the DB has upper case -> always 0.
        from . import channels
        active_issues = [i for i in state.get_active_issues() if i.get("key") not in self.ignored_issues]
        _p = channels.list_counts(active_issues, root=role in ('admin', 'superadmin'))
        security_count, root_count, agent_count = _p["security"], _p["root"], _p["agent"]
        total_issues   = sum(_p.values())

        plugin_counts = collections.Counter(i.get('plugin_name', 'unknown') for i in active_issues)
        top_plugin = f"{plugin_counts.most_common(1)[0][0]} ({plugin_counts.most_common(1)[0][1]}x)" if plugin_counts else "none"

        health_score = max(0, 100 - (total_issues * 2) - (m['cpu_pct'] // 5) - (m['ram_pct'] // 5))
        score_color  = "var(--success)" if health_score >= 80 else ("var(--warning)" if health_score >= 50 else "var(--error)")

        now = datetime.now()
        next_run = now.replace(hour=3, minute=0, second=0, microsecond=0)
        if next_run <= now: next_run += timedelta(days=1)

        active_plugins = [d['plugin'] for d in config.DETECTORS if d.get('enabled')]

        def pb(pct, color_class):
            return (f"<div style='background:rgba(255,255,255,0.06);border-radius:4px;height:6px;margin-top:3px;overflow:hidden;'>"
                    f"<div style='height:100%;width:{pct}%;border-radius:4px;transition:width .5s ease;' class='{color_class}'></div></div>")

        def pbc(pct):
            if pct > 90: return "pb-crit"
            if pct > 75: return "pb-warn"
            return "pb-ok"

        def row(label, value_html):
            return f"<div class='sys-row'><span class='sys-label'>{label}</span><span class='sys-val'>{value_html}</span></div>"

        def metric_block(label, value, pct, color):
            return (f"<div style='margin-bottom:9px;'>"
                    f"<div style='display:flex;justify-content:space-between;'>"
                    f"<span class='sys-label'>{label}</span>"
                    f"<span class='sys-val {color}'>{value} &nbsp;<b>{pct}%</b></span></div>"
                    f"{pb(pct, pbc(pct))}</div>")

        # CPU detail string
        temp_str  = f" &nbsp;<i class='fa-solid fa-temperature-half'></i> {m['cpu_temp']}°C" if m.get('cpu_temp') else ""
        freq_str  = f" &nbsp;<i class='fa-solid fa-bolt'></i> {m['cpu_freq_mhz']} MHz" if m.get('cpu_freq_mhz') else ""
        cpu_sub   = f"<span style='font-size:.78em;color:var(--text-muted);'>{m['cpu_model']}{temp_str}{freq_str} &nbsp;({m['cpu_count']} cores)</span>"

        # Disk rows
        dr = m['disk_root']
        dl = m['disk_log']
        disk_root_str = f"{dr['free']} GB free / {dr['total']} GB"
        disk_log_str  = f"{dl['free']} GB free / {dl['total']} GB"

        # Network rows
        net_rows = ""
        for iface in m.get('net_ifaces', []):
            net_rows += (f"<div style='display:flex;justify-content:space-between;align-items:center;"
                         f"padding:4px 0;border-bottom:1px solid rgba(255,255,255,0.04);font-size:.85em;'>"
                         f"<span style='color:var(--accent);font-weight:600;min-width:60px;'>{iface['name']}</span>"
                         f"<span style='color:var(--text-muted);flex:1;padding:0 8px;'>{iface['ip']}</span>"
                         f"<span style='color:var(--text-muted);font-size:.8em;'>"
                         f"<i class='fa-solid fa-arrow-down' style='color:var(--success);'></i> {iface['rx_mb']} MB &nbsp;"
                         f"<i class='fa-solid fa-arrow-up' style='color:var(--warning);'></i> {iface['tx_mb']} MB</span></div>")
        if not net_rows:
            net_rows = "<div style='color:var(--text-muted);font-size:.85em;'>No active interfaces</div>"

        # AI — jedno OpenAI rozhrani (typicky AI brana)
        dot_ok   = "<span style='animation:blinker 1.5s linear infinite;display:inline-block;color:var(--success);'>●</span>"
        _ai_host = config.OLLAMA_URL.replace('http://', '').replace('https://', '').split('/')[0]
        if config.AI_GATEWAY_ENABLED:
            ai_html = row("AI Engine:", f"{dot_ok} AI gateway &nbsp;<span style='font-size:.8em;color:var(--text-muted);'>@ {_ai_host}</span>")
        else:
            ai_html = row("AI Engine:", f"{dot_ok} <span class='val-info'>{config.OLLAMA_MODEL}</span> &nbsp;<span style='font-size:.8em;color:var(--text-muted);'>@ {_ai_host}</span>")
        emb_url = getattr(config, 'EMBEDDING_OLLAMA_URL', '') or config.OLLAMA_URL
        emb_host = emb_url.replace('http://', '').replace('https://', '').split('/')[0]
        ai_html += row("Embedding:", f"<span class='val-info'>nomic-embed-text</span> &nbsp;<span style='font-size:.8em;color:var(--text-muted);'>@ {emb_host}</span>")

        # Agents badge
        ag_color = "val-ok" if m['agents_online'] == m['agents_total'] and m['agents_total'] > 0 else ("val-warn" if m['agents_online'] > 0 else "val-crit")
        ag_str   = f"<span class='{ag_color}'>{m['agents_online']}/{m['agents_total']}</span> online"

        cleanup_str = self.last_cleanup_time.strftime('%d.%m. %H:%M') if self.last_cleanup_time else 'Never'

        def _plugin_rows(detectors, p_counts):
            rows_html = ""
            for det in detectors:
                name    = det.get('plugin', '')
                pattern = det.get('match_pattern', '')
                enabled = det.get('enabled', False)
                issues  = p_counts.get(name, 0)
                status_dot   = "<span style='color:var(--success);'>●</span>" if enabled else "<span style='color:rgba(255,255,255,.2);'>●</span>"
                status_label = ("<span style='color:var(--success);font-weight:600;' data-i18n='sv_active'>Aktivní</span>"
                                if enabled else
                                "<span style='color:var(--text-muted);' data-i18n='sv_inactive'>Neaktivní</span>")
                issues_html  = (f"<span style='font-size:.78em;color:var(--warning);margin-left:4px;'>({issues} issues)</span>"
                                if issues > 0 else "")
                btn_label = "Vypnout" if enabled else "Zapnout"
                btn_style = ("background:rgba(255,80,80,.15);color:var(--error);border:1px solid rgba(255,80,80,.3);"
                             if enabled else
                             "background:rgba(80,255,120,.12);color:var(--success);border:1px solid rgba(80,255,120,.3);")
                rows_html += (
                    f"<tr style='border-bottom:1px solid rgba(255,255,255,.04);'>"
                    f"<td style='padding:5px 8px;'>{status_dot} <code style='font-size:.9em;'>{name}</code>{issues_html}</td>"
                    f"<td style='padding:5px 8px;color:var(--text-muted);'>{pattern}</td>"
                    f"<td style='padding:5px 8px;text-align:center;'>{status_label}</td>"
                    f"<td style='padding:5px 8px;text-align:center;'>"
                    f"<button onclick=\"openPluginLog('{name}')\" "
                    f"style='padding:2px 10px;border-radius:4px;cursor:pointer;font-size:.8em;"
                    f"background:rgba(80,160,255,.12);color:#7db8ff;border:1px solid rgba(80,160,255,.3);'>"
                    f"<i class='fa-solid fa-list'></i> Log</button></td>"
                    f"<td style='padding:5px 8px;text-align:center;'>"
                    f"<button onclick=\"sysTogglePlugin(this,'{name}',{'true' if enabled else 'false'})\" "
                    f"style='padding:2px 10px;border-radius:4px;cursor:pointer;font-size:.8em;{btn_style}'>"
                    f"{btn_label}</button></td>"
                    f"</tr>"
                )
            return rows_html

        # py<3.12: a backslash must not be inside an f-string {expression} — precompute the link
        err_link = (
            "<a href='javascript:void(0)' onclick=\"openSystemErrorsModal()\" "
            "style='color:var(--error);margin-left:10px;font-size:.9em;'>"
            "<i class='fa-solid fa-triangle-exclamation'></i> <span data-i18n='sys_errors_title'>Chyby systému</span></a>"
        ) if role in ('admin', 'superadmin') else ""

        return f"""<style>
.pb-ok{{background:var(--success);}}.pb-warn{{background:var(--warning);}}.pb-crit{{background:var(--error);}}
@keyframes blinker{{50%{{opacity:0.3;}}}}
.sys-id-bar{{background:linear-gradient(90deg,rgba(var(--accent-rgb),.12),transparent);border:1px solid rgba(var(--accent-rgb),.25);border-radius:8px;padding:10px 14px;margin-bottom:12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;}}
.sys-id-chip{{font-size:.8em;color:var(--text-muted);display:flex;align-items:center;gap:5px;}}
.sys-id-chip b{{color:var(--text);}}
.sys-score-circle{{width:42px;height:42px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:bold;border:2px solid {score_color};color:{score_color};font-size:1em;background:rgba(0,0,0,0.25);box-shadow:0 0 10px {score_color}40;margin-left:auto;flex-shrink:0;}}
</style>
<div class='sys-id-bar'>
  <div class='sys-id-chip'><i class='fa-solid fa-server' style='color:var(--accent);'></i> <b>{m['hostname']}</b></div>
  <div class='sys-id-chip'><i class='fa-brands fa-linux'></i> <b>{m['os_name']}</b></div>
  <div class='sys-id-chip'><i class='fa-solid fa-microchip'></i> <b>{m['kernel']}</b></div>
  {"<div class='sys-id-chip'><i class='fa-solid fa-memory'></i> <b>" + m['hw_model'] + "</b></div>" if m.get('hw_model') else ""}
  <div class='sys-id-chip'><i class='fa-solid fa-clock'></i> up <b>{m['uptime']}</b></div>
  <div class='sys-score-circle' title='Health Score: {health_score}/100' onclick="openHealthHistory()" style="cursor:pointer;">{health_score}</div>
</div>

<div class='sys-grid'>
  <div class='sys-section'>
    <div class='sys-section-title'><i class='fa-solid fa-microchip'></i> Hardware</div>
    <div style='margin-bottom:6px;'>{cpu_sub}</div>
    {metric_block(f"CPU load ({m['cpu']})", "", m['cpu_pct'], m['cpu_color'])}
    {metric_block(f"RAM ({m['ram']})", "", m['ram_pct'], m['ram_color'])}
    {metric_block(f"Root disk — {disk_root_str}", "", dr['pct'], dr['color'])}
    {metric_block(f"Log disk — {disk_log_str}", "", dl['pct'], dl['color'])}
    {row("Swap:", m['swap'])}
  </div>

  <div class='sys-section'>
    <div class='sys-section-title'><i class='fa-solid fa-network-wired'></i> Network</div>
    {net_rows}
  </div>

  <div class='sys-section'>
    <div class='sys-section-title'><i class='fa-solid fa-shield-halved'></i> Security &amp; Agents</div>
    {row("Active issues:", f"<span class='{'val-crit' if total_issues > 0 else 'val-ok'}'>{total_issues} total</span>")}
    {row("&nbsp;↳ Security:", f"<span class='{'val-crit' if security_count > 0 else 'val-ok'}'>{security_count}</span>")}
    {row("&nbsp;↳ Root:", f"<span class='{'val-crit' if root_count > 0 else 'val-ok'}'>{root_count}</span>")}
    {row("&nbsp;↳ Agent:", f"<span class='{'val-warn' if agent_count > 0 else 'val-ok'}'>{agent_count}</span>")}
    {row("Top alert source:", f"<span style='font-size:.82em;background:rgba(255,255,255,.05);padding:1px 6px;border-radius:4px;'>{top_plugin}</span>")}
    {row("Remote agents:", ag_str)}
    {row("Active plugins:", f"<span class='val-info'>{len(active_plugins)}</span>")}
    {row("AI queue:", f"{self.chat_queue_depth} jobs")}
  </div>

  <div class='sys-section'>
    <div class='sys-section-title'><i class='fa-solid fa-brain'></i> AI Engine</div>
    {ai_html}
    {row("Total requests:", str(m['ai_req']))}
    {row("Avg latency:", m['ai_lat'])}
    <div style='margin-top:8px;border-top:1px dashed var(--border);padding-top:8px;'>
      {row("RAG:", rag.rag_system.get_status())}
      {row("Vectors:", f"{g('rag_db_items')} items")}
      {row("Embed latency:", g('rag_last_time'))}
    </div>
  </div>

  <div class='sys-section'>
    <div class='sys-section-title'><i class='fa-solid fa-database'></i> Database &amp; Runtime</div>
    {row("State DB:", m['db_size'])}
    {row("Active threads:", str(m['threads']))}
    {row("Last cleanup:", cleanup_str)}
    {row("Next auto-prune:", f"<span class='val-info'>{next_run.strftime('%H:%M')}</span>")}
    {row("Backup:", "<a href='/api/export/db_backup' style='color:var(--accent);font-size:.85em;'><i class='fa-solid fa-download'></i> <span data-i18n='sv_sql_dump'>Stáhnout SQL dump</span></a>") if role == 'superadmin' else ""}
  </div>
</div>

<div style='margin-top:12px;'>
  <div class='sys-section' style='margin-bottom:0;'>
    <div class='sys-section-title' style='margin-bottom:10px;'><i class='fa-solid fa-puzzle-piece'></i> Detektory &amp; Pluginy <span style='font-weight:400;font-size:.85em;color:var(--text-muted);'>({len(config.DETECTORS)} <span data-i18n='sv_total_l'>celkem</span>, {len(active_plugins)} <span data-i18n='sv_active_pl'>aktivních</span>)</span></div>
    <div style='overflow-x:auto;'>
      <table style='width:100%;border-collapse:collapse;font-size:.83em;'>
        <thead>
          <tr style='color:var(--text-muted);border-bottom:1px solid var(--border);'>
            <th style='text-align:left;padding:4px 8px;font-weight:500;'>Plugin</th>
            <th style='text-align:left;padding:4px 8px;font-weight:500;'>Soubor</th>
            <th style='text-align:center;padding:4px 8px;font-weight:500;'>Stav</th>
            <th style='text-align:center;padding:4px 8px;font-weight:500;'>Log</th>
            <th style='text-align:center;padding:4px 8px;font-weight:500;'>Akce</th>
          </tr>
        </thead>
        <tbody>
          {_plugin_rows(config.DETECTORS, plugin_counts)}
        </tbody>
      </table>
    </div>
  </div>
</div>
<script>
function sysTogglePlugin(btn, pluginName, currentEnabled) {{
  btn.disabled = true;
  btn.style.opacity = '0.5';
  fetch('/api/plugins/toggle', {{
    method: 'POST',
    headers: {{'Content-Type': 'application/json'}},
    body: JSON.stringify({{plugin: pluginName, enabled: !currentEnabled}})
  }}).then(r => r.json()).then(d => {{
    if (d.status === 'ok') {{
      if (window.sendChatMessage) window.sendChatMessage('sys');
      else location.reload();
    }} else {{
      _uiAlert(t('ui_error') + ': ' + (d.message || '?'));
      btn.disabled = false; btn.style.opacity = '1';
    }}
  }}).catch(() => {{ btn.disabled = false; btn.style.opacity = '1'; }});
}}
</script>
<div style='text-align:right;font-size:.7em;color:var(--text-muted);margin-top:8px;border-top:1px solid var(--border);padding-top:4px;'>
  <i class='fa-solid fa-sync fa-spin' style='font-size:.9em;'></i> {datetime.now().strftime('%H:%M:%S')}
  {err_link}
</div>"""

    def get_session_data(self):
        if 'uid' not in session: session['uid'] = str(uuid.uuid4())
        uid = session['uid']
        if uid not in self.user_sessions: self.user_sessions[uid] = {'active_file': None}
        # 'last_seen' is read by the session GC in the scheduler; without the write the default was 0,
        # so the condition (now - 0 > 24h) always held and the GC deleted ALL
        # sessions every hour including active ones (loss of an uploaded file).
        self.user_sessions[uid]['last_seen'] = time.time()
        return self.user_sessions[uid]

    def read_file_content(self, path):
        if not os.path.exists(path): return "", 0
        try:
            with open(path, 'rb') as f:
                raw_data = f.read()
                content = raw_data.decode('utf-8', errors='replace')
                lines = content.count('\n') + (1 if content and not content.endswith('\n') else 0)
                return content, lines
        except Exception as e: return f"Error: {e}", 0
