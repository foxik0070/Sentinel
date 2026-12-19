// ─── Dashboard ────────────────────────────────────────────────────────────────

let _dashChart1 = null, _dashChart2 = null;

async function openDashboard() {
    document.getElementById('dashboard-modal').style.display = 'flex';
    await loadDashboard();
}

function closeDashboard() {
    document.getElementById('dashboard-modal').style.display = 'none';
    if (_dashChart1) { _dashChart1.destroy(); _dashChart1 = null; }
    if (_dashChart2) { _dashChart2.destroy(); _dashChart2 = null; }
}

async function loadDashboard() {
    const body = document.getElementById('dashboard-body');
    body.innerHTML = `<div style="text-align:center; padding:40px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>`;
    if (_dashChart1) { _dashChart1.destroy(); _dashChart1 = null; }
    if (_dashChart2) { _dashChart2.destroy(); _dashChart2 = null; }
    try {
        const [dr, tl] = await Promise.all([
            fetch('/api/dashboard').then(r => r.json()),
            fetch('/api/alerts/timeline?days=7').then(r => r.json()),
        ]);
        _renderDashboard(dr, tl);
        const vEl = document.getElementById('dash-version');
        if (vEl) vEl.textContent = `v${dr.version || ''}`;
    } catch(e) {
        body.innerHTML = `<div style="padding:20px; color:var(--error); text-align:center;">${t('data_load_failed')}</div>`;
    }
}

function _dashStatCard(icon, label, value, color, sub) {
    return `<div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:14px 16px; flex:1; min-width:110px;">
        <div style="display:flex; align-items:center; gap:8px; margin-bottom:6px;">
            <i class="${icon}" style="color:${color}; font-size:1.1em;"></i>
            <span style="font-size:0.72em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px;">${label}</span>
        </div>
        <div style="font-size:1.6em; font-weight:700; color:${color}; line-height:1;">${value}</div>
        ${sub ? `<div style="font-size:0.72em; color:var(--text-muted); margin-top:4px;">${sub}</div>` : ''}
    </div>`;
}

function _sparklineSvg(data, w=100, h=28, color='#4da6ff') {
    if (!data || data.length < 2) return `<div style="height:${h}px;"></div>`;
    const min = Math.min(...data), max = Math.max(...data);
    const range = max - min || 1;
    const pts = data.map((v, i) => {
        const x = ((i / (data.length - 1)) * (w - 2) + 1).toFixed(1);
        const y = (h - 1 - ((v - min) / range) * (h - 2)).toFixed(1);
        return `${x},${y}`;
    }).join(' ');
    return `<svg width="${w}" height="${h}" style="display:block;overflow:visible;">
        <polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>
    </svg>`;
}

function _barPct(pct) {
    const c = pct > 90 ? 'var(--error)' : pct > 70 ? 'var(--warning)' : 'var(--success)';
    return `<div style="height:4px; background:rgba(255,255,255,0.08); border-radius:2px; margin-top:4px;">
        <div style="height:100%; width:${pct}%; background:${c}; border-radius:2px; transition:width 0.4s;"></div>
    </div>`;
}

// 135: Collapsible dashboard widgets
function _dashWidget(id, icon, title, content, style) {
    if (localStorage.getItem(`dash_hide_${id}`) === '1') return '';
    const collapsed = localStorage.getItem(`dash_w_${id}`) === '1';
    return `<div data-dash-widget="${id}" style="background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:12px;${style||''}">
        <div style="display:flex;justify-content:space-between;align-items:center;cursor:pointer;${collapsed?'':'margin-bottom:8px;'}" onclick="_toggleDashWidget('${id}')">
            <div style="font-size:.72em;color:var(--text-muted);text-transform:uppercase;letter-spacing:.4px;user-select:none;">
                <span class="dash-drag-handle" title="${t('ui_drag_widget')}" style="cursor:grab;color:var(--text-muted);opacity:.4;margin-right:6px;user-select:none;">⠿</span><i class="fa-solid fa-${icon}" style="margin-right:4px;opacity:.7;"></i>${title}
            </div>
            <i id="dash-chev-${id}" class="fa-solid fa-chevron-${collapsed?'down':'up'}" style="font-size:.65em;color:var(--text-muted);transition:transform .2s;"></i>
        </div>
        <div id="dash-wb-${id}" style="display:${collapsed?'none':''};">${content}</div>
    </div>`;
}

// 378: Drag-drop widget order — per user in localStorage
function _dashApplyWidgetOrder(container) {
    if (!container) return;
    let order = [];
    try { order = JSON.parse(localStorage.getItem('dash_widget_order') || '[]'); } catch {}
    if (order.length) {
        order.forEach(id => {
            const el = container.querySelector(`:scope > [data-dash-widget="${id}"]`);
            if (el) container.appendChild(el);
        });
    }
    if (typeof Sortable !== 'undefined' && !container._dashSortable) {
        container._dashSortable = new Sortable(container, {
            handle: '.dash-drag-handle',
            animation: 150,
            onEnd: () => {
                const ids = [...container.querySelectorAll(':scope > [data-dash-widget]')].map(el => el.dataset.dashWidget);
                _lsSet('dash_widget_order', JSON.stringify(ids));
            },
        });
    }
}
// 9: Dashboard widget visibility settings
const _DASH_WIDGETS_DASH = [
    {id:'sys',   label:'dash_system'},
    {id:'temp',  label:'dash_temp_sparklines'},
    {id:'charts',label:'ui_widget_charts'},
    {id:'plugins',label:'ui_widget_top_plugins'},
    {id:'recent', label:'ui_widget_recent'},
];
function _dashWidgetSettings() {
    const existing = document.getElementById('dash-settings-panel');
    if (existing) { existing.remove(); return; }
    const body = document.getElementById('dashboard-body');
    if (!body) return;
    const panel = document.createElement('div');
    panel.id = 'dash-settings-panel';
    panel.style.cssText = 'background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:12px 16px;margin-bottom:12px;display:flex;flex-wrap:wrap;gap:10px;align-items:center;';
    panel.innerHTML = `<span style="font-size:.8em;color:var(--text-muted);font-weight:600;margin-right:4px;">${t('ui_widgets')}</span>` +
        _DASH_WIDGETS_DASH.map(w => {
            const hidden = localStorage.getItem(`dash_hide_${w.id}`) === '1';
            return `<label style="display:inline-flex;align-items:center;gap:5px;font-size:.82em;cursor:pointer;">
                <input type="checkbox" ${hidden?'':'checked'} onchange="_dashWidgetToggleHide('${w.id}',this.checked)">
                ${_escape(t(w.label))}
            </label>`;
        }).join('') +
        `<button onclick="_dashWidgetApply()" style="margin-left:auto;padding:3px 10px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.82em;">${t('ui_apply')}</button>`;
    body.insertBefore(panel, body.firstChild);
}
function _dashWidgetToggleHide(id, visible) {
    localStorage.setItem(`dash_hide_${id}`, visible ? '0' : '1');
}
function _dashWidgetApply() {
    const panel = document.getElementById('dash-settings-panel');
    if (panel) panel.remove();
    loadDashboard();
}

function _toggleDashWidget(id) {
    const body = document.getElementById(`dash-wb-${id}`);
    const chev = document.getElementById(`dash-chev-${id}`);
    if (!body) return;
    const nowCollapsed = body.style.display === 'none';
    body.style.display = nowCollapsed ? '' : 'none';
    body.previousElementSibling.style.marginBottom = nowCollapsed ? '8px' : '';
    if (chev) chev.className = `fa-solid fa-chevron-${nowCollapsed ? 'up' : 'down'}`;
    localStorage.setItem(`dash_w_${id}`, nowCollapsed ? '0' : '1');
}

function _renderDashboard(d, tl) {
    const body = document.getElementById('dashboard-body');
    const iss = d.issues || {};
    const agt = d.agents || {};
    const channelColors = {INFRA:'#0078d4',SECURITY:'#dc3545',AGENT:'#28a745',ROOT:'#ffc107',LOGIN:'#6f42c1',GENERAL:'#888'};

    // ── Stat cards ─────────────────────────────────────────────────────────
    const alertColor = iss.total > 0 ? 'var(--error)' : 'var(--success)';
    const agentSub = `${agt.online} ${t('dash_online')} / ${agt.offline} ${t('dash_offline')}`;
    const cards = [
        _dashStatCard('fa-solid fa-triangle-exclamation', t('dash_total_alerts'), iss.total, alertColor,
            `INFRA ${iss.infra} · AGENT ${iss.agent} · SEC ${iss.security}`),
        _dashStatCard('fa-solid fa-pause-circle', t('dash_snoozed'), iss.snoozed || 0, 'var(--text-muted)', ''),
        _dashStatCard('fa-solid fa-server', t('dash_agents'), agt.total, agt.online > 0 ? 'var(--success)' : 'var(--text-muted)', agentSub),
        _dashStatCard('fa-solid fa-robot', t('dash_pending'), d.pending_actions || 0, d.pending_actions > 0 ? 'var(--warning)' : 'var(--text-muted)', `${t('dash_ai_queue')}: ${d.ai_queue}`),
        _dashStatCard('fa-solid fa-bolt', t('dash_ai_latency'), d.ai_latency || 'N/A', 'var(--accent)', `${d.ai_requests || 0} ${t('dash_ai_requests')}`),
        _dashStatCard('fa-solid fa-clock-rotate-left', t('dash_uptime'), d.uptime || '-', 'var(--text-main)', `v${d.version || ''}`),
    ];

    // ── System mini-bars ───────────────────────────────────────────────────
    const sysCards = [
        { label: t('dash_cpu'), pct: d.cpu_pct || 0 },
        { label: t('dash_ram'), pct: d.ram_pct || 0 },
        { label: t('dash_disk'), pct: d.disk_pct || 0 },
    ].map(s => `<div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:10px 14px; flex:1; min-width:80px;">
        <div style="font-size:0.72em; color:var(--text-muted); text-transform:uppercase;">${s.label}</div>
        <div style="font-size:1.2em; font-weight:700; margin:3px 0;">${s.pct}%</div>
        ${_barPct(s.pct)}
    </div>`).join('');

    // ── Temperature sparklines ─────────────────────────────────────────────
    const sparks = (d.sparklines || []);
    const sparksHtml = sparks.length ? `
    <div style="margin-bottom:12px;">
        <div style="font-size:0.72em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px; margin-bottom:8px;">
            <i class="fa-solid fa-temperature-half" style="color:#fa8231;margin-right:4px;"></i>${t('dash_temp_sparklines')}
        </div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
            ${sparks.map(s => {
                const temp = s.latest;
                const color = temp >= 75 ? '#dc3545' : temp >= 60 ? '#ffc107' : '#4da6ff';
                return `<div style="background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:8px 10px;min-width:120px;flex:1;">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
                        <div style="font-size:0.78em;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:70%;" title="${_escape(s.host)}">${_escape(s.host)}</div>
                        <div style="font-size:0.9em;font-weight:700;color:${color};">${temp}°</div>
                    </div>
                    ${_sparklineSvg(s.history, 100, 28, color)}
                </div>`;
            }).join('')}
        </div>
    </div>` : '';

    // ── Charts ─────────────────────────────────────────────────────────────
    const chartsHtml = `
    <div style="display:grid; grid-template-columns:2fr 1fr; gap:12px; margin-bottom:14px;">
        <div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px;">
            <div style="font-size:0.72em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px; margin-bottom:8px;">${t('dash_trend')}</div>
            <div style="position:relative; height:140px;"><canvas id="dash-chart-trend"></canvas></div>
        </div>
        <div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:12px;">
            <div style="font-size:0.72em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px; margin-bottom:8px;">${t('dash_channel_dist')}</div>
            <div style="position:relative; height:140px;"><canvas id="dash-chart-donut"></canvas></div>
        </div>
    </div>`;

    // ── Top plugins + Recent issues ────────────────────────────────────────
    const plugins = (d.top_plugins || []).slice(0, 5);
    const pluginsHtml = plugins.length
        ? plugins.map(p => `
            <div style="display:flex; justify-content:space-between; align-items:center; padding:5px 0; border-bottom:1px solid var(--border);">
                <div style="font-size:0.83em; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:70%;">${_escape(p.plugin)}</div>
                <div style="font-size:0.83em; color:${p.today>0?'var(--error)':'var(--text-muted)'}; font-weight:${p.today>0?'700':'400'}; flex-shrink:0;">
                    ${p.today} / ${p.total}
                </div>
            </div>`).join('')
        : `<div style="padding:10px 0; color:var(--text-muted); font-size:0.83em;">${t('dash_no_plugins')}</div>`;

    const recent = (d.recent_issues || []).slice(0, 6);
    const recentHtml = recent.length
        ? recent.map(r => {
            const ch = (r.channel || '').toUpperCase();
            const bc = channelColors[ch] || '#888';
            return `<div style="padding:5px 0; border-bottom:1px solid var(--border); display:flex; gap:8px; align-items:baseline;">
                <span style="font-size:0.68em; background:${bc}33; color:${bc}; padding:1px 5px; border-radius:3px; flex-shrink:0; font-weight:600;">${ch}</span>
                <span style="font-size:0.8em; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                    <b>${_escape(r.host)}</b>: ${_escape((r.last_line||'').slice(0,60))}
                </span>
            </div>`;
        }).join('')
        : `<div style="padding:10px 0; color:var(--text-muted); font-size:0.83em;">${t('dash_no_issues')}</div>`;

    body.innerHTML = `
        <div style="display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px;">${cards.join('')}</div>
        <div id="dash-widgets-container">
        ${_dashWidget('sys', 'microchip', t('dash_system'), `<div style="display:flex;gap:10px;">${sysCards}</div>`, 'margin-bottom:12px;')}
        ${sparks.length ? _dashWidget('temp', 'temperature-half', t('dash_temp_sparklines'), `<div style="display:flex;gap:8px;flex-wrap:wrap;">${sparks.map(s=>{const temp=s.latest;const color=temp>=75?'#dc3545':temp>=60?'#ffc107':'#4da6ff';return`<div style="background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:8px 10px;min-width:120px;flex:1;"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;"><div style="font-size:.78em;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:70%;" title="${_escape(s.host)}">${_escape(s.host)}</div><div style="font-size:.9em;font-weight:700;color:${color};">${temp}°</div></div>${_sparklineSvg(s.history,100,28,color)}</div>`;}).join('')}</div>`, 'margin-bottom:12px;') : ''}
        ${_dashWidget('charts', 'chart-line', t('dash_trend'), `<div style="display:grid;grid-template-columns:2fr 1fr;gap:12px;"><div style="position:relative;height:140px;"><canvas id="dash-chart-trend"></canvas></div><div style="position:relative;height:140px;"><canvas id="dash-chart-donut"></canvas></div></div>`, 'margin-bottom:12px;')}
        <div data-dash-widget="bottom" style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
            ${_dashWidget('plugins', 'puzzle-piece', t('dash_top_plugins'), pluginsHtml)}
            ${_dashWidget('recent', 'clock-rotate-left', t('dash_recent'), recentHtml)}
        </div>
        </div>
        <div id="dash-flapping-widget" style="margin-top:12px;"></div>
        <div id="dash-health-trend" style="margin-top:12px;"></div>`;
    // 378: apply the saved order + enable drag-drop
    _dashApplyWidgetOrder(document.getElementById('dash-widgets-container'));
    // 302: Async loading of the flapping issues widget
    _loadFlappingWidget();
    // 318: Health snapshot trend
    _loadHealthTrend();

    // Build trend bar chart
    const heatmap = tl.heatmap || [];
    const byChannel = tl.by_channel || [];
    const allDays = [];
    const now = new Date();
    for (let i = 6; i >= 0; i--) {
        const d2 = new Date(now); d2.setDate(d2.getDate() - i);
        allDays.push(d2.toISOString().slice(0,10));
    }
    const channels = [...new Set(byChannel.map(r => r.channel))];
    const trendDatasets = channels.map(ch => ({
        label: ch, borderWidth: 1,
        backgroundColor: (channelColors[ch] || '#888') + 'bb',
        data: allDays.map(day => { const f = byChannel.find(r => r.day===day && r.channel===ch); return f ? f.count : 0; }),
    }));

    // ── Trend bar chart — modern with tooltip + avg line ──────────────────────
    const totalPerDay = allDays.map(day =>
        (byChannel.filter(r => r.day === day).reduce((s,r) => s + r.count, 0)));
    const avgTotal = totalPerDay.length ? Math.round(totalPerDay.reduce((a,b) => a+b, 0) / totalPerDay.length) : 0;
    const maxTotal = Math.max(...totalPerDay, 1);
    const minTotal = Math.min(...totalPerDay);

    _dashChart1 = new Chart(document.getElementById('dash-chart-trend').getContext('2d'), {
        type: 'bar',
        data: {
            labels: allDays.map(d => d.slice(5)),
            datasets: [
                ...trendDatasets,
                // Average line
                {
                    type: 'line', label: `${t('ui_avg')} (${avgTotal})`,
                    data: allDays.map(() => avgTotal),
                    borderColor: 'rgba(255,255,255,0.4)', borderWidth: 1.5,
                    borderDash: [4, 3], pointRadius: 0, fill: false, order: 0,
                },
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode: 'index', intersect: false },
            plugins: {
                legend: {
                    display: true,
                    labels: { color: 'rgba(255,255,255,0.45)', font:{size:9}, boxWidth:10,
                               filter: item => item.datasetIndex < trendDatasets.length || item.text.includes(t('ui_avg')) }
                },
                tooltip: {
                    backgroundColor: 'rgba(20,20,30,0.92)', titleColor: '#fff',
                    bodyColor: 'rgba(255,255,255,0.75)', borderColor: 'rgba(255,255,255,0.1)', borderWidth: 1,
                    callbacks: {
                        afterBody: (items) => {
                            const dayIdx = items[0]?.dataIndex;
                            const total = totalPerDay[dayIdx] ?? 0;
                            const mark = total === maxTotal ? ' ▲ MAX' : total === minTotal ? ' ▼ MIN' : '';
                            return [`${t('ui_total')}: ${total}${mark}`];
                        }
                    }
                }
            },
            scales: {
                x: { stacked: true, ticks: { color: 'rgba(255,255,255,0.45)', font:{size:9} }, grid: { color:'rgba(255,255,255,0.04)' } },
                y: { stacked: true, beginAtZero: true, ticks: { color: 'rgba(255,255,255,0.45)', font:{size:9}, stepSize:1 }, grid: { color:'rgba(255,255,255,0.06)' } },
            }
        }
    });

    // ── Donut by channel — modern with legend and a total in the middle ───────
    const donutData = {};
    byChannel.forEach(r => { donutData[r.channel] = (donutData[r.channel]||0) + r.count; });
    const donutLabels = Object.keys(donutData);
    const donutValues = donutLabels.map(k => donutData[k]);
    const donutColors = donutLabels.map(k => channelColors[k] || '#888');
    const donutTotal = donutValues.reduce((a,b)=>a+b,0);

    _dashChart2 = new Chart(document.getElementById('dash-chart-donut').getContext('2d'), {
        type: 'doughnut',
        data: { labels: donutLabels, datasets: [{ data: donutValues, backgroundColor: donutColors,
            borderWidth: 2, borderColor: 'rgba(0,0,0,0.25)', hoverBorderColor:'rgba(255,255,255,0.3)', hoverOffset: 6 }] },
        options: {
            responsive: true, maintainAspectRatio: false, cutout: '68%',
            plugins: {
                legend: { position: 'right', labels: { color:'rgba(255,255,255,0.55)', font:{size:9}, boxWidth:10, padding:6 } },
                tooltip: {
                    backgroundColor: 'rgba(20,20,30,0.92)', titleColor:'#fff', bodyColor:'rgba(255,255,255,0.75)',
                    callbacks: {
                        label: ctx => ` ${ctx.label}: ${ctx.raw} (${donutTotal ? Math.round(ctx.raw/donutTotal*100) : 0}%)`
                    }
                }
            }
        },
        plugins: [{
            id: 'donutCenter',
            afterDraw(chart) {
                const {ctx, chartArea:{top,bottom,left,right}} = chart;
                const cx = (left+right)/2, cy = (top+bottom)/2;
                ctx.save();
                ctx.textAlign='center'; ctx.textBaseline='middle';
                ctx.fillStyle='rgba(255,255,255,0.85)'; ctx.font='bold 16px sans-serif';
                ctx.fillText(donutTotal, cx, cy-7);
                ctx.fillStyle='rgba(255,255,255,0.4)'; ctx.font='10px sans-serif';
                ctx.fillText('issues', cx, cy+8);
                ctx.restore();
            }
        }]
    });
}

// ─── Maintenance Windows modal ────────────────────────────────────────────────

async function openMaintWindowsModal() {
    document.getElementById('maint-modal').style.display = 'flex';
    await loadMaintRules();
}

function closeMaintWindowsModal() {
    document.getElementById('maint-modal').style.display = 'none';
}

async function loadMaintRules() {
    const el = document.getElementById('maint-rules-list');
    el.innerHTML = `<div style="padding:12px; color:var(--text-muted); text-align:center;"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch('/api/snooze/rules');
        const d = await r.json();
        const rules = d.rules || [];
        if (!rules.length) {
            el.innerHTML = `<div style="text-align:center; padding:16px; color:var(--text-muted); font-size:0.88em;">${t('maint_no_rules')}</div>`;
            return;
        }
        const now = new Date();
        const curH = now.getHours();
        const curDow = now.getDay() === 0 ? 6 : now.getDay() - 1; // 0=Mon

        el.innerHTML = rules.map(rule => {
            const sh = rule.start_hour, eh = rule.end_hour;
            const inWindow = (sh <= eh ? curH >= sh && curH < eh : curH >= sh || curH < eh)
                && (rule.days === '*' || rule.days.split(',').map(Number).includes(curDow));
            const badge = (inWindow && rule.enabled)
                ? `<span style="font-size:0.7em; padding:2px 7px; background:var(--warning); color:#000; border-radius:10px; font-weight:700;">${t('maint_active_badge')}</span>` : '';

            return `<div style="display:flex; align-items:center; gap:10px; padding:10px 12px; margin-bottom:6px; background:var(--panel); border:1px solid var(--border); border-radius:5px; ${!rule.enabled ? 'opacity:0.5;' : ''}">
                <label style="display:flex; align-items:center; cursor:pointer;">
                    <input type="checkbox" ${rule.enabled ? 'checked' : ''} onchange="toggleMaintRule(${rule.id}, this.checked)" style="margin-right:6px;">
                </label>
                <div style="flex:1; min-width:0;">
                    <div style="font-weight:600; font-size:0.92em;">${_escape(rule.name)} ${badge}</div>
                    <div style="font-size:0.75em; color:var(--text-muted);">
                        ${String(sh).padStart(2,'0')}:00 – ${String(eh).padStart(2,'0')}:00 &bull;
                        ${t('channel')}: ${_escape(rule.channels)} &bull;
                        ${rule.days === '*' ? t('ui_every_day') : rule.days.split(',').map(d => t('ui_days_short').split(',')[+d]||d).join(', ')}
                        ${rule.hosts && rule.hosts !== '*' ? ` &bull; <i class="fa-solid fa-server" style="font-size:0.9em;"></i> ${_escape(rule.hosts)}` : ''}
                    </div>
                </div>
                <i class="fa-solid fa-trash" style="color:var(--error); opacity:0.6; cursor:pointer; padding:4px;"
                   onmouseover="this.style.opacity='1'" onmouseout="this.style.opacity='0.6'"
                   onclick="deleteMaintRule(${rule.id})"></i>
            </div>`;
        }).join('');
    } catch(e) {
        el.innerHTML = `<div style="text-align:center; padding:12px; color:var(--error); font-size:0.88em;">${t('data_load_failed')}</div>`;
    }
}

function _maintDayToggle(btn) {
    const dow = btn.dataset.dow;
    const btns = document.querySelectorAll('#maint-days-btns button');
    const allBtn = document.querySelector('#maint-days-btns button[data-dow="7"]');
    if (dow === '7') {
        // "Every day" selected — deselect all specific days
        btns.forEach(b => { b.style.background = 'transparent'; b.style.color = 'var(--text-muted)'; b.style.borderColor = 'var(--border)'; });
        btn.style.background = 'var(--accent)'; btn.style.color = '#fff'; btn.style.borderColor = 'var(--accent)';
    } else {
        // Deselect "Every day"
        allBtn.style.background = 'transparent'; allBtn.style.color = 'var(--text-muted)'; allBtn.style.borderColor = 'var(--border)';
        const active = btn.style.background === 'var(--accent)' || btn.style.backgroundColor.includes('0, 120');
        btn.style.background = active ? 'transparent' : 'var(--accent)';
        btn.style.color = active ? 'var(--text-muted)' : '#fff';
        btn.style.borderColor = active ? 'var(--border)' : 'var(--accent)';
        // If no specific day selected → revert to "Every day"
        const anySelected = [...btns].filter(b => b.dataset.dow !== '7' && (b.style.background === 'var(--accent)' || b.style.backgroundColor.includes('0, 120'))).length;
        if (!anySelected) { allBtn.style.background = 'var(--accent)'; allBtn.style.color = '#fff'; allBtn.style.borderColor = 'var(--accent)'; }
    }
}

function _getMaintDays() {
    const btns = document.querySelectorAll('#maint-days-btns button');
    const allBtn = document.querySelector('#maint-days-btns button[data-dow="7"]');
    if (allBtn && (allBtn.style.background === 'var(--accent)' || allBtn.style.backgroundColor.includes('0, 120'))) return '*';
    const sel = [...btns].filter(b => b.dataset.dow !== '7' && (b.style.background === 'var(--accent)' || b.style.backgroundColor.includes('0, 120'))).map(b => b.dataset.dow);
    return sel.length ? sel.join(',') : '*';
}

async function addMaintRule() {
    const name     = document.getElementById('maint-name').value.trim();
    const start_h  = parseInt(document.getElementById('maint-start').value);
    const end_h    = parseInt(document.getElementById('maint-end').value);
    const channels = document.getElementById('maint-channels').value.trim() || '*';
    const days     = _getMaintDays();
    const hostsRaw = (document.getElementById('maint-hosts') || {}).value || '';
    const hosts    = hostsRaw.trim() || null;
    const msgEl    = document.getElementById('maint-add-msg');
    if (!name) { msgEl.style.color = 'var(--error)'; msgEl.textContent = t('maint_rule_error'); return; }
    try {
        const r = await fetch('/api/snooze/rules', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({name, start_hour: start_h, end_hour: end_h, channels, days, hosts})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            msgEl.style.color = 'var(--success)';
            msgEl.textContent = t('maint_rule_added');
            document.getElementById('maint-name').value = '';
            setTimeout(() => { msgEl.textContent = ''; }, 3000);
            await loadMaintRules();
        } else {
            msgEl.style.color = 'var(--error)';
            msgEl.textContent = d.error || t('maint_rule_error');
        }
    } catch(e) {
        msgEl.style.color = 'var(--error)';
        msgEl.textContent = t('maint_rule_error');
    }
}

async function deleteMaintRule(id) {
    if (!confirm(t('maint_rule_delete_confirm'))) return;
    await fetch(`/api/snooze/rules/${id}`, {method: 'DELETE'});
    await loadMaintRules();
}

async function toggleMaintRule(id, enabled) {
    await fetch(`/api/snooze/rules/${id}/toggle`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({enabled})
    });
    await loadMaintRules();
}

// ─── Agent Health modal ───────────────────────────────────────────────────────

async function openAgentHealthModal() {
    document.getElementById('agent-health-modal').style.display = 'flex';
    await loadAgentHealth();
}

function closeAgentHealthModal() {
    document.getElementById('agent-health-modal').style.display = 'none';
}

async function loadAgentHealth(isAuto = false) {
    // Do not interrupt work on auto-refresh
    if (isAuto) {
        const detailOpen = document.getElementById('device-detail-modal')?.style.display === 'flex';
        const batchOpen  = document.getElementById('batch-ssh-modal')?.style.display === 'flex';
        if (detailOpen || batchOpen) return;
    }
    const el = document.getElementById('agent-health-content');
    if (!isAuto) el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading_dots')}</div>`;
    try {
        const r = await fetch('/api/agents/health');
        const d = await r.json();
        const agents = d.agents || [];
        if (!agents.length) {
            el.innerHTML = `<div style="text-align:center; padding:24px; color:var(--text-muted);">${t('agent_health_no_agents')}</div>`;
            return;
        }
        const now = Date.now();

        const renderAgent = (ag) => {
            const online = ag.status === 'ONLINE';
            const ignored = ag.ignore_offline;
            const inMaint = ag.maintenance_until && new Date(ag.maintenance_until) > new Date();
            const statusColor = inMaint ? '#fa8231' : online ? 'var(--success)' : (ignored ? 'var(--text-muted)' : 'var(--error)');
            const statusLabel = inMaint ? '🔧 ' + t('ui_maintenance') : online ? t('agent_health_online') : t('agent_health_offline');
            let lastSeenStr = '-';
            if (ag.last_seen) {
                try {
                    const secs = Math.round((now - new Date(ag.last_seen).getTime()) / 1000);
                    if (secs < 60) lastSeenStr = `${secs}s`;
                    else if (secs < 3600) lastSeenStr = `${Math.round(secs/60)}m`;
                    else if (secs < 86400) lastSeenStr = `${Math.round(secs/3600)}h`;
                    else lastSeenStr = `${Math.round(secs/86400)}d`;
                } catch { lastSeenStr = fmtTs(ag.last_seen); }
            }
            const alertColor24h = ag.alerts_24h > 0 ? 'var(--error)' : 'var(--text-muted)';
            const hs = ag.health_score ?? null;
            const hsColor = hs === null ? 'var(--text-muted)' : hs >= 80 ? 'var(--success)' : hs >= 50 ? '#fd7e14' : 'var(--error)';
            const hsCell = hs !== null ? `<div style="text-align:center;min-width:40px;">
                <div style="font-size:1.1em;font-weight:700;color:${hsColor};">${hs}</div>
                <div style="font-size:0.72em;color:var(--text-muted);">score</div>
            </div>` : '';
            let lagStr = '', lagColor = 'var(--text-muted)';
            if (ag.last_data_lag_ms != null) {
                const lagS = Math.round(ag.last_data_lag_ms / 1000);
                lagStr = lagS < 60 ? `${lagS}s` : lagS < 3600 ? `${Math.round(lagS/60)}m` : `${Math.round(lagS/3600)}h`;
                lagColor = lagS > 300 ? 'var(--warning)' : lagS > 60 ? '#fa8231' : 'var(--success)';
            }
            const lagCell = ag.last_data_lag_ms != null ? `
                <div style="text-align:center; min-width:48px;">
                    <div style="font-size:1em; font-weight:700; color:${lagColor};">${lagStr}</div>
                    <div style="font-size:0.72em; color:var(--text-muted);">data lag</div>
                </div>` : '';
            return `<div style="display:flex; align-items:center; gap:12px; padding:12px; margin-bottom:6px; background:var(--panel); border:1px solid var(--border); border-radius:6px; cursor:pointer; ${!online && !ignored ? 'border-color:rgba(255,60,60,0.3);' : ''}"
                        onclick="openAgentDetailModal('${_escape(ag.hostname)}')">
                ${hsCell}
                <div style="width:10px; height:10px; border-radius:50%; background:${statusColor}; flex-shrink:0; ${online ? 'box-shadow:0 0 6px ' + statusColor : ''}"></div>
                <div style="flex:1; min-width:0;">
                    <div style="font-weight:600; font-size:0.95em;">${_escape(ag.hostname)}</div>
                    <div style="font-size:0.75em; color:var(--text-muted); margin-top:2px;">
                        ${t('agent_health_registered')}: ${ag.registered_at ? fmtDate(ag.registered_at) : '-'}
                        ${ag.notes ? ` · ${_escape(ag.notes)}` : ''}
                        ${ag.agent_version ? ` · <span style="font-family:monospace;color:var(--accent);">${_escape(ag.agent_version.slice(0,8))}</span>` : ''}
                    </div>
                </div>
                <div style="text-align:center; min-width:56px;">
                    <div style="font-size:1.1em; font-weight:700; color:${statusColor};">${statusLabel}</div>
                    <div style="font-size:0.72em; color:var(--text-muted);">${t('agent_health_last_seen')}: ${lastSeenStr}</div>
                </div>
                ${lagCell}
                <div style="text-align:center; min-width:44px;">
                    <div style="font-size:1.1em; font-weight:700; color:${alertColor24h};">${ag.alerts_24h}</div>
                    <div style="font-size:0.72em; color:var(--text-muted);">${t('agent_health_24h')}</div>
                </div>
                <div style="text-align:center; min-width:44px;">
                    <div style="font-size:1.1em; font-weight:700;">${ag.alerts_7d}</div>
                    <div style="font-size:0.72em; color:var(--text-muted);">${t('agent_health_7d')}</div>
                </div>
                <div style="text-align:center; min-width:56px;">
                    <div style="font-size:1.1em; font-weight:700;">${ag.alerts_total}</div>
                    <div style="font-size:0.72em; color:var(--text-muted);">${t('agent_health_total_alerts')}</div>
                </div>
            </div>`;
        };

        // Group agents by agent_group
        const grouped = {};
        const UNGROUPED = '\x00';
        agents.forEach(ag => {
            const g = ag.agent_group || UNGROUPED;
            if (!grouped[g]) grouped[g] = [];
            grouped[g].push(ag);
        });

        let html = '';
        const sortedGroups = Object.keys(grouped).sort((a, b) => {
            if (a === UNGROUPED) return 1;
            if (b === UNGROUPED) return -1;
            return a.localeCompare(b);
        });

        const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
        sortedGroups.forEach(grp => {
            if (grp !== UNGROUPED) {
                const cnt = grouped[grp].length;
                const onlineCnt = grouped[grp].filter(a => a.status === 'ONLINE').length;
                const grpB64 = btoa(unescape(encodeURIComponent(grp)));
                const bulkBtns = isAdmin ? `
                    <span onclick="event.stopPropagation();" style="display:inline-flex;gap:4px;margin-left:10px;">
                        <button onclick="_setGroupMaintenance('${grpB64}', 30)" title="${t('ui_maint_30m')}" style="padding:2px 7px;font-size:.75em;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:3px;cursor:pointer;"><i class="fa-solid fa-wrench"></i> 30m</button>
                        <button onclick="_setGroupMaintenance('${grpB64}', 120)" title="${t('ui_maint_2h')}" style="padding:2px 7px;font-size:.75em;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:3px;cursor:pointer;">2h</button>
                        <button onclick="_setGroupMaintenance('${grpB64}', 0)" title="${t('ui_maint_end')}" style="padding:2px 7px;font-size:.75em;background:transparent;border:1px solid #fa8231;color:#fa8231;border-radius:3px;cursor:pointer;"><i class="fa-solid fa-xmark"></i></button>
                    </span>` : '';
                html += `<details open style="margin-bottom:10px;">
                    <summary style="cursor:pointer; font-size:0.8em; color:var(--accent); text-transform:uppercase; letter-spacing:.06em; font-weight:700; padding:6px 2px; user-select:none; display:flex; align-items:center;">
                        <i class="fa-solid fa-layer-group"></i>&nbsp;${_escape(grp)}
                        <span style="color:var(--text-muted); font-weight:400; margin-left:6px;">${onlineCnt}/${cnt} online</span>
                        ${bulkBtns}
                    </summary>
                    <div style="padding-left:8px; margin-top:4px;">
                        ${grouped[grp].map(renderAgent).join('')}
                    </div>
                </details>`;
            }
        });

        // Ungrouped agents last
        if (grouped[UNGROUPED]) {
            if (sortedGroups.length > 1) {
                html += `<div style="font-size:0.8em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.06em; padding:6px 2px; margin-bottom:4px;">${t('ui_no_group')}</div>`;
            }
            html += grouped[UNGROUPED].map(renderAgent).join('');
        }

        el.innerHTML = html;
    } catch(e) {
        el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--error);">${t('data_load_failed')}</div>`;
    }
}

// ─── Alert Timeline modal ─────────────────────────────────────────────────────

let _timelineChart = null;

async function openTimelineModal() {
    document.getElementById('timeline-modal').style.display = 'flex';
    await loadTimeline(7);
}

function closeTimelineModal() {
    document.getElementById('timeline-modal').style.display = 'none';
    if (_timelineChart) { _timelineChart.destroy(); _timelineChart = null; }
}

function _tlActiveDaysBtn(days) {
    [7, 14, 30].forEach(d => {
        const b = document.getElementById(`tl-btn-${d}`);
        if (!b) return;
        if (d === days) {
            b.style.background = 'var(--accent)';
            b.style.border = 'none';
            b.style.color = '#fff';
        } else {
            b.style.background = 'var(--panel)';
            b.style.border = '1px solid var(--border)';
            b.style.color = 'var(--text-muted)';
        }
    });
}

let _tlRequestSeq = 0;   // race guard: a quick switch 7→30 days rendered
                         // the response that arrived last, not the requested one
async function loadTimeline(days) {
    const _seq = ++_tlRequestSeq;
    _tlActiveDaysBtn(days);
    const heatmapEl = document.getElementById('timeline-heatmap');
    const statsEl   = document.getElementById('timeline-stats');
    heatmapEl.innerHTML = `<div style="padding:20px; color:var(--text-muted); text-align:center;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading_dots')}</div>`;
    statsEl.innerHTML = '';

    try {
        const r = await fetch(`/api/alerts/timeline?days=${days}`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = await r.json();
        if (_seq !== _tlRequestSeq) return;   // a newer request arrived in the meantime
        _renderTimeline(d, days);
    } catch(e) {
        heatmapEl.innerHTML = `<div style="padding:20px; color:var(--error); text-align:center;">${t('data_load_failed')}</div>`;
    }
}

function _renderTimeline(data, days) {
    const heatmap   = data.heatmap   || [];
    const byChannel = data.by_channel || [];

    // ── Stats summary ──────────────────────────────────────────────────────
    const total = heatmap.reduce((s, r) => s + r.count, 0);
    const dayTotals = {};
    const hourTotals = new Array(24).fill(0);
    heatmap.forEach(r => {
        dayTotals[r.day] = (dayTotals[r.day] || 0) + r.count;
        hourTotals[r.hour] += r.count;
    });
    const busiestDay  = Object.entries(dayTotals).sort((a, b) => b[1] - a[1])[0];
    const busiestHour = hourTotals.reduce((best, v, i) => v > best[1] ? [i, v] : best, [0, 0]);

    const statsEl = document.getElementById('timeline-stats');
    statsEl.innerHTML = [
        [t('timeline_total'),        total,                             'var(--accent)'],
        [t('timeline_busiest_day'),  busiestDay  ? busiestDay[0]  : '-', 'var(--warning)'],
        [t('timeline_busiest_hour'), busiestHour[1] > 0 ? `${String(busiestHour[0]).padStart(2,'0')}:00` : '-', 'var(--success)'],
    ].map(([label, value, color]) =>
        `<div style="background:var(--panel); border:1px solid var(--border); border-radius:5px; padding:10px 16px; flex:1; min-width:120px;">
            <div style="font-size:0.75em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px;">${label}</div>
            <div style="font-size:1.4em; font-weight:700; color:${color}; margin-top:3px;">${_escape(String(value))}</div>
        </div>`
    ).join('');

    // ── Heatmap (days × hours 0-23) ───────────────────────────────────────
    const maxCount = Math.max(1, ...heatmap.map(r => r.count));

    // Build sorted list of unique days (last N)
    const allDays = [];
    const now = new Date();
    for (let i = days - 1; i >= 0; i--) {
        const d = new Date(now);
        d.setDate(d.getDate() - i);
        allDays.push(d.toISOString().slice(0, 10));
    }

    // Build lookup: day+hour → count
    const lookup = {};
    heatmap.forEach(r => { lookup[`${r.day}_${r.hour}`] = r.count; });

    const CELL = 20;
    const LABEL_W = 58;

    let html = `<div style="font-size:11px; font-family:monospace; overflow-x:auto;">`;
    // Header: hour labels
    html += `<div style="display:flex; gap:2px; margin-bottom:3px; padding-left:${LABEL_W + 4}px;">`;
    for (let h = 0; h < 24; h++) {
        html += `<div style="width:${CELL}px; text-align:center; color:var(--text-muted); font-size:0.82em;">${String(h).padStart(2,'0')}</div>`;
    }
    html += '</div>';

    // Rows: each day
    allDays.forEach(day => {
        const dayLabel = day.slice(5); // MM-DD
        html += `<div style="display:flex; gap:2px; margin-bottom:2px; align-items:center;">`;
        html += `<div style="width:${LABEL_W}px; text-align:right; padding-right:6px; color:var(--text-muted); font-size:0.82em; flex-shrink:0; white-space:nowrap;">${dayLabel}</div>`;
        for (let h = 0; h < 24; h++) {
            const cnt = lookup[`${day}_${h}`] || 0;
            const intensity = cnt === 0 ? 0 : Math.min(1, cnt / (maxCount * 0.6 + 0.01));
            const bg = cnt === 0
                ? 'rgba(255,255,255,0.04)'
                : `rgba(${Math.round(255 * Math.min(1, intensity * 2))},${Math.round(140 * (1 - intensity))},0,${0.35 + intensity * 0.65})`;
            html += `<div title="${day} ${String(h).padStart(2,'0')}:00 — ${t('ui_n_alerts', {n: cnt})}"
                style="width:${CELL}px;height:${CELL}px;background:${bg};border-radius:2px;display:flex;align-items:center;justify-content:center;cursor:default;font-size:0.72em;color:${cnt>2?'rgba(255,255,255,0.9)':'transparent'};">
                ${cnt > 2 ? cnt : ''}
            </div>`;
        }
        html += '</div>';
    });
    html += '</div>';
    document.getElementById('timeline-heatmap').innerHTML = html;

    // ── Daily bar chart ────────────────────────────────────────────────────
    const channelColors = {
        INFRA: '#0078d4', SECURITY: '#d41a1a', AGENT: '#28a745',
        ROOT: '#9932cc', LOGIN: '#fd7e14', GENERAL: '#888', OTHER: '#555'
    };
    const channels = [...new Set(byChannel.map(r => r.channel))];
    const datasets = channels.map(ch => {
        return {
            label: ch,
            data: allDays.map(day => {
                const found = byChannel.find(r => r.day === day && r.channel === ch);
                return found ? found.count : 0;
            }),
            backgroundColor: (channelColors[ch] || '#888') + 'cc',
            borderColor: channelColors[ch] || '#888',
            borderWidth: 1,
        };
    });

    // Total count per day for avg/min/max annotations
    const tlTotalPerDay = allDays.map(day => channels.reduce((s, ch) => {
        const f = byChannel.find(r => r.day===day && r.channel===ch);
        return s + (f ? f.count : 0);
    }, 0));
    const tlAvg = tlTotalPerDay.length ? Math.round(tlTotalPerDay.reduce((a,b)=>a+b,0)/tlTotalPerDay.length) : 0;
    const tlMax = Math.max(...tlTotalPerDay, 0);
    const tlMin = Math.min(...tlTotalPerDay);

    const ctx = document.getElementById('timeline-chart').getContext('2d');
    if (_timelineChart) { _timelineChart.destroy(); }
    _timelineChart = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: allDays.map(d => d.slice(5)),
            datasets: [
                ...datasets,
                { type:'line', label:`${t('ui_avg')} (${tlAvg})`, data: allDays.map(()=>tlAvg),
                  borderColor:'rgba(255,255,255,0.35)', borderWidth:1.5, borderDash:[5,3],
                  pointRadius:0, fill:false, order:0 },
            ]
        },
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { mode:'index', intersect:false },
            plugins: {
                legend: { labels: { color:'rgba(255,255,255,0.6)', font:{size:10}, boxWidth:10 } },
                tooltip: {
                    backgroundColor:'rgba(20,20,30,0.92)', titleColor:'#fff',
                    bodyColor:'rgba(255,255,255,0.75)', borderColor:'rgba(255,255,255,0.1)', borderWidth:1,
                    callbacks: {
                        afterBody: (items) => {
                            const i = items[0]?.dataIndex ?? -1;
                            if (i < 0) return [];
                            const total = tlTotalPerDay[i] ?? 0;
                            const mark = total === tlMax ? ' ▲ MAX' : total === tlMin ? ' ▼ MIN' : '';
                            return [`${t('ui_total')}: ${total}${mark}`, `${t('ui_avg')}: ${tlAvg}`];
                        }
                    }
                }
            },
            scales: {
                x: { stacked:true, ticks:{color:'rgba(255,255,255,0.5)',font:{size:10}}, grid:{color:'rgba(255,255,255,0.05)'} },
                y: { stacked:true, beginAtZero:true, ticks:{color:'rgba(255,255,255,0.5)',font:{size:10}}, grid:{color:'rgba(255,255,255,0.06)'} },
            }
        }
    });
}

// ─── Plugin Stats modal ───────────────────────────────────────────────────────

async function openPluginStatsModal() {
    document.getElementById('plugin-stats-modal').style.display = 'flex';
    const el = document.getElementById('plugin-stats-content');
    el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading_dots')}</div>`;
    try {
        const r = await fetch('/api/plugins/stats');
        const d = await r.json();
        const rows = d.stats || [];
        if (!rows.length) {
            el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);">${t('no_data_yet')}</div>`;
            return;
        }
        const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
        el.innerHTML = `
            <table style="width:100%; border-collapse:collapse; font-size:0.88em;">
                <thead>
                    <tr style="color:var(--text-muted); border-bottom:1px solid var(--border);">
                        <th style="text-align:left; padding:8px 4px;">${t('plugin_col')}</th>
                        <th style="text-align:right; padding:8px 4px;">${t('today_col')}</th>
                        <th style="text-align:right; padding:8px 4px;">${t('week_col')}</th>
                        <th style="text-align:right; padding:8px 4px;">${t('total_col')}</th>
                        <th style="text-align:center; padding:8px 4px;" title="${t('ui_notify_on_new')}"><i class="fa-solid fa-bell"></i></th>
                        <th style="text-align:right; padding:8px 4px;">${t('last_seen_col')}</th>
                    </tr>
                </thead>
                <tbody>
                    ${rows.map(r => {
                        const notifyOn = r.notify !== false;
                        const notifyBtn = isAdmin
                            ? `<button onclick="_togglePluginNotify('${_escape(r.plugin)}', ${!notifyOn})"
                                  title="${notifyOn ? t('ui_notify_off') : t('ui_notify_on')}"
                                  style="background:none;border:none;cursor:pointer;padding:2px 6px;color:${notifyOn?'var(--accent)':'var(--text-muted)'};"
                                  ><i class="fa-solid ${notifyOn?'fa-bell':'fa-bell-slash'}"></i></button>`
                            : `<i class="fa-solid ${notifyOn?'fa-bell':'fa-bell-slash'}" style="color:${notifyOn?'var(--accent)':'var(--text-muted)'}; font-size:.9em;"></i>`;
                        return `<tr style="border-bottom:1px solid var(--border); opacity:${r.enabled!==false?1:0.45};">
                            <td style="padding:8px 4px;"><i class="fa-solid fa-puzzle-piece" style="color:var(--accent); margin-right:6px; font-size:0.8em;"></i>${_escape(r.plugin)}</td>
                            <td style="text-align:right; padding:8px 4px; ${r.today > 0 ? 'color:var(--error); font-weight:600;' : ''}">${r.today}</td>
                            <td style="text-align:right; padding:8px 4px;">${r.week}</td>
                            <td style="text-align:right; padding:8px 4px;">${r.total}</td>
                            <td style="text-align:center; padding:8px 4px;">${notifyBtn}</td>
                            <td style="text-align:right; padding:8px 4px; color:var(--text-muted); font-size:0.82em;">${r.last_seen ? fmtTs(r.last_seen) : '-'}</td>
                        </tr>`;
                    }).join('')}
                </tbody>
            </table>
            <div style="margin-top:10px;font-size:.75em;color:var(--text-muted);padding-top:8px;border-top:1px solid var(--border);">
                <i class="fa-solid fa-bell" style="color:var(--accent);"></i> ${t('ui_notify_legend')}
            </div>`;
    } catch(e) {
        el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--error);">${t('data_load_failed')}</div>`;
    }
}

function closePluginStatsModal() {
    document.getElementById('plugin-stats-modal').style.display = 'none';
}

// ─── Live Log Tail (SSE) ──────────────────────────────────────────────────────

function openLiveTail(filename) {
    const modal = document.getElementById('live-tail-modal');
    modal.style.display = 'flex';
    document.getElementById('live-tail-fname').textContent = filename;
    const out = document.getElementById('live-tail-output');
    out.innerHTML = '';
    const statusEl = document.getElementById('live-tail-status');
    statusEl.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> ${t('live_tail_connecting')}`;

    if (_liveTailES) { _liveTailES.close(); _liveTailES = null; }

    _liveTailES = new EventSource(`/api/logs/tail/${encodeURIComponent(filename)}`);

    _liveTailES.onopen = () => {
        statusEl.innerHTML = `<i class="fa-solid fa-circle fa-beat" style="color:var(--accent);"></i> ${t('live_tail_connected')}`;
    };

    let _lineCount = 0;
    _liveTailES.onmessage = (e) => {
        const d = JSON.parse(e.data);
        if (d.error) {
            statusEl.innerHTML = `<i class="fa-solid fa-circle-exclamation" style="color:var(--error);"></i> ${_escape(d.error)}`;
            return;
        }
        const txt = d.line || '';
        const line = document.createElement('div');
        line.className = 'lt-line';
        line.style.cssText = 'border-bottom:1px solid rgba(255,255,255,0.03);padding:2px 0;font-size:0.82em;font-family:monospace;white-space:pre-wrap;word-break:break-all;';

        // Colour coding by severity keywords
        const tl = txt.toLowerCase();
        if (!d.init) {
            if (/\b(error|critical|crit|emerg|alert|fail|fatal)\b/.test(tl))
                line.style.color = '#f87171';
            else if (/\b(warn|warning)\b/.test(tl))
                line.style.color = '#ffc107';
            else
                line.style.color = 'var(--accent)';
        } else {
            line.style.color = 'var(--text-muted)';
        }

        line.textContent = txt;
        out.appendChild(line);
        _lineCount++;
        // Keep only last 2000 lines to avoid memory bloat
        if (_lineCount > 2000) { out.removeChild(out.firstChild); _lineCount--; }
        // Apply search filter if active
        const q = document.getElementById('live-tail-filter')?.value.toLowerCase();
        if (q && !tl.includes(q)) line.style.display = 'none';
        if (document.getElementById('live-tail-scroll').checked) out.scrollTop = out.scrollHeight;
        if (!d.init) statusEl.innerHTML = `<i class="fa-solid fa-circle fa-beat" style="color:var(--accent);"></i> ${t('live_tail_live')}`;
    };

    _liveTailES.onerror = () => {
        statusEl.innerHTML = `<i class="fa-solid fa-circle-exclamation" style="color:var(--warning);"></i> ${t('live_tail_reconnecting')}`;
    };
}

function closeLiveTail() {
    _ltExitFullscreen();
    document.getElementById('live-tail-modal').style.display = 'none';
    if (_liveTailES) { _liveTailES.close(); _liveTailES = null; }
}

// 004: Fullscreen for live tail
let _ltFullscreen = false;
function _ltToggleFullscreen() {
    _ltFullscreen ? _ltExitFullscreen() : _ltEnterFullscreen();
}
function _ltEnterFullscreen() {
    const modal = document.getElementById('live-tail-modal');
    const inner = modal?.querySelector('.modal');
    if (!inner) return;
    _ltFullscreen = true;
    inner.style.cssText = 'width:100vw;max-width:100vw;height:100vh;max-height:100vh;border-radius:0;';
    modal.style.padding = '0';
    document.getElementById('lt-fullscreen-btn')?.classList.replace('fa-expand','fa-compress');
}
function _ltExitFullscreen() {
    if (!_ltFullscreen) return;
    _ltFullscreen = false;
    const inner = document.getElementById('live-tail-modal')?.querySelector('.modal');
    if (inner) inner.style.cssText = 'width:800px;max-width:95%;height:80vh;display:flex;flex-direction:column;';
    const ov = document.getElementById('live-tail-modal');
    if (ov) ov.style.padding = '';
    document.getElementById('lt-fullscreen-btn')?.classList.replace('fa-compress','fa-expand');
}

function clearLiveTail() {
    document.getElementById('live-tail-output').innerHTML = '';
}

function _ltFilter(q) {
    const out = document.getElementById('live-tail-output');
    if (!out) return;
    const lq = q.toLowerCase();
    out.querySelectorAll('.lt-line').forEach(el => {
        el.style.display = (!lq || el.textContent.toLowerCase().includes(lq)) ? '' : 'none';
    });
}

// ─── Settings modal ───────────────────────────────────────────────────────────

// ---- API Keys Management ----
async function _apikeyLoadList() {
    const el = document.getElementById('apikeys-list');
    if (!el) return;
    try {
        const r = await fetch('/api/apikeys');
        const d = await r.json();
        const keys = d.keys || [];
        if (!keys.length) { el.innerHTML = '<div style="color:var(--text-muted);font-size:.82em;">' + t('ui_no_api_keys') + '</div>'; return; }
        el.innerHTML = keys.map(k => `<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:.82em;border-bottom:1px solid var(--border);">
            <b>${_escape(k.name)}</b>
            <span style="background:rgba(0,120,212,.15);color:#a3cfff;border-radius:8px;padding:1px 6px;">${k.scope}</span>
            <span style="color:var(--text-muted);font-size:.78em;">${k.expires_at?'exp:'+fmtDate(k.expires_at):'no expiry'}</span>
            <span style="font-size:.78em;flex:1;color:${k.last_used?'var(--text-muted)':'var(--warning)'};">${t('key_last_used')}: ${k.last_used?fmtTs(k.last_used):t('key_never_used')}</span>
            <i class="fa-solid fa-trash" style="cursor:pointer;color:var(--error);" onclick="_apikeyDelete(${k.id})"></i>
        </div>`).join('');
    } catch {}
}
async function _apikeyCreate() {
    const name = document.getElementById('apikey-name')?.value.trim();
    const scope = document.getElementById('apikey-scope')?.value || 'read';
    const tok = document.getElementById('apikey-new-token');
    if (!name) { _uiAlert(t('ui_enter_key_name')); return; }
    try {
        const r = await fetch('/api/apikeys', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name, scope})});
        const d = await r.json();
        if (d.token) {
            tok.style.display = 'block';
            tok.innerHTML = `<b>${t('ui_token_once')}</b><br>${_escape(d.token)}`;
            document.getElementById('apikey-name').value = '';
            await _apikeyLoadList();
        } else _uiAlert(d.error || t('ui_error'));
    } catch (e) { _uiAlert(t('ui_error') + ': ' + e); }
}
async function _apikeyDelete(id) {
    if (!confirm(t('ui_delete_api_key_confirm'))) return;
    await fetch(`/api/apikeys/${id}`, {method:'DELETE'});
    await _apikeyLoadList();
}

function _cfgSet(id, val) { const el = document.getElementById(id); if (!el) return; if (el.type === 'checkbox') el.checked = !!val; else el.value = val ?? ''; }

async function openSettingsModal() {
    document.getElementById('settings-modal').style.display = 'flex';
    document.getElementById('settings-loading').style.display = 'block';
    document.getElementById('settings-form').style.display = 'none';
    document.getElementById('settings-msg').style.display = 'none';
    _apikeyLoadList();
    _loadDbStats();
    // 214: Show config validation warnings
    fetch('/api/config/validate').then(r => r.json()).then(d => {
        const warns = d.warnings || [];
        const el = document.getElementById('cfg-validation-banner');
        if (!el) return;
        if (!warns.length) { el.style.display = 'none'; return; }   // otherwise the old warning stays
        const colors = {critical:'#ef4444', error:'#f97316', warning:'#eab308', info:'#888'};
        el.style.display = 'block';
        el.innerHTML = `<div style="font-size:.78em;font-weight:700;margin-bottom:4px;color:#eab308;"><i class="fa-solid fa-triangle-exclamation"></i> ${t('ui_config_warnings')} (${warns.length})</div>` +
            warns.map(w => `<div style="color:${colors[w.level]||'#888'};padding:2px 0;font-size:.76em;">${w.level.toUpperCase()}: ${_escape(w.message)}</div>`).join('');
    }).catch(() => {});

    try {
        const r = await fetch('/api/config/view');
        const d = await r.json();
        // Basic
        _cfgSet('cfg-instance-name', d.instance_name);
        _cfgSet('cfg-worker-threads', d.worker_threads);
        _cfgSet('cfg-log-dir', d.log_dir);
        // AI
        _cfgSet('cfg-ollama-url', d.ollama_url);
        _cfgSet('cfg-ollama-model', d.ollama_model);
        _cfgSet('cfg-ollama-num-ctx', d.ollama_num_ctx || 2048);
        _cfgSet('cfg-auto-severity',  d.auto_severity_enabled  ?? false);
        _cfgSet('cfg-auto-duplicate', d.auto_duplicate_enabled ?? true);
        // MQTT and HA are configured in the Notifications & Integrations modal
        // LDAP
        _cfgSet('cfg-ldap-enabled', d.ldap_enabled);
        _cfgSet('cfg-ldap-host', d.ldap_host);
        _cfgSet('cfg-ldap-port', d.ldap_port || 389);
        _cfgSet('cfg-ldap-ssl', d.ldap_use_ssl);
        _cfgSet('cfg-ldap-basedn', d.ldap_base_dn);
        _cfgSet('cfg-ldap-binddn', d.ldap_bind_dn);
        // 209: Issue expiry
        const expiry = d.issue_expiry_days || {};
        _cfgSet('cfg-expiry-infra',    expiry.infra    || '');
        _cfgSet('cfg-expiry-agent',    expiry.agent    || '');
        _cfgSet('cfg-expiry-security', expiry.security || '');
        _cfgSet('cfg-expiry-root',     expiry.root     || '');
        // Readonly info
        const roInfo = document.getElementById('cfg-readonly-info');
        roInfo.innerHTML = [
            ['Version', d.version], ['Git', d.subversion],
            ['Data Dir', d.data_dir], ['Web Port', d.web_port],
            ['Plugin Dir', d.plugin_dir], ['Teams', d.teams_enabled ? 'enabled' : 'disabled'],
        ].map(([k,v]) => `<div style="color:var(--text-muted);">${k}:</div><div style="color:var(--text-main); word-break:break-all;">${v}</div>`).join('');
        document.getElementById('settings-loading').style.display = 'none';
        document.getElementById('settings-form').style.display = 'block';
    } catch(e) {
        document.getElementById('settings-loading').innerHTML = `<span style="color:var(--error);">${t('settings_load_failed')}: ${e}</span>`;
    }
}

// ── 305: Runbooks CRUD ────────────────────────────────────────────────────────
async function _rbLoad() {
    const el = document.getElementById('rb-list');
    if (!el) return;
    el.innerHTML = '<div style="padding:12px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/runbooks');
        const d = await r.json();
        const rbs = d.runbooks || [];
        const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
        el.innerHTML = rbs.length
            ? rbs.map(rb => `<div style="display:flex;align-items:center;gap:10px;padding:8px 12px;border-bottom:1px solid var(--border);font-size:.85em;">
                <i class="fa-solid fa-book-open" style="color:#fb923c;flex-shrink:0;"></i>
                <div style="flex:1;cursor:pointer;color:var(--accent);" onclick="_rbOpen('${btoa(encodeURIComponent(rb.issue_type))}')">${_escape(rb.issue_type)}</div>
                <div style="font-size:.72em;color:var(--text-muted);">${_escape(rb.plugin||'')} ${_escape(rb.channel||'')}</div>
                ${isAdmin ? `<i class="fa-solid fa-trash" style="cursor:pointer;color:var(--error);font-size:.85em;" onclick="_rbDelete(${rb.id})"></i>` : ''}
              </div>`).join('')
            : '<div style="padding:14px;color:var(--text-muted);text-align:center;">' + t('ui_no_runbooks') + '</div>';
    } catch(e) { el.innerHTML = `<div style="color:var(--error);padding:12px;">${_escape(e.message)}</div>`; }
}

async function _rbOpen(issueTypeB64) {
    try {
        const r = await fetch(`/api/runbooks/${issueTypeB64}`);
        const d = await r.json();
        const modal = document.getElementById('runbook-modal');
        if (modal) {
            document.getElementById('runbook-title').textContent = d.issue_type || '';
            document.getElementById('runbook-body').textContent = d.content || '';
            document.getElementById('runbook-meta').textContent = `Autor: ${d.created_by||'?'} · ${fmtDate((d.updated_at||''))}`;
            modal.style.display = 'flex';
        }
    } catch(e) { _showToast(`${t('ui_error')}: ${e.message}`, 'error'); }
}

async function _rbDelete(id) {
    if (!confirm(t('ui_delete_runbook_confirm'))) return;
    try {
        await fetch(`/api/runbooks/${id}`, {method:'DELETE', headers:{'Content-Type':'application/json'}});
        _rbLoad();
        _showToast(t('ui_runbook_deleted'), 'info');
    } catch(e) { _showToast(`${t('ui_error')}: ${e.message}`, 'error'); }
}

// ── 382: Relative times ──────────────────────────────────────────────────────
function _relTime(isoStr) {
    if (!isoStr) return '';
    try {
        const diff = (Date.now() - new Date(isoStr).getTime()) / 1000;
        if (diff < 60) return t('ui_just_now');
        if (diff < 3600) return t('ui_ago_min', {n: Math.floor(diff/60)});
        if (diff < 86400) return t('ui_ago_h', {n: Math.floor(diff/3600)});
        if (diff < 604800) return t('ui_ago_d', {n: Math.floor(diff/86400)});
        return new Date(isoStr).toLocaleDateString('cs-CZ');
    } catch { return isoStr.slice(0,16).replace('T',' '); }
}

// ── 376: Global search (Ctrl+K) ───────────────────────────────────────────────
function _openGlobalSearch() {
    let overlay = document.getElementById('global-search-overlay');
    if (overlay) { overlay.remove(); return; }
    overlay = document.createElement('div');
    overlay.id = 'global-search-overlay';
    overlay.style.cssText = 'position:fixed;top:0;left:0;right:0;bottom:0;z-index:9999;background:rgba(0,0,0,.6);display:flex;align-items:flex-start;justify-content:center;padding-top:80px;';
    overlay.innerHTML = `<div style="background:var(--panel);border:1px solid var(--border);border-radius:10px;width:560px;max-width:95%;box-shadow:0 20px 60px rgba(0,0,0,.5);">
        <div style="display:flex;align-items:center;padding:12px 16px;border-bottom:1px solid var(--border);">
            <i class="fa-solid fa-magnifying-glass" style="color:var(--text-muted);margin-right:10px;"></i>
            <input id="gs-input" type="text" placeholder="${t('ui_search_ph')}" autofocus
                   style="flex:1;background:transparent;border:none;outline:none;color:var(--text-main);font-size:1em;">
            <kbd style="font-size:.72em;color:var(--text-muted);border:1px solid var(--border);border-radius:3px;padding:2px 5px;">Esc</kbd>
        </div>
        <div id="gs-results" style="max-height:400px;overflow-y:auto;padding:8px 0;"></div>
    </div>`;
    document.body.appendChild(overlay);
    overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
    const inp = document.getElementById('gs-input');
    inp?.addEventListener('keydown', e => { if (e.key === 'Escape') overlay.remove(); });
    let _gsTimer;
    inp?.addEventListener('input', () => {
        clearTimeout(_gsTimer);
        _gsTimer = setTimeout(_gsSearch, 250);
    });
}

async function _gsSearch() {
    const q = document.getElementById('gs-input')?.value?.trim();
    const el = document.getElementById('gs-results');
    if (!el) return;
    if (!q || q.length < 2) { el.innerHTML = '<div style="padding:12px 16px;color:var(--text-muted);font-size:.85em;">' + t('ui_min_2_chars') + '</div>'; return; }
    el.innerHTML = '<div style="padding:12px 16px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch(`/api/search?q=${encodeURIComponent(q)}&limit=15`);
        const d = await r.json();
        const results = d.results || [];
        const typeLabel = {issue:'Issue', agent:'Agent', wiki:'Wiki'};
        el.innerHTML = results.length
            ? results.map(r => `<div style="display:flex;align-items:center;gap:12px;padding:8px 16px;cursor:pointer;border-radius:4px;transition:background .1s;"
                onmouseover="this.style.background='rgba(255,255,255,.05)'" onmouseout="this.style.background=''"
                onclick="_gsSelect('${r.type}','${_escape(r.key)}')">
                <i class="fa-solid fa-${_escape(r.icon||'circle')}" style="color:var(--accent);width:16px;flex-shrink:0;"></i>
                <div style="flex:1;min-width:0;">
                    <div style="font-size:.87em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape(r.title)}</div>
                    <div style="font-size:.72em;color:var(--text-muted);">${typeLabel[r.type]||r.type} · ${_escape(r.subtitle||'')}</div>
                </div>
              </div>`).join('')
            : '<div style="padding:14px 16px;color:var(--text-muted);font-size:.85em;">' + t('ui_nothing_found') + '</div>';
    } catch(e) { el.innerHTML = `<div style="padding:12px 16px;color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</div>`; }
}

function _gsSelect(type, key) {
    document.getElementById('global-search-overlay')?.remove();
    if (type === 'issue') {
        const kb64 = btoa(key);
        if (typeof openIssuesModal === 'function') openIssuesModal('infra');
    } else if (type === 'agent') {
        if (typeof openDeviceDetailModal === 'function') openDeviceDetailModal(key, 'agent');
    }
}

// ── 311: Audit trail viewer ───────────────────────────────────────────────────
async function _openAuditTrailPanel() {
    let panel = document.getElementById('audit-trail-panel');
    if (panel) { panel.remove(); return; }
    panel = document.createElement('div');
    panel.id = 'audit-trail-panel';
    panel.style.cssText = 'padding:14px 20px;border-top:1px solid var(--border);';
    panel.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <div style="font-size:.78em;text-transform:uppercase;letter-spacing:.07em;color:var(--accent);"><i class="fa-solid fa-clipboard-list"></i> ${t('ui_audit_log_title')}</div>
        <i class="fa-solid fa-times" style="cursor:pointer;color:var(--text-muted);" onclick="document.getElementById('audit-trail-panel')?.remove()"></i>
    </div>
    <div id="audit-trail-body" style="max-height:320px;overflow-y:auto;"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    const form = document.getElementById('settings-form');
    if (form) form.insertBefore(panel, form.firstChild);
    else document.body.appendChild(panel);
    try {
        const r = await fetch('/api/actions/audit_log?limit=100');
        const d = await r.json();
        const events = d.audit || [];
        const evColors = {
            created:'var(--text-muted)', approved:'var(--success)', rejected:'var(--error)',
            executed:'#4ade80', failed:'var(--error)', auto_executed:'#60a5fa', reviewed:'#fbbf24',
        };
        const body = document.getElementById('audit-trail-body');
        if (!events.length) { body.innerHTML = '<span style="color:var(--text-muted);">' + t('ui_no_records') + '</span>'; return; }
        body.innerHTML = events.map((e,i) => {
            const col = evColors[e.event] || '#888';
            const cmd = e.command || '';
            const rowId = `audit-row-${i}`;
            const hasCmd = cmd && cmd !== 'N/A';
            return `<div style="border-bottom:1px solid var(--border);">
                <div style="display:flex;gap:8px;padding:5px 0;font-size:.78em;align-items:center;cursor:pointer;" onclick="toggleAuditRow('${rowId}')">
                    <span style="color:var(--text-muted);flex-shrink:0;width:115px;">${fmtTs((e.at||''))}</span>
                    <span style="flex-shrink:0;width:70px;color:var(--accent);overflow:hidden;text-overflow:ellipsis;">${_escape(e.actor||'?')}</span>
                    <span style="flex-shrink:0;min-width:90px;color:${col};font-size:.72em;font-weight:600;">${_escape(e.event||'')}</span>
                    <span style="flex:1;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape((cmd).slice(0,60))}${cmd.length>60?'…':''}</span>
                    <span style="color:var(--text-muted);font-size:.8em;"><i class="fa-solid fa-chevron-down"></i></span>
                </div>
                <div id="${rowId}" style="display:none;padding:8px 4px 10px;background:rgba(0,0,0,.2);border-radius:4px;margin-bottom:4px;">
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;font-size:.78em;margin-bottom:8px;">
                        <div><span style="color:var(--text-muted);">Node:</span> <b>${_escape(e.node||'—')}</b></div>
                        <div><span style="color:var(--text-muted);">Cluster:</span> <b>${_escape(e.cluster||'—')}</b></div>
                        <div><span style="color:var(--text-muted);">Action ID:</span> ${e.action_id||'—'}</div>
                        <div><span style="color:var(--text-muted);">Risk:</span> <span style="color:${(e.risk_score||0)>50?'var(--error)':'var(--success)'}">${e.risk_score??'—'}</span></div>
                    </div>
                    ${hasCmd ? `<div style="font-size:.78em;color:var(--text-muted);margin-bottom:4px;">${t('ui_command_label')}</div>
                    <code style="display:block;background:var(--code-bg,#111);border:1px solid var(--border);border-radius:3px;padding:6px 8px;font-size:.82em;word-break:break-all;">${_escape(cmd)}</code>
                    <div style="display:flex;gap:6px;margin-top:8px;flex-wrap:wrap;">
                        <button onclick="_auditAddToAllowed('${_escape(cmd).replace(/'/g,"\\'")}', false)" style="padding:3px 10px;background:transparent;border:1px solid var(--accent);color:var(--accent);border-radius:3px;cursor:pointer;font-size:.75em;">
                            <i class="fa-solid fa-plus" style="margin-right:3px;"></i>${t('ui_add_allowed_cmd')}
                        </button>
                        <button onclick="_auditAddToAllowed('${_escape(cmd).replace(/'/g,"\\'")}', true)" style="padding:3px 10px;background:transparent;border:1px solid #ffc107;color:#ffc107;border-radius:3px;cursor:pointer;font-size:.75em;">
                            <i class="fa-solid fa-bolt" style="margin-right:3px;"></i>${t('ui_add_auto_exec')}
                        </button>
                    </div>` : ''}
                </div>
            </div>`;
        }).join('');
    } catch(err) {
        document.getElementById('audit-trail-body').innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(err.message)}</span>`;
    }
}

function toggleAuditRow(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.style.display = el.style.display === 'none' ? '' : 'none';
}

async function _auditAddToAllowed(cmd, autoExec) {
    const confirmed = confirm(`${autoExec ? t('ui_auto_exec_warn') + '\n\n' : ''}${t('ui_add_allowed_cmd')}:\n${cmd}`);
    if (!confirmed) return;
    const desc = prompt(t('ui_rule_desc_prompt'), `Povoleno z audit logu: ${cmd.split(' ')[0]}`);
    if (desc === null) return;
    try {
        const r = await fetch('/api/v1/allowed-commands', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({pattern: cmd, description: desc, auto_execute: autoExec, risk_max: autoExec ? 30 : 100, note: 'Přidáno z audit logu'})
        });
        const d = await r.json();
        if (d.status === 'ok') _uiAlert(t('maint_rule_added'));
        else _uiAlert(t('ui_error') + ': ' + (d.reply || d.message || '?'));
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e); }
}

// ── 301+303: Analytics tab — SLA + alert fatigue ─────────────────────────────
let _fatigue_chart = null;
async function _toolsAnalyticsLoad() {
    const days = document.getElementById('analytics-days')?.value || 30;
    const slaBody = document.getElementById('analytics-sla-body');
    if (slaBody) slaBody.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    const sloBody = document.getElementById('analytics-slo-body');
    if (sloBody) sloBody.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const [resR, fatR, sloR] = await Promise.all([
            fetch(`/api/analytics/resolution_time?days=${days}`).then(r => r.json()),
            fetch(`/api/analytics/alert_fatigue?days=${days}`).then(r => r.json()),
            fetch(`/api/analytics/slo?days=${days}`).then(r => r.json()),
        ]);
        // 404: SLO error budget
        const slo = sloR.slo || [];
        if (sloBody) {
            const stColor = {ok: 'var(--success)', warning: '#f0ad4e', exhausted: 'var(--error)'};
            sloBody.innerHTML = slo.length
                ? `<table style="width:100%;border-collapse:collapse;font-size:.85em;">
                    <tr style="color:var(--text-muted);font-size:.72em;">
                        <th style="text-align:left;padding:3px 6px;">Host</th><th>${t('ui_target')}</th><th>Uptime</th>
                        <th>${t('ui_outages')}</th><th style="text-align:left;padding-left:10px;">Error budget</th></tr>
                    ${slo.map(s => {
                        const usedPct = Math.min(100, s.budget_used_pct);
                        const barColor = stColor[s.status] || '#888';
                        const downFmt = s.downtime_min >= 60 ? (s.downtime_min/60).toFixed(1)+' h' : s.downtime_min.toFixed(0)+' min';
                        const remFmt = Math.abs(s.budget_remaining_min) >= 60 ? (s.budget_remaining_min/60).toFixed(1)+' h' : s.budget_remaining_min.toFixed(0)+' min';
                        return `<tr style="border-bottom:1px solid var(--border);">
                            <td style="padding:4px 6px;font-weight:600;">${_escape(s.host)}</td>
                            <td style="text-align:right;padding:4px 6px;color:var(--text-muted);">${s.target_pct}%</td>
                            <td style="text-align:right;padding:4px 6px;color:${s.uptime_pct >= s.target_pct ? 'var(--success)' : 'var(--error)'};font-weight:700;">${s.uptime_pct}%</td>
                            <td style="text-align:right;padding:4px 6px;">${downFmt}</td>
                            <td style="padding:4px 6px 4px 10px;min-width:140px;">
                                <div style="display:flex;align-items:center;gap:8px;">
                                    <div style="flex:1;height:7px;background:rgba(255,255,255,.07);border-radius:4px;overflow:hidden;">
                                        <div style="width:${usedPct}%;height:100%;background:${barColor};"></div></div>
                                    <span style="font-size:.78em;color:${barColor};white-space:nowrap;" title="${t('ui_error_budget_left')}">${remFmt}</span>
                                </div></td>
                        </tr>`;
                    }).join('')}
                   </table>`
                : '<span style="color:var(--text-muted);">' + t('ui_no_hosts') + '</span>';
        }
        // 301: SLA resolution time table
        const stats = resR.stats || [];
        if (slaBody) slaBody.innerHTML = stats.length
            ? `<table style="width:100%;border-collapse:collapse;font-size:.8em;">
                <tr style="color:var(--text-muted);font-size:.72em;"><th style="text-align:left;padding:3px;">Plugin</th><th>${t('ui_count')}</th><th>Avg h</th><th>Min h</th><th>Max h</th></tr>
                ${stats.map(s => `<tr style="border-bottom:1px solid var(--border);">
                    <td style="padding:3px 6px;">${_escape(s.plugin||'?')}</td>
                    <td style="text-align:right;padding:3px 6px;">${s.count}</td>
                    <td style="text-align:right;padding:3px 6px;color:${s.avg_h>4?'var(--error)':'var(--success)'};">${s.avg_h}h</td>
                    <td style="text-align:right;padding:3px 6px;">${s.min_h}h</td>
                    <td style="text-align:right;padding:3px 6px;">${s.max_h}h</td>
                </tr>`).join('')}
               </table>`
            : '<span style="color:var(--text-muted);">' + t('ui_no_data') + '</span>';
        // 303: Alert fatigue bar chart
        const fp = fatR.stats || [];
        const cvs = document.getElementById('analytics-fatigue-chart');
        if (cvs && fp.length && window.Chart) {
            if (_fatigue_chart) { _fatigue_chart.destroy(); _fatigue_chart = null; }
            _fatigue_chart = new Chart(cvs, {
                type: 'bar',
                data: {
                    labels: fp.map(f => f.plugin || '?'),
                    datasets: [{ data: fp.map(f => f.fp_count), backgroundColor: '#f97316bb', borderWidth: 0 }]
                },
                options: {
                    animation: false, responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { ticks: { color:'rgba(255,255,255,.45)', font:{size:8}, maxRotation:45 }, grid:{color:'rgba(255,255,255,.04)'} },
                        y: { beginAtZero: true, ticks: { color:'rgba(255,255,255,.45)', font:{size:8} }, grid:{color:'rgba(255,255,255,.04)'} }
                    }
                }
            });
        } else if (cvs && !fp.length) {
            // do NOT clear the canvas — after switching the range the chart could no longer be drawn
            cvs.insertAdjacentHTML('afterend', '<span data-fp-empty style="color:var(--text-muted);font-size:.82em;">' + t('ui_no_fp') + '</span>');
            cvs.style.display = 'none';
        }
    } catch(e) {
        if (slaBody) slaBody.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</span>`;
        // without this the spinner in the SLO panel kept spinning forever
        if (sloBody) sloBody.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</span>`;
    }
}

// ── 318: Health snapshot trend ────────────────────────────────────────────────
async function _loadHealthTrend() {
    const el = document.getElementById('dash-health-trend');
    if (!el || !window.Chart) return;
    try {
        const r = await fetch('/api/health/history?days=7');
        const d = await r.json();
        const hist = d.history || [];
        if (hist.length < 2) { el.innerHTML = ''; return; }
        const labels = hist.map(h => (h.ts||'').slice(5,13).replace('T',' '));
        const scores = hist.map(h => h.score);
        const issues = hist.map(h => h.issues);
        const cid = 'health-trend-chart';
        el.innerHTML = _dashWidget('healthtrend', 'heart-pulse', t('dash_health_trend'),
            `<div style="position:relative;height:80px;"><canvas id="${cid}"></canvas></div>`,
            'margin-top:0;');
        requestAnimationFrame(() => {
            const cvs = document.getElementById(cid);
            if (!cvs) return;
            if (cvs._chart) { try { cvs._chart.destroy(); } catch {} }
        cvs._chart = new Chart(cvs, {
                type: 'line',
                data: {
                    labels,
                    datasets: [
                        {label:'Skóre', data: scores, borderColor:'#4ade80', borderWidth:1.5, pointRadius:0, fill:false, yAxisID:'y'},
                        {label:'Issues', data: issues, borderColor:'#f87171', borderWidth:1, pointRadius:0, fill:false, yAxisID:'y1'},
                    ]
                },
                options: {
                    animation: false, responsive: true, maintainAspectRatio: false,
                    plugins: { legend: { display: true, labels: { color:'rgba(255,255,255,.5)', font:{size:9}, boxWidth:10 } } },
                    scales: {
                        x: { display: false },
                        y: { min:0, max:100, ticks:{color:'rgba(255,255,255,.4)',font:{size:8},maxTicksLimit:3}, grid:{color:'rgba(255,255,255,.04)'} },
                        y1: { position:'right', beginAtZero:true, ticks:{color:'rgba(255,255,255,.4)',font:{size:8},maxTicksLimit:3}, grid:{display:false} }
                    }
                }
            });
        });
    } catch(e) { el.innerHTML = ''; }
}

// ── 302: Flapping issues dashboard widget ─────────────────────────────────────
async function _loadFlappingWidget() {
    const el = document.getElementById('dash-flapping-widget');
    if (!el) return;
    try {
        const r = await fetch('/api/analytics/flapping?days=7&min=3');
        const d = await r.json();
        const issues = (d.issues || []).slice(0, 5);
        if (!issues.length) { el.innerHTML = ''; return; }
        const rows = issues.map(i =>
            `<div style="display:flex;align-items:center;gap:10px;padding:4px 0;border-bottom:1px solid var(--border);font-size:.82em;">
                <span style="min-width:30px;text-align:right;font-weight:700;color:var(--error);">${i.count}×</span>
                <span style="min-width:90px;color:var(--text-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape(i.host||'?')}</span>
                <span style="flex:1;color:var(--text-main);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_escape(i.plugin||'?')}</span>
                <span style="font-size:.72em;color:var(--text-muted);">${fmtDate((i.last_resolved||''))}</span>
            </div>`).join('');
        el.innerHTML = _dashWidget('flapping', 'rotate',
            t('dash_flapping'),
            `<div style="font-size:.72em;display:flex;gap:16px;color:var(--text-muted);padding-bottom:4px;border-bottom:1px solid var(--border);margin-bottom:4px;">
                <span style="min-width:30px;text-align:right;">${t('ui_count')}</span><span style="min-width:90px;">Host</span><span>Plugin</span>
             </div>${rows}`,
            'margin-top:0;');
    } catch(e) { el.innerHTML = ''; }
}

// ── 313: DB retention panel ───────────────────────────────────────────────────
async function _loadDbStats() {
    const row = document.getElementById('db-stats-row');
    if (!row) return;
    try {
        const r = await fetch('/api/admin/db_stats');
        const d = await r.json();
        const kb = d.db_size_kb ?? 0;
        const fmt = kb >= 1024 ? `${(kb/1024).toFixed(1)} MB` : `${kb} KB`;
        const c = d.counts || {};
        row.innerHTML = [
            [t('ui_db_size'), fmt, kb > 100*1024 ? 'var(--error)' : 'var(--text-main)'],
            ['Issues', c.problems ?? 0, ''],
            [t('ui_history'), c.issue_history ?? 0, ''],
            [t('ui_telemetry'), (c.telemetry ?? 0).toLocaleString(), ''],
            [t('ui_actions'), c.actions ?? 0, ''],
        ].map(([k, v, col]) =>
            `<div style="background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:6px 8px;text-align:center;">
                <div style="font-size:1em;font-weight:700;color:${col||'var(--text-main)'};">${v}</div>
                <div style="font-size:.72em;color:var(--text-muted);">${k}</div>
            </div>`
        ).join('');
    } catch(e) {
        if (row) row.innerHTML = `<span style="color:var(--error);font-size:.82em;">${t('ui_error')}: ${_escape(e.message)}</span>`;
    }
}

async function _runPruneNow() {
    const msg = document.getElementById('db-action-msg');
    if (msg) msg.textContent = 'Pruning…';
    try {
        const r = await fetch('/api/admin/prune', {method:'POST', headers:{'Content-Type':'application/json'}});
        const d = await r.json();
        if (msg) msg.textContent = d.message || (d.status === 'ok' ? t('ui_done') : d.error || t('ui_error'));
        _loadDbStats();
    } catch(e) { if (msg) msg.textContent = `${t('ui_error')}: ${e.message}`; }
}

async function _runAggregateNow() {
    const msg = document.getElementById('db-action-msg');
    if (msg) msg.textContent = 'Agreguje…';
    try {
        const r = await fetch('/api/admin/aggregate_telemetry', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}' });
        const d = await r.json();
        if (msg) msg.textContent = d.compressed_buckets !== undefined
            ? t('ui_compressed', {n: d.compressed_buckets}) : (d.error || t('ui_error'));
        _loadDbStats();
    } catch(e) { if (msg) msg.textContent = `${t('ui_error')}: ${e.message}`; }
}

// ── 347: Bcrypt hash generator ───────────────────────────────────────────────
function _openHashPwModal() {
    const panel = document.getElementById('hash-pw-panel');
    if (!panel) return;
    panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
    if (panel.style.display === 'block') {
        document.getElementById('hash-pw-input')?.focus();
        document.getElementById('hash-pw-result').style.display = 'none';
    }
}

async function _generatePasswordHash() {
    const input = document.getElementById('hash-pw-input');
    const result = document.getElementById('hash-pw-result');
    const pw = input?.value || '';
    if (!pw || pw.length < 8) { _showToast(t('ui_pw_min8'), 'error'); return; }
    try {
        const r = await fetch('/api/config/hash_password', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({password: pw})
        });
        const d = await r.json();
        if (d.hash) {
            result.style.display = 'block';
            result.innerHTML = `<div style="color:var(--text-muted);margin-bottom:4px;">${t('ui_paste_into_config')}</div>` +
                `<div style="color:var(--accent); user-select:all;" onclick="navigator.clipboard.writeText(this.textContent);_showToast(t('ui_copied'),'success');" title="${t('ui_click_copy')}">${_escape(d.hash)}</div>`;
            input.value = '';
        } else {
            _showToast(d.error || t('ui_error'), 'error');
        }
    } catch(e) { _showToast(`${t('ui_error')}: ${e.message}`, 'error'); }
}

// ── 346: 2FA / TOTP ──────────────────────────────────────────────────────────
async function _open2faModal() {
    const panel = document.getElementById('totp-panel');
    if (!panel) return;
    panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
    if (panel.style.display === 'none') return;
    const statusRow = document.getElementById('totp-status-row');
    const setupArea = document.getElementById('totp-setup-area');
    statusRow.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('loading');
    try {
        const r = await fetch('/api/2fa/status');
        const d = await r.json();
        if (d.enabled) {
            statusRow.innerHTML = `<span style="color:var(--success);"><i class="fa-solid fa-shield-check"></i> ${t('ui_2fa_active')}</span>
                <button onclick="_totp2faDisable()" style="margin-left:12px;padding:4px 10px;background:transparent;border:1px solid var(--error);color:var(--error);border-radius:4px;cursor:pointer;font-size:.82em;">${t('ui_deactivate')}</button>`;
            if (setupArea) setupArea.style.display = 'none';
        } else {
            statusRow.innerHTML = `<span style="color:var(--text-muted);"><i class="fa-solid fa-shield-xmark"></i> ${t('ui_2fa_inactive')}</span>
                <button onclick="_totp2faStartSetup()" style="margin-left:12px;padding:4px 10px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.82em;"><i class="fa-solid fa-plus"></i> ${t('ui_activate')}</button>`;
            if (setupArea) setupArea.style.display = 'none';
        }
    } catch(e) {
        statusRow.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</span>`;
    }
}

async function _totp2faStartSetup() {
    const setupArea = document.getElementById('totp-setup-area');
    const msg = document.getElementById('totp-msg');
    setupArea.style.display = 'block';
    try {
        const r = await fetch('/api/2fa/setup', {method:'POST', headers:{'Content-Type':'application/json'}});
        const d = await r.json();
        document.getElementById('totp-qr').src = `data:image/png;base64,${d.qr_png_b64}`;
        document.getElementById('totp-status-row').innerHTML =
            `<span style="color:var(--text-muted);">${t('ui_2fa_scan')}</span>`;
        if (msg) msg.style.display = 'none';
    } catch(e) {
        if (msg) { msg.textContent = `${t('ui_error')}: ${e.message}`; msg.style.display='block'; msg.style.color='var(--error)'; }
    }
}

async function _totp2faEnable() {
    const code = (document.getElementById('totp-confirm-code')?.value || '').trim();
    const msg = document.getElementById('totp-msg');
    if (!code) return;
    try {
        const r = await fetch('/api/2fa/enable', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({code})});
        const d = await r.json();
        if (d.status === 'ok') {
            _showToast('✓ ' + t('ui_2fa_enabled'), 'success');
            _open2faModal();  // state refresh
        } else {
            if (msg) { msg.textContent = d.error || t('ui_invalid_code'); msg.style.display='block'; msg.style.color='var(--error)'; }
        }
    } catch(e) {
        if (msg) { msg.textContent = `${t('ui_error')}: ${e.message}`; msg.style.display='block'; msg.style.color='var(--error)'; }
    }
}

async function _totp2faDisable() {
    if (!confirm(t('ui_2fa_disable_confirm'))) return;
    try {
        const r = await fetch('/api/2fa/disable', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({})});
        const d = await r.json();
        if (d.status === 'ok') { _showToast(t('ui_2fa_disabled'), 'info'); _open2faModal(); }
        else _showToast(d.error || t('ui_error'), 'error');
    } catch(e) { _showToast(`${t('ui_error')}: ${e.message}`, 'error'); }
}

function closeSettingsModal() {
    document.getElementById('settings-modal').style.display = 'none';
    const p = document.getElementById('ssh-key-panel');
    if (p) p.style.display = 'none';
}

async function openSshKeyManager() {
    const modal = document.getElementById('ssh-key-modal');
    if (!modal) return;
    modal.style.display = 'flex';
    try {
        const r = await fetch('/api/system/ssh-config');
        const d = await r.json();
        const info = document.getElementById('ssh-key-modal-info');
        if (info) {
            const exists = d.key_exists
                ? `<span style="color:var(--success);">✓ ${t('ui_exists')}</span>`
                : `<span style="color:var(--error);">✗ ${t('ui_file_not_found')}</span>`;
            info.innerHTML = `
                <div><b>${t('ui_path')}</b> ${_escape(d.key_path || '—')}&nbsp;&nbsp;${exists}</div>
                ${d.fingerprint ? `<div style="margin-top:4px;"><b>Fingerprint:</b> ${_escape(d.fingerprint)}</div>` : ''}
                <div style="margin-top:4px;"><b>${t('user_col')}:</b> ${_escape(d.ssh_user || 'root')}&nbsp;&nbsp;<b>Jump:</b> ${_escape(d.jump_host || '—')}</div>`;
            if (d.pubkey) {
                document.getElementById('skm-pubkey-text').textContent = d.pubkey;
                document.getElementById('skm-pubkey-display').style.display = 'block';
            }
        }
        document.getElementById('skm-user').value = d.ssh_user || 'root';
        document.getElementById('skm-jump').value = d.jump_host || '';
        document.getElementById('skm-keypath').value = d.key_path || '';
    } catch(e) {
        const info = document.getElementById('ssh-key-modal-info');
        if (info) info.innerHTML = `<span style="color:var(--error);">${t('load_error_detail', {msg: e})}</span>`;
    }
}

function closeSshKeyModal() {
    const modal = document.getElementById('ssh-key-modal');
    if (modal) modal.style.display = 'none';
}

async function _skmCfgSave() {
    const user = document.getElementById('skm-user')?.value.trim();
    const jump = document.getElementById('skm-jump')?.value.trim();
    const keypath = document.getElementById('skm-keypath')?.value.trim();
    const msg = document.getElementById('skm-cfg-msg');
    try {
        const r = await fetch('/api/system/ssh-config', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ssh_user: user, jump_host: jump, key_path: keypath})
        });
        const d = await r.json();
        if (msg) {
            msg.style.color = d.status === 'ok' ? 'var(--success)' : 'var(--error)';
            msg.textContent = d.status === 'ok' ? '✓ ' + t('mynotify_saved') : (d.error || t('ui_error'));
        }
    } catch(e) { if (msg) { msg.style.color = 'var(--error)'; msg.textContent = String(e); } }
}

function _skmKeyFromFile(input) {
    const file = input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = e => { document.getElementById('skm-pem').value = e.target.result; };
    reader.readAsText(file);
}

async function _skmKeyUpload() {
    const pem = document.getElementById('skm-pem')?.value.trim();
    const msg = document.getElementById('skm-key-msg');
    if (!pem) { if (msg) { msg.style.color='var(--error)'; msg.textContent=t('ui_paste_key'); } return; }
    try {
        if (msg) { msg.style.color='var(--text-muted)'; msg.textContent=t('ui_uploading'); }
        const r = await fetch('/api/system/ssh-key', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({pem})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            if (msg) { msg.style.color='var(--success)'; msg.textContent=`✓ ${t('ui_key_uploaded')}: ${d.fingerprint}`; }
            document.getElementById('skm-pem').value = '';
            if (d.pubkey) {
                document.getElementById('skm-pubkey-text').textContent = d.pubkey;
                document.getElementById('skm-pubkey-display').style.display = 'block';
            }
            await openSshKeyManager();
        } else {
            if (msg) { msg.style.color='var(--error)'; msg.textContent=d.error || t('ui_error'); }
        }
    } catch(e) { if (msg) { msg.style.color='var(--error)'; msg.textContent=String(e); } }
}

async function _skmTestSsh() {
    const host = document.getElementById('skm-test-host')?.value.trim();
    const res = document.getElementById('skm-test-result');
    if (!host || !res) return;
    res.style.display = 'block';
    res.style.background = 'rgba(0,0,0,.15)';
    res.style.color = 'var(--text-muted)';
    res.textContent = 'Testuji…';
    try {
        const r = await fetch('/api/system/ssh-test', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({host})
        });
        const d = await r.json();
        res.style.background = d.ok ? 'rgba(76,175,80,.1)' : 'rgba(220,53,69,.1)';
        res.style.color = d.ok ? '#4caf50' : 'var(--error)';
        res.textContent = (d.ok ? '✓ ' : '✗ ') + (d.output || '');
    } catch(e) {
        res.style.background = 'rgba(220,53,69,.1)';
        res.style.color = 'var(--error)';
        res.textContent = '✗ ' + String(e);
    }
}

async function _sshCfgSave() {
    const user = document.getElementById('ssh-cfg-user')?.value.trim();
    const jump = document.getElementById('ssh-cfg-jump')?.value.trim();
    const keypath = document.getElementById('ssh-cfg-keypath')?.value.trim();
    const msg = document.getElementById('ssh-key-msg');
    try {
        const r = await fetch('/api/system/ssh-config', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ssh_user: user, jump_host: jump, key_path: keypath})
        });
        const d = await r.json();
        if (msg) {
            msg.style.color = d.status === 'ok' ? 'var(--success)' : 'var(--error)';
            msg.textContent = d.status === 'ok' ? '✓ ' + t('mynotify_saved') : (d.error || t('ui_error'));
        }
    } catch(e) { if (msg) { msg.style.color = 'var(--error)'; msg.textContent = String(e); } }
}

function _sshKeyFromFile(input) {
    const file = input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = e => { document.getElementById('ssh-key-pem').value = e.target.result; };
    reader.readAsText(file);
}

async function _sshKeyUpload() {
    const pem = document.getElementById('ssh-key-pem')?.value.trim();
    const msg = document.getElementById('ssh-key-msg');
    if (!pem) { if (msg) { msg.style.color='var(--error)'; msg.textContent=t('ui_paste_key'); } return; }
    try {
        if (msg) { msg.style.color='var(--text-muted)'; msg.textContent=t('ui_uploading'); }
        const r = await fetch('/api/system/ssh-key', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({pem})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            if (msg) { msg.style.color='var(--success)'; msg.textContent=`✓ ${t('ui_key_uploaded')}: ${d.fingerprint}`; }
            document.getElementById('ssh-key-pem').value = '';
            if (d.pubkey) {
                document.getElementById('ssh-pubkey-text').textContent = d.pubkey;
                document.getElementById('ssh-pubkey-display').style.display = 'block';
            }
            // Refresh the info panel
            await openSshKeyManager();
        } else {
            if (msg) { msg.style.color='var(--error)'; msg.textContent=d.error || t('ui_error'); }
        }
    } catch(e) { if (msg) { msg.style.color='var(--error)'; msg.textContent=String(e); } }
}

function _cfgGet(id) { const el = document.getElementById(id); if (!el) return undefined; return el.type === 'checkbox' ? el.checked : el.value.trim(); }

// 206: Config restore
async function configRestore(input) {
    const msg = document.getElementById('cfg-restore-msg');
    const file = input.files[0];
    if (!file) return;
    if (!confirm(t('ui_config_replace_confirm', {name: file.name}))) { input.value = ''; return; }
    const fd = new FormData();
    fd.append('file', file);
    if (msg) { msg.style.color = 'var(--text-muted)'; msg.textContent = '⏳ ' + t('ui_uploading'); }
    try {
        const r = await fetch('/api/config/restore', {method: 'POST', body: fd});
        const d = await r.json();
        if (msg) {
            msg.style.color = d.status === 'ok' ? 'var(--success)' : 'var(--error)';
            msg.textContent = d.status === 'ok' ? '✅ ' + t('ui_restored') : `⚠ ${d.error || t('ui_error')}`;
        }
    } catch(e) {
        if (msg) { msg.style.color = 'var(--error)'; msg.textContent = `⚠ ${e}`; }
    }
    input.value = '';
}

async function saveSettings() {
    const msgEl = document.getElementById('settings-msg');
    msgEl.style.display = 'none';

    // Validation
    const numCtx = parseInt(_cfgGet('cfg-ollama-num-ctx'));
    const workerT = parseInt(_cfgGet('cfg-worker-threads'));
    if (isNaN(numCtx) || numCtx < 128) { _cfgShowMsg(msgEl, 'error', t('ui_num_ctx_min')); return; }
    if (isNaN(workerT) || workerT < 1) { _cfgShowMsg(msgEl, 'error', t('ui_worker_threads_min')); return; }

    const payload = {
        // Basic
        'instance_name':   _cfgGet('cfg-instance-name'),
        'worker_threads':  workerT,
        'log_dir':         _cfgGet('cfg-log-dir'),
        // AI
        'ollama_url':      _cfgGet('cfg-ollama-url'),
        'ollama_model':    _cfgGet('cfg-ollama-model'),
        'ollama_num_ctx':  numCtx,
        'auto_severity_enabled':  _cfgGet('cfg-auto-severity'),
        'auto_duplicate_enabled': _cfgGet('cfg-auto-duplicate'),
        // LDAP
        'ldap.enabled':  _cfgGet('cfg-ldap-enabled'),
        'ldap.host':     _cfgGet('cfg-ldap-host'),
        'ldap.port':     parseInt(_cfgGet('cfg-ldap-port')) || 389,
        'ldap.use_ssl':  _cfgGet('cfg-ldap-ssl'),
        'ldap.base_dn':  _cfgGet('cfg-ldap-basedn'),
        'ldap.bind_dn':  _cfgGet('cfg-ldap-binddn'),
    };

    // Only include password fields if non-empty
    const ldapPw = _cfgGet('cfg-ldap-bindpw');
    if (ldapPw) payload['ldap.bind_password'] = ldapPw;

    // 209: Issue expiry — build the dict only from non-empty values
    const expiryDict = {};
    ['infra','agent','security','root'].forEach(ch => {
        const v = parseInt(_cfgGet(`cfg-expiry-${ch}`));
        if (v > 0) expiryDict[ch] = v;
    });
    payload['issue_expiry_days'] = expiryDict;

    try {
        const r = await fetch('/api/config/update', {
            method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(payload)
        });
        const d = await r.json();
        if (d.status === 'ok' || d.status === 'warning') {
            _cfgShowMsg(msgEl, 'ok', d.status === 'ok' ? '✓ ' + t('mynotify_saved') : `⚠ ${t('ui_saved_in_memory')}: ${d.message || ''}`);
            // Restart after save
            if (document.getElementById('cfg-restart-after-save')?.checked) {
                msgEl.textContent += ' — restartuju…';
                fetch('/api/system/restart', {method:'POST'}).catch(()=>{});
                setTimeout(() => { msgEl.textContent += ' ' + t('ui_reload_5s'); }, 500);
                setTimeout(() => window.location.reload(), 6000);
            }
        } else {
            _cfgShowMsg(msgEl, 'error', d.message || t('settings_save_error'));
        }
    } catch(e) {
        _cfgShowMsg(msgEl, 'error', t('ui_network_error_detail', {msg: e}));
    }
}

function _cfgShowMsg(el, type, text) {
    el.style.display = 'block';
    el.style.background = type === 'ok' ? 'rgba(16,124,16,0.15)' : 'rgba(197,15,31,0.12)';
    el.style.color = type === 'ok' ? 'var(--success)' : 'var(--error)';
    el.style.border = type === 'ok' ? '1px solid rgba(16,124,16,0.3)' : '1px solid rgba(197,15,31,0.3)';
    el.textContent = text;
}

// ─── Unified Tools Modal (Monitoring & Tools) ───────────────────────────────

let _activeToolsTab = 'agent_health';
let _toolsTabLoaded = new Set();

function openToolsModal(tab = 'agent_health') {
    document.getElementById('tools-modal').style.display = 'flex';
    _tabDragRestoreOrder();
    switchToolsTab(tab);
}

// 133: Drag & drop reordering of Tools modal tabs
let _tabDragSrc = null;
function _tabDragInit() {
    const bar = document.getElementById('tools-tabs-bar');
    if (!bar || bar.dataset.dragInited) return;
    bar.dataset.dragInited = '1';
    bar.addEventListener('dragstart', e => {
        const btn = e.target.closest('.tools-tab');
        if (!btn) return;
        _tabDragSrc = btn;
        btn.style.opacity = '.5';
        e.dataTransfer.effectAllowed = 'move';
    });
    bar.addEventListener('dragend', e => {
        const btn = e.target.closest('.tools-tab');
        if (btn) btn.style.opacity = '';
        _tabDragSrc = null;
    });
    bar.addEventListener('dragover', e => {
        e.preventDefault();
        const btn = e.target.closest('.tools-tab');
        if (!btn || btn === _tabDragSrc) return;
        const rect = btn.getBoundingClientRect();
        const after = e.clientX > rect.left + rect.width / 2;
        bar.insertBefore(_tabDragSrc, after ? btn.nextSibling : btn);
    });
    bar.addEventListener('drop', e => {
        e.preventDefault();
        _tabDragSaveOrder();
    });
    // Make tabs draggable
    bar.querySelectorAll('.tools-tab').forEach(b => { b.draggable = true; b.style.cursor = 'grab'; });
}
function _tabDragSaveOrder() {
    const bar = document.getElementById('tools-tabs-bar');
    if (!bar) return;
    const order = [...bar.querySelectorAll('.tools-tab')].map(b => b.id.replace('tools-tab-', ''));
    localStorage.setItem('tools_tab_order', JSON.stringify(order));
}
function _tabDragRestoreOrder() {
    const bar = document.getElementById('tools-tabs-bar');
    if (!bar) return;
    _tabDragInit();
    const saved = localStorage.getItem('tools_tab_order');
    if (!saved) return;
    try {
        const order = JSON.parse(saved);
        order.forEach(id => {
            const btn = document.getElementById(`tools-tab-${id}`);
            if (btn) bar.appendChild(btn);
        });
    } catch(e) { /* ignore corrupt data */ }
}

let _toolsRefreshInterval = null;
function closeToolsModal() {
    document.getElementById('tools-modal').style.display = 'none';
    _toolsTabLoaded.clear();
    if (_timelineChart) { _timelineChart.destroy(); _timelineChart = null; }
    if (_toolsRefreshInterval) { clearInterval(_toolsRefreshInterval); _toolsRefreshInterval = null; }
}

function switchToolsTab(tab) {
    _activeToolsTab = tab;
    document.querySelectorAll('.tools-tab').forEach(b => b.classList.remove('active'));
    const btn = document.getElementById(`tools-tab-${tab}`);
    if (btn) btn.classList.add('active');
    document.querySelectorAll('[id^="tools-pane-"]').forEach(p => p.style.display = 'none');
    const pane = document.getElementById(`tools-pane-${tab}`);
    if (pane) pane.style.display = '';
    if (!_toolsTabLoaded.has(tab)) {
        _toolsTabLoaded.add(tab);
        if (tab === 'agent_health') {
            loadAgentHealth();
            if (_toolsRefreshInterval) clearInterval(_toolsRefreshInterval);
            _toolsRefreshInterval = setInterval(() => { if (_activeToolsTab === 'agent_health') loadAgentHealth(true); }, 30000);
        }
        else if (tab === 'timeline') loadTimeline(7);
        else if (tab === 'plugin_stats') loadPluginStats();
        else if (tab === 'maint') loadMaintRules();
        else if (tab === 'kb') _kbLoadFiles();
        else if (tab === 'issue_history') _ihSearch();
        else if (tab === 'suppress') _supLoad();
        else if (tab === 'fp') _fpLoadList();
        else if (tab === 'depgraph') _depGraphLoad();
        else if (tab === 'geomap') _geoMapLoad();
        else if (tab === 'wiki') _wikiLoad();
        // Inline panes (previously opened their own modals)
        else if (tab === 'heatmap') _toolsHeatmapLoad();
        else if (tab === 'graf') _toolsChartLoad();
        else if (tab === 'analytics') _toolsAnalyticsLoad();
        else if (tab === 'runbooks') _rbLoad();
        else if (tab === 'config_diff') _toolsConfigDiffLoad();
        else if (tab === 'topology') _toolsTopologyLoad();
        else if (tab === 'changelog') _toolsChangelogLoad();
        else if (tab === 'ai_trend') _toolsAiTrendLoad();
        else if (tab === 'capacity') { /* on-demand only */ }
        else if (tab === 'compare') { /* on-demand only */ }
        else if (tab === 'patterns') _toolsPatternsLoad();
        else if (tab === 'srovnat') _toolsCompareLoad();
    }
}

let _ihSearchTimer = null;
function _ihSearch() {
    clearTimeout(_ihSearchTimer);
    _ihSearchTimer = setTimeout(_ihLoad, 300);
}

async function _ihLoad() {
    const el = document.getElementById('ih-results');
    if (!el) return;
    const q = document.getElementById('ih-search')?.value.trim() || '';
    const days = document.getElementById('ih-days')?.value || '30';
    const channel = document.getElementById('ih-channel')?.value || '';
    el.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
    try {
        const params = new URLSearchParams({days, limit: 200});
        if (q) params.set('q', q);
        if (channel) params.set('channel', channel);
        const r = await fetch(`/api/issues/history?${params}`);
        const d = await r.json();
        const items = d.items || [];
        if (!items.length) { el.innerHTML = `<div style="color:var(--text-muted);padding:20px;text-align:center;">${t('ui_no_records')}</div>`; return; }
        const chColors = {security:'#f87171',infra:'#4da6ff',agent:'#28a745',root:'#ffc107'};
        el.innerHTML = items.map(i => {
            const col = chColors[(i.channel_type||'').toLowerCase()] || '#888';
            const isActive = i.issue_status === 'active';
            const ts = isActive
                ? fmtTs((i.last_seen||''))
                : fmtTs((i.resolved_at||''));
            const badge = isActive
                ? `<span style="background:#f87171;color:#fff;font-size:.68rem;padding:1px 5px;border-radius:3px;margin-left:5px;">${t('root_active_badge')}</span>`
                : `<span style="background:#28a745;color:#fff;font-size:.68rem;padding:1px 5px;border-radius:3px;margin-left:5px;">${t('ui_resolved_badge')}</span>`;
            return `<div style="border-left:3px solid ${col};padding:6px 10px;margin-bottom:5px;background:rgba(255,255,255,.02);border-radius:0 4px 4px 0;">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:2px;">
                    <span style="color:${col};font-weight:700;font-size:.75rem;">${(i.channel_type||'?').toUpperCase()}${badge}</span>
                    <span style="color:#666;font-size:.75rem;">${ts}</span>
                </div>
                <div style="color:var(--text-main);font-size:.83rem;"><b>${_escape(i.host||'?')}</b>: ${_escape((i.last_line||'').slice(0,120))}</div>
            </div>`;
        }).join('') + `<div style="color:#666;font-size:.78rem;margin-top:8px;text-align:right;">${t('ui_n_records', {n: items.length})}</div>`;
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</div>`;
    }
}

function loadPluginStats() {
    openPluginStatsModal(true);
}

// ── Tools modal inline pane loaders ──────────────────────────────────────────
async function _toolsHeatmapLoad() {
    const el = document.getElementById('tools-heatmap-body');
    if (!el) return;
    const days = parseInt(document.getElementById('heatmap-days-sel')?.value || 7);
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch(`/api/alerts/host_heatmap?days=${days}`);
        const d = await r.json();
        const data = d.data || {};

        // Description header
        const desc = `<div style="background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 14px;margin-bottom:12px;font-size:.82rem;color:var(--text-muted);line-height:1.5;">
            <i class="fa-solid fa-fire" style="color:#e25;margin-right:6px;"></i>
            ${t('ui_heatmap_desc')}
        </div>`;

        if (!Object.keys(data).length) { el.innerHTML = desc + '<div style="color:var(--text-muted);padding:20px;text-align:center;"><i class="fa-solid fa-check-circle" style="color:var(--success);"></i> ' + t('ui_no_alerts_period') + '</div>'; return; }

        const hosts = Object.keys(data).sort().slice(0, 25);
        const allDays = [...new Set(hosts.flatMap(h => Object.keys(data[h] || {})))].sort().slice(-days);
        const maxVal = Math.max(1, ...hosts.flatMap(h => Object.values(data[h] || {}).map(Number)));

        const CELL = 18, GAP = 3, LABEL_W = 130, PAD = 10;
        const cols = allDays.length;
        const rows = hosts.length;
        const W = LABEL_W + cols * (CELL + GAP) + PAD;
        const H = PAD + 24 + rows * (CELL + GAP) + PAD;

        el.innerHTML = desc + `<canvas id="heatmap-canvas" width="${W}" height="${H}" style="max-width:100%;display:block;"></canvas>
        <div style="display:flex;gap:12px;align-items:center;margin-top:8px;font-size:.72em;color:var(--text-muted);">
            <span>0</span>
            <div style="display:flex;gap:2px;">${[0,.15,.35,.6,.85,1].map(v=>`<span style="display:inline-block;width:14px;height:14px;border-radius:3px;background:rgba(220,53,69,${v===0?0.05:v});"></span>`).join('')}</div>
            <span>${maxVal}+</span>
        </div>`;

        const canvas = document.getElementById('heatmap-canvas');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const dpr = window.devicePixelRatio || 1;
        canvas.width = W * dpr; canvas.height = H * dpr;
        canvas.style.width = W + 'px'; canvas.style.height = H + 'px';
        ctx.scale(dpr, dpr);

        ctx.fillStyle = '#0f0f0f';
        ctx.fillRect(0, 0, W, H);

        // Header: day labels
        ctx.font = '9px monospace';
        ctx.fillStyle = '#666';
        ctx.textAlign = 'center';
        allDays.forEach((day, ci) => {
            const x = LABEL_W + ci * (CELL + GAP) + CELL / 2;
            if (ci % Math.max(1, Math.floor(cols / 8)) === 0)
                ctx.fillText(day.slice(5), x, PAD + 12);
        });

        // Rows: host + cells
        hosts.forEach((host, ri) => {
            const y = PAD + 24 + ri * (CELL + GAP);
            // Label
            ctx.font = '10px monospace';
            ctx.fillStyle = '#4da6ff';
            ctx.textAlign = 'right';
            ctx.fillText(host.length > 14 ? host.slice(0, 13) + '…' : host, LABEL_W - 6, y + CELL - 5);
            // Cells
            allDays.forEach((day, ci) => {
                const v = Number(data[host]?.[day] || 0);
                const intensity = v === 0 ? 0 : Math.min(1, 0.15 + (v / maxVal) * 0.85);
                ctx.fillStyle = v === 0 ? 'rgba(255,255,255,0.04)' : `rgba(220,53,69,${intensity})`;
                const x = LABEL_W + ci * (CELL + GAP);
                ctx.beginPath();
                ctx.roundRect(x, y, CELL, CELL, 3);
                ctx.fill();
                if (v > 0 && CELL > 14) {
                    ctx.fillStyle = intensity > 0.55 ? '#fff' : '#ddd';
                    ctx.font = '8px sans-serif';
                    ctx.textAlign = 'center';
                    ctx.fillText(v > 99 ? '99+' : String(v), x + CELL / 2, y + CELL - 4);
                }
            });
        });
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _toolsChartLoad() {
    const el = document.getElementById('tools-graf-body');
    if (!el) return;
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const pgR = await fetch('/api/plugins/graph').then(r=>r.json()).catch(()=>({nodes:[],edges:[]}));
        const nodes = pgR.nodes || [];
        const edges = pgR.edges || [];
        el.innerHTML = '<canvas id="graf-dep-canvas" style="width:100%;display:block;"></canvas>';
        _drawDepGraph(nodes, edges);
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _toolsConfigDiffLoad() {
    const el = document.getElementById('tools-configdiff-body');
    if (!el) return;
    // 333: Load config history for snapshot diff selector
    let histHtml = '';
    try {
        const hr = await fetch('/api/config/history');
        const hd = await hr.json();
        const hist = hd.history || [];
        if (hist.length >= 2) {
            const opts = hist.map(h => `<option value="${h.id}">#${h.id} ${fmtTs(h.timestamp)} ${h.hash?.slice(0,6)||''}</option>`).join('');
            histHtml = `<div style="display:flex;gap:8px;align-items:center;margin-bottom:8px;flex-wrap:wrap;">
                <select id="diff-from" style="padding:4px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.82em;">${opts}</select>
                <span style="color:var(--text-muted);">→</span>
                <select id="diff-to" style="padding:4px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.82em;">${opts}</select>
                <button onclick="_showSnapshotDiff()" style="padding:4px 10px;background:transparent;border:1px solid var(--accent);color:var(--accent);border-radius:4px;cursor:pointer;font-size:.82em;">${t('ui_snapshot_diff')}</button>
            </div>`;
        }
    } catch {}
    el.innerHTML = histHtml + '<div id="diff-result"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    const renderDiff = (diff) => {
        const lines = (diff||'').split('\n').map(l => {
            const c = l.startsWith('+') ? '#4caf50' : l.startsWith('-') ? '#f87171' : l.startsWith('@') ? '#ffc107' : 'var(--text-muted)';
            return `<div style="color:${c};font-family:monospace;font-size:.75em;white-space:pre;">${_escape(l)}</div>`;
        }).join('');
        return `<div style="background:rgba(0,0,0,.2);border:1px solid var(--border);border-radius:4px;padding:10px;max-height:360px;overflow-y:auto;">${lines}</div>`;
    };
    try {
        const r = await fetch('/api/config/diff');
        const d = await r.json();
        const result = document.getElementById('diff-result');
        if (result) result.innerHTML = d.has_diff ? renderDiff(d.diff) : '<div style="color:var(--success);padding:16px;"><i class="fa-solid fa-check-circle"></i> ' + t('ui_config_identical') + '</div>';
    } catch(e) { const r = document.getElementById('diff-result'); if (r) r.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</div>`; }
}

async function _showSnapshotDiff() {
    const from = document.getElementById('diff-from')?.value;
    const to   = document.getElementById('diff-to')?.value;
    const result = document.getElementById('diff-result');
    if (!from || !to || from === to) { if (result) result.innerHTML = '<span style="color:var(--error);">' + t('ui_pick_two_versions') + '</span>'; return; }
    if (result) result.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const r = await fetch(`/api/config/history/diff?from=${from}&to=${to}`);
        const d = await r.json();
        const lines = (d.diff||'').split('\n').map(l => {
            const c = l.startsWith('+') ? '#4caf50' : l.startsWith('-') ? '#f87171' : l.startsWith('@') ? '#ffc107' : 'var(--text-muted)';
            return `<div style="color:${c};font-family:monospace;font-size:.75em;white-space:pre;">${_escape(l)}</div>`;
        }).join('');
        if (result) result.innerHTML = d.has_diff
            ? `<div style="background:rgba(0,0,0,.2);border:1px solid var(--border);border-radius:4px;padding:10px;max-height:360px;overflow-y:auto;">${lines}</div>`
            : '<div style="color:var(--success);padding:8px;"><i class="fa-solid fa-check-circle"></i> ' + t('ui_snapshots_identical') + '</div>';
    } catch(e) { if (result) result.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</span>`; }
}

function _drawDepGraph(nodes, edges) {
    const cvs = document.getElementById('graf-dep-canvas');
    if (!cvs) return;

    // Collect unique items per column
    const logSet = new Set(), plugSet = new Set(), chanSet = new Set();
    edges.forEach(e => {
        if (e.from?.startsWith('log:')) logSet.add(e.from.replace('log:', ''));
        if (e.to?.startsWith('channel:')) chanSet.add(e.to.replace('channel:', ''));
    });
    nodes.filter(n => n.type === 'plugin').forEach(n => plugSet.add(n.id));

    const logs = [...logSet], plugs = [...plugSet], chans = [...chanSet];

    const ROW_H = 32, PAD = 16, COL_W = 200, GAP = 80;
    const rows = Math.max(logs.length, plugs.length, chans.length, 1);
    const W = COL_W * 3 + GAP * 2 + PAD * 2;
    const H = rows * ROW_H + PAD * 2 + 24;
    const dpr = window.devicePixelRatio || 1;
    cvs.width = W * dpr; cvs.height = H * dpr;
    cvs.style.width = W + 'px'; cvs.style.height = H + 'px';
    const ctx = cvs.getContext('2d');
    ctx.scale(dpr, dpr);

    const colX = [PAD, PAD + COL_W + GAP, PAD + (COL_W + GAP) * 2];
    const colColor = ['#28a745', '#0078d4', '#fd7e14'];
    const colLabel = [t('ui_log_source'), 'Plugin', t('channel')];
    const colItems = [logs, plugs, chans];
    const nodePos = [{}, {}, {}]; // colIdx → label → {x,y}

    // Column headers
    ctx.font = 'bold 11px monospace';
    colItems.forEach((items, ci) => {
        ctx.fillStyle = colColor[ci];
        ctx.fillText(colLabel[ci], colX[ci] + 4, PAD - 4);
    });

    // Draw nodes
    colItems.forEach((items, ci) => {
        items.forEach((label, ri) => {
            const x = colX[ci], y = PAD + 20 + ri * ROW_H;
            const bw = COL_W - 8, bh = 24;
            ctx.fillStyle = `rgba(${ci===0?'40,167,69':ci===1?'0,120,212':'253,126,20'},.12)`;
            ctx.strokeStyle = colColor[ci] + '66';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.roundRect(x, y, bw, bh, 4);
            ctx.fill(); ctx.stroke();
            ctx.fillStyle = ci===0?'#7dd399':ci===1?'#4da6ff':'#ffa94d';
            ctx.font = '10px monospace';
            const short = label.length > 22 ? label.slice(-22) : label;
            ctx.fillText(short, x + 6, y + 15);
            nodePos[ci][label] = {x: x + bw, y: y + 12};
        });
    });

    // Draw edges log→plugin
    edges.forEach(e => {
        if (!e.from?.startsWith('log:') || e.to?.startsWith('channel:')) return;
        const logLabel = e.from.replace('log:', '');
        const plugLabel = e.to;
        if (!nodePos[0][logLabel] || !nodePos[1][plugLabel]) return;
        const s = nodePos[0][logLabel], t = {x: colX[1], y: nodePos[1][plugLabel].y};
        ctx.strokeStyle = '#28a74544'; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.moveTo(s.x, s.y);
        const mx = (s.x + t.x) / 2;
        ctx.bezierCurveTo(mx, s.y, mx, t.y, t.x, t.y);
        ctx.stroke();
    });

    // Draw edges plugin→channel
    edges.forEach(e => {
        if (!e.to?.startsWith('channel:')) return;
        const plugLabel = e.from;
        const chanLabel = e.to.replace('channel:', '');
        if (!nodePos[1][plugLabel] || !nodePos[2][chanLabel]) return;
        const s = {x: colX[1] + COL_W - 8, y: nodePos[1][plugLabel].y};
        const t = {x: colX[2], y: nodePos[2][chanLabel].y};
        ctx.strokeStyle = '#fd7e1444'; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.moveTo(s.x, s.y);
        const mx = (s.x + t.x) / 2;
        ctx.bezierCurveTo(mx, s.y, mx, t.y, t.x, t.y);
        ctx.stroke();
    });

    if (!logs.length && !plugs.length) {
        ctx.fillStyle = '#666'; ctx.font = '12px sans-serif';
        ctx.fillText(t('ui_no_graph_data'), PAD, H / 2);
    }
}

async function _depGraphLoad() {
    const cvs = document.getElementById('depgraph-canvas');
    const legend = document.getElementById('depgraph-legend');
    if (!cvs) return;
    cvs.style.display = 'block';

    // Fetch all active issues with depends_on
    let issues = [];
    try {
        const r = await fetch('/api/issues/with_deps');
        const d = await r.json();
        issues = d.issues || [];
    } catch(e) { }

    // Also collect all issues referenced as dependencies
    const allKeys = new Set();
    const depMap = {}; // key → [dep_key, ...]
    const keyInfo = {};

    issues.forEach(i => {
        allKeys.add(i.key);
        keyInfo[i.key] = i;
        const deps = Array.isArray(i.depends_on) ? i.depends_on : [];
        if (deps.length) depMap[i.key] = deps;
        deps.forEach(d => allKeys.add(d));
    });

    if (!allKeys.size) {
        const ctx = cvs.getContext('2d');
        cvs.width = 400; cvs.height = 80;
        cvs.style.width = '100%'; cvs.style.height = '80px';
        ctx.fillStyle = '#666'; ctx.font = '13px sans-serif';
        ctx.fillText(t('ui_no_deps'), 20, 44);
        if (legend) legend.textContent = '';
        return;
    }

    // Layout: force-directed simple grid
    const nodes = [...allKeys].map((k, idx) => ({
        key: k, info: keyInfo[k] || null,
        x: 80 + (idx % 5) * 150, y: 60 + Math.floor(idx / 5) * 90
    }));
    const nodeMap = Object.fromEntries(nodes.map(n => [n.key, n]));

    const W = Math.max(500, nodes.length * 60);
    const H = Math.max(200, Math.ceil(nodes.length / 5) * 100 + 60);
    const dpr = window.devicePixelRatio || 1;
    cvs.width = W * dpr; cvs.height = H * dpr;
    cvs.style.width = W + 'px'; cvs.style.height = H + 'px';
    const ctx = cvs.getContext('2d');
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    const statusColor = {active:'#dc3545', acknowledged:'#ffc107', validating:'#0078d4', resolved:'#28a745'};

    // Draw edges
    ctx.lineWidth = 1.5;
    Object.entries(depMap).forEach(([fromKey, deps]) => {
        const from = nodeMap[fromKey];
        if (!from) return;
        deps.forEach(toKey => {
            const to = nodeMap[toKey];
            if (!to) return;
            ctx.strokeStyle = 'rgba(0,120,212,.45)';
            ctx.beginPath();
            ctx.moveTo(from.x, from.y);
            // Bezier curve
            const mx = (from.x + to.x) / 2, my = (from.y + to.y) / 2 - 20;
            ctx.quadraticCurveTo(mx, my, to.x, to.y);
            ctx.stroke();
            // Arrowhead
            const angle = Math.atan2(to.y - my, to.x - mx);
            ctx.fillStyle = 'rgba(0,120,212,.7)';
            ctx.beginPath();
            ctx.moveTo(to.x, to.y);
            ctx.lineTo(to.x - 9 * Math.cos(angle - 0.4), to.y - 9 * Math.sin(angle - 0.4));
            ctx.lineTo(to.x - 9 * Math.cos(angle + 0.4), to.y - 9 * Math.sin(angle + 0.4));
            ctx.closePath(); ctx.fill();
        });
    });

    // Draw nodes
    nodes.forEach(n => {
        const col = n.info ? (statusColor[n.info.status] || '#888') : '#555';
        const label = n.info ? `${(n.info.host||'?').substring(0,12)}` : n.key.substring(0,10)+'…';
        const plugin = n.info ? (n.info.plugin_name || '').substring(0,10) : '';

        ctx.fillStyle = col + '22';
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.roundRect(n.x - 55, n.y - 18, 110, 36, 6);
        ctx.fill(); ctx.stroke();

        ctx.fillStyle = col;
        ctx.font = 'bold 10px monospace';
        ctx.textAlign = 'center';
        ctx.fillText(label, n.x, n.y - 4);
        ctx.fillStyle = '#888';
        ctx.font = '9px monospace';
        ctx.fillText(plugin, n.x, n.y + 10);
    });
    ctx.textAlign = 'left';

    if (legend) legend.textContent = `${allKeys.size} issues • ${t('ui_n_deps', {n: Object.values(depMap).flat().length})}`;
}

let _leafletMap = null;

async function _geoMapLoad(forceReload) {
    const container = document.getElementById('geomap-container');
    const legend = document.getElementById('geomap-legend');
    if (!container) return;

    // Load Leaflet CSS + JS once
    if (!document.getElementById('leaflet-css')) {
        const lnk = document.createElement('link');
        lnk.id = 'leaflet-css'; lnk.rel = 'stylesheet';
        lnk.href = '/static/vendor/leaflet-1.9.4.css';
        document.head.appendChild(lnk);
    }
    const _initMap = () => {
        const mapDiv = document.createElement('div');
        mapDiv.id = 'leaflet-map-div';
        mapDiv.style.cssText = 'width:100%;height:100%;';
        container.innerHTML = '';
        container.appendChild(mapDiv);

        _leafletMap = L.map('leaflet-map-div', {zoomControl: true, maxZoom: 8}).setView([30, 10], 2);
        // The background is the bundled country outline (Natural Earth) — no tiles
        // from foreign servers, the browser does not go anywhere outside Sentinel.
        fetch('/static/vendor/world-countries.geojson')
            .then(r => r.ok ? r.json() : null)
            .then(geo => {
                if (!geo || !_leafletMap) return;
                const css = getComputedStyle(document.documentElement);
                L.geoJSON(geo, {
                    interactive: false,
                    style: {
                        color: css.getPropertyValue('--border').trim() || '#888',
                        weight: 0.7,
                        fillColor: css.getPropertyValue('--card-bg').trim() || '#ddd',
                        fillOpacity: 1,
                    },
                }).addTo(_leafletMap).bringToBack();
            })
            .catch(() => {});
        return _leafletMap;
    };

    const _doLoad = async () => {
        if (forceReload && _leafletMap) {
            _leafletMap.eachLayer(l => { if (l instanceof L.Marker) _leafletMap.removeLayer(l); });
        }
        const map = _leafletMap || _initMap();

        try {
            const r = await fetch('/api/agents/geomap');
            const d = await r.json();
            const agents = d.agents || [];
            const placed = [], noGeo = [];

            agents.forEach(ag => {
                if (ag.geo && ag.geo.lat != null) {
                    placed.push(ag);
                    const color = ag.status === 'ONLINE' ? '#107c10' : '#c50f1f';
                    const icon = L.divIcon({
                        className: '',
                        html: `<div style="width:14px;height:14px;border-radius:50%;background:${color};border:2px solid #fff;box-shadow:0 1px 4px rgba(0,0,0,.5);"></div>`,
                        iconSize: [14, 14], iconAnchor: [7, 7]
                    });
                    L.marker([ag.geo.lat, ag.geo.lon], {icon})
                        .bindPopup(`<b>${_escape(ag.hostname)}</b><br>${_escape(ag.geo.city||'')}, ${_escape(ag.geo.country||'')}<br>IP: ${_escape(ag.ip||'—')}<br>${t('int_status')}: ${_escape(ag.status)}`)
                        .addTo(map);
                } else {
                    noGeo.push(ag);
                }
            });

            if (legend) {
                legend.innerHTML = `
                    <span><i class="fa-solid fa-circle" style="color:#107c10;font-size:.7em;"></i> Online (${agents.filter(a=>a.status==='ONLINE').length})</span>
                    <span><i class="fa-solid fa-circle" style="color:#c50f1f;font-size:.7em;"></i> Offline (${agents.filter(a=>a.status!=='ONLINE').length})</span>
                    <span style="color:#555;">Geo: ${placed.length} • Bez geo: ${noGeo.length}${noGeo.length?(' ('+noGeo.map(a=>a.hostname).slice(0,4).join(', ')+(noGeo.length>4?'…':'')+')'):''}</span>`;
            }
        } catch(e) {
            if (legend) legend.textContent = `${t('ui_error')}: ${e}`;
        }
    };

    if (typeof L === 'undefined') {
        const script = document.createElement('script');
        script.src = '/static/vendor/leaflet-1.9.4.js';
        script.onload = _doLoad;
        document.head.appendChild(script);
    } else {
        await _doLoad();
    }

    // Invalidate size after render (Leaflet needs this when container was hidden)
    setTimeout(() => { if (_leafletMap) _leafletMap.invalidateSize(); }, 200);
}

async function _toolsTopologyLoad() {
    const el = document.getElementById('tools-topology-body');
    if (!el) return;
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/topology/data');
        const d = await r.json();
        _renderTopologyCanvas(el, d.nodes || [], d.edges || [], d.updated_at);
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

function _renderTopologyCanvas(container, nodes, edges, updatedAt) {
    if (!nodes.length) {
        container.innerHTML = '<div style="color:var(--text-muted);padding:16px;">' + t('ui_no_topology') + '</div>';
        return;
    }

    // Build adjacency for force-directed layout
    const W = container.clientWidth || 700, H = 420;
    const dpr = window.devicePixelRatio || 1;

    // Assign initial positions — groups in center, agents around them
    const nodeMap = {};
    const groups = nodes.filter(n => n.type === 'group');
    const agentNodes = nodes.filter(n => n.type === 'agent');
    const otherNodes = nodes.filter(n => n.type !== 'group' && n.type !== 'agent');

    const cx = W / 2, cy = H / 2;
    const grpR = Math.min(cx, cy) * 0.5;
    const agR  = Math.min(cx, cy) * 0.85;

    groups.forEach((n, i) => {
        const a = (2 * Math.PI * i) / Math.max(groups.length, 1) - Math.PI / 2;
        n.x = cx + grpR * Math.cos(a);
        n.y = cy + grpR * Math.sin(a);
        n.vx = 0; n.vy = 0;
        nodeMap[n.id] = n;
    });
    // Group agents around their group node
    const agentsByGroup = {};
    agentNodes.forEach(n => {
        const grpId = `__grp_${n.group}`;
        if (!agentsByGroup[grpId]) agentsByGroup[grpId] = [];
        agentsByGroup[grpId].push(n);
    });
    Object.entries(agentsByGroup).forEach(([grpId, ags]) => {
        const grpNode = nodeMap[grpId];
        const r = 80 + ags.length * 10;
        ags.forEach((n, i) => {
            const a = (2 * Math.PI * i) / ags.length + (grpNode ? Math.atan2(grpNode.y - cy, grpNode.x - cx) : 0);
            n.x = (grpNode ? grpNode.x : cx) + r * Math.cos(a);
            n.y = (grpNode ? grpNode.y : cy) + r * Math.sin(a);
            n.vx = 0; n.vy = 0;
            nodeMap[n.id] = n;
        });
    });
    otherNodes.forEach((n, i) => {
        n.x = 60 + (i % 6) * 110; n.y = H - 50;
        n.vx = 0; n.vy = 0;
        nodeMap[n.id] = n;
    });

    // Force-directed simulation (simple, 50 iterations)
    const K = 60; // spring length
    for (let iter = 0; iter < 50; iter++) {
        const allN = nodes.filter(n => nodeMap[n.id]);
        // Repulsion
        for (let i = 0; i < allN.length; i++) {
            for (let j = i + 1; j < allN.length; j++) {
                const a = allN[i], b = allN[j];
                const dx = b.x - a.x, dy = b.y - a.y;
                const dist = Math.sqrt(dx * dx + dy * dy) || 1;
                const f = Math.min(3000 / (dist * dist), 8);
                a.vx -= f * dx / dist; a.vy -= f * dy / dist;
                b.vx += f * dx / dist; b.vy += f * dy / dist;
            }
        }
        // Attraction along edges
        edges.forEach(e => {
            const a = nodeMap[e.from], b = nodeMap[e.to];
            if (!a || !b) return;
            const dx = b.x - a.x, dy = b.y - a.y;
            const dist = Math.sqrt(dx * dx + dy * dy) || 1;
            const f = (dist - K) * 0.05;
            a.vx += f * dx / dist; a.vy += f * dy / dist;
            b.vx -= f * dx / dist; b.vy -= f * dy / dist;
        });
        // Center gravity
        nodes.forEach(n => {
            if (!nodeMap[n.id]) return;
            n.vx += (cx - n.x) * 0.005;
            n.vy += (cy - n.y) * 0.005;
            n.x += n.vx * 0.5; n.y += n.vy * 0.5;
            n.vx *= 0.7; n.vy *= 0.7;
            n.x = Math.max(55, Math.min(W - 55, n.x));
            n.y = Math.max(30, Math.min(H - 25, n.y));
        });
    }

    // Render
    const cvs = document.createElement('canvas');
    cvs.width = W * dpr; cvs.height = H * dpr;
    cvs.style.cssText = `width:${W}px;height:${H}px;display:block;border:1px solid var(--border);border-radius:4px;background:#0e0e0e;`;
    const ctx = cvs.getContext('2d');
    ctx.scale(dpr, dpr);

    const nodeColor = n => {
        if (n.type === 'group') return '#0078d4';
        if (n.type === 'manual') return '#6f42c1';
        if (n.type === 'snmp') return '#fd7e14';
        return n.status === 'ONLINE' ? '#107c10' : n.status === 'UNKNOWN' ? '#555' : '#c50f1f';
    };
    const edgeColor = src => src === 'manual' ? '#6f42c1' : src === 'snmp_cdp' ? '#fd7e14' : src === 'snmp_lldp' ? '#ffc107' : 'rgba(0,120,212,.35)';

    // Draw edges
    edges.forEach(e => {
        const a = nodeMap[e.from], b = nodeMap[e.to];
        if (!a || !b) return;
        ctx.strokeStyle = edgeColor(e.source);
        ctx.lineWidth = e.source === 'manual' ? 2 : 1;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        if (e.label) {
            ctx.fillStyle = '#666'; ctx.font = '8px monospace'; ctx.textAlign = 'center';
            ctx.fillText(e.label.substring(0, 12), (a.x + b.x) / 2, (a.y + b.y) / 2 - 3);
        }
    });

    // Draw nodes
    nodes.forEach(n => {
        if (!nodeMap[n.id]) return;
        const col = nodeColor(n);
        const r = n.type === 'group' ? 18 : 12;
        ctx.fillStyle = col + '22';
        ctx.strokeStyle = col;
        ctx.lineWidth = n.type === 'group' ? 2 : 1.5;
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 2 * Math.PI); ctx.fill(); ctx.stroke();
        // Icon
        ctx.fillStyle = col;
        ctx.font = `${n.type === 'group' ? 11 : 9}px monospace`;
        ctx.textAlign = 'center';
        const icon = n.type === 'group' ? '⬡' : n.type === 'manual' ? '◆' : '●';
        ctx.fillText(icon, n.x, n.y + 4);
        // Label
        ctx.fillStyle = '#ccc'; ctx.font = '9px sans-serif'; ctx.textAlign = 'center';
        const lbl = n.label.length > 14 ? n.label.substring(0, 13) + '…' : n.label;
        ctx.fillText(lbl, n.x, n.y + r + 11);
        if (n.ip) { ctx.fillStyle = '#555'; ctx.font = '8px monospace'; ctx.fillText(n.ip, n.x, n.y + r + 20); }
    });
    ctx.textAlign = 'left';

    // Legend
    const legend = document.createElement('div');
    legend.style.cssText = 'font-size:.73em;color:var(--text-muted);margin-top:6px;display:flex;flex-wrap:wrap;gap:10px;';
    legend.innerHTML = [
        ['#107c10','● Agent ONLINE'], ['#c50f1f','● Agent OFFLINE'],
        ['#0078d4','⬡ ' + t('ui_group')], ['#6f42c1','◆ ' + t('ui_manual')],
        ['#fd7e14','◆ SNMP/CDP'], ['#ffc107','◆ SNMP/LLDP'],
    ].map(([c,l]) => `<span><i style="color:${c};margin-right:3px;">${l.charAt(0)}</i>${l.substring(1)}</span>`).join('');

    const info = document.createElement('div');
    info.style.cssText = 'font-size:.72em;color:#555;margin-top:3px;';
    info.textContent = `${t('ui_topo_info', {n: nodes.length, e: edges.length})}${updatedAt ? ' • ' + updatedAt.substring(0,16) + ' UTC' : ''}`;

    container.innerHTML = '';
    container.appendChild(cvs);
    container.appendChild(legend);
    container.appendChild(info);

    // Reload button
    const reloadBtn = document.createElement('button');
    reloadBtn.style.cssText = 'position:absolute;top:6px;right:6px;background:transparent;border:1px solid var(--border);color:var(--text-muted);padding:3px 8px;border-radius:4px;cursor:pointer;font-size:.75em;';
    reloadBtn.innerHTML = '<i class="fa-solid fa-rotate"></i>';
    reloadBtn.onclick = () => { _toolsTabLoaded.delete('topology'); _toolsTopologyLoad(); };
    container.style.position = 'relative';
    container.appendChild(reloadBtn);
}

async function _toolsChangelogLoad() {
    const el = document.getElementById('tools-changelog-body');
    if (!el) return;
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/changelog?limit=30');
        const d = await r.json();
        const commits = d.commits || [];
        el.innerHTML = commits.map(c => `<div style="padding:7px 0;border-bottom:1px solid var(--border);font-size:.83em;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
                <code style="color:var(--accent);font-size:.85em;">${_escape(c.short)}</code>
                <span style="color:var(--text-muted);font-size:.8em;">${_escape(c.when)}</span>
            </div>
            <div style="color:var(--text-main);margin-top:2px;">${_escape(c.subject)}</div>
        </div>`).join('') || '<div style="color:var(--text-muted);">' + t('ui_no_records') + '</div>';
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _toolsAiTrendLoad() {
    const el = document.getElementById('tools-ai-trend-body');
    if (!el) return;
    const days = document.getElementById('trend-days-sel')?.value || 7;
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('ui_ai_analyzing_trends') + '</div>';
    _toolsTabLoaded.delete('ai_trend'); // allow reload
    try {
        const r = await fetch('/api/analyze/trend_report', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({days: parseInt(days)})});
        const d = await r.json();
        el.innerHTML = d.reply || `<div style="color:var(--error);">${d.error||'?'}</div>`;
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _loadCompare() {
    const metric = document.getElementById('cmp-metric')?.value.trim();
    const bLen = parseInt(document.getElementById('cmp-b-len')?.value || 24);
    const bEnd = parseInt(document.getElementById('cmp-b-end')?.value || 48);
    const cLen = parseInt(document.getElementById('cmp-c-len')?.value || 24);
    const el = document.getElementById('cmp-result');
    if (!metric || !el) return;
    el.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const r = await fetch('/api/telemetry/compare', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({metric, baseline_hours: bEnd, baseline_len: bLen, current_hours: 0, current_len: cLen}),
        });
        const d = await r.json();
        if (d.error) { el.innerHTML = `<span style="color:var(--error);">${_escape(d.error)}</span>`; return; }
        const arrow = d.pct > 0 ? '↑' : d.pct < 0 ? '↓' : '→';
        const col = d.pct > 10 ? 'var(--error)' : d.pct < -10 ? 'var(--success)' : 'var(--text-muted)';
        el.innerHTML = `
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:6px;">
                <div style="padding:8px;background:rgba(255,255,255,.03);border-radius:4px;text-align:center;">
                    <div style="font-size:.72em;color:var(--text-muted);">Baseline (A)</div>
                    <div style="font-size:1.1em;font-weight:700;">${d.baseline.avg ?? '—'}</div>
                    <div style="font-size:.72em;color:var(--text-muted);">min ${d.baseline.min??'—'} / max ${d.baseline.max??'—'}</div>
                </div>
                <div style="padding:8px;background:rgba(255,255,255,.03);border-radius:4px;text-align:center;">
                    <div style="font-size:.72em;color:var(--text-muted);">${t('ui_current_b')}</div>
                    <div style="font-size:1.1em;font-weight:700;">${d.current.avg ?? '—'}</div>
                    <div style="font-size:.72em;color:var(--text-muted);">min ${d.current.min??'—'} / max ${d.current.max??'—'}</div>
                </div>
            </div>
            ${d.pct !== null ? `<div style="text-align:center;font-size:1em;color:${col};font-weight:700;">${arrow} ${Math.abs(d.pct)}% ${t('ui_vs_baseline')}</div>` : ''}`;
    } catch(e) {
        el.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</span>`;
    }
}

async function _loadCapacityForecast() {
    const el = document.getElementById('cap-forecast');
    const days = document.getElementById('cap-days-sel')?.value || 3;
    if (!el) return;
    el.style.display = 'block';
    el.innerHTML = '<div style="text-align:center;padding:12px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i> ' + t('ui_computing_trends') + '</div>';
    try {
        const r = await fetch(`/api/predictions/capacity?days=${days}`);
        const d = await r.json();
        const preds = d.predictions || [];
        if (!preds.length) {
            el.innerHTML = '<div style="color:var(--text-muted);font-size:.82em;padding:8px;">' + t('ui_no_capacity_data') + '</div>';
            return;
        }
        const statusColor = {critical:'var(--error,#dc3545)', warning:'var(--warning,#fa8231)', ok:'var(--success,#28a745)'};
        el.innerHTML = `<div style="font-size:.78em;color:var(--accent);text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px;font-weight:700;">
            <i class="fa-solid fa-chart-line"></i> ${t('ui_capacity_forecast', {n: days})}
        </div>` + preds.filter(p => p.ttc_hours !== null || p.change_per_h !== 0).map(p => {
            const col = statusColor[p.status] || '#aaa';
            const ttcStr = p.ttc_hours != null
                ? (p.ttc_hours < 24 ? `${p.ttc_hours}h` : t('ui_n_days', {n: (p.ttc_hours/24).toFixed(1)}))
                : '—';
            const arrow = p.change_per_h > 0 ? '↑' : p.change_per_h < 0 ? '↓' : '→';
            return `<div style="display:flex;align-items:center;gap:10px;padding:5px 8px;margin-bottom:3px;background:rgba(255,255,255,.02);border-radius:4px;border-left:3px solid ${col};">
                <span style="flex:1;font-size:.82em;font-family:monospace;color:var(--text-main);">${_escape(p.category)}/${_escape(p.metric)}</span>
                <span style="font-size:.8em;color:var(--text-muted);">${t('ui_currently')} <b>${p.current}</b></span>
                <span style="font-size:.8em;color:${p.change_per_h>0?'var(--error)':'var(--success)'};">${arrow} ${Math.abs(p.change_per_h)}/h</span>
                ${p.ttc_hours != null ? `<span style="font-size:.8em;color:${col};font-weight:600;">TTL: ${ttcStr}</span>` : ''}
            </div>`;
        }).join('');
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error);font-size:.82em;">${t('ui_error')}: ${_escape(e.message)}</div>`;
    }
}

async function _loadCapacityPlan() {
    const body = document.getElementById('cap-body');
    const btn  = document.getElementById('cap-run-btn');
    const days = parseInt(document.getElementById('cap-days-sel')?.value || 7);
    if (!body) return;
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-lg"></i><br>' + t('ui_ai_analyzing_telemetry') + '</div>';
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Analyzuji…'; }
    try {
        const r = await fetch('/api/reports/capacity_plan', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({days}),
        });
        const d = await r.json();
        if (d.error) { body.innerHTML = `<div style="color:var(--error);padding:16px;">${_escape(d.error)}</div>`; return; }
        if (!d.report) { body.innerHTML = `<div style="color:var(--text-muted);padding:16px;">${_escape(d.message || t('ui_no_data'))}</div>`; return; }

        const priorityColor = {high: 'var(--error,#dc3545)', medium: 'var(--warning,#fa8231)', low: 'var(--success,#28a745)'};
        const blocks = d.blocks || [];
        const blocksHtml = blocks.length ? blocks.map(b => {
            const pri = (b.priority || 'medium').toLowerCase();
            const col = priorityColor[pri] || '#aaa';
            return `<div style="border-left:3px solid ${col};padding:10px 14px;margin-bottom:8px;background:rgba(255,255,255,.02);border-radius:0 6px 6px 0;">
                <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
                    <b style="font-family:monospace;color:var(--accent);">${_escape(b.host||'?')}</b>
                    <span style="font-size:.72em;padding:1px 6px;border-radius:8px;background:${col}22;color:${col};font-weight:700;text-transform:uppercase;">${_escape(pri)}</span>
                </div>
                <div style="font-size:.83em;color:var(--error);margin-bottom:3px;"><i class="fa-solid fa-triangle-exclamation"></i> ${_escape(b.problem||'')}</div>
                <div style="font-size:.83em;color:var(--text-main);"><i class="fa-solid fa-arrow-right" style="color:var(--success);"></i> ${_escape(b.recommendation||'')}</div>
            </div>`;
        }).join('') : '';

        body.innerHTML = `
            <div style="font-size:.78em;color:var(--text-muted);margin-bottom:12px;">
                ${t('ui_analyzed_hosts', {n: d.hosts_analyzed, d: d.days})}
            </div>
            ${blocksHtml}
            <details style="margin-top:12px;">
                <summary style="cursor:pointer;font-size:.8em;color:var(--text-muted);">${t('ui_full_ai_output')}</summary>
                <pre style="font-size:.78em;color:var(--text-muted);white-space:pre-wrap;margin-top:8px;padding:10px;background:var(--panel);border-radius:4px;">${_escape(d.report)}</pre>
            </details>`;
    } catch(e) {
        body.innerHTML = `<div style="color:var(--error);padding:16px;">${t('ui_error')}: ${_escape(e.message)}</div>`;
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> ' + t('ui_run_ai_analysis'); }
    }
}

async function _toolsPatternsLoad() {
    const el = document.getElementById('tools-patterns-body');
    if (!el) return;
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const [pr, logR] = await Promise.all([
            fetch('/api/patterns').then(r=>r.json()).catch(()=>({patterns:[]})),
            // the endpoint is /api/logs/list and returns {files: [...]}; '/api/logs'
            // returned 404 → the catch swallowed the error and the log select stayed empty
            fetch('/api/logs/list').then(r=>r.ok?r.json():{files:[]}).catch(()=>({files:[]})),
        ]);
        const patterns = pr.patterns || [];
        const logs = (logR.files||logR.logs||[]).map(l=>l.name||l).filter(Boolean);
        const channelOpts = ['infra','security','agent','root'].map(c=>`<option value="${c}">${c}</option>`).join('');
        const patRows = patterns.length
            ? patterns.map(p => `<tr style="border-bottom:1px solid var(--border);">
                <td style="padding:6px 8px;"><span style="color:${p.enabled?'var(--success)':'var(--text-muted)'};">●</span></td>
                <td style="padding:6px 8px;font-weight:600;font-size:.83em;">${_escape(p.name)}</td>
                <td style="padding:6px 8px;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"><code style="color:var(--accent);font-size:.8em;">${_escape(p.pattern)}</code></td>
                <td style="padding:6px 8px;font-size:.8em;color:var(--text-muted);">${_escape(p.channel||'')}</td>
                <td style="padding:6px 8px;text-align:center;">
                    <i class="fa-solid fa-toggle-${p.enabled?'on':'off'}" style="cursor:pointer;color:${p.enabled?'var(--accent)':'var(--text-muted)'};margin-right:8px;" onclick="_ptToggle(${p.id})"></i>
                    <i class="fa-solid fa-trash" style="cursor:pointer;color:var(--error);" onclick="_ptDelete(${p.id})"></i>
                </td>
            </tr>`).join('')
            : `<tr><td colspan="5" style="padding:14px;text-align:center;color:var(--text-muted);font-size:.85em;">${t('ui_no_custom_patterns')}</td></tr>`;
        el.innerHTML = `
        <div style="margin-bottom:14px;padding:12px;background:var(--panel);border:1px solid var(--border);border-radius:6px;">
            <div style="font-size:.78em;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--accent);margin-bottom:10px;"><i class="fa-solid fa-plus"></i> ${t('ui_new_pattern')}</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
                <div style="flex:1;min-width:120px;"><label style="display:block;font-size:.75em;color:var(--text-muted);margin-bottom:3px;">${t('name_label')}</label>
                    <input id="pt-name" type="text" placeholder="disk_full" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.83em;box-sizing:border-box;"></div>
                <div style="flex:2;min-width:180px;"><label style="display:block;font-size:.75em;color:var(--text-muted);margin-bottom:3px;">Regex pattern</label>
                    <input id="pt-pattern" type="text" placeholder="disk.*full|no space" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-family:monospace;font-size:.83em;box-sizing:border-box;"></div>
                <div style="flex:1;min-width:120px;"><label style="display:block;font-size:.75em;color:var(--text-muted);margin-bottom:3px;">Plugin</label>
                    <input id="pt-plugin" type="text" placeholder="storage_detector" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.83em;box-sizing:border-box;"></div>
                <div style="min-width:100px;"><label style="display:block;font-size:.75em;color:var(--text-muted);margin-bottom:3px;">${t('channel')}</label>
                    <select id="pt-channel" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.83em;">${channelOpts}</select></div>
                <div style="min-width:90px;"><label style="display:block;font-size:.75em;color:var(--text-muted);margin-bottom:3px;">${t('ui_severity')}</label>
                    <select id="pt-severity" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.83em;">
                        <option value="low">low</option><option value="medium" selected>medium</option><option value="high">high</option><option value="critical">critical</option></select></div>
                <div><label style="display:block;font-size:.75em;color:transparent;margin-bottom:3px;">-</label>
                    <button onclick="_ptAdd()" style="padding:7px 16px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.83em;white-space:nowrap;"><i class="fa-solid fa-plus"></i> ${t('comments_add_btn')}</button></div>
            </div>
            <div id="pt-test-area" style="margin-top:8px;display:flex;gap:8px;align-items:center;">
                <input id="pt-test-input" type="text" placeholder="${t('ui_test_log_line_ph')}" style="flex:1;padding:6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.8em;font-family:monospace;">
                <button onclick="_ptTest()" style="padding:6px 12px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.8em;"><i class="fa-solid fa-vial"></i> Test</button>
                <span id="pt-test-result" style="font-size:.8em;"></span>
            </div>
        </div>
        <table style="width:100%;border-collapse:collapse;font-size:.85em;">
            <thead><tr style="border-bottom:2px solid var(--border);color:var(--text-muted);font-size:.8em;">
                <th style="padding:5px 8px;width:30px;"></th>
                <th style="padding:5px 8px;text-align:left;">${t('name_label')}</th>
                <th style="padding:5px 8px;text-align:left;">Pattern</th>
                <th style="padding:5px 8px;text-align:left;">${t('channel')}</th>
                <th style="padding:5px 8px;text-align:center;">${t('actions_col')}</th>
            </tr></thead>
            <tbody>${patRows}</tbody>
        </table>`;
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _ptAdd() {
    const name = document.getElementById('pt-name')?.value.trim();
    const pattern = document.getElementById('pt-pattern')?.value.trim();
    const channel = document.getElementById('pt-channel')?.value || 'infra';
    const severity = document.getElementById('pt-severity')?.value || 'medium';
    // the backend (routes/system.py) requires a non-empty 'plugin' — a missing field
    // meant that adding a pattern from Tools always ended with HTTP 400
    const plugin = document.getElementById('pt-plugin')?.value.trim();
    if (!name || !pattern || !plugin) { _uiAlert(t('ui_fill_name_plugin_pattern')); return; }
    try {
        const r = await fetch('/api/patterns', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name, plugin, pattern, channel, severity, enabled: true})});
        const d = await r.json();
        if (d.status === 'ok') { _toolsTabLoaded.delete('patterns'); _toolsPatternsLoad(); }
        else _uiAlert(d.error || d.message || t('ui_error'));   // the backend returns 'error', not 'message'
    } catch(e) { _uiAlert(e.message); }
}

async function _ptToggle(id) {
    await fetch(`/api/patterns/${id}/toggle`, {method:'POST'});
    _toolsTabLoaded.delete('patterns'); _toolsPatternsLoad();
}

async function _ptDelete(id) {
    if (!confirm(t('ui_delete_pattern_confirm'))) return;
    await fetch(`/api/patterns/${id}`, {method:'DELETE'});
    _toolsTabLoaded.delete('patterns'); _toolsPatternsLoad();
}

function _ptTest() {
    const line = document.getElementById('pt-test-input')?.value || '';
    const pattern = document.getElementById('pt-pattern')?.value || '';
    const res = document.getElementById('pt-test-result');
    if (!pattern || !line) { res.innerHTML = ''; return; }
    try {
        const rx = new RegExp(pattern, 'i');
        const match = rx.test(line);
        res.innerHTML = match
            ? `<span style="color:var(--success);"><i class="fa-solid fa-check"></i> ${t('ui_match')}</span>`
            : `<span style="color:var(--error);"><i class="fa-solid fa-xmark"></i> ${t('ui_no_match')}</span>`;
    } catch(e) { res.innerHTML = `<span style="color:var(--error);">${t('ui_error')} regex: ${e.message}</span>`; }
}

async function _toolsCompareLoad() {
    const el = document.getElementById('tools-srovnat-body');
    if (!el) return;
    try {
        const r = await fetch('/api/agents/list');
        const d = await r.json();
        const agents = (d.agents || []).filter(a => !a.category || a.category === 'agent').map(a => a.hostname);
        const opts = agents.map(h => `<option value="${_escape(h)}">${_escape(h)}</option>`).join('');
        el.innerHTML = `
        <div style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;margin-bottom:14px;padding:12px;background:var(--panel);border:1px solid var(--border);border-radius:6px;">
            <div style="flex:1;min-width:140px;"><label style="display:block;font-size:.78em;color:var(--text-muted);margin-bottom:4px;">Agent A</label>
                <select id="tcmp-a" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;">${opts}</select></div>
            <div style="flex:1;min-width:140px;"><label style="display:block;font-size:.78em;color:var(--text-muted);margin-bottom:4px;">Agent B</label>
                <select id="tcmp-b" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;">${opts}</select></div>
            <div style="min-width:90px;"><label style="display:block;font-size:.78em;color:var(--text-muted);margin-bottom:4px;">${t('ui_days')}</label>
                <select id="tcmp-days" style="width:100%;padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;">
                    <option value="1">1</option><option value="3" selected>3</option><option value="7">7</option></select></div>
            <button onclick="_runInlineCompare()" style="padding:7px 18px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-code-compare"></i> ${t('ui_compare_btn')}</button>
        </div>
        <div id="tcmp-result"></div>`;
        if (agents.length > 1) document.getElementById('tcmp-b').selectedIndex = 1;
    } catch(e) { el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

async function _runInlineCompare() {
    const a = document.getElementById('tcmp-a')?.value;
    const b = document.getElementById('tcmp-b')?.value;
    const days = document.getElementById('tcmp-days')?.value || 3;
    const res = document.getElementById('tcmp-result');
    if (!a || !b || a === b) { if(res) res.innerHTML='<div style="color:var(--error);padding:10px;">' + t('ui_pick_two_agents') + '</div>'; return; }
    res.innerHTML = '<div style="text-align:center;padding:30px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>';
    try {
        const r = await fetch(`/api/agents/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}&days=${days}`);
        const d = await r.json();
        const common = d.common_metrics || [];
        if (!common.length) { res.innerHTML='<div style="color:var(--text-muted);padding:20px;">' + t('ui_no_common_metrics') + '</div>'; return; }
        const chartData = common.slice(0,6).map((metric,idx) => ({
            metric,
            cid: `tcmp_c_${idx}`,
            da: (d.data[a]?.[metric]||[]).slice(-48),
            db: (d.data[b]?.[metric]||[]).slice(-48),
        }));
        res.innerHTML = `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:10px;">${
            chartData.map(c=>`<div style="background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:12px;">
                <div style="font-size:.75em;color:var(--text-muted);margin-bottom:6px;font-weight:600;">${_escape(c.metric)}</div>
                <canvas id="${c.cid}" height="80"></canvas>
            </div>`).join('')
        }</div>`;
        if (window.Chart) {
            chartData.forEach(c => {
                const ctx = document.getElementById(c.cid);
                if (!ctx) return;
                const labels = c.da.map(p=>fmtClock((p.ts||'')));
                new Chart(ctx, {type:'line', data:{labels, datasets:[
                    {label:a, data:c.da.map(p=>p.v), borderColor:'#0078d4', borderWidth:1.5, pointRadius:0, fill:false, tension:0.2},
                    {label:b, data:c.db.map(p=>p.v), borderColor:'#28a745', borderWidth:1.5, pointRadius:0, fill:false, tension:0.2, borderDash:[4,2]}
                ]}, options:{animation:false, plugins:{legend:{labels:{color:'#aaa',font:{size:9}}}}, scales:{x:{display:false},y:{ticks:{color:'#aaa',font:{size:9},maxTicksLimit:3}}}}});
            });
        }
    } catch(e) { res.innerHTML=`<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`; }
}

// Redirect old standalone modal openers to the unified tabs modal
// Unified tools modal helpers
function openPluginStatsModalInline(inline = false) {
    if (!inline) { openToolsModal('plugin_stats'); return; }
    const el = document.getElementById('plugin-stats-content');
    if (!el) return;
    el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    fetch('/api/plugins/stats').then(r => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); }).then(d => {
        const stats = d.stats || [];
        if (!stats.length) { el.innerHTML = `<div style="color:var(--text-muted); padding:16px; text-align:center;">${t('no_data')}</div>`; return; }
        const maxTotal = Math.max(1, ...stats.map(s => s.total));
        const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
        el.innerHTML = `<table style="width:100%; border-collapse:collapse; font-size:0.87em;">
            <thead><tr style="color:var(--text-muted); font-size:0.78em; text-transform:uppercase; letter-spacing:.5px;">
                <th style="text-align:left; padding:6px 8px;">${t('plugin_col')}</th>
                <th style="text-align:center; padding:6px 8px;">${t('today_col')}</th>
                <th style="text-align:center; padding:6px 8px;">${t('ui_active')}</th>
                <th style="text-align:center; padding:6px 8px;">${t('ui_resolved_30d')}</th>
                <th style="text-align:left; padding:6px 8px; min-width:100px;">${t('ui_frequency')}</th>
                <th style="text-align:center; padding:6px 8px;" title="${t('ui_notify_title')}"><i class="fa-solid fa-bell"></i> Notif</th>
                <th style="text-align:left; padding:6px 8px;">${t('last_seen_col')}</th>
            </tr></thead><tbody>
            ${stats.map(s => {
                const barW = Math.round((s.total / maxTotal) * 100);
                const barColor = s.active > 0 ? 'var(--error)' : '#4da6ff';
                const notifyOn = s.notify !== false;
                const notifyBtn = isAdmin
                    ? `<button onclick="_togglePluginNotify('${_escape(s.plugin)}', ${!notifyOn})"
                          title="${notifyOn ? t('ui_notify_off_detector') : t('ui_notify_on')}"
                          style="background:none;border:none;cursor:pointer;padding:2px 6px;font-size:1em;color:${notifyOn?'var(--accent)':'var(--text-muted)'};"
                          ><i class="fa-solid ${notifyOn?'fa-bell':'fa-bell-slash'}"></i></button>`
                    : `<i class="fa-solid ${notifyOn?'fa-bell':'fa-bell-slash'}" style="color:${notifyOn?'var(--accent)':'var(--text-muted)'}; font-size:.9em;"></i>`;
                return `<tr style="border-top:1px solid var(--border); opacity:${s.enabled!==false?1:0.45};">
                    <td style="padding:8px; font-weight:600; max-width:160px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${_escape(s.plugin)}">${_escape(s.plugin)}</td>
                    <td style="padding:8px; text-align:center; color:${s.today>0?'var(--error)':'var(--text-muted)'};">${s.today}</td>
                    <td style="padding:8px; text-align:center; color:${s.active>0?'var(--error)':'var(--text-muted)'}; font-weight:${s.active>0?'700':'400'};">${s.active}</td>
                    <td style="padding:8px; text-align:center; color:var(--text-muted);">${s.resolved_30d||0}</td>
                    <td style="padding:8px;">
                        <div style="display:flex;align-items:center;gap:6px;">
                            <div style="flex:1;height:6px;background:rgba(255,255,255,0.05);border-radius:3px;overflow:hidden;">
                                <div style="width:${barW}%;height:100%;background:${barColor};border-radius:3px;"></div>
                            </div>
                            <span style="color:var(--text-muted);font-size:0.8em;width:28px;text-align:right;">${s.total}</span>
                        </div>
                    </td>
                    <td style="padding:8px; text-align:center;">${notifyBtn}</td>
                    <td style="padding:8px; color:var(--text-muted); font-size:0.82em;">${s.last_seen ? fmtTs(s.last_seen) : '-'}</td>
                </tr>`;
            }).join('')}
            </tbody></table>
            <div style="margin-top:10px;font-size:.75em;color:var(--text-muted);padding:6px 8px;border-top:1px solid var(--border);">
                <i class="fa-solid fa-bell" style="color:var(--accent);"></i> ${t('ui_notif_legend_detector')}
            </div>`;
    }).catch(() => { el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`; });
}

async function _togglePluginNotify(plugin, notify) {
    try {
        const r = await fetch('/api/plugins/toggle_notify', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({plugin, notify})
        });
        const d = await r.json();
        if (d.status === 'ok') openPluginStatsModalInline(true); // refresh
    } catch(e) { console.error('toggle_notify:', e); }
}

async function sysTogglePlugin(btnEl, plugin, currentEnabled) {
    const newEnabled = currentEnabled !== 'true';
    try {
        btnEl.disabled = true;
        const r = await fetch('/api/plugins/toggle', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({plugin, enabled: newEnabled})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            const label = newEnabled ? t('ui_turn_off') : t('ui_turn_on');
            const btnStyle = newEnabled
                ? 'padding:2px 10px;border-radius:4px;cursor:pointer;font-size:.8em;background:rgba(255,80,80,.15);color:var(--error);border:1px solid rgba(255,80,80,.3);'
                : 'padding:2px 10px;border-radius:4px;cursor:pointer;font-size:.8em;background:rgba(80,255,120,.12);color:var(--success);border:1px solid rgba(80,255,120,.3);';
            btnEl.textContent = label;
            btnEl.setAttribute('style', btnStyle);
            btnEl.setAttribute('onclick', `sysTogglePlugin(this,'${plugin}','${newEnabled}')`);
            btnEl.disabled = false;
            const row = btnEl.closest('tr');
            if (row) {
                row.style.opacity = newEnabled ? '1' : '0.45';
                const dot = row.querySelector('td:first-child span');
                if (dot) dot.style.color = newEnabled ? 'var(--success)' : 'rgba(255,255,255,.2)';
                const statusTd = row.querySelectorAll('td')[2];
                if (statusTd) statusTd.innerHTML = newEnabled
                    ? "<span style='color:var(--success);font-weight:600;'>" + t('ui_active') + "</span>"
                    : "<span style='color:var(--text-muted);'>" + t('ui_inactive') + "</span>";
            }
        } else {
            _uiAlert('Toggle failed: ' + (d.message || 'unknown error'));
            btnEl.disabled = false;
        }
    } catch(e) {
        console.error('sysTogglePlugin:', e);
        btnEl.disabled = false;
    }
}

// ─── Plugin Log Modal ─────────────────────────────────────────────────────────

async function openPluginLog(pluginName) {
    const modal = document.getElementById('plugin-log-modal');
    const title = document.getElementById('plugin-log-title');
    const body  = document.getElementById('plugin-log-body');
    title.textContent = pluginName;
    modal.style.display = 'flex';
    body.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch(`/api/plugins/${encodeURIComponent(pluginName)}/log`);
        const d = await r.json();
        if (!d.entries || !d.entries.length) {
            body.innerHTML = '<div style="color:var(--text-muted);text-align:center;padding:20px;">' + t('ui_no_records') + '</div>';
            return;
        }
        const statusColor = s => s === 'active' ? 'var(--error)' : s === 'resolved' ? 'var(--success)' : s === 'validating' ? 'var(--warning)' : 'var(--text-muted)';
        body.innerHTML = d.entries.map(e => `
            <div style="border-left:3px solid ${statusColor(e.status)};padding:5px 10px;margin-bottom:5px;background:rgba(255,255,255,.02);border-radius:0 4px 4px 0;">
                <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
                    <span style="color:${statusColor(e.status)};font-size:.78em;font-weight:700;text-transform:uppercase;">${_escape(e.status)}</span>
                    <span style="color:var(--accent);font-size:.82em;font-family:monospace;">${_escape(e.host)}</span>
                    <span style="color:var(--text-muted);font-size:.78em;margin-left:auto;">${_escape(e.last_seen)}</span>
                </div>
                <div style="color:#ccc;font-size:.82em;margin-top:3px;white-space:pre-wrap;word-break:break-word;">${_escape(e.last_line)}</div>
            </div>`).join('');
    } catch(e) {
        body.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${e}</div>`;
    }
}

// ─── System Info Modal ────────────────────────────────────────────────────────

async function openSysInfoModal() {
    document.getElementById('sysinfo-modal').style.display = 'flex';
    await loadSysInfo();
}

function closeSysInfoModal() {
    document.getElementById('sysinfo-modal').style.display = 'none';
}

async function loadSysInfo() {
    const el = document.getElementById('sysinfo-content');
    el.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>`;
    try {
        const r = await fetch('/api/sys_info');
        const d = await r.json();
        el.innerHTML = d.html || `<div style="color:var(--error);">${t('data_load_failed')}</div>`;
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

// ─── Ignored Issues Modal ─────────────────────────────────────────────────────

async function openIgnoredModal() {
    document.getElementById('ignored-modal').style.display = 'flex';
    await loadIgnoredList();
}

function closeIgnoredModal() {
    document.getElementById('ignored-modal').style.display = 'none';
}

async function loadIgnoredList() {
    const el = document.getElementById('ignored-content');
    el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch('/api/ignored?lang=' + encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        const d = await r.json();
        const items = d.ignored || [];
        if (!items.length) {
            el.innerHTML = `<div style="color:var(--text-muted); text-align:center; padding:24px;">${t('ignored_empty')}</div>`;
            return;
        }
        // First what is still being reported (the ignore is still "needed") — that is where
        // the risk of overlooking a real problem is highest.
        const dayKey = 86400000;
        items.sort((a, b) => (b.last_hit || '').localeCompare(a.last_hit || ''));
        el.innerHTML = items.map(item => {
            const live = item.last_hit && (Date.now() - new Date(item.last_hit)) < dayKey;
            const state = item.last_hit
                ? (live ? `<span class="ign-zive">${t('ign_still_reported')}</span> ${timeHtml(item.last_hit)}`
                        : `${t('ign_last_reported')} ${timeHtml(item.last_hit)}`)
                : `<span class="muted">${t('ign_not_seen')}</span>`;
            return `<div class="ign-row${live ? ' zive' : ''}">
                <i class="fa-solid fa-eye-slash" style="color:var(--text-muted); flex-shrink:0; margin-top:3px;"></i>
                <div class="ign-body">
                    <div><b>${_escape(item.plugin_label || item.key)}</b>${item.host ? ` · ${_escape(item.host)}` : ''}</div>
                    ${item.last_text ? `<div class="ign-text">${_escape(item.last_text)}</div>` : ''}
                    <div class="ign-meta">${t('ign_since')} ${timeHtml(item.created_at)}${item.created_by ? ` (${_escape(item.created_by)})` : ''} · ${state}</div>
                </div>
                <button onclick="unignoreItem('${item.key_b64}')" style="background:transparent; border:1px solid var(--border); color:var(--accent); padding:4px 10px; border-radius:4px; cursor:pointer; font-size:0.8em; flex-shrink:0;">
                    <i class="fa-solid fa-eye"></i> ${t('unignore_btn')}
                </button>
            </div>`;
        }).join('');
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

async function unignoreItem(kb64) {
    try {
        await fetch(`/api/ignored/${kb64}`, { method: 'DELETE' });
        await loadIgnoredList();
        updateStatus();
    } catch(e) { console.error(e); }
}

// ─── RAG Info Modal ───────────────────────────────────────────────────────────

async function openRagModal() { openAiModal('kb'); }

async function _ragLoad() {
    _ragLoadFiles();
    const el = document.getElementById('rag-info-content');
    el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch('/api/rag/info');
        const d = await r.json();
        const isVector = (d.provider || '').toLowerCase().includes('chroma') || (d.chunks > 0);
        const ragMode  = isVector ? 'VECTOR' : 'TEXT';
        const ragColor = isVector ? '#4da6ff' : '#e88cbe';
        const ragIcon  = isVector ? 'fa-solid fa-brain' : 'fa-solid fa-font';
        const docs     = d.docs ?? 0;
        const chunks   = d.chunks ?? 0;
        const maxDocs  = Math.max(docs, 50);
        const docsPct  = Math.min(100, Math.round(docs / maxDocs * 100));
        el.innerHTML = `
            <div style="display:grid; gap:8px;">
                <div style="display:flex; align-items:center; justify-content:space-between; padding:10px 14px; background:var(--panel); border-radius:8px; border:1px solid var(--border);">
                    <span style="color:var(--text-muted); font-size:0.82em; display:flex; align-items:center; gap:6px;"><i class="fa-solid fa-circle-info" style="color:var(--accent);"></i> ${t('ui_mode')}</span>
                    <span style="font-weight:700; color:${ragColor}; font-size:1em;"><i class="${ragIcon}" style="margin-right:5px;"></i>${ragMode}</span>
                </div>
                ${_ragRow('fa-layer-group', t('rag_provider'), d.provider || '-')}
                ${_ragRow('fa-microchip', t('rag_model'), d.model || '-')}
                <div style="padding:10px 14px; background:var(--panel); border-radius:8px; border:1px solid var(--border); display:grid; gap:6px;">
                    <div style="display:flex; justify-content:space-between; align-items:center;">
                        <span style="color:var(--text-muted); font-size:0.82em; display:flex; align-items:center; gap:6px;"><i class="fa-solid fa-file-lines" style="color:var(--accent);"></i> ${t('rag_docs')}</span>
                        <span style="font-size:0.88em; font-weight:600;">${docs} <span style="color:var(--text-muted); font-weight:normal; font-size:.9em;">docs / ${chunks} chunks</span></span>
                    </div>
                    <div style="height:4px; background:var(--border); border-radius:2px; overflow:hidden;">
                        <div style="height:100%; width:${docsPct}%; background:${ragColor}; border-radius:2px; transition:width .5s;"></div>
                    </div>
                </div>
                ${_ragRow('fa-folder-open', 'KB soubor', d.kb_file || '-')}
                ${_ragRow('fa-database', 'ChromaDB', d.chroma_path || '-')}
            </div>`;
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

function _ragRow(icon, label, value) {
    return `<div style="display:flex; justify-content:space-between; gap:12px; padding:8px 14px; background:var(--panel); border-radius:8px; border:1px solid var(--border); align-items:center;">
        <span style="color:var(--text-muted); font-size:0.82em; flex-shrink:0; display:flex; align-items:center; gap:6px;"><i class="fa-solid ${_escape(icon)}" style="color:var(--accent);"></i>${label}</span>
        <span style="font-size:0.85em; text-align:right; word-break:break-all;">${_escape(value)}</span>
    </div>`;
}

async function _ragLoadFiles() {
    const el = document.getElementById('rag-files-list');
    if (!el) return;
    el.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('loading');
    try {
        const r = await fetch('/api/kb/files');
        const d = await r.json();
        const files = d.files || [];
        if (!files.length) { el.innerHTML = '<span style="color:var(--text-muted);">' + t('ui_no_kb_files') + '</span>'; return; }
        el.innerHTML = files.map(f => `<div style="display:flex; align-items:center; gap:8px; padding:5px 0; border-bottom:1px solid rgba(255,255,255,.04);">
            <i class="fa-solid fa-file-lines" style="color:var(--accent); font-size:.9em; flex-shrink:0;"></i>
            <span style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${_escape(f.name)}</span>
            <span style="color:#555; font-size:.72em; flex-shrink:0;">${_escape(f.dir||'')}</span>
            <span style="color:var(--text-muted); font-size:.72em; font-family:monospace; flex-shrink:0;">${_escape(f.size_str||'')}</span>
        </div>`).join('');
    } catch(e) { el.innerHTML = `<span style="color:var(--error);">${e.message}</span>`; }
}


// ─── Queue Details Modal ──────────────────────────────────────────────────────

let _queueExpandedRows = new Set();

async function openQueueModal() { openAiModal('queue'); }

function _fmtAge(s) {
    if (s == null) return '—';
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s/60)}m ${s%60}s`;
    return `${Math.floor(s/3600)}h ${Math.floor((s%3600)/60)}m`;
}

async function cancelQueueItem(id, btn) {
    if (!confirm(t('ui_cancel_queue_confirm'))) return;
    btn.disabled = true;
    try {
        const r = await fetch(`/api/queue/${id}`, {method:'DELETE'});
        const d = await r.json();
        if (d.status === 'ok') { loadQueueDetails(); }
        else { _uiAlert(d.message || t('ui_cancel_error')); btn.disabled = false; }
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e); btn.disabled = false; }
}

function toggleQueueRow(id) {
    const det = document.getElementById(`qdet-${id}`);
    if (!det) return;
    if (_queueExpandedRows.has(id)) {
        det.style.display = 'none';
        _queueExpandedRows.delete(id);
    } else {
        det.style.display = '';
        _queueExpandedRows.add(id);
    }
}

async function setWorkerCount(delta) {
    const el = document.getElementById('worker-count-val');
    const cur = parseInt(el?.textContent || '1');
    const next = Math.max(1, Math.min(16, cur + delta));
    if (next === cur) return;
    try {
        const r = await fetch('/api/queue/workers', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify({workers: next})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            if (el) el.textContent = next;
            if (d.note) { const n = document.getElementById('worker-note'); if (n) n.textContent = d.note; }
        } else { _uiAlert(d.message); }
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e); }
}

async function loadQueueDetails() {
    const el = document.getElementById('queue-detail-content');
    if (!el._initialized) {
        el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    }
    try {
        const r = await fetch('/api/queue/details');
        const d = await r.json();
        el._initialized = true;
        const _esc = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
        const isCS = (localStorage.getItem('sentinel_lang') || 'cs') === 'cs';
        const lbl = (cs, en) => isCS ? cs : en;

        // Header: server time + worker control + benchmark btn
        const headerHtml = `
        <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:14px; flex-wrap:wrap; gap:8px;">
            <div style="font-size:.8em; color:var(--text-muted);">
                <i class="fa-solid fa-clock" style="margin-right:4px;"></i>
                ${lbl('Čas serveru','Server time')}: <b style="color:var(--text-main);">${_esc(d.server_time || '—')}</b>
                <span style="margin-left:10px; opacity:.5;">auto-refresh 10s</span>
            </div>
            <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <div style="display:flex; align-items:center; gap:4px; background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:4px 8px;">
                    <span style="font-size:.78em; color:var(--text-muted); margin-right:4px;">${lbl('Workery','Workers')}:</span>
                    <button onclick="setWorkerCount(-1)" style="width:22px;height:22px;background:var(--border);border:none;color:var(--text-main);border-radius:3px;cursor:pointer;font-size:1em;line-height:1;">−</button>
                    <span id="worker-count-val" style="font-weight:700; color:var(--accent); min-width:18px; text-align:center;">${d.workers ?? 1}</span>
                    <button onclick="setWorkerCount(+1)" style="width:22px;height:22px;background:var(--border);border:none;color:var(--text-main);border-radius:3px;cursor:pointer;font-size:1em;line-height:1;">+</button>
                </div>
                <span id="worker-note" style="font-size:.72em; color:var(--text-muted);"></span>
                <button onclick="openBenchmarkModal()" style="padding:5px 12px; background:rgba(168,85,247,.15); color:#c084fc; border:1px solid rgba(168,85,247,.3); border-radius:5px; cursor:pointer; font-size:.82em;">
                    <i class="fa-solid fa-gauge-high" style="margin-right:4px;"></i>${lbl('Benchmark','Benchmark')}
                </button>
            </div>
        </div>`;

        // Stat cards
        const stats = [
            { icon:'fa-hourglass-half', color:'var(--accent)',   cs:'AI fronta',        en:'AI Queue',        val: d.pending ?? 0 },
            { icon:'fa-database',       color:'#7cb9f0',         cs:'DB fronta',        en:'DB Queue',        val: d.db_pending ?? 0 },
            { icon:'fa-bolt',           color:'var(--success)',  cs:'Latence AI',       en:'AI Latency',      val: d.ai_latency ?? 'N/A' },
            { icon:'fa-chart-bar',      color:'#ffc107',         cs:'Celkem dotazů',    en:'Total Reqs',      val: d.ai_requests_total ?? 0 },
            { icon:'fa-triangle-exclamation', color:'var(--error)', cs:'Chyby AI',     en:'AI Errors',       val: d.ai_errors_total ?? 0 },
        ];
        const statsHtml = `<div style="display:grid; grid-template-columns:repeat(auto-fill,minmax(120px,1fr)); gap:8px; margin-bottom:16px;">` +
            stats.map(s => `<div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:9px 11px;">
                <div style="display:flex; align-items:center; gap:5px; margin-bottom:4px;">
                    <i class="fa-solid ${s.icon}" style="color:${s.color}; font-size:.85em;"></i>
                    <span style="font-size:.72em; color:var(--text-muted); text-transform:uppercase;">${isCS ? s.cs : s.en}</span>
                </div>
                <div style="font-size:1.25em; font-weight:700; color:${s.color};">${_esc(String(s.val))}</div>
            </div>`).join('') + `</div>`;

        // Requests table
        const reqs = d.requests || [];
        const emptyMsg = isCS ? 'Fronta je prázdná' : 'Queue is empty';
        const reqRows = reqs.length === 0
            ? `<tr><td colspan="7" style="text-align:center; color:var(--text-muted); padding:16px; font-style:italic;">${emptyMsg}</td></tr>`
            : reqs.map((req, i) => {
                const isProc = req.status === 'processing';
                const isWait = req.status === 'waiting';
                const sc = isProc ? '#ffc107' : 'var(--text-muted)';
                const si = isProc ? 'fa-spinner fa-spin' : (isWait ? 'fa-hourglass-half' : 'fa-clock');
                const time = req.created_at ? req.created_at.replace('T',' ').substring(0,16) : '—';
                const ageStr = _fmtAge(req.age_s);
                const ageColor = (req.age_s > 300) ? 'var(--error)' : (req.age_s > 60) ? '#ffc107' : 'var(--text-muted)';
                // A running AI request is an HTTP thread, not a DB row — it cannot be cancelled
                const canCancel = !isProc && req.cancellable !== false;
                const isExpanded = _queueExpandedRows.has(req.id);
                const detailRow = `<tr id="qdet-${req.id}" style="display:${isExpanded?'':'none'}; background:rgba(0,0,0,.2);">
                    <td colspan="7" style="padding:10px 14px;">
                        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; font-size:.8em;">
                            <div><span style="color:var(--text-muted);">${lbl('ID','ID')}:</span> <b>${req.id}</b> | <span style="color:var(--text-muted);">Priority:</span> ${req.priority ?? '—'}</div>
                            <div><span style="color:var(--text-muted);">Worker:</span> ${_esc(req.worker_id || '—')} | <span style="color:var(--text-muted);">Source:</span> ${_esc(req.source || '—')}</div>
                            <div style="grid-column:1/-1;"><span style="color:var(--text-muted);">Problem key:</span> <code style="font-size:.9em;">${_esc(req.problem_key || '—')}</code></div>
                            <div style="grid-column:1/-1;">
                                <div style="color:var(--text-muted); margin-bottom:3px;">${lbl('Dotaz / Text:','Query / Text:')}</div>
                                <div style="background:var(--code-bg,#111); border:1px solid var(--border); border-radius:4px; padding:8px; font-family:monospace; font-size:.82em; white-space:pre-wrap; word-break:break-all; max-height:140px; overflow-y:auto;">${_esc(req.text || t('ui_empty_paren'))}</div>
                            </div>
                        </div>
                    </td>
                </tr>`;
                return `<tr style="border-bottom:1px solid var(--border); cursor:pointer;" onclick="toggleQueueRow(${req.id})">
                    <td style="padding:6px 8px; color:var(--text-muted); font-size:.82em;">${i+1}</td>
                    <td style="padding:6px 8px;"><span style="background:rgba(0,120,212,.12); color:#7cb9f0; border-radius:3px; padding:1px 5px; font-size:.78em;">${_esc(req.channel || '—')}</span></td>
                    <td style="padding:6px 8px; font-family:monospace; font-size:.8em; max-width:120px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${_esc(req.host || '—')}</td>
                    <td style="padding:6px 8px; font-size:.8em; max-width:180px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:var(--text-muted);" title="${_esc(req.text)}">${_esc((req.text||'').substring(0,60))}${(req.text||'').length>60?'…':''}</td>
                    <td style="padding:6px 8px;"><i class="fa-solid ${si}" style="color:${sc}; margin-right:3px; font-size:.78em;"></i><span style="color:${sc}; font-size:.8em;">${_esc(req.status)}</span></td>
                    <td style="padding:6px 8px; color:${ageColor}; font-size:.78em;">${ageStr}</td>
                    <td style="padding:6px 8px;" onclick="event.stopPropagation()">
                        ${canCancel ? `<button onclick="cancelQueueItem(${req.id},this)" title="${lbl('Zrušit','Cancel')}" style="padding:2px 7px; background:transparent; border:1px solid var(--error); color:var(--error); border-radius:3px; cursor:pointer; font-size:.75em;"><i class="fa-solid fa-xmark"></i></button>` : ''}
                    </td>
                </tr>${detailRow}`;
            }).join('');

        el.innerHTML = headerHtml + statsHtml + `
            <div style="display:flex; align-items:center; justify-content:space-between; margin-bottom:8px;">
                <div style="font-size:.78em; font-weight:600; color:var(--text-muted); text-transform:uppercase; letter-spacing:.05em;">
                    ${lbl('Položky ve frontě','Queue Items')}
                    <span style="font-weight:400; margin-left:5px;">(${reqs.length})</span>
                </div>
                <span style="font-size:.72em; color:var(--text-muted);">${lbl('Klikni na řádek pro detail','Click row for details')}</span>
            </div>
            <div style="overflow-x:auto; border:1px solid var(--border); border-radius:6px;">
            <table style="width:100%; border-collapse:collapse; font-size:.86em;">
                <thead><tr style="background:var(--panel);">
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">#</th>
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">${lbl('Kanál','Channel')}</th>
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">${lbl('Host','Host')}</th>
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">${lbl('Dotaz (zkráceno)','Query (truncated)')}</th>
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">${lbl('Stav','Status')}</th>
                    <th style="padding:6px 8px; text-align:left; color:var(--text-muted); font-weight:500; font-size:.78em;">${lbl('Stáří','Age')}</th>
                    <th style="padding:6px 8px;"></th>
                </tr></thead>
                <tbody>${reqRows}</tbody>
            </table>
            </div>`;
    } catch(e) {
        if (!el._initialized) el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

// ─── Benchmark Modal ──────────────────────────────────────────────────────────

function openBenchmarkModal() {
    const existing = document.getElementById('benchmark-modal');
    if (!existing) _createBenchmarkModal();
    document.getElementById('benchmark-modal').style.display = 'flex';
}

function closeBenchmarkModal() {
    const m = document.getElementById('benchmark-modal');
    if (m) m.style.display = 'none';
}

function _createBenchmarkModal() {
    const m = document.createElement('div');
    m.id = 'benchmark-modal';
    m.className = 'modal-overlay';
    m.style.cssText = 'display:none;z-index:1200;';
    m.innerHTML = `
    <div class="modal" style="width:min(860px,97vw); max-height:93vh; display:flex; flex-direction:column;">
        <div class="modal-header" style="background:linear-gradient(135deg,rgba(168,85,247,.15),rgba(99,102,241,.1)); border-bottom:1px solid rgba(168,85,247,.3);">
            <span style="display:flex;align-items:center;gap:8px;">
                <i class="fa-solid fa-gauge-high" style="color:#c084fc;font-size:1.1em;"></i>
                <span style="font-weight:700;">AI Model Benchmark</span>
            </span>
            <i class="fa-solid fa-times" style="cursor:pointer;opacity:.6;" onclick="closeBenchmarkModal()"></i>
        </div>
        <div class="modal-body" style="background:var(--bg); overflow-y:auto; flex:1; padding:18px;">

            <!-- Model selector -->
            <div style="margin-bottom:14px;">
                <label style="font-size:.78em;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;display:block;margin-bottom:6px;">
                    <i class="fa-solid fa-brain" style="margin-right:4px;color:#c084fc;"></i>Model
                </label>
                <div style="display:flex;gap:8px;align-items:center;">
                    <select id="bm-model-sel" style="flex:1;background:var(--code-bg,#111);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:7px 10px;font-family:monospace;font-size:.85em;">
                        <option value="">⏳ ${t('ui_loading_models')}</option>
                    </select>
                    <input id="bm-model-manual" placeholder="${t('ui_or_enter_manually')}" style="flex:1;background:var(--code-bg,#111);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:7px 10px;font-family:monospace;font-size:.85em;">
                </div>
            </div>

            <!-- Config row -->
            <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px;margin-bottom:14px;">
                <div>
                    <label style="font-size:.78em;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;display:block;margin-bottom:5px;">
                        <i class="fa-solid fa-rotate" style="margin-right:3px;"></i>${t('ui_iter_per_level')}
                    </label>
                    <input id="bm-iter" type="number" value="3" min="1" max="10" style="width:100%;background:var(--code-bg,#111);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:7px 9px;font-size:.9em;box-sizing:border-box;">
                </div>
                <div>
                    <label style="font-size:.78em;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;display:block;margin-bottom:5px;">
                        <i class="fa-solid fa-code-branch" style="margin-right:3px;"></i>${t('ui_max_parallel')}
                    </label>
                    <input id="bm-maxpara" type="number" value="4" min="1" max="16" style="width:100%;background:var(--code-bg,#111);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:7px 9px;font-size:.9em;box-sizing:border-box;">
                </div>
                <div style="display:flex;flex-direction:column;justify-content:flex-end;padding-bottom:1px;">
                    <label style="font-size:.78em;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;display:block;margin-bottom:5px;">
                        <i class="fa-solid fa-chart-line" style="margin-right:3px;"></i>Sweep mode
                    </label>
                    <label style="display:flex;align-items:center;gap:7px;cursor:pointer;padding:7px 9px;background:var(--code-bg,#111);border:1px solid var(--border);border-radius:5px;font-size:.85em;">
                        <input type="checkbox" id="bm-sweep" checked style="accent-color:#c084fc;width:14px;height:14px;">
                        <span>${t('ui_auto_parallel')}</span>
                    </label>
                </div>
            </div>

            <!-- Prompt -->
            <div style="margin-bottom:16px;">
                <label style="font-size:.78em;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em;display:block;margin-bottom:5px;">
                    <i class="fa-solid fa-terminal" style="margin-right:3px;"></i>Test prompt
                </label>
                <div style="display:flex;gap:6px;margin-bottom:6px;flex-wrap:wrap;" id="bm-prompt-presets">
                    <button onclick="_bmSetPrompt('quick')" style="padding:3px 10px;font-size:.76em;background:rgba(168,85,247,.1);color:#c084fc;border:1px solid rgba(168,85,247,.3);border-radius:4px;cursor:pointer;">${t('ui_bm_quick')}</button>
                    <button onclick="_bmSetPrompt('log')" style="padding:3px 10px;font-size:.76em;background:rgba(99,102,241,.1);color:#818cf8;border:1px solid rgba(99,102,241,.3);border-radius:4px;cursor:pointer;">${t('ui_bm_log')}</button>
                    <button onclick="_bmSetPrompt('security')" style="padding:3px 10px;font-size:.76em;background:rgba(239,68,68,.1);color:#f87171;border:1px solid rgba(239,68,68,.3);border-radius:4px;cursor:pointer;">Security incident</button>
                    <button onclick="_bmSetPrompt('complex')" style="padding:3px 10px;font-size:.76em;background:rgba(251,146,60,.1);color:#fb923c;border:1px solid rgba(251,146,60,.3);border-radius:4px;cursor:pointer;">${t('ui_bm_complex')}</button>
                </div>
                <textarea id="bm-prompt" rows="3" style="width:100%;background:var(--code-bg,#111);color:var(--text-main);border:1px solid var(--border);border-radius:5px;padding:8px 10px;font-family:monospace;font-size:.82em;box-sizing:border-box;resize:vertical;line-height:1.45;">You are a log analysis assistant. Analyze this log entry in 2-3 sentences:\nJul 03 00:00:01 node01 kernel: Out of memory: Kill process 12345 (java) score 900 or sacrifice child\nIdentify the event, severity, and recommended action.</textarea>
            </div>

            <!-- Run button -->
            <div style="display:flex;gap:8px;align-items:center;margin-bottom:18px;flex-wrap:wrap;">
                <button id="bm-run-btn" onclick="runBenchmark(false)" style="padding:9px 22px;background:linear-gradient(135deg,rgba(168,85,247,.25),rgba(99,102,241,.2));color:#c084fc;border:1px solid rgba(168,85,247,.45);border-radius:6px;cursor:pointer;font-weight:700;font-size:.93em;">
                    <i class="fa-solid fa-play" style="margin-right:6px;"></i>${t('ui_run')}
                </button>
                <button id="bm-auto-btn" onclick="runBenchmark(true)" style="padding:9px 22px;background:linear-gradient(135deg,rgba(251,146,60,.2),rgba(234,179,8,.15));color:#fb923c;border:1px solid rgba(251,146,60,.4);border-radius:6px;cursor:pointer;font-weight:700;font-size:.93em;">
                    <i class="fa-solid fa-wand-magic-sparkles" style="margin-right:6px;"></i>${t('ui_bm_auto_all')}
                </button>
                <span id="bm-status" style="font-size:.83em;color:var(--text-muted);"></span>
            </div>

            <!-- Results -->
            <div id="bm-results"></div>
        </div>
        <div class="modal-footer" style="border-top:1px solid var(--border);">
            <button onclick="closeBenchmarkModal()" style="background:transparent;border:1px solid #555;margin-left:auto;padding:7px 18px;border-radius:5px;cursor:pointer;">${t('close')}</button>
        </div>
    </div>`;
    document.body.appendChild(m);

    // Load models
    fetch('/api/benchmark/models').then(r=>r.json()).then(d=>{
        const sel = document.getElementById('bm-model-sel');
        if (!sel) return;
        const models = d.models || [];
        const current = d.current || '';
        sel.innerHTML = `<option value="">(${t('ui_current')}: ${_escape(current)})</option>` +
            models.map(m => `<option value="${_escape(m)}"${m===current?' selected':''}>${_escape(m)}</option>`).join('');
    }).catch(()=>{
        const sel = document.getElementById('bm-model-sel');
        if (sel) sel.innerHTML = '<option value="">' + t('ui_load_failed_paren') + '</option>';
    });
}

const _BM_PROMPTS = {
    quick: 'Reply with exactly: BENCHMARK_OK',
    log: 'You are a log analysis assistant. Analyze this log entry in 2-3 sentences:\nJul 03 00:00:01 node01 kernel: Out of memory: Kill process 12345 (java) score 900 or sacrifice child\nIdentify the event, severity, and recommended action.',
    security: 'You are a security analyst. Analyze this SIEM alert in 3 sentences:\nFailed password for invalid user admin from 185.220.101.45 port 54832 ssh2 — 847 attempts in 60 seconds from same IP\nIdentify the attack type, risk level, and mitigation steps.',
    complex: 'You are a senior infrastructure engineer. Analyze these correlated log events and provide root cause analysis:\n1. kernel: NFS server 10.1.1.5 not responding, still trying\n2. kernel: device-mapper: multipath: Failing path 8:16\n3. mysqld: Got an error reading communication packets\n4. nginx: upstream timed out (110) while reading response header from upstream\nProvide: root cause, impact assessment, and recovery steps. Max 5 sentences.',
};
function _bmSetPrompt(key) {
    const ta = document.getElementById('bm-prompt');
    if (ta && _BM_PROMPTS[key]) ta.value = _BM_PROMPTS[key];
}

function _bmSvgBar(values, labels, color, maxVal, width, height) {
    if (!values.length) return '';
    const padL=42, padR=10, padT=10, padB=28;
    const W=width-padL-padR, H=height-padT-padB;
    const barW = Math.max(4, Math.floor(W/values.length)-2);
    const yScale = v => H - (v/maxVal)*H;
    const bars = values.map((v,i)=>{
        const x = padL + i*(W/values.length) + (W/values.length-barW)/2;
        const barH = Math.max(2, (v/maxVal)*H);
        const y = padT + H - barH;
        const col = v > maxVal*0.8 ? '#ef4444' : v > maxVal*0.5 ? '#fbbf24' : color;
        return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${barH.toFixed(1)}" fill="${col}" rx="2" opacity=".85"/>
                <title>${labels[i]}: ${v}s</title>`;
    }).join('');
    // Y axis ticks
    const ticks = [0, 0.25, 0.5, 0.75, 1].map(f=>{
        const val = (f*maxVal).toFixed(1);
        const y = padT + H - f*H;
        return `<line x1="${padL}" x2="${padL+W}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}" stroke="rgba(255,255,255,.06)" stroke-width="1"/>
                <text x="${(padL-4).toFixed(1)}" y="${(y+4).toFixed(1)}" text-anchor="end" fill="#888" font-size="9">${val}</text>`;
    }).join('');
    // X labels
    const xlabels = labels.map((l,i)=>{
        const x = padL + i*(W/values.length) + W/values.length/2;
        return `<text x="${x.toFixed(1)}" y="${(padT+H+16).toFixed(1)}" text-anchor="middle" fill="#888" font-size="9">${_escape(String(l))}</text>`;
    }).join('');
    return `<svg width="${width}" height="${height}" style="display:block;width:100%;height:${height}px;">
        ${ticks}${bars}${xlabels}
        <line x1="${padL}" x2="${padL}" y1="${padT}" y2="${padT+H}" stroke="#444" stroke-width="1"/>
        <line x1="${padL}" x2="${padL+W}" y1="${padT+H}" y2="${padT+H}" stroke="#444" stroke-width="1"/>
    </svg>`;
}

function _bmSvgLine(series, width, height) {
    // series: [{label, color, points:[{x,y}]}]
    if (!series.length) return '';
    const padL=46, padR=14, padT=12, padB=30;
    const W=width-padL-padR, H=height-padT-padB;
    const allY = series.flatMap(s=>s.points.map(p=>p.y));
    const allX = series.flatMap(s=>s.points.map(p=>p.x));
    const maxY = Math.max(...allY, 0.1), minX = Math.min(...allX), maxX = Math.max(...allX, minX+1);
    const toX = x => padL + ((x-minX)/(maxX-minX)) * W;
    const toY = y => padT + H - (y/maxY)*H;
    const paths = series.map(s=>{
        const pts = s.points.sort((a,b)=>a.x-b.x);
        const d = pts.map((p,i)=>`${i===0?'M':'L'}${toX(p.x).toFixed(1)},${toY(p.y).toFixed(1)}`).join(' ');
        const dots = pts.map(p=>`<circle cx="${toX(p.x).toFixed(1)}" cy="${toY(p.y).toFixed(1)}" r="3.5" fill="${s.color}"><title>${s.label} p=${p.x}: ${p.y}s</title></circle>`).join('');
        return `<path d="${d}" stroke="${s.color}" stroke-width="2" fill="none" opacity=".9"/>${dots}`;
    }).join('');
    // grid lines
    const yTicks = [0,.25,.5,.75,1].map(f=>{
        const val=(f*maxY).toFixed(1);
        const y=padT+H-f*H;
        return `<line x1="${padL}" x2="${padL+W}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}" stroke="rgba(255,255,255,.06)"/>
                <text x="${(padL-4).toFixed(1)}" y="${(y+4).toFixed(1)}" text-anchor="end" fill="#888" font-size="9">${val}s</text>`;
    }).join('');
    const xTicks = [...new Set(allX)].sort((a,b)=>a-b).map(x=>{
        const px=toX(x);
        return `<line x1="${px.toFixed(1)}" x2="${px.toFixed(1)}" y1="${padT}" y2="${(padT+H).toFixed(1)}" stroke="rgba(255,255,255,.04)"/>
                <text x="${px.toFixed(1)}" y="${(padT+H+16).toFixed(1)}" text-anchor="middle" fill="#888" font-size="9">p=${x}</text>`;
    }).join('');
    const legend = series.map((s,i)=>`<g transform="translate(${padL+i*120},${height-4})"><rect width="12" height="8" fill="${s.color}" rx="2"/><text x="16" y="7" fill="#aaa" font-size="9">${_escape(s.label)}</text></g>`).join('');
    return `<svg width="${width}" height="${height}" style="display:block;width:100%;height:${height}px;">
        ${yTicks}${xTicks}${paths}${legend}
        <line x1="${padL}" x2="${padL}" y1="${padT}" y2="${padT+H}" stroke="#444"/>
        <line x1="${padL}" x2="${padL+W}" y1="${padT+H}" y2="${padT+H}" stroke="#444"/>
    </svg>`;
}

async function runBenchmark(autoAll = false) {
    const runBtn  = document.getElementById('bm-run-btn');
    const autoBtn = document.getElementById('bm-auto-btn');
    const status  = document.getElementById('bm-status');
    const results = document.getElementById('bm-results');
    const selModel = (document.getElementById('bm-model-sel')||{}).value || '';
    const manModel = (document.getElementById('bm-model-manual')||{}).value.trim() || '';
    const model   = manModel || selModel;
    const iter    = parseInt((document.getElementById('bm-iter')||{}).value)||2;
    const maxPara = parseInt((document.getElementById('bm-maxpara')||{}).value)||2;
    const sweep   = !!(document.getElementById('bm-sweep')||{}).checked;
    const prompt  = (document.getElementById('bm-prompt')||{}).value.trim();

    if (runBtn)  runBtn.disabled  = true;
    if (autoBtn) autoBtn.disabled = true;
    results.innerHTML = '';

    if (autoAll) {
        status.innerHTML = `<i class="fa-solid fa-spinner fa-spin" style="margin-right:4px;"></i>${t('ui_bm_auto_running')}`;
    } else {
        const sweepDesc = sweep ? `sweep 1→${maxPara}` : `p=${maxPara}`;
        status.innerHTML = `<i class="fa-solid fa-spinner fa-spin" style="margin-right:4px;"></i>Benchmark (${sweepDesc}, ${iter} it.)…`;
    }

    try {
        const body = autoAll
            ? {auto_all: true, iterations: iter, max_parallel: maxPara, sweep: true, prompt}
            : {model, iterations: iter, max_parallel: maxPara, sweep, prompt};

        const r = await fetch('/api/benchmark/run', {
            method:'POST', headers:{'Content-Type':'application/json'},
            body: JSON.stringify(body)
        });
        if (!r.ok) {
            const txt = await r.text().catch(()=>'');
            const isHtml = txt.trim().startsWith('<');
            const msg = isHtml
                ? t('ui_http_unreachable', {status: r.status})
                : (txt.slice(0,200) || `HTTP ${r.status}`);
            status.innerHTML = `<span style="color:var(--error);">${_escape(msg)}</span>`;
            if (runBtn) runBtn.disabled = false;
            if (autoBtn) autoBtn.disabled = false;
            return;
        }
        const d = await r.json();
        if (d.status !== 'ok') {
            status.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(d.message||'?')}</span>`;
            if (runBtn) runBtn.disabled = false;
            if (autoBtn) autoBtn.disabled = false;
            return;
        }

        if (d.auto_all) {
            _bmRenderAutoAll(d, results, status);
        } else {
            _bmRenderSingle(d, results, status, iter, maxPara, sweep);
        }
    } catch(e) {
        status.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${_escape(String(e))}</span>`;
    }
    if (runBtn) runBtn.disabled = false;
    if (autoBtn) autoBtn.disabled = false;
}

function _bmRenderSingle(d, results, status, iter, maxPara, sweep) {
    const levels = d.levels || [];
    const totalTime = levels.reduce((s,l)=>s+(l.summary?.total_elapsed||0),0).toFixed(1);
    status.innerHTML = `<span style="color:var(--success);"><i class="fa-solid fa-check" style="margin-right:4px;"></i>${t('ui_done_in', {t: totalTime})}</span>`;

    const best = levels.reduce((a,b)=>(b.summary?.throughput_rps||0)>(a.summary?.throughput_rps||0)?b:a, levels[0]);
    const bs = best?.summary || {};

    const cards = [
        {l:t('ui_avg'),    v: bs.avg_s!=null?bs.avg_s+'s':'—',           col:'#c084fc', icon:'fa-clock'},
        {l:'Min',       v: bs.min_s!=null?bs.min_s+'s':'—',           col:'#34d399', icon:'fa-bolt'},
        {l:'Max',       v: bs.max_s!=null?bs.max_s+'s':'—',           col:'#f87171', icon:'fa-triangle-exclamation'},
        {l:'Propustnost',v: bs.throughput_rps!=null?bs.throughput_rps+' r/s':'—', col:'#fbbf24', icon:'fa-gauge-simple-high'},
        {l:'Opt. p',    v: best?.parallel!=null?'p='+best.parallel:'—', col:'#60a5fa', icon:'fa-code-branch'},
        {l:t('ui_resp_len'),v: bs.avg_resp_len!=null?'~'+bs.avg_resp_len+' '+t('ui_chars_abbr'):'—', col:'#a78bfa', icon:'fa-text-width'},
    ].map(c=>`<div style="background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:10px 8px;text-align:center;min-width:0;">
        <div style="font-size:.68em;color:var(--text-muted);text-transform:uppercase;letter-spacing:.04em;margin-bottom:4px;"><i class="fa-solid ${c.icon}" style="margin-right:3px;"></i>${c.l}</div>
        <div style="font-size:1.1em;font-weight:700;color:${c.col};">${c.v}</div>
    </div>`).join('');

    const sweepSvg = levels.length > 1 ? _bmSvgLine([
        {label:'Avg latence (s)', color:'#c084fc', points: levels.filter(l=>l.summary?.avg_s!=null).map(l=>({x:l.parallel,y:l.summary.avg_s}))},
        {label:'Propustnost (r/s)', color:'#fbbf24', points: levels.filter(l=>l.summary?.throughput_rps!=null).map(l=>({x:l.parallel,y:l.summary.throughput_rps}))},
    ], 800, 150) : '';

    const bestResults = (best?.results||[]).filter(r=>r.ok);
    const barSvg = bestResults.length > 0 ? _bmSvgBar(
        bestResults.map(r=>r.elapsed),
        bestResults.map(r=>`#${r.idx+1}`),
        '#c084fc', Math.max(...bestResults.map(r=>r.elapsed))*1.1 || 1, 800, 130
    ) : '';

    const levelRows = levels.map(l=>{
        const s=l.summary||{};
        return `<tr style="border-bottom:1px solid var(--border);">
            <td style="padding:6px 10px;font-weight:600;color:#c084fc;">p=${l.parallel}</td>
            <td style="padding:6px 10px;">${s.avg_s!=null?s.avg_s+'s':'—'}</td>
            <td style="padding:6px 10px;color:#34d399;">${s.min_s!=null?s.min_s+'s':'—'}</td>
            <td style="padding:6px 10px;color:#f87171;">${s.max_s!=null?s.max_s+'s':'—'}</td>
            <td style="padding:6px 10px;color:#fbbf24;font-weight:600;">${s.throughput_rps!=null?s.throughput_rps+' r/s':'—'}</td>
            <td style="padding:6px 10px;color:var(--text-muted);">${s.avg_resp_len!=null?'~'+s.avg_resp_len:'—'}</td>
            <td style="padding:6px 10px;color:${(s.errors||0)>0?'#f87171':'#34d399'};">${s.errors||0}</td>
        </tr>`;
    }).join('');

    results.innerHTML = `
    <div style="font-size:.79em;color:var(--text-muted);margin-bottom:12px;display:flex;gap:14px;flex-wrap:wrap;">
        <span><i class="fa-solid fa-brain" style="color:#c084fc;margin-right:4px;"></i>${_escape(d.model)}</span>
        <span><i class="fa-solid fa-rotate" style="margin-right:4px;"></i>${iter} ${t('ui_iter_level_short')}</span>
        <span><i class="fa-solid fa-code-branch" style="margin-right:4px;"></i>${sweep?'Sweep 1→'+maxPara:'p='+maxPara}</span>
    </div>
    <div style="display:grid;grid-template-columns:repeat(6,1fr);gap:8px;margin-bottom:16px;">${cards}</div>
    ${sweepSvg ? `<div style="margin-bottom:16px;"><div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;"><i class="fa-solid fa-chart-line" style="margin-right:4px;"></i>${t('ui_lat_tp_vs_par')}</div><div style="background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:12px;overflow:hidden;">${sweepSvg}</div></div>` : ''}
    ${barSvg ? `<div style="margin-bottom:16px;"><div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;"><i class="fa-solid fa-chart-bar" style="margin-right:4px;"></i>${t('ui_latency_per_req')}</div><div style="background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:12px;overflow:hidden;">${barSvg}</div></div>` : ''}
    ${levels.length > 1 ? `<div style="margin-bottom:16px;"><div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;"><i class="fa-solid fa-table" style="margin-right:4px;"></i>${t('ui_results_per_level')}</div>
    <div style="overflow-x:auto;border:1px solid var(--border);border-radius:7px;"><table style="width:100%;border-collapse:collapse;font-size:.84em;">
    <thead><tr style="background:var(--panel);border-bottom:1px solid var(--border);">
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">p</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_avg')}</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">Min</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">Max</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_throughput')}</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_resp_len')}</th>
        <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_errors')}</th>
    </tr></thead><tbody>${levelRows}</tbody></table></div></div>` : ''}
    ${d.recommendation ? `<div style="background:rgba(168,85,247,.07);border:1px solid rgba(168,85,247,.22);border-radius:7px;padding:11px 16px;font-size:.85em;line-height:1.55;">
        <i class="fa-solid fa-lightbulb" style="color:#c084fc;margin-right:6px;"></i><b>${t('ui_recommendation')}</b> ${d.recommendation}
    </div>` : ''}`;
}

function _bmRenderAutoAll(d, results, status) {
    const mrs = d.model_results || [];
    const totalTime = mrs.reduce((s,mr)=>{
        const lvls = mr.levels || [];
        return s + lvls.reduce((a,l)=>a+(l.summary?.total_elapsed||0),0);
    }, 0).toFixed(1);
    status.innerHTML = `<span style="color:var(--success);"><i class="fa-solid fa-check" style="margin-right:4px;"></i>${t('ui_bm_done', {t: totalTime, n: mrs.length})}</span>`;

    // Build comparison data
    const rows = mrs.map(mr => {
        const best = mr.best || {};
        const bs = best.summary || {};
        const err = mr.error;
        return {model: mr.model, avg: bs.avg_s, tp: bs.throughput_rps, ql: bs.avg_resp_len||0,
                bestP: best.parallel, ok: !err, err};
    });

    // Sort by throughput desc
    const sorted = [...rows].filter(r=>r.ok && r.tp!=null).sort((a,b)=>(b.tp||0)-(a.tp||0));
    const maxTp = Math.max(...sorted.map(r=>r.tp||0), 0.01);
    const maxAvg = Math.max(...sorted.map(r=>r.avg||0), 0.01);

    // Comparison bar chart: throughput per model (horizontal bars)
    const W=680, barH=22, gap=6, padL=200, padR=50, padT=10;
    const totalH = padT + sorted.length*(barH+gap);
    const hBars = sorted.map((r,i)=>{
        const y = padT + i*(barH+gap);
        const bw = Math.max(4, (r.tp/maxTp)*(W-padL-padR));
        const col = i===0?'#fbbf24':i<3?'#34d399':'#60a5fa';
        const short = _escape(r.model.length > 28 ? r.model.slice(0,26)+'…' : r.model);
        return `<rect x="${padL}" y="${y}" width="${bw.toFixed(1)}" height="${barH}" fill="${col}" rx="3" opacity=".85">
            <title>${r.model}: ${r.tp} r/s</title></rect>
            <text x="${padL-6}" y="${y+barH/2+4}" text-anchor="end" fill="#ccc" font-size="10">${short}</text>
            <text x="${(padL+bw+4).toFixed(1)}" y="${y+barH/2+4}" fill="${col}" font-size="10" font-weight="600">${r.tp}</text>`;
    }).join('');
    const barSvg = sorted.length > 0 ? `<svg width="${W}" height="${totalH}" style="display:block;width:100%;height:${totalH}px;">${hBars}</svg>` : '';

    // Latency comparison bars
    const sortedByAvg = [...rows].filter(r=>r.ok && r.avg!=null).sort((a,b)=>(a.avg||0)-(b.avg||0));
    const maxAvg2 = Math.max(...sortedByAvg.map(r=>r.avg||0), 0.01);
    const totalH2 = padT + sortedByAvg.length*(barH+gap);
    const hBars2 = sortedByAvg.map((r,i)=>{
        const y = padT + i*(barH+gap);
        const bw = Math.max(4, (r.avg/maxAvg2)*(W-padL-padR));
        const col = r.avg<5?'#34d399':r.avg<15?'#fbbf24':'#f87171';
        const short = _escape(r.model.length > 28 ? r.model.slice(0,26)+'…' : r.model);
        return `<rect x="${padL}" y="${y}" width="${bw.toFixed(1)}" height="${barH}" fill="${col}" rx="3" opacity=".8">
            <title>${r.model}: ${r.avg}s</title></rect>
            <text x="${padL-6}" y="${y+barH/2+4}" text-anchor="end" fill="#ccc" font-size="10">${short}</text>
            <text x="${(padL+bw+4).toFixed(1)}" y="${y+barH/2+4}" fill="${col}" font-size="10" font-weight="600">${r.avg}s</text>`;
    }).join('');
    const barSvg2 = sortedByAvg.length > 0 ? `<svg width="${W}" height="${totalH2}" style="display:block;width:100%;height:${totalH2}px;">${hBars2}</svg>` : '';

    // Comparison table
    const tableRows = rows.map((r,i) => {
        const rank = sorted.findIndex(s=>s.model===r.model);
        const medal = rank===0?'🥇':rank===1?'🥈':rank===2?'🥉':'';
        if (!r.ok) return `<tr style="border-bottom:1px solid var(--border);opacity:.5;">
            <td style="padding:6px 10px;font-family:monospace;font-size:.82em;">${_escape(r.model)}</td>
            <td colspan="5" style="padding:6px 10px;color:#f87171;font-size:.8em;">${_escape(r.err||'chyba')}</td></tr>`;
        return `<tr style="border-bottom:1px solid var(--border);">
            <td style="padding:6px 10px;font-family:monospace;font-size:.82em;">${medal} ${_escape(r.model)}</td>
            <td style="padding:6px 10px;color:${r.avg<5?'#34d399':r.avg<15?'#fbbf24':'#f87171'};">${r.avg!=null?r.avg+'s':'—'}</td>
            <td style="padding:6px 10px;color:#fbbf24;font-weight:${rank<3?'700':'400'};">${r.tp!=null?r.tp+' r/s':'—'}</td>
            <td style="padding:6px 10px;color:var(--text-muted);">${r.ql>0?'~'+r.ql+' zn':'—'}</td>
            <td style="padding:6px 10px;color:#60a5fa;">${r.bestP!=null?'p='+r.bestP:'—'}</td>
        </tr>`;
    }).join('');

    results.innerHTML = `
    <div style="font-size:.79em;color:var(--text-muted);margin-bottom:14px;display:flex;gap:14px;flex-wrap:wrap;">
        <span><i class="fa-solid fa-brain" style="color:#fb923c;margin-right:4px;"></i>${t('ui_models_tested', {n: mrs.length})}</span>
        <span><i class="fa-solid fa-chart-line" style="margin-right:4px;"></i>${t('ui_sweep_parallel')}</span>
    </div>

    ${barSvg ? `<div style="margin-bottom:16px;">
        <div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;">
            <i class="fa-solid fa-gauge-simple-high" style="margin-right:4px;color:#fbbf24;"></i>${t('ui_throughput_title')}
        </div>
        <div style="background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:12px;overflow:hidden;">${barSvg}</div>
    </div>` : ''}

    ${barSvg2 ? `<div style="margin-bottom:16px;">
        <div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;">
            <i class="fa-solid fa-clock" style="margin-right:4px;color:#34d399;"></i>${t('ui_latency_title')}
        </div>
        <div style="background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:12px;overflow:hidden;">${barSvg2}</div>
    </div>` : ''}

    <div style="margin-bottom:16px;">
        <div style="font-size:.78em;font-weight:600;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px;letter-spacing:.04em;">
            <i class="fa-solid fa-table" style="margin-right:4px;"></i>${t('ui_model_comparison')}
        </div>
        <div style="overflow-x:auto;border:1px solid var(--border);border-radius:7px;">
        <table style="width:100%;border-collapse:collapse;font-size:.84em;">
        <thead><tr style="background:var(--panel);border-bottom:1px solid var(--border);">
            <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">Model</th>
            <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_avg')}</th>
            <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_throughput')}</th>
            <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">${t('ui_resp_len')}</th>
            <th style="padding:6px 10px;text-align:left;color:var(--text-muted);font-size:.78em;">Opt. p</th>
        </tr></thead>
        <tbody>${tableRows}</tbody>
        </table>
        </div>
    </div>

    ${d.recommendation ? `<div style="background:rgba(251,146,60,.07);border:1px solid rgba(251,146,60,.25);border-radius:7px;padding:13px 18px;font-size:.9em;line-height:1.6;">
        <i class="fa-solid fa-trophy" style="color:#fbbf24;margin-right:6px;"></i>${d.recommendation}
    </div>` : ''}`;
}

// ─── Connection Status Modal ──────────────────────────────────────────────────

let _connRefreshInterval = null;

// 21: Sarcastic infrastructure joke after clicking the logo
async function _sentinelLogoJoke() {
    const ch = document.getElementById('chat-history');
    if (!ch) return;
    const bubble = document.createElement('div');
    bubble.style.cssText = 'align-self:center;max-width:85%;background:rgba(0,120,212,0.07);border:1px solid rgba(0,120,212,0.25);border-radius:12px;padding:14px 18px;font-size:.9em;color:var(--text-muted);font-style:italic;line-height:1.6;text-align:center;margin:4px 0;animation:fadeIn .4s ease;';
    const _jokeLang = localStorage.getItem('sentinel_lang') || 'cs';
    bubble.innerHTML = '<i class="fa-solid fa-spinner fa-spin" style="margin-right:6px;font-size:.85em;"></i>' + (_jokeLang === 'en' ? 'generating joke…' : 'generuji vtip…');
    ch.appendChild(bubble);
    ch.scrollTop = ch.scrollHeight;
    try {
        const r = await fetch('/api/analyze/infra_joke', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({lang: _jokeLang})});
        if (!r.ok) { const t = await r.text(); console.error('joke API error', r.status, t.slice(0,200)); throw new Error(r.status); }
        const d = await r.json();
        bubble.style.color = 'var(--text-main)';
        bubble.textContent = d.joke || '...';
        ch.scrollTop = ch.scrollHeight;
    } catch(e) {
        console.error('joke fetch failed:', e);
        const fallbacks = _jokeLang === 'en' ? [
            'Infrastructure is fine. Probably.',
            'Restart fixes 90% of problems. The other 10% need a second restart.',
            'Monitoring reports everything OK. Monitoring lies.',
            'Backup exists. Nobody has tested restore yet.',
            'Uptime 99.9% — that 0.1% was always Friday afternoon.',
            'Have you tried turning it off and on again? No? Why not.',
        ] : [
            'Infrastruktura funguje. Nejspíš.',
            'Restart vyřeší 90 % problémů. Zbylých 10 % vyřeší druhý restart.',
            'Server je jako manžel — nejlépe funguje, když ho ignoruješ.',
            'Monitoring hlásí vše v pořádku. Monitoring lže.',
            'Backup existuje. Restore ještě nikdo nezkoušel.',
            'Uptime 99,9 % — těch 0,1 % bylo vždy v pátek odpoledne.',
        ];
        bubble.textContent = fallbacks[Math.floor(Math.random() * fallbacks.length)];
    }
}

function openConnectionModal() {
    document.getElementById('connection-modal').style.display = 'flex';
    loadConnectionStatus();
    if (_connRefreshInterval) clearInterval(_connRefreshInterval);
    _connRefreshInterval = setInterval(loadConnectionStatus, 30000);
}

function closeConnectionModal() {
    document.getElementById('connection-modal').style.display = 'none';
    if (_connRefreshInterval) { clearInterval(_connRefreshInterval); _connRefreshInterval = null; }
}

async function loadConnectionStatus() {
    const body = document.getElementById('connection-modal-body');
    if (!body.innerHTML || body.innerHTML.includes('fa-spinner'))
        body.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>`;
    try {
        const r = await fetch('/api/connection/status');
        const d = await r.json();

        const sv = d.server || {};
        const st = d.stats  || {};
        const ai = d.ai     || {};
        const ig = d.integrations || {};

        // uptime_seconds is in server, not stats
        const upSecs  = sv.uptime_seconds || 0;
        const upDays  = Math.floor(upSecs / 86400);
        const upHours = Math.floor((upSecs % 86400) / 3600);
        const upMins  = Math.floor((upSecs % 3600) / 60);
        const uptimeFmt = upDays > 0 ? `${upDays}d ${upHours}h ${upMins}m` : `${upHours}h ${upMins}m`;

        const dbKb = st.db_size_kb ?? 0;
        const dbFmt = dbKb >= 1024 ? `${(dbKb/1024).toFixed(1)} MB` : `${dbKb} KB`;

        const row = (icon, label, value, valueColor) =>
            `<tr style="border-bottom:1px solid var(--border);">
                <td style="padding:7px 0; color:var(--text-muted); width:44%; font-size:.87rem;"><i class="fa-solid fa-${icon}" style="width:16px; margin-right:6px; opacity:.55;"></i>${label}</td>
                <td style="padding:7px 0; font-size:.87rem; font-weight:600; color:${valueColor||'var(--text-main)'};">${value}</td>
             </tr>`;

        const section = (title) =>
            `<tr><td colspan="2" style="padding:12px 0 3px; font-size:.72rem; text-transform:uppercase; letter-spacing:.07em; color:var(--accent); font-weight:700;">${title}</td></tr>`;

        const intRow = (name, icon, cfg) => {
            const color = cfg.enabled ? (cfg.connected !== false ? 'var(--success)' : 'var(--warning)') : 'var(--text-muted)';
            const txt   = cfg.enabled ? (cfg.connected !== false ? t('connected_status') : t('not_connected_status')) : t('disabled_status');
            return row(icon, name, `<span style="color:${color};">${txt}</span>`, '');
        };

        // Uptime highlight card
        const uptimeCard = `<div style="display:flex;gap:8px;margin-bottom:12px;">
            <div style="flex:1;background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;text-align:center;">
                <div style="font-size:1.3rem;font-weight:700;color:var(--accent);">${uptimeFmt}</div>
                <div style="font-size:.72rem;color:var(--text-muted);margin-top:2px;text-transform:uppercase;letter-spacing:.05em;">${t('conn_uptime')}</div>
            </div>
            <div style="flex:1;background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;text-align:center;">
                <div style="font-size:1.3rem;font-weight:700;color:var(--text-main);">${st.active_issues ?? 0}</div>
                <div style="font-size:.72rem;color:var(--text-muted);margin-top:2px;text-transform:uppercase;letter-spacing:.05em;">${t('agent_detail_active_issues')}</div>
            </div>
            <div style="flex:1;background:var(--panel);border:1px solid var(--border);border-radius:6px;padding:10px 12px;text-align:center;">
                <div style="font-size:1.3rem;font-weight:700;color:var(--text-main);">${dbFmt}</div>
                <div style="font-size:.72rem;color:var(--text-muted);margin-top:2px;text-transform:uppercase;letter-spacing:.05em;">${t('conn_db_size')}</div>
            </div>
        </div>`;

        body.innerHTML = uptimeCard + `<table style="width:100%; border-collapse:collapse;">
            ${section(t('conn_section_server'))}
            ${row('server', t('conn_hostname'), sv.hostname || '?')}
            ${row('tag', t('conn_version'), `<span style="color:var(--accent);">v${sv.version || '?'}</span> <span style="color:var(--text-muted);font-size:.8rem;font-weight:400;">${sv.instance_name || ''}</span>`, '')}
            ${row('plug', t('conn_listen'), `${sv.host}:${sv.port}`)}
            ${row('users', t('conn_ws_clients'), String(st.ws_clients ?? 0))}
            ${row('cube', t('conn_ai_model'), (ai.model || '?'), 'var(--accent)')}
            ${row('circle-nodes', 'AI backend', ai.backend || '?')}
            ${row('robot', 'AI requests', `${st.ai_requests ?? 0} <span style="color:var(--text-muted);font-size:.8em;font-weight:400;">${t('ui_errors_lc')} ${st.ai_errors ?? 0}</span>`)}
            ${(ai.tokens && (ai.tokens.today_in || ai.tokens.total_in_30d)) ? row('coins', t('ui_ai_tokens_today'), `${(ai.tokens.today_in||0).toLocaleString()} in / ${(ai.tokens.today_out||0).toLocaleString()} out <span style="color:var(--text-muted);font-size:.8em;font-weight:400;" title="${t('ui_sum_30d')}">30d: ${((ai.tokens.total_in_30d||0)+(ai.tokens.total_out_30d||0)).toLocaleString()}</span>`) : ''}
            ${row('stopwatch', 'Avg latence', st.avg_latency_s ? `${st.avg_latency_s}s` : '—')}

            ${section(t('conn_section_integrations'))}
            ${intRow('MQTT', 'network-wired', ig.mqtt || {})}
            ${intRow('MS Teams', 'brands fa-microsoft', ig.teams || {})}
            ${intRow('SMTP Email', 'envelope', ig.smtp || {})}
        </table>
        <div style="text-align:right;margin-top:8px;font-size:.72rem;color:var(--text-muted);"><i class="fa-solid fa-rotate" style="margin-right:4px;"></i>${t('ui_refresh_30s')}</div>`;
    } catch(e) {
        body.innerHTML = `<div style="color:var(--error); padding:20px;">${t('data_load_failed')}: ${e.message}</div>`;
    }
}

// ─── History Modal ────────────────────────────────────────────────────────────

async function openHistoryModal() {
    document.getElementById('history-modal').style.display = 'flex';
    const el = document.getElementById('history-content');
    if (el.dataset.loaded === currentLang) return;
    el.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin fa-2x"></i></div>`;
    try {
        const r = await fetch('/api/history?lang=' + currentLang);
        const d = await r.json();
        el.dataset.loaded = currentLang;
        el.innerHTML = _renderMarkdown(d.content || '');
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

function closeHistoryModal() { document.getElementById('history-modal').style.display = 'none'; }

function _renderMarkdown(text) {
    return text
        .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
        .replace(/^### (.+)$/gm, '<h3 style="color:var(--accent); margin:18px 0 6px; font-size:1em;">$1</h3>')
        .replace(/^## (.+)$/gm, '<h2 style="color:var(--text-main); margin:24px 0 8px; font-size:1.1em; border-bottom:1px solid var(--border); padding-bottom:4px;">$1</h2>')
        .replace(/^# (.+)$/gm, '<h1 style="color:var(--text-main); margin:0 0 16px; font-size:1.25em;">$1</h1>')
        .replace(/^\- (.+)$/gm, '<li style="margin:3px 0; color:var(--text-muted);">$1</li>')
        .replace(/`([^`]+)`/g, '<code style="background:var(--panel); padding:1px 5px; border-radius:3px; font-size:0.88em;">$1</code>')
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/\n{2,}/g, '</p><p style="margin:6px 0;">')
        .replace(/\n/g, '<br>');
}

// ─── Role Management Modal ────────────────────────────────────────────────────

async function openRoleModal() {
    document.getElementById('role-modal').style.display = 'flex';
    const el = document.getElementById('role-modal-content');
    const role = (window.currentUsername || '').length > 0 ? null : null;
    el.innerHTML = `<div style="text-align:center; padding:20px; color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    try {
        const r = await fetch('/api/users/roles?lang=' + (typeof currentLang !== 'undefined' ? currentLang : 'cs'));
        if (r.status === 403) {
            el.innerHTML = `<div style="text-align:center; padding:24px; color:var(--text-muted);">
                <i class="fa-solid fa-lock" style="font-size:2em; margin-bottom:12px; display:block; color:var(--warning);"></i>
                <p style="font-size:0.95em;">${t('role_contact_admin')}</p>
            </div>`;
            if (['admin','superadmin'].includes(window.currentRole)) {
                el.innerHTML += _renderApiKeysSection();
                _roleModalLoadKeys();
            }
            return;
        }
        const d = await r.json();
        const users = d.users || [];
        const roles = ['viewer', 'operator', 'admin', 'superadmin'];
        // Only superadmin may write a role (/api/users/roles POST). Others
        // see the role only as a badge, so they do not click on something that returns 403.
        const canEditRoles = window.currentRole === 'superadmin';
        el.innerHTML = `
            <div style="margin-bottom:16px; padding:12px 14px; background:var(--panel); border-radius:6px; border:1px solid var(--border);">
                <div style="font-size:0.8em; color:var(--text-muted); margin-bottom:10px; text-transform:uppercase; letter-spacing:.5px;">${t('role_add_user')}</div>
                <div style="display:flex; gap:8px; flex-wrap:wrap;">
                    <input type="text" id="role-new-user" placeholder="${t('role_username_ph')}" style="flex:1; min-width:120px; padding:7px 10px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); border-radius:4px; font-size:0.88em;">
                    <select id="role-new-role" style="padding:7px 10px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); border-radius:4px; font-size:0.88em;">
                        ${roles.map(r => `<option value="${r}">${r}</option>`).join('')}
                    </select>
                    <button onclick="addUserRole()" style="background:var(--accent); color:#fff; border:none; padding:7px 14px; border-radius:4px; cursor:pointer; font-size:0.85em;"><i class="fa-solid fa-plus"></i></button>
                </div>
                <div id="role-add-msg" style="font-size:0.82em; margin-top:6px; min-height:16px;"></div>
            </div>
            <div style="display:flex; flex-direction:column; gap:6px;">
                ${users.map(u => {
                    const online = (u.active_sessions || 0) > 0;
                    return `
                    <div style="padding:8px 12px; background:var(--panel); border:1px solid var(--border); border-radius:6px;">
                        <div style="display:flex; align-items:center; gap:8px;">
                            <i class="fa-solid fa-user" style="color:${online ? 'var(--success)' : 'var(--text-muted)'}; flex-shrink:0;" title="${online ? t('user_online_now') : ''}"></i>
                            <span style="flex:1; font-size:0.88em; font-weight:600;">${_escape(u.username)}${online ? ` <span style="font-size:.75em; color:var(--success);">● ${u.active_sessions}</span>` : ''}</span>
                            <span style="font-size:0.78em; color:var(--text-muted);">${_escape(u.source)}</span>
                            ${canEditRoles ? `
                            <select onchange="setUserRole('${_escape(u.username)}', this.value, this)"
                                    data-prev="${_escape(u.role)}"
                                    title="${t('role_change_title')}"
                                    style="font-size:0.82em; padding:2px 6px; border-radius:4px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); cursor:pointer;">
                                ${roles.map(r => `<option value="${r}"${r === u.role ? ' selected' : ''}>${r}</option>`).join('')}
                            </select>` : `
                            <span style="font-size:0.82em; padding:2px 8px; border-radius:10px; background:rgba(99,102,241,0.15); color:var(--accent);">${_escape(u.role)}</span>`}
                            ${canEditRoles && u.role !== 'superadmin' ? `<button onclick="openUserPerms(${_escape(JSON.stringify(u.username))})" title="${t('pm_heading')}" style="background:transparent; border:none; color:var(--accent); cursor:pointer;"><i class="fa-solid fa-user-lock"></i></button>` : ''}
                            ${u.source === 'db' ? `<button onclick="deleteUserRole('${_escape(u.username)}')" title="${t('role_remove_title')}" style="background:transparent; border:none; color:var(--error); cursor:pointer; font-size:0.85em; padding:2px 6px;"><i class="fa-solid fa-trash"></i></button>` : ''}
                        </div>
                        ${u.last_login ? `
                        <div style="display:flex; gap:14px; flex-wrap:wrap; margin-top:5px; padding-left:24px; font-size:.75em; color:var(--text-muted);">
                            <span title="${t('user_last_login')}"><i class="fa-regular fa-clock" style="margin-right:3px;"></i>${_fmtUserTime(u.last_login)}</span>
                            <span title="${t('user_total_online')}"><i class="fa-solid fa-hourglass-half" style="margin-right:3px;"></i>${_fmtOnline(u.online_seconds)}</span>
                            <span title="${t('user_login_count')}"><i class="fa-solid fa-right-to-bracket" style="margin-right:3px;"></i>${u.login_count || 0}×</span>
                            ${u.last_ip ? `<span style="font-family:monospace;">${_escape(u.last_ip)}</span>${u.last_ip_info ? ` <span style="opacity:.8;">(${_escape(u.last_ip_info)})</span>` : ''}` : ''}
                            ${u.first_seen ? `<span style="opacity:.7;" title="${t('user_first_seen')}">${t('user_since')} ${_fmtUserTime(u.first_seen)}</span>` : ''}
                        </div>` : `
                        <div style="margin-top:5px; padding-left:24px; font-size:.75em; color:var(--text-muted); opacity:.7;">
                            ${t('user_never_logged_in')}
                        </div>`}
                    </div>`;
                }).join('')}
            </div>`;
        if (['admin','superadmin'].includes(window.currentRole)) {
            el.innerHTML += _renderApiKeysSection();
            _roleModalLoadKeys();
        }
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error); padding:16px;">${t('data_load_failed')}</div>`;
    }
}

function _renderApiKeysSection() {
    const isSuperadmin = window.currentRole === 'superadmin';
    const scopeOptions = isSuperadmin
        ? `<option value="read">read</option><option value="read:issues">read:issues</option><option value="read:root">read:root</option><option value="write:actions">write:actions</option><option value="admin:users">admin:users</option>`
        : `<option value="read">read</option><option value="read:issues">read:issues</option><option value="read:root">read:root</option>`;
    return `
    <div style="margin-top:20px; padding:14px; background:var(--panel); border:1px solid var(--border); border-radius:6px;">
        <div style="font-size:.78em; text-transform:uppercase; letter-spacing:.07em; color:var(--accent); margin-bottom:10px;">
            <i class="fa-solid fa-key" style="margin-right:4px;"></i> ${t('ui_my_api_keys')}
        </div>
        <div id="role-apikeys-list" style="margin-bottom:10px; max-height:180px; overflow-y:auto;"></div>
        <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
            <input type="text" id="role-apikey-name" placeholder="${t('ui_key_name')}" style="flex:1; min-width:120px; padding:5px 9px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); border-radius:4px; font-size:.85em;">
            <input type="text" id="role-apikey-hosts" placeholder="${t('key_hosts_ph')}" title="${t('key_hosts_hint')}" style="flex:1; min-width:140px; padding:5px 9px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); border-radius:4px; font-size:.85em;">
            <select id="role-apikey-scope" style="padding:5px; background:var(--input-bg); color:var(--text-main); border:1px solid var(--border); border-radius:4px; font-size:.85em;">
                ${scopeOptions}
            </select>
            <button onclick="_roleModalCreateKey()" style="padding:5px 12px; background:var(--accent); color:#fff; border:none; border-radius:4px; cursor:pointer; font-size:.85em;"><i class="fa-solid fa-plus"></i> ${t('ui_create')}</button>
        </div>
        <div id="role-apikey-token" style="display:none; margin-top:8px; padding:8px 10px; background:rgba(0,200,0,.08); border:1px solid #2a2; border-radius:4px; font-family:monospace; font-size:.82em; word-break:break-all;"></div>
    </div>`;
}

async function _roleModalLoadKeys() {
    const el = document.getElementById('role-apikeys-list');
    if (!el) return;
    try {
        const r = await fetch('/api/apikeys');
        if (r.status === 403) { el.innerHTML = '<div style="color:var(--text-muted);font-size:.82em;">' + t('ui_no_permission') + '</div>'; return; }
        const d = await r.json();
        const keys = d.keys || [];
        if (!keys.length) { el.innerHTML = '<div style="color:var(--text-muted);font-size:.82em;">' + t('ui_no_api_keys') + '</div>'; return; }
        const isSuperadmin = window.currentRole === 'superadmin';
        el.innerHTML = keys.map(k => {
            // Creation date and last-use date stood side by side without labels,
            // distinguishable only on hover. Hence labels directly in the row.
            const lastUsed = k.last_used ? fmtTs(k.last_used) : null;
            const created = k.created_at ? fmtDate(k.created_at) : '?';
            const expiry = k.expires_at ? fmtDate(k.expires_at) : '∞';
            const owner = isSuperadmin && k.created_by ? `<span style="color:var(--accent);font-size:.75em;" title="${t('ui_owner')}"><i class="fa-solid fa-user"></i> ${_escape(k.created_by)}</span>` : '';
            return `<div style="display:flex;align-items:center;gap:8px;padding:6px 0;font-size:.82em;border-bottom:1px solid var(--border);">
                <b style="min-width:80px;">${_escape(k.name)}</b>
                ${owner}
                <span style="background:rgba(0,120,212,.15);color:#a3cfff;border-radius:8px;padding:1px 6px;font-size:.78em;">${_escape(k.scope)}</span>
                ${(() => { try { const h = JSON.parse(k.hosts || '[]'); return h.length ? `<span style="color:var(--text-muted);font-size:.75em;" title="${t('key_hosts_hint')}"><i class="fa-solid fa-server"></i> ${_escape(h.join(', '))}</span>` : ''; } catch (e) { return ''; } })()}
                <span style="color:var(--text-muted);font-size:.75em;" title="${t('key_created')}"><i class="fa-regular fa-calendar"></i> ${t('key_created')}: ${created}</span>
                <span style="font-size:.75em;color:${lastUsed ? 'var(--text-muted)' : 'var(--warning)'};" title="${t('key_last_used')}"><i class="fa-regular fa-clock"></i> ${t('key_last_used')}: ${lastUsed || t('key_never_used')}</span>
                <span style="color:var(--text-muted);font-size:.75em;" title="${t('key_expiry')}">${t('key_expiry')}: ${expiry}</span>
                <span style="flex:1;"></span>
                <button onclick="_roleModalRevokeKey(${k.id},'${_escape(k.name)}')" style="padding:2px 8px;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#ef4444;border-radius:4px;cursor:pointer;font-size:.78em;" title="${t('ui_revoke_key')}"><i class="fa-solid fa-ban"></i> ${t('ui_revoke')}</button>
            </div>`;
        }).join('');
    } catch { el.innerHTML = '<div style="color:var(--error);font-size:.82em;">' + t('ui_load_error') + '</div>'; }
}

async function _roleModalCreateKey() {
    const name = document.getElementById('role-apikey-name')?.value.trim();
    const scope = document.getElementById('role-apikey-scope')?.value || 'read';
    const hosts = (document.getElementById('role-apikey-hosts')?.value || '').split(/[\s,]+/).filter(Boolean);
    const tok = document.getElementById('role-apikey-token');
    if (!name) { _uiAlert(t('ui_enter_key_name')); return; }
    try {
        const r = await fetch('/api/apikeys', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name, scope, hosts})});
        const d = await r.json();
        if (d.token) {
            tok.style.display = 'block';
            tok.innerHTML = `<b>${t('ui_token_once')}</b><br><code>${_escape(d.token)}</code>`;
            document.getElementById('role-apikey-name').value = '';
            await _roleModalLoadKeys();
        } else _uiAlert(d.error || t('ui_error'));
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e); }
}

async function _roleModalRevokeKey(id, name) {
    if (!confirm(t('ui_revoke_confirm', {name}))) return;
    await fetch(`/api/apikeys/${id}`, {method:'DELETE'});
    await _roleModalLoadKeys();
}

function _fmtUserTime(iso) {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleString(); } catch { return iso; }
}

function _fmtOnline(secs) {
    secs = Number(secs) || 0;
    if (secs < 60) return `${secs}s`;
    if (secs < 3600) return `${Math.floor(secs / 60)}m`;
    const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60);
    return h < 24 ? `${h}h ${m}m` : `${Math.floor(h / 24)}d ${h % 24}h`;
}

function closeRoleModal() { document.getElementById('role-modal').style.display = 'none'; }

/** Change a role directly at the account in the list. On error restores the original value,
 *  so the list does not show something other than what is saved. */
async function setUserRole(username, role, selectEl) {
    const previous = selectEl ? selectEl.dataset.prev || '' : '';
    if (selectEl) selectEl.disabled = true;
    try {
        const r = await fetch('/api/users/roles', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ username, role })
        });
        const d = await r.json();
        if (d.status === 'ok') {
            _roleRowMsg(selectEl, t('role_saved'), 'var(--success)');
            openRoleModal();
        } else {
            if (selectEl && previous) selectEl.value = previous;
            _roleRowMsg(selectEl, d.error || t('error_generic'), 'var(--error)');
        }
    } catch (e) {
        if (selectEl && previous) selectEl.value = previous;
        _roleRowMsg(selectEl, t('error_generic'), 'var(--error)');
    } finally {
        if (selectEl) selectEl.disabled = false;
    }
}

function _roleRowMsg(selectEl, text, color) {
    if (!selectEl) return;
    const row = selectEl.closest('div');
    if (!row) return;
    let msg = row.querySelector('.role-row-msg');
    if (!msg) {
        msg = document.createElement('span');
        msg.className = 'role-row-msg';
        msg.style.cssText = 'font-size:.75em; margin-left:6px;';
        selectEl.insertAdjacentElement('afterend', msg);
    }
    msg.textContent = text;
    msg.style.color = color;
    setTimeout(() => { if (msg) msg.textContent = ''; }, 4000);
}

async function addUserRole() {
    const username = document.getElementById('role-new-user')?.value.trim();
    const role = document.getElementById('role-new-role')?.value;
    const msg = document.getElementById('role-add-msg');
    if (!username) { msg.textContent = t('role_username_required'); msg.style.color = 'var(--error)'; return; }
    try {
        const r = await fetch('/api/users/roles', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ username, role })
        });
        const d = await r.json();
        if (d.status === 'ok') { msg.textContent = t('role_saved'); msg.style.color = 'var(--success)'; openRoleModal(); }
        else { msg.textContent = d.error || t('error_generic'); msg.style.color = 'var(--error)'; }
    } catch(e) { msg.textContent = t('error_generic'); msg.style.color = 'var(--error)'; }
}

async function deleteUserRole(username) {
    try {
        await fetch(`/api/users/roles/${encodeURIComponent(username)}`, { method: 'DELETE' });
        openRoleModal();
    } catch(e) { console.error(e); }
}

// ─── Integration Toggle Modal ─────────────────────────────────────────────────

const _integrationMeta = {
    teams: { label: 'MS Teams', icon: 'fa-brands fa-microsoft' },
    mqtt: { label: 'MQTT Broker', icon: 'fa-solid fa-network-wired' },
};

let _currentIntegration = null;

async function openIntegrationModal(name) {
    _currentIntegration = name;
    const meta = _integrationMeta[name] || { label: name, icon: 'fa-solid fa-plug' };
    document.getElementById('integration-modal-title').innerHTML =
        `<i class="${meta.icon}" style="color:var(--accent);"></i> ${meta.label}`;
    document.getElementById('integration-modal').style.display = 'flex';
    const el = document.getElementById('integration-modal-content');
    el.innerHTML = `<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>`;

    let details = null;
    try {
        const r = await fetch(`/api/integrations/${name}/status`);
        details = await r.json();
    } catch(e) { /* show toggle-only fallback below */ }

    const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';
    const toggleBtn = isAdmin ? `
        <div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;">
            <button onclick="toggleIntegration('${name}')" style="flex:1;min-width:120px;max-width:180px;background:var(--accent);color:#fff;border:none;padding:8px 0;border-radius:4px;cursor:pointer;font-size:0.88em;">
                <i class="fa-solid fa-power-off"></i> ${t('integration_toggle_btn')}
            </button>
            <button onclick="testIntegration('${name}')" id="integration-test-btn" style="flex:1;min-width:100px;max-width:140px;background:transparent;border:1px solid var(--success,#28a745);color:var(--success,#28a745);padding:8px 0;border-radius:4px;cursor:pointer;font-size:0.88em;">
                <i class="fa-solid fa-paper-plane"></i> Test
            </button>
        </div>
        <div id="integration-toggle-msg" style="margin-top:8px;font-size:0.82em;min-height:18px;text-align:center;"></div>` : '';

    if (!details || details.error) {
        el.innerHTML = `<div style="text-align:center;padding:20px;">${toggleBtn}</div>`;
        return;
    }

    const statusDot = (ok) => `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${ok ? 'var(--success)' : 'var(--text-muted)'};margin-right:6px;"></span>`;
    const yesNo = (v) => v ? `<span style="color:var(--success)">${t('yes')}</span>` : `<span style="color:var(--text-muted)">${t('no')}</span>`;

    const TR = (label, val) =>
        `<tr style="border-bottom:1px solid var(--border);">
            <td style="padding:8px 6px;color:var(--text-muted);width:45%;">${label}</td>
            <td style="padding:8px 6px;">${val}</td>
        </tr>`;

    let rows = '';
    if (name === 'mqtt') {
        // A missing library is not the same as an unreachable broker — each is handled differently.
        let st;
        if (!details.enabled) st = t('disabled_status');
        else if (details.library_available === false) st = t('mqtt_lib_missing');
        else st = details.connected ? t('int_connected') : t('int_disconnected');
        rows = TR(t('int_status'), statusDot(details.enabled && details.connected) + st)
             + TR(t('conn_listen'), `${details.host}:${details.port}`)
             + TR(t('int_user'), details.user || '—')
             + TR(t('int_topic_prefix'), details.topic_prefix);
    } else if (name === 'teams') {
        rows = TR(t('int_status'), statusDot(details.enabled) + (details.enabled ? t('enabled') : t('disabled_status')))
             + TR(t('int_channels'), details.channels_count)
             + TR(t('int_channel_names'), details.channels.length ? details.channels.join(', ') : '—');
    }

    let configForm = '';
    if (isAdmin && name === 'mqtt') {
        const _inp = (id,label,val,type,ph) => `<div style="margin-bottom:8px;"><label style="display:block;font-size:.78em;color:var(--text-muted);margin-bottom:2px;">${label}</label><input id="cfg-${id}" type="${type||'text'}" value="${(val!==undefined&&val!==null)?String(val).replace(/"/g,'&quot;'):''}" placeholder="${ph||''}" autocomplete="off" style="width:100%;padding:6px;background:var(--input-bg,#1e1e1e);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;box-sizing:border-box;"></div>`;
        let _f = '';
        {
            _f = _inp('mqtt_host','Host',details.host) + _inp('mqtt_port','Port',details.port,'number') + _inp('mqtt_user','User',details.user) + _inp('mqtt_pass','Heslo','','password','(pr\u00e1zdn\u00e9 = beze zm\u011bny)') + _inp('mqtt_topic_prefix','Topic prefix',details.topic_prefix);
        }
        configForm = `<details style="margin-top:10px;"><summary style="cursor:pointer;color:var(--accent);font-size:.85em;"><i class="fa-solid fa-gear"></i> ${t('ui_configure')}</summary><div style="margin-top:8px;">${_f}<button onclick="saveIntegrationConfig('${name}')" style="width:100%;background:var(--accent);color:#fff;border:none;padding:8px;border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button><div id="integration-cfg-msg" style="margin-top:6px;font-size:.8em;min-height:16px;text-align:center;"></div></div></details>`;
    }
    el.innerHTML = `
        <table style="width:100%;border-collapse:collapse;font-size:0.9em;margin-bottom:${isAdmin ? '18' : '4'}px;">
            ${rows}
        </table>
        ${configForm}
        <div style="text-align:center;margin-top:10px;">${toggleBtn}</div>`;
}

function closeIntegrationModal() {
    document.getElementById('integration-modal').style.display = 'none';
    _currentIntegration = null;
}

async function saveIntegrationConfig(name) {
    const msg = document.getElementById('integration-cfg-msg');
    const v = id => { const e = document.getElementById('cfg-' + id); return e ? e.value.trim() : ''; };
    const payload = {};
    if (name === 'mqtt') {
        payload['mqtt.host'] = v('mqtt_host');
        payload['mqtt.port'] = v('mqtt_port') || '1883';
        payload['mqtt.user'] = v('mqtt_user');
        payload['mqtt.topic_prefix'] = v('mqtt_topic_prefix') || 'sentinel';
        const p = v('mqtt_pass'); if (p) payload['mqtt.pass'] = p;   // empty does not overwrite
    }
    if (msg) { msg.textContent = '\u23f3 Ukl\u00e1d\u00e1m\u2026'; msg.style.color = 'var(--text-muted)'; }
    try {
        const r = await fetch('/api/config/update', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
        const d = await r.json().catch(() => ({}));
        if (r.ok && (d.status === 'ok' || d.status === undefined)) {
            if (msg) { msg.textContent = '\u2705 Ulo\u017eeno a aplikov\u00e1no'; msg.style.color = 'var(--success)'; }
        } else {
            if (msg) { msg.textContent = '\u26a0\ufe0f ' + (d.message || 'chyba ukl\u00e1d\u00e1n\u00ed'); msg.style.color = 'var(--error)'; }
        }
    } catch (e) {
        if (msg) { msg.textContent = '\u26a0\ufe0f ' + e; msg.style.color = 'var(--error)'; }
    }
}

// ── Notifications & Integrations Modal ──────────────────────────────────────
let _notiTab = null;

function openNotificationsModal(tab) {
    document.getElementById('notifications-modal').style.display = 'flex';
    switchNotiTab(tab || 'me');
}

function switchNotiTab(name) {
    _notiTab = name;
    document.querySelectorAll('[id^="ntab-"]').forEach(b => {
        if (b.id !== 'ntab-content') b.classList.toggle('active', b.id === `ntab-${name}`);
    });
    _loadNotiTab(name);
}

async function _loadNotiTab(name) {
    const el = document.getElementById('ntab-content');
    if (!el) return;
    if (name === 'me') return _loadMyNotify(el);
    el.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch(`/api/integrations/${name}/status`);
        const d = await r.json();
        const isAdmin = window.currentRole === 'admin' || window.currentRole === 'superadmin';

        const enabledBadge = d.enabled
            ? `<span style="color:var(--success);font-weight:600;"><i class="fa-solid fa-circle" style="font-size:.6em;vertical-align:middle;"></i> ${t('ui_active')}</span>`
            : `<span style="color:var(--text-muted);"><i class="fa-regular fa-circle" style="font-size:.6em;vertical-align:middle;"></i> ${t('ui_off')}</span>`;
        const toggleBtn = (isAdmin && name !== 'smtp')
            ? `<button onclick="_notiToggle('${name}')" style="padding:4px 12px;background:${d.enabled?'rgba(220,53,69,.15)':'rgba(40,167,69,.15)'};border:1px solid ${d.enabled?'rgba(220,53,69,.4)':'rgba(40,167,69,.4)'};color:${d.enabled?'#f87171':'var(--success)'};border-radius:4px;cursor:pointer;font-size:.82em;">${d.enabled?t('ui_turn_off'):t('ui_turn_on')}</button>`
            : '';

        // Helper: status table row
        const SR = (label, val) => `<tr><td style="padding:4px 0;color:var(--text-muted);width:40%;">${label}</td><td>${val}</td></tr>`;
        let statusTable = '';
        if (name === 'mqtt') {
            statusTable = SR(t('int_connected'), d.connected ? '<span style="color:var(--success);">✓ ' + t('ui_yes') + '</span>' : '<span style="color:var(--error);">✗ ' + t('ui_no') + '</span>')
                        + SR('Broker', `${_escape(d.host||'—')}:${d.port||1883}`)
                        + SR('Topic prefix', `<code>${_escape(d.topic_prefix||'sentinel')}</code>`)
                        + (d.user ? SR(t('int_user'), _escape(d.user)) : '');
        } else if (name === 'teams') {
            statusTable = SR(t('ui_webhooks'), t('ui_n_channels', {n: d.channels_count||0}))
                        + SR(t('int_channel_names'), (d.channels||[]).join(', ')||'—');
        } else if (name === 'smtp') {
            statusTable = SR('Server', d.host ? `${_escape(d.host)}:${d.port||587}` : `<span style="color:var(--text-muted);">${t('mynotify_smtp_none')}</span>`)
                        + SR(t('mynotify_smtp_from'), _escape(d.from||'—'));
        }

        // Config form (admin only)
        let configForm = '';
        if (isAdmin) {
            const inp = (id, label, val, type, ph) =>
                `<div style="margin-bottom:9px;">
                    <label style="display:block;font-size:.76em;color:var(--text-muted);margin-bottom:3px;text-transform:uppercase;letter-spacing:.04em;">${label}</label>
                    <input id="ncfg-${id}" type="${type||'text'}" value="${(val!==null&&val!==undefined)?String(val).replace(/"/g,'&quot;'):''}"
                        placeholder="${ph||''}" autocomplete="${type==='password'?'new-password':'off'}"
                        style="width:100%;padding:7px 9px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;box-sizing:border-box;">
                </div>`;
            const chk = (id, label, checked) =>
                `<label style="display:flex;align-items:center;gap:8px;margin-bottom:12px;cursor:pointer;font-size:.88em;">
                    <input type="checkbox" id="ncfg-${id}" ${checked?'checked':''} style="accent-color:var(--accent);width:15px;height:15px;">
                    ${label}
                </label>`;
            const row2 = (a, b) => `<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">${a}${b}</div>`;

            let fields = '';
            if (name === 'mqtt') {
                fields = chk('mqtt-enabled',t('ui_enabled_label'), d.enabled)
                       + row2(inp('mqtt-host','Broker host', d.host), inp('mqtt-port','Port', d.port||1883, 'number'))
                       + row2(inp('mqtt-user',t('int_user'), d.user||''), inp('mqtt-pass',t('mynotify_smtp_pass'),'','password',t('mynotify_keep_empty')))
                       + inp('mqtt-topic','Topic prefix', d.topic_prefix||'sentinel');
            } else if (name === 'teams') {
                fields = chk('teams-enabled',t('ui_enabled_label'), d.enabled)
                       + inp('teams-webhook','Webhook URL (general)', d.general_webhook||'', 'text', 'https://...');
            } else if (name === 'smtp') {
                fields = row2(inp('smtp-host','SMTP host', d.host||'', 'text', 'smtp.example.org'), inp('smtp-port','Port', d.port||587, 'number'))
                       + row2(inp('smtp-user', t('mynotify_smtp_user'), d.user||''), inp('smtp-pass', t('mynotify_smtp_pass'),'','password', t('mynotify_keep_empty')))
                       + inp('smtp-from', t('mynotify_smtp_from'), d.from||'', 'text', 'sentinel@example.org')
                       + `<div style="font-size:.78em;color:var(--text-muted);margin-bottom:6px;">${t('mynotify_smtp_hint')}</div>`;
            }

            configForm = `<div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);">
                <div style="font-size:.72rem;text-transform:uppercase;letter-spacing:.07em;color:var(--accent);margin-bottom:12px;font-weight:700;"><i class="fa-solid fa-gear"></i> ${t('ui_configuration')}</div>
                ${fields}
                <div style="display:flex;gap:8px;margin-top:10px;">
                    <button onclick="_notiSave('${name}')" style="flex:1;padding:8px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.85em;font-weight:600;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button>
                    <button onclick="_notiTest('${name}')" style="padding:8px 16px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-flask"></i> Test</button>
                </div>
                <div id="noti-save-result" style="margin-top:8px;font-size:.82em;min-height:16px;text-align:center;"></div>
                <div id="noti-test-result" style="margin-top:4px;font-size:.82em;min-height:16px;text-align:center;"></div>
            </div>`;
        }

        el.innerHTML = `
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
                <div style="font-size:.92em;">${enabledBadge}</div>
                <div>${toggleBtn}</div>
            </div>
            <table style="width:100%;font-size:.85em;border-collapse:collapse;">${statusTable}</table>
            ${configForm}`;
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</div>`;
    }
}

async function _notiSave(name) {
    const v = id => { const e = document.getElementById('ncfg-' + id); return e ? (e.type === 'checkbox' ? e.checked : e.value.trim()) : undefined; };
    const res = document.getElementById('noti-save-result');
    if (res) { res.style.color = 'var(--text-muted)'; res.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('ui_saving'); }

    let payload = {};
    if (name === 'mqtt') {
        payload = { enabled: v('mqtt-enabled'), host: v('mqtt-host'), port: parseInt(v('mqtt-port'))||1883, user: v('mqtt-user'), topic_prefix: v('mqtt-topic') };
        const p = v('mqtt-pass'); if (p) payload.pass = p;
    } else if (name === 'teams') {
        payload = { enabled: v('teams-enabled'), webhook_url: v('teams-webhook') };
    } else if (name === 'smtp') {
        payload = { host: v('smtp-host'), port: parseInt(v('smtp-port'))||587, user: v('smtp-user'), from: v('smtp-from') };
        const pw = v('smtp-pass'); if (pw) payload.password = pw;
    }

    try {
        const r = await fetch(`/api/integrations/${name}/save`, {
            method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)
        });
        const d = await r.json();
        if (res) {
            res.style.color = d.status === 'ok' ? 'var(--success)' : (d.status === 'warning' ? 'var(--warning)' : 'var(--error)');
            res.innerHTML = d.status === 'ok' ? '✅ ' + t('mynotify_saved') : `⚠ ${d.message || d.error || t('ui_error')}`;
        }
        if (d.status === 'ok') setTimeout(() => _loadNotiTab(name), 900);
    } catch(e) {
        if (res) { res.style.color = 'var(--error)'; res.innerHTML = `⚠ ${e}`; }
    }
}

async function _notiToggle(name) {
    await fetch(`/api/integrations/${name}/toggle`, {method:'POST'});
    _loadNotiTab(name);
}

async function _notiTest(name) {
    const res = document.getElementById('noti-test-result');
    if (res) res.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Testuji…';
    try {
        const r = await fetch(`/api/integrations/${name}/test`, {method:'POST'});
        const d = await r.json();
        if (res) {
            res.style.color = d.status === 'ok' ? 'var(--success)' : 'var(--error)';
            res.innerHTML = d.status === 'ok'
                ? `<i class="fa-solid fa-check"></i> ${_escape(d.reply||'OK')}`
                : `<i class="fa-solid fa-xmark"></i> ${_escape(d.reply||d.error||t('ui_error'))}`;
        }
    } catch(e) { if (res) { res.style.color='var(--error)'; res.innerHTML=String(e); } }
}

// Backward compatibility — the original openIntegrationModal redirects to the new modal
function _openIntegrationModalCompat(name) {
    openNotificationsModal(name);
}

async function toggleIntegration(name) {
    const msg = document.getElementById('integration-toggle-msg');
    msg.textContent = '...'; msg.style.color = 'var(--text-muted)';
    try {
        const r = await fetch(`/api/integrations/${name}/toggle`, { method: 'POST' });
        const d = await r.json();
        if (d.status === 'ok') {
            // Refresh modal content so status dot + label reflect new state
            await openIntegrationModal(name);
            const msgRefreshed = document.getElementById('integration-toggle-msg');
            if (msgRefreshed) {
                msgRefreshed.textContent = t('integration_toggled', {state: d.enabled ? t('enabled') : t('disabled')});
                msgRefreshed.style.color = d.enabled ? 'var(--success)' : 'var(--text-muted)';
            }
        } else {
            msg.textContent = d.error || t('error_generic');
            msg.style.color = 'var(--error)';
        }
    } catch(e) {
        msg.textContent = t('error_generic'); msg.style.color = 'var(--error)';
    }
}

async function testIntegration(name) {
    const msg = document.getElementById('integration-toggle-msg');
    const btn = document.getElementById('integration-test-btn');
    if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('mynotify_testing'); }
    msg.textContent = ''; msg.style.color = 'var(--text-muted)';
    try {
        const r = await fetch(`/api/integrations/${name}/test`, { method: 'POST' });
        const d = await r.json();
        if (d.status === 'ok') {
            msg.textContent = `✅ ${d.reply || t('ui_sent')}`;
            msg.style.color = 'var(--success,#28a745)';
        } else {
            msg.textContent = `❌ ${d.reply || d.error || t('ui_error')}`;
            msg.style.color = 'var(--error,#dc3545)';
        }
    } catch(e) {
        msg.textContent = '❌ ' + t('ui_network_error'); msg.style.color = 'var(--error,#dc3545)';
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Test'; }
    }
}

// ─── Token Display Modal (agent registration) ─────────────────────────────────

function showTokenModal(hostname, token) {
    document.getElementById('token-modal-hostname').textContent = hostname;
    document.getElementById('token-modal-value').textContent = token;
    document.getElementById('token-display-modal').style.display = 'flex';
    // 155: Generate QR code with agent config payload
    const qrEl = document.getElementById('token-modal-qr');
    if (qrEl) {
        qrEl.innerHTML = '';
        requestAnimationFrame(() => {
            if (typeof QRCode !== 'undefined') {
                const ingestUrl = window.location.origin + '/api/v1/agent/ingest';
                const payload = JSON.stringify({hostname, token, ingest_url: ingestUrl});
                try {
                    new QRCode(qrEl, {text: payload, width: 148, height: 148, colorDark: '#000', colorLight: '#fff', correctLevel: QRCode.CorrectLevel.M});
                } catch(e) {
                    qrEl.innerHTML = '<div style="font-size:.72em;color:#555;padding:8px;text-align:center;">' + t('ui_qr_failed') + '</div>';
                }
            } else {
                qrEl.innerHTML = '<div style="font-size:.72em;color:#555;padding:8px;text-align:center;">' + t('ui_qr_lib_missing') + '</div>';
            }
        });
    }
}

function closeTokenModal() {
    document.getElementById('token-display-modal').style.display = 'none';
    document.getElementById('token-modal-value').textContent = '';
    const qrEl = document.getElementById('token-modal-qr');
    if (qrEl) qrEl.innerHTML = '';
}

async function copyAgentToken() {
    const val = document.getElementById('token-modal-value').textContent;
    const btn = document.getElementById('token-copy-btn');
    await safeCopyText(val);
    btn.innerHTML = `<i class="fa-solid fa-check"></i> ${t('token_modal_copied')}`;
    btn.style.background = 'var(--success)';
    setTimeout(() => {
        btn.innerHTML = `<i class="fa-solid fa-copy"></i> ${t('token_modal_copy')}`;
        btn.style.background = '';
    }, 2000);
}

// ─── Suppress Rules ──────────────────────────────────────────────────────────

async function _supLoad() {
    const el = document.getElementById('sup-list');
    if (!el) return;
    el.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i>`;
    try {
        const r = await fetch('/api/suppress/rules');
        const d = await r.json();
        const rules = d.rules || [];
        if (!rules.length) {
            el.innerHTML = `<div style="color:var(--text-muted);padding:16px 0;">${t('ui_no_suppress_rules')}</div>`;
            return;
        }
        el.innerHTML = `<table style="width:100%;border-collapse:collapse;font-size:.85em;">
            <thead><tr style="border-bottom:1px solid var(--border);color:var(--text-muted);">
                <th style="padding:6px 8px;text-align:left;">Host</th>
                <th style="padding:6px 8px;text-align:left;">Plugin</th>
                <th style="padding:6px 8px;text-align:left;">${t('reason_col')}</th>
                <th style="padding:6px 8px;text-align:left;">${t('ui_added_by')}</th>
                <th style="padding:6px 8px;text-align:left;">${t('ui_expires')}</th>
                <th style="padding:6px 8px;"></th>
            </tr></thead>
            <tbody>${rules.map(r => `
            <tr style="border-bottom:1px solid var(--border);">
                <td style="padding:6px 8px;"><code>${_escape(r.host_pattern)}</code></td>
                <td style="padding:6px 8px;"><code>${_escape(r.plugin_pattern)}</code></td>
                <td style="padding:6px 8px;color:var(--text-muted);">${_escape(r.reason||'—')}</td>
                <td style="padding:6px 8px;color:var(--text-muted);">${_escape(r.created_by||'—')}</td>
                <td style="padding:6px 8px;color:var(--text-muted);">${r.expires_at ? fmtTs(r.expires_at) : '∞'}</td>
                <td style="padding:6px 8px;text-align:right;">
                    <button onclick="_supDelete(${r.id})" style="padding:3px 8px;background:transparent;border:1px solid var(--error);color:var(--error);border-radius:3px;cursor:pointer;font-size:.8em;">
                        <i class="fa-solid fa-trash"></i>
                    </button>
                </td>
            </tr>`).join('')}</tbody>
        </table>`;
    } catch(e) {
        el.innerHTML = `<div style="color:var(--error);">${t('ui_error')}: ${_escape(e.message)}</div>`;
    }
}

async function _supAdd() {
    const host = document.getElementById('sup-host')?.value.trim() || '*';
    const plugin = document.getElementById('sup-plugin')?.value.trim();
    const reason = document.getElementById('sup-reason')?.value.trim() || '';
    if (!plugin) { _uiAlert(t('ui_enter_plugin_pattern')); return; }
    try {
        const r = await fetch('/api/suppress/rules', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({host_pattern: host, plugin_pattern: plugin, reason})
        });
        const d = await r.json();
        if (d.status === 'ok') {
            document.getElementById('sup-plugin').value = '';
            document.getElementById('sup-reason').value = '';
            _supLoad();
            _toolsTabLoaded.delete('suppress');
            _toolsTabLoaded.add('suppress');
        } else {
            _uiAlert(t('ui_error') + ': ' + (d.error || 'unknown'));
        }
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e.message); }
}

async function _supDelete(id) {
    if (!confirm(t('ui_delete_suppress_confirm'))) return;
    try {
        const r = await fetch(`/api/suppress/rules/${id}`, {method: 'DELETE'});
        const d = await r.json();
        if (d.status === 'ok') _supLoad();
        else _uiAlert(t('ui_error') + ': ' + (d.error || 'unknown'));
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e.message); }
}

// ── Keyboard Shortcuts Overlay (002) ─────────────────────────────────────────
const _SHORTCUTS = [
    { key: '?',      desc: 'ui_sc_help' },
    { key: 'Esc',    desc: 'ui_sc_close' },
    { key: 'r',      desc: 'ui_sc_refresh' },
    { key: 's',      desc: 'ui_sc_settings' },
    { key: 'a',      desc: 'ui_sc_tools' },
    { key: 'n',      desc: 'ui_sc_chat' },
    { key: '1',      desc: 'ui_sc_infra' },
    { key: '2',      desc: 'ui_sc_agent' },
    { key: '3',      desc: 'ui_sc_security' },
    { key: '4',      desc: 'ui_sc_root' },
    { key: 'F',      desc: 'ui_sc_tail' },
    { key: 'F11',    desc: 'ui_sc_fullscreen' },
    { key: 'Alt+F',  desc: 'ui_sc_filter' },
    { key: 'Alt+A',  desc: 'ui_sc_ack' },
    { key: 'Alt+E',  desc: 'ui_sc_csv' },
    { key: 'Ctrl+K', desc: 'ui_sc_search' },
];

function openShortcutsOverlay() {
    const existing = document.getElementById('shortcuts-overlay');
    if (existing) { existing.remove(); return; }
    const rows = _SHORTCUTS.map(s =>
        `<tr><td style="padding:6px 14px 6px 0;"><kbd style="background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.2);border-radius:4px;padding:2px 8px;font-family:monospace;font-size:.9em;">${s.key}</kbd></td><td style="padding:6px 0;color:var(--text-main);font-size:.88em;">${t(s.desc)}</td></tr>`
    ).join('');
    const el = document.createElement('div');
    el.id = 'shortcuts-overlay';
    el.style.cssText = 'position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);z-index:9999;background:var(--modal-bg,var(--panel));border:1px solid var(--border);border-radius:10px;padding:20px 24px;min-width:360px;box-shadow:0 8px 40px rgba(0,0,0,.5);';
    el.innerHTML = `<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;">
        <b style="color:var(--text-main);font-size:1em;">⌨ ${t('ui_shortcuts_title')}</b>
        <span onclick="this.closest('#shortcuts-overlay').remove()" style="cursor:pointer;color:var(--text-muted);font-size:1.2em;">✕</span>
    </div>
    <table style="border-collapse:collapse;width:100%;">${rows}</table>
    <div style="margin-top:12px;font-size:.75em;color:var(--text-muted);text-align:center;">${t('ui_press')} <kbd style="background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.2);border-radius:3px;padding:1px 6px;">?</kbd> ${t('ui_or')} <kbd style="background:rgba(255,255,255,.1);border:1px solid rgba(255,255,255,.2);border-radius:3px;padding:1px 6px;">Esc</kbd> ${t('ui_to_close')}</div>`;
    document.body.appendChild(el);
}

// 308: Add ARIA attributes to all modal overlays on initialisation
(function _addAriaToModals() {
    document.querySelectorAll('.modal-overlay').forEach(overlay => {
        const modal = overlay.querySelector('.modal');
        if (modal) {
            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            const header = modal.querySelector('.modal-header span, .modal-header h2, .modal-header');
            if (header) modal.setAttribute('aria-labelledby', header.id || (header.id = `mh_${Math.random().toString(36).slice(2,7)}`));
        }
    });
})();

document.addEventListener('keydown', (e) => {
    const tag = (document.activeElement?.tagName || '').toLowerCase();
    const inInput = tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable;

    // 132: Alt+F → focus the filter in the issues modal (works in an input too)
    if (e.altKey && e.key === 'f') {
        const modal = document.getElementById('dedicated-issues-modal');
        if (modal && modal.style.display === 'flex') {
            e.preventDefault();
            const fi = document.getElementById('issues-filter-input');
            if (fi) { fi.focus(); fi.select(); }
        }
        return;
    }

    // 376: Ctrl+K → palette (script-nav.js); the old global search replaced,
    // otherwise both windows opened at once.
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        if (typeof openPalette === 'function') openPalette(); else _openGlobalSearch();
        return;
    }
    if (e.key === 'Escape') {
        const overlay = document.getElementById('shortcuts-overlay');
        if (overlay) { overlay.remove(); return; }
        // Note: `.modal` is the inner box and 26 of them have display:flex hard-coded
        // in an inline style — the old selector hit the first of them in the DOM regardless
        // of whether its overlay was open: it hid the content and left the overlay
        // hanging (user trapped). Solved via the visible .modal-overlay.
        const openOverlays = [...document.querySelectorAll('.modal-overlay')]
            .filter(m => getComputedStyle(m).display !== 'none');
        const top = openOverlays[openOverlays.length - 1];   // last in DOM = on top
        if (top) {
            // Prefer the modal's own close button — it also clears refresh intervals
            const closer = top.querySelector('.modal-header [onclick*="close"]')
                        || top.querySelector('[onclick*="close"]');
            if (closer) closer.click();
            else top.style.display = 'none';
        }
        return;
    }
    if (inInput) return;
    switch(e.key) {
        case '?': openShortcutsOverlay(); break;
        case 'r': if (typeof updateStatus === 'function') updateStatus(); break;
        // the function is called openSettingsModal — 'openSettings' does not exist,
        // so the typeof guard silently disabled the shortcut
        case 's': if (typeof openSettingsModal === 'function') openSettingsModal(); break;
        case 'a': if (typeof openToolsModal === 'function') openToolsModal(); break;
        case 'n': document.getElementById('user-input')?.focus(); break;
        case '1': if (typeof openIssuesModal === 'function') openIssuesModal('infra'); break;
        case '2': if (typeof openIssuesModal === 'function') openIssuesModal('agent'); break;
        case '3': if (typeof openIssuesModal === 'function') openIssuesModal('security'); break;
        case '4': if (typeof openIssuesModal === 'function') openIssuesModal('root'); break;
        case 'F': document.querySelector('[onclick*="tail"]')?.click(); break;
        case 'F11': e.preventDefault(); _ltToggleFullscreen(); break;
    }
});

// ── 219: Internal wiki ────────────────────────────────────────────────────────
let _wikiCurrentSlug = null;
const _isAdmin = () => window.currentRole === 'admin' || window.currentRole === 'superadmin';

async function _wikiLoad() {
    const listEl = document.getElementById('wiki-list');
    const contentEl = document.getElementById('wiki-content');
    if (!listEl) return;
    listEl.innerHTML = '<div style="color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/wiki');
        const d = await r.json();
        const pages = d.pages || [];
        if (!pages.length) {
            listEl.innerHTML = `<div style="color:var(--text-muted);font-size:.83em;padding:8px 0;">${t('ui_wiki_no_pages')}</div>`;
            return;
        }
        listEl.innerHTML = pages.map(p =>
            `<div onclick="_wikiOpen('${_escape(p.slug)}')" style="padding:7px 8px;cursor:pointer;border-radius:4px;font-size:.85em;margin-bottom:2px;background:${_wikiCurrentSlug===p.slug?'rgba(77,166,255,.15)':'transparent'};border-left:2px solid ${_wikiCurrentSlug===p.slug?'var(--accent)':'transparent'};">
                <div style="font-weight:600;">${_escape(p.title)}</div>
                <div style="font-size:.72em;color:var(--text-muted);">${fmtDate((p.updated_at||''))} · ${_escape(p.updated_by||'')}</div>
             </div>`
        ).join('');
        if (!_wikiCurrentSlug && pages.length) _wikiOpen(pages[0].slug);
    } catch(e) { listEl.innerHTML = `<span style="color:var(--error);">${t('ui_error')}: ${e}</span>`; }
}

async function _wikiOpen(slug) {
    _wikiCurrentSlug = slug;
    const contentEl = document.getElementById('wiki-content');
    if (!contentEl) return;
    contentEl.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    const r = await fetch(`/api/wiki/${encodeURIComponent(slug)}`);
    const d = await r.json();
    if (d.error) { contentEl.innerHTML = `<span style="color:var(--error);">${d.error}</span>`; return; }
    const md = _renderMarkdown(d.content || '');
    const editBtn = _isAdmin()
        ? `<button onclick="_wikiEdit('${_escape(slug)}')" style="padding:3px 10px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.78em;"><i class="fa-solid fa-pen"></i> ${t('ui_edit')}</button>
           <button onclick="_wikiDelete('${_escape(slug)}')" style="padding:3px 8px;background:transparent;border:1px solid rgba(220,53,69,.4);color:#f87171;border-radius:4px;cursor:pointer;font-size:.78em;"><i class="fa-solid fa-trash"></i></button>`
        : '';
    contentEl.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px;">
        <h2 style="margin:0;font-size:1.1em;">${_escape(d.title)}</h2>
        <div style="display:flex;gap:6px;">${editBtn}</div>
    </div>
    <div style="font-size:.83em;color:var(--text-muted);margin-bottom:12px;">${fmtTs((d.updated_at||''))} · ${_escape(d.updated_by||'')}</div>
    <div style="line-height:1.6;">${md}</div>`;
    _wikiLoad(); // refresh list to highlight current
}

function _wikiNewPage() {
    _wikiEditForm('', '', '');
}

function _wikiEdit(slug) {
    fetch(`/api/wiki/${encodeURIComponent(slug)}`).then(r=>r.json()).then(d => {
        _wikiEditForm(d.slug||'', d.title||'', d.content||'');
    });
}

function _wikiEditForm(slug, title, content) {
    const contentEl = document.getElementById('wiki-content');
    if (!contentEl) return;
    contentEl.innerHTML = `
        <div style="display:grid;gap:8px;">
            <input id="wiki-edit-title" value="${_escape(title)}" placeholder="${t('ui_page_title_ph')}" style="padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.9em;">
            <input id="wiki-edit-slug" value="${_escape(slug)}" placeholder="${t('ui_slug_ph')}" style="padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.85em;font-family:monospace;" ${slug?'readonly':''}>
            <textarea id="wiki-edit-content" rows="14" placeholder="${t('ui_markdown_ph')}" style="padding:7px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.84em;resize:vertical;font-family:monospace;">${_escape(content)}</textarea>
            <div style="display:flex;gap:8px;">
                <button onclick="_wikiSave()" style="padding:6px 16px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button>
                <button onclick="_wikiLoad()" style="padding:6px 14px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.85em;">${t('cancel')}</button>
                <span id="wiki-save-msg" style="font-size:.8em;align-self:center;"></span>
            </div>
        </div>`;
    // Auto-generate slug from title if new
    if (!slug) {
        document.getElementById('wiki-edit-title').addEventListener('input', e => {
            const slugEl = document.getElementById('wiki-edit-slug');
            if (slugEl && !slugEl.value) slugEl.value = e.target.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
        });
    }
}

async function _wikiSave() {
    const title = document.getElementById('wiki-edit-title')?.value.trim();
    const slug = document.getElementById('wiki-edit-slug')?.value.trim();
    const content = document.getElementById('wiki-edit-content')?.value || '';
    const msg = document.getElementById('wiki-save-msg');
    if (!title || !slug) { if(msg){msg.style.color='var(--error)';msg.textContent=t('ui_fill_title_slug');} return; }
    try {
        const r = await fetch('/api/wiki', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({title, slug, content})});
        const d = await r.json();
        if (d.status === 'ok') { _wikiCurrentSlug = slug; _wikiLoad(); _wikiOpen(slug); }
        else if (msg) { msg.style.color='var(--error)'; msg.textContent = d.error || t('ui_error'); }
    } catch(e) { if(msg){msg.style.color='var(--error)';msg.textContent=String(e);} }
}

async function _wikiDelete(slug) {
    if (!confirm(t('ui_wiki_delete_confirm', {slug}))) return;
    await fetch(`/api/wiki/${encodeURIComponent(slug)}`, {method:'DELETE'});
    _wikiCurrentSlug = null;
    _wikiLoad();
    const contentEl = document.getElementById('wiki-content');
    if (contentEl) contentEl.innerHTML = '';
}

// M2-4: About modal — moved from an inline script in index.html
function openAboutModal() {
    const modal = document.getElementById('about-modal');
    if (modal) { modal.style.display = 'flex'; }
    // Reset the flag so the log is always reloaded on open
    _jokeLogLoaded = false;
}
function closeAboutModal() {
    const modal = document.getElementById('about-modal');
    if (modal) modal.style.display = 'none';
}
function closeAboutModalOutside(event) {
    const modal = document.getElementById('about-modal');
    if (event.target === modal) modal.style.display = 'none';
}
let _jokeLogLoaded = false;
async function _loadJokeLog() {
    if (_jokeLogLoaded) return;
    _jokeLogLoaded = true;
    const body = document.getElementById('joke-log-body');
    if (!body) return;
    try {
        const r = await fetch('/api/analyze/infra_joke_log');
        const d = await r.json();
        const log = d.log || [];
        if (!log.length) {
            body.innerHTML = '<span style="color:var(--text-muted);font-style:italic;">' + t('ui_no_jokes') + '</span>';
            return;
        }
        body.innerHTML = log.map(e =>
            `<div style="background:rgba(255,255,255,.03);border:1px solid var(--border);border-radius:4px;padding:6px 10px;">
                <span style="color:var(--text-muted);font-size:.75em;margin-right:8px;">${e.ts}</span>
                <span style="font-style:italic;color:var(--text-main);">${e.joke}</span>
            </div>`
        ).join('');
    } catch(e) {
        body.innerHTML = '<span style="color:var(--error);">' + t('ui_load_error') + '</span>';
    }
}

// ── Lifecycle: issue validity check (recheck) ───────────────────────────────
async function _recheckIssue(kb64) {
    _lifecycleToast('<i class="fa-solid fa-stethoscope"></i> ' + t('ui_verifying'));
    try {
        let r = await fetch(`/api/issues/${kb64}/recheck`, {
            method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'
        });
        let d = await r.json();
        if (d.error) { _lifecycleToast('❌ ' + _escape(d.error)); return; }
        if (d.verdict === 'uncertain'
            && confirm((d.detail || '') + '\n\n' + t('ui_resolve_anyway'))) {
            r = await fetch(`/api/issues/${kb64}/recheck`, {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({force: true})
            });
            d = await r.json();
        }
        const icons = {resolved: '✅', still_active: '🔄', uncertain: '❓', gone: '✅'};
        _lifecycleToast(`${icons[d.verdict] || ''} ${_escape(d.detail || '')}`);
        if (d.verdict === 'resolved' || d.verdict === 'gone') {
            if (typeof updateStatus === 'function') updateStatus();
        }
    } catch (e) {
        _lifecycleToast('❌ ' + t('ui_recheck_failed'));
    }
}

function _lifecycleToast(html) {
    const t = document.createElement('div');
    t.className = 'sentinel-toast';
    t.innerHTML = `<div style="font-size:.9em;line-height:1.4;">${html}</div>`;
    t.onclick = () => t.remove();
    document.body.appendChild(t);
    setTimeout(() => { if (document.body.contains(t)) t.remove(); }, 6000);
}

// ── Event centre (383): latest alerts + AI daily overview ───────────────────
function toggleNotifCenter() {
    const p = document.getElementById('notif-center-panel');
    if (!p) return;
    const open = p.style.display !== 'flex';
    p.style.display = open ? 'flex' : 'none';
    if (open) _loadNotifCenter();
}

// What changed in the last 24 h (facts from /api/digest/changes, no AI): counts and the first few items of each kind.
// A user without access to incidents simply gets no section.
async function _ncChanges(box) {
    try {
        const r = await fetch('/api/digest/changes?hours=24');
        if (!r.ok) return;
        const d = await r.json(), c = d.counts || {};
        const list = (title, arr, fmt) => arr && arr.length
            ? '<div style="margin-top:4px;"><b>' + _escape(title) + '</b>' + arr.slice(0, 5).map(x => '<div style="padding-left:10px;">' + fmt(x) + '</div>').join('') +
              (arr.length > 5 ? '<div style="padding-left:10px;color:var(--text-muted);">… +' + (arr.length - 5) + '</div>' : '') + '</div>' : '';
        const head = t('ui_changes_counts').replace('{o}', c.opened || 0).replace('{r}', c.resolved || 0).replace('{n}', c.agents_new || 0).replace('{q}', c.agents_quiet || 0);
        const body = list(t('ui_changes_opened'), d.opened, x => _escape(x.host || '') + ': ' + _escape(x.text || x.plugin || '')) +
            list(t('ui_changes_resolved'), d.resolved, x => _escape(x.host || '') + ': ' + _escape(x.plugin || '') + ' <span style="color:var(--text-muted);">(' + _escape(x.reason + (x.by ? ', ' + x.by : '')) + ')</span>') +
            list(t('ui_changes_new'), d.agents_new, x => _escape(x.hostname || '')) +
            list(t('ui_changes_quiet'), d.agents_quiet, x => _escape(x.hostname || ''));
        box.insertAdjacentHTML('beforeend', '<details style="font-size:.82em;margin-top:8px;border-top:1px solid var(--border,#333);padding-top:6px;"><summary style="cursor:pointer;">' +
            _escape(t('ui_changes_title')) + ' — ' + _escape(head) + '</summary>' + (body || '<div style="color:var(--text-muted);">' + _escape(t('ui_changes_none')) + '</div>') + '</details>');
    } catch (e) { /* the section is optional */ }
}

async function _loadNotifCenter() {
    const dEl = document.getElementById('notif-center-digest');
    const lEl = document.getElementById('notif-center-list');
    if (!dEl || !lEl) return;
    try {
        const r = await fetch('/api/analyze/daily_digest');
        const d = await r.json();
        if (d.digest && d.digest.text) {
            dEl.innerHTML =
                `<div style="font-size:.72em;color:var(--text-muted);margin-bottom:4px;">` +
                `<i class="fa-solid fa-robot"></i> ${t('ui_ai_digest')} — ${_escape(d.digest.date || '')}</div>` +
                `<div style="font-size:.85em;line-height:1.5;">${d.digest.text.replace(/\n/g, '<br>')}</div>`;
        } else {
            dEl.innerHTML = '<span style="color:var(--text-muted);font-size:.82em;font-style:italic;">' + t('ui_no_digest') + '</span>';
        }
    } catch (e) { dEl.innerHTML = ''; }
    _ncChanges(dEl);
    lEl.innerHTML = '<div style="text-align:center;padding:14px;color:var(--text-muted);"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    try {
        const r = await fetch('/api/issues/history?limit=40');
        const d = await r.json();
        window._ncItems = d.items || [];
        const items = _ncFiltered();
        _ncList();
        if (!items.length) {
            lEl.innerHTML = '<div style="color:var(--text-muted);font-style:italic;padding:10px;font-size:.85em;">' + t('ui_no_events') + '</div>';
            return;
        }
        lEl.innerHTML = items.map(e => {
            const resolved = e.issue_status === 'resolved';
            const icon = resolved
                ? '<i class="fa-solid fa-check" style="color:var(--success);margin-top:2px;"></i>'
                : '<i class="fa-solid fa-triangle-exclamation" style="color:#fd7e14;margin-top:2px;"></i>';
            const ts = ((resolved ? e.resolved_at : e.last_seen) || '').replace('T', ' ').split('.')[0].slice(5, 16);
            const reasonLbl = {stale_auto: 'auto: stale', agent_report_ok: 'agent OK', detector_ok: t('ui_rr_detector_ok'),
                               source_recovered: t('ui_rr_source_ok'), recheck_confirmed: 'recheck', recheck_forced: t('ui_rr_recheck_manual'),
                               channel_expiry: t('ui_rr_expiry'), agent_silent: t('ui_rr_silent'), deleted: t('ui_rr_deleted'), manual: t('ui_rr_manual')}[(e.resolve_reason || '').split(':')[0]] || '';
            const reasonNote = (e.resolve_reason || '').indexOf(':') > 0 ? (e.resolve_reason || '').slice((e.resolve_reason || '').indexOf(':') + 1) : '';
            const reasonText = [reasonLbl, e.resolved_by || '', reasonNote].filter(Boolean).join(' · ');
            const reasonBadge = reasonText
                ? `<span style="background:rgba(108,117,125,.2);color:#adb5bd;border-radius:3px;font-size:.85em;padding:0 4px;margin-left:4px;">${_escape(reasonText)}</span>`
                : '';
            const fresh = _ncUnread(e) ? ' nc-unread' : '';
            return `<div class="nc-item${fresh}" style="display:flex;gap:8px;padding:6px 10px;border-bottom:1px solid var(--border);font-size:.8em;align-items:flex-start;">
                ${icon}<div style="min-width:0;">
                <b>${_escape(e.host || '?')}</b> · ${_escape(e.plugin_name || '?')}
                <span style="color:var(--text-muted);">${ts}</span>${reasonBadge}<br>
                <span style="color:var(--text-muted);word-break:break-word;">${_escape((e.last_line || '').slice(0, 110))}</span>
                </div></div>`;
        }).join('');
    } catch (e) {
        lEl.innerHTML = '<div style="color:var(--error);padding:10px;font-size:.85em;">' + t('ui_load_error') + '</div>';
    }
}

// ── Event centre: filter, unread and count on the icon (22) ─────────────────
function _ncTime(e) { return (e.issue_status === 'resolved' ? e.resolved_at : e.last_seen) || ''; }
function _ncRead() { try { return localStorage.getItem('sentinel_nc_read') || ''; } catch (x) { return ''; } }
function _ncUnread(e) { const r = _ncRead(); return !r || String(_ncTime(e)).replace(' ', 'T') > r; }
function _ncFiltered() {
    const f = window._ncFiltr || 'all';
    return (window._ncItems || []).filter(e => f === 'all' || (f === 'resolved') === (e.issue_status === 'resolved'));
}
function _ncSet(f) { window._ncFiltr = f; _loadNotifCenter(); }
function _ncMarkRead() {
    try { localStorage.setItem('sentinel_nc_read', new Date().toISOString()); } catch (x) {}
    _ncBadge([]);
    _loadNotifCenter();
}
// Event centre icon: no counter (it was always lit). A small dot only when an
// unread, still active item is high or critical.
function _ncImportant(e) {
    return e.issue_status === 'active' && ['critical', 'high'].includes(String(e.severity || '').toLowerCase());
}
function _ncBadge(items) {
    const b = document.getElementById('notif-center-btn');
    if (!b) return;
    let o = document.getElementById('nc-badge');
    if (!o) { o = document.createElement('b'); o.id = 'nc-badge'; o.className = 'nc-dot'; b.style.position = 'relative'; b.appendChild(o); }
    const n = (items || []).filter(e => _ncUnread(e) && _ncImportant(e)).length;
    o.style.display = n ? '' : 'none';
    o.title = n ? t('nc_dot_title', {n}) : '';
}
function _ncList() {
    const l = document.getElementById('notif-center-list');
    if (!l) return;
    let bar = document.getElementById('nc-bar');
    if (!bar) { bar = document.createElement('div'); bar.id = 'nc-bar'; bar.className = 'nc-bar'; l.parentElement.insertBefore(bar, l); }
    const f = window._ncFiltr || 'all';
    const n = (window._ncItems || []).filter(_ncUnread).length;
    const chip = (k, txt) => `<button type="button" class="chip inc-chip ${f === k ? 'on' : ''}" onclick="_ncSet('${k}')">${txt}</button>`;
    bar.innerHTML = chip('all', t('nc_all')) + chip('open', t('nc_open')) + chip('resolved', t('nc_resolved'))
        + `<button type="button" class="btn btn-sm btn-ghost" style="margin-left:auto" onclick="_ncMarkRead()" ${n ? '' : 'disabled'}><i class="fa-solid fa-check-double"></i> ${t('nc_mark_read')}</button>`;
    _ncBadge(window._ncItems);
}
async function _ncRefreshBadge() {
    try {
        const d = await (await fetch('/api/issues/history?limit=40')).json();
        window._ncItems = d.items || [];
        _ncBadge(window._ncItems);
    } catch (x) {}
}
document.addEventListener('DOMContentLoaded', () => { setTimeout(_ncRefreshBadge, 4000); setInterval(_ncRefreshBadge, 60000); });

async function _regenDigest(btn) {
    if (btn) btn.classList.add('fa-spin');
    try {
        await fetch('/api/analyze/daily_digest', {
            method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'
        });
        await _loadNotifCenter();
    } catch (e) {
        _lifecycleToast('❌ ' + t('ui_digest_failed'));
    } finally {
        if (btn) btn.classList.remove('fa-spin');
    }
}

// ── 386: Named conversations (localStorage per browser) ─────────────────────

function _convLoad() {
    try { return JSON.parse(localStorage.getItem('sentinel_conversations') || '[]'); }
    catch { return []; }
}

function _convStore(list) {
    // max 10 conversations, each max ~200 kB — localStorage limit ~5 MB
    try { _lsSet('sentinel_conversations', JSON.stringify(fmtDate(list))); }
    catch (e) { _uiAlert(t('ui_save_too_big')); }
}

function _convMenuToggle() {
    const menu = document.getElementById('conv-menu');
    if (!menu) return;
    if (menu.style.display === 'block') { menu.style.display = 'none'; return; }
    _convMenuRender();
    menu.style.display = 'block';
}

function _convMenuRender() {
    const menu = document.getElementById('conv-menu');
    if (!menu) return;
    const convs = _convLoad();
    const hasChat = !!document.querySelector('#chat-history .message, #chat-history div');
    const rows = convs.map((c, i) => `
        <div style="display:flex; align-items:center; gap:6px; padding:4px 6px; border-radius:4px;"
             onmouseover="this.style.background='rgba(255,255,255,.05)'" onmouseout="this.style.background=''">
            <span onclick="_convOpen(${i})" style="flex:1; font-size:.84em; cursor:pointer; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${_escape(c.name)} (${c.date})">
                <i class="fa-solid fa-comments" style="color:var(--accent); font-size:.8em; margin-right:5px;"></i>${_escape(c.name)}
                <span style="color:var(--text-muted); font-size:.78em;">${c.date}</span></span>
            <i class="fa-solid fa-times" onclick="_convDelete(${i})" title="${t('ui_delete')}" style="color:var(--text-muted); cursor:pointer; font-size:.78em;"></i>
        </div>`).join('');
    menu.innerHTML = `
        ${rows || '<div style="color:var(--text-muted); font-size:.8em; padding:6px; font-style:italic;">' + t('ui_no_saved_convs') + '</div>'}
        <div style="border-top:1px solid var(--border); margin-top:4px; padding-top:5px; display:flex; gap:5px;">
            <button onclick="_convSave()" ${hasChat ? '' : 'disabled'}
                style="flex:1; padding:4px; background:transparent; border:1px dashed var(--border); color:${hasChat ? 'var(--accent)' : 'var(--text-muted)'}; border-radius:4px; cursor:${hasChat ? 'pointer' : 'default'}; font-size:.8em;">
                <i class="fa-solid fa-floppy-disk"></i> ${t('ui_save_current')}</button>
            <button onclick="_convNew()" style="flex:1; padding:4px; background:transparent; border:1px dashed var(--border); color:var(--text-muted); border-radius:4px; cursor:pointer; font-size:.8em;">
                <i class="fa-solid fa-plus"></i> ${t('ui_new_conv')}</button>
        </div>`;
}

function _convSave() {
    const ch = document.getElementById('chat-history');
    if (!ch || !ch.innerHTML.trim()) return;
    const name = prompt(t('ui_conv_name'), new Date().toLocaleString('cs-CZ'));
    if (!name) return;
    const convs = _convLoad().filter(c => c.name !== name);
    convs.unshift({name, date: new Date().toLocaleDateString('cs-CZ'), html: ch.innerHTML.slice(0, 200000)});
    _convStore(convs);
    _convMenuRender();
}

function _convOpen(idx) {
    const c = _convLoad()[idx];
    const ch = document.getElementById('chat-history');
    if (!c || !ch) return;
    if (ch.innerHTML.trim() && !confirm(t('ui_replace_chat_confirm'))) return;
    ch.innerHTML = c.html;
    ch.scrollTop = ch.scrollHeight;
    const menu = document.getElementById('conv-menu');
    if (menu) menu.style.display = 'none';
}

function _convNew() {
    const ch = document.getElementById('chat-history');
    if (ch && ch.innerHTML.trim() && !confirm(t('ui_clear_chat_confirm'))) return;
    if (ch) ch.innerHTML = '';
    const menu = document.getElementById('conv-menu');
    if (menu) menu.style.display = 'none';
}

function _convDelete(idx) {
    const convs = _convLoad();
    convs.splice(idx, 1);
    _convStore(convs);
    _convMenuRender();
}

// 266: Chat export to Markdown
function exportChatToMarkdown() {
    const msgs = document.querySelectorAll('#chat-history .message');
    if (!msgs.length) { _uiAlert(t('ui_chat_empty')); return; }
    const lines = [`# Sentinel Chat Export\n_${new Date().toLocaleString('cs-CZ')}_\n`];
    msgs.forEach(m => {
        const isUser = m.classList.contains('user');
        const prefix = isUser ? '**Ty:** ' : '**Sentinel:** ';
        lines.push(prefix + m.innerText.trim());
    });
    const blob = new Blob([lines.join('\n\n')], {type: 'text/markdown'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `sentinel_chat_${new Date().toISOString().slice(0,10)}.md`;
    a.click();
}

// 267: Dashboard live clock
(function _initDashClock() {
    function _tick() {
        const el = document.getElementById('dash-live-clock');
        if (el) {
            const n = new Date();
            el.textContent = n.toLocaleTimeString('cs-CZ') + ' · ' + n.toLocaleDateString('cs-CZ');
        }
    }
    setInterval(_tick, 1000);
    document.addEventListener('DOMContentLoaded', _tick);
})();

// 280: Agent deployment helper — generates a one-liner install command
// ── 329: Bulk agent deployment ──────────────────────────────────────────────
function _openBulkDeployModal() {
    document.getElementById('bulk-deploy-overlay')?.remove();
    const ov = document.createElement('div');
    ov.id = 'bulk-deploy-overlay';
    ov.className = 'modal-overlay';
    ov.style.cssText = 'display:flex;align-items:center;justify-content:center;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:10010;';
    ov.onclick = e => { if (e.target === ov) ov.remove(); };
    ov.innerHTML = `
      <div style="background:var(--bg);border:1px solid var(--border);border-radius:8px;width:680px;max-width:94%;max-height:88vh;display:flex;flex-direction:column;">
        <div style="display:flex;justify-content:space-between;align-items:center;padding:12px 18px;border-bottom:1px solid var(--border);">
            <b><i class="fa-solid fa-boxes-stacked" style="color:var(--accent);margin-right:7px;"></i>${t('ui_bulk_deploy')}</b>
            <i class="fa-solid fa-times" style="cursor:pointer;" onclick="document.getElementById('bulk-deploy-overlay').remove()"></i>
        </div>
        <div style="padding:16px;overflow-y:auto;display:flex;flex-direction:column;gap:10px;">
            <div style="font-size:.84em;color:var(--text-muted);">${t('ui_bulk_hosts_hint')}</div>
            <textarea id="bd-hosts" rows="6" placeholder="server1&#10;server2&#10;server3.domena.cz" spellcheck="false"
                style="width:100%;padding:8px 10px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-family:monospace;font-size:.85em;resize:vertical;"></textarea>
            <div style="display:flex;gap:8px;align-items:center;">
                <button onclick="_bulkDeployGenerate('bash')" style="padding:6px 14px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-terminal"></i> ${t('ui_ssh_script')}</button>
                <button onclick="_bulkDeployGenerate('ansible')" style="padding:6px 14px;background:transparent;border:1px solid var(--accent);color:var(--accent);border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-cubes"></i> Ansible playbook</button>
                <span id="bd-status" style="font-size:.8em;color:var(--text-muted);"></span>
            </div>
            <pre id="bd-output" style="display:none;background:#111;color:#50fa7b;padding:12px;border-radius:5px;font-size:.78em;overflow-x:auto;max-height:320px;white-space:pre;"></pre>
            <button id="bd-copy" style="display:none;align-self:flex-end;padding:5px 14px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.82em;"
                onclick="navigator.clipboard.writeText(document.getElementById('bd-output').textContent).then(()=>{this.textContent='✓ '+t('ui_copied');setTimeout(()=>this.innerHTML='<i class=\\'fa-solid fa-copy\\'></i> '+t('token_modal_copy'),1500)})">
                <i class="fa-solid fa-copy"></i> ${t('token_modal_copy')}</button>
        </div>
      </div>`;
    document.body.appendChild(ov);
}

async function _bulkDeployGenerate(format) {
    const raw = document.getElementById('bd-hosts')?.value || '';
    const hosts = [...new Set(raw.split(/[\n,;]+/)
        .map(l => l.split(/[,;\t]/)[0].trim())
        .filter(h => /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,253}$/.test(h)))];
    const status = document.getElementById('bd-status');
    if (!hosts.length) { if (status) status.textContent = t('ui_no_valid_hosts'); return; }
    if (status) status.textContent = t('ui_registering_n', {n: hosts.length});

    // Register each host → token
    const entries = [];
    for (const h of hosts) {
        try {
            const r = await fetch('/api/agents/register', {
                method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({hostname: h})
            });
            const d = await r.json();
            if (d.status === 'ok' && d.token) entries.push({host: h, token: d.token});
            else if (status) status.textContent = `⚠ ${h}: ${d.message || t('ui_reg_failed')}`;
        } catch (e) { if (status) status.textContent = `⚠ ${h}: ${e}`; }
    }
    if (!entries.length) { if (status) status.textContent = t('ui_reg_failed_all'); return; }
    if (status) status.textContent = `✓ ${t('ui_registered_n', {ok: entries.length, n: hosts.length})}`;

    const server = window.location.host;
    let out;
    if (format === 'ansible') {
        out = `---\n# Sentinel agent bulk deploy — ${t('ui_generated')} ${new Date().toISOString().slice(0,10)}\n- name: Deploy Sentinel agents\n  hosts: sentinel_agents\n  become: true\n  tasks:\n    - name: Install Sentinel agent\n      shell: curl -fsSL http://${server}/install-agent.sh | bash -s -- --token {{ sentinel_token }} --host {{ inventory_hostname }}\n\n# inventory.ini:\n# [sentinel_agents]\n` +
            entries.map(e => `# ${e.host} sentinel_token=${e.token}`).join('\n');
    } else {
        out = `#!/bin/bash\n# Sentinel agent bulk deploy — ${t('ui_generated')} ${new Date().toISOString().slice(0,10)}\nset -e\n\ndeclare -A TOKENS=(\n` +
            entries.map(e => `  ["${e.host}"]="${e.token}"`).join('\n') +
            `\n)\n\nfor H in "\${!TOKENS[@]}"; do\n  echo "=== \$H ==="\n  ssh "\$H" "curl -fsSL http://${server}/install-agent.sh | bash -s -- --token \${TOKENS[\$H]} --host \$H" \\\n    && echo "✓ \$H OK" || echo "✗ \$H SELHAL"\ndone`;
    }
    const pre = document.getElementById('bd-output');
    const copyBtn = document.getElementById('bd-copy');
    if (pre) { pre.textContent = out; pre.style.display = 'block'; }
    if (copyBtn) copyBtn.style.display = 'inline-block';
}

async function _showDeployHelper(hostname) {
    try {
        const r = await fetch('/api/agents/register', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({hostname})
        });
        const d = await r.json();
        if (d.status !== 'ok') { _uiAlert(t('registration_error', {msg: d.message || ''})); return; }
        const token = d.token;
        const host = window.location.hostname + ':' + (window.location.port || '80');
        const cmd = `curl -fsSL http://${host}/install-agent.sh | bash -s -- --token ${token} --host ${hostname}`;
        const box = document.createElement('div');
        box.style.cssText = 'position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:20px;z-index:9999;max-width:600px;width:90%;box-shadow:0 8px 32px rgba(0,0,0,.6);';
        box.innerHTML = `<div style="font-weight:700;margin-bottom:10px;"><i class="fa-solid fa-terminal" style="color:var(--accent);margin-right:6px;"></i>${t('ui_deploy_cmd_for')} <b>${_escape(hostname)}</b></div>
            <code style="display:block;background:#111;padding:10px;border-radius:4px;font-size:.82em;word-break:break-all;color:#50fa7b;">${_escape(cmd)}</code>
            <div style="display:flex;gap:8px;margin-top:12px;justify-content:flex-end;">
                <button onclick="navigator.clipboard.writeText('${cmd.replace(/'/g,"\\'")}').then(()=>_uiAlert(t('token_modal_copied')))" style="padding:6px 14px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:.85em;"><i class="fa-solid fa-copy"></i> ${t('token_modal_copy')}</button>
                <button onclick="this.closest('div').remove()" style="padding:6px 14px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.85em;">${t('close')}</button>
            </div>`;
        document.body.appendChild(box);
    } catch(e) { _uiAlert(t('ui_error') + ': ' + e); }
}

// ── Correlating a foreign attack timeline with our records ──────────────────
// A report comes from elsewhere (CSIRT, a colleague, another installation) and we need to find out
// whether we saw the same. An empty result is interesting too: an indicator for
// which we have nothing is a GAP IN COVERAGE.

let _corrResult = null;

function openCorrelateModal() {
    // .modal-overlay > .modal — see _aiModal. `.modal` is the box itself.
    let m = document.getElementById('correlate-modal');
    if (m) { m.style.display = 'flex'; return; }
    m = document.createElement('div');
    m.id = 'correlate-modal';
    m.className = 'modal-overlay';
    m.setAttribute('role', 'dialog');
    m.setAttribute('aria-modal', 'true');
    m.addEventListener('click', e => { if (e.target === m) closeCorrelateModal(); });
    m.innerHTML = `
      <div class="modal" style="width:1000px; max-width:96%; max-height:90vh; display:flex; flex-direction:column;">
        <div class="modal-header">
          <span><i class="fa-solid fa-code-compare" style="color:var(--accent);"></i> ${t('timeline_compare')}</span>
          <i title="${t('close')}" aria-label="${t('close')}" class="fa-solid fa-times"
             style="cursor:pointer" onclick="closeCorrelateModal()"></i>
        </div>
        <div class="modal-body">
          <div style="font-size:.86em;color:var(--text-muted);margin-bottom:10px;">
            ${t('ui_corr_desc')}
          </div>
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">
            <input type="file" id="corr-file" accept=".txt,.log,.csv,.json,.md"
                   style="font-size:.85em;">
            <label style="font-size:.82em;color:var(--text-muted);">
              ${t('ui_window')}
              <input type="number" id="corr-window" value="30" min="1" max="1440"
                     style="width:64px;margin-left:4px;"> min
            </label>
            <button class="tool-btn" onclick="_corrRun()">${t('ui_compare')}</button>
            <button class="tool-btn" id="corr-explain-btn" onclick="_corrExplain()"
                    style="display:none;">${t('ui_explain_model')}</button>
          </div>
          <textarea id="corr-text" placeholder="${t('ui_corr_text_ph')}"
                    style="width:100%;height:90px;font-family:monospace;font-size:.8em;"></textarea>
          <div id="corr-out" style="margin-top:12px;"></div>
        </div>
      </div>`;
    document.body.appendChild(m);
    m.style.display = 'flex';
}

function closeCorrelateModal() {
    const m = document.getElementById('correlate-modal');
    if (m) m.style.display = 'none';
}

async function _corrRun() {
    const out = document.getElementById('corr-out');
    const f = document.getElementById('corr-file').files[0];
    const txt = (document.getElementById('corr-text').value || '').trim();
    const wnd = parseInt(document.getElementById('corr-window').value, 10) || 30;
    if (!f && !txt) { out.innerHTML = '<span style="color:var(--error);">' + t('ui_corr_need_input') + '</span>'; return; }
    out.innerHTML = '<span style="color:var(--text-muted);">' + t('ui_comparing') + '</span>';
    let r;
    try {
        if (f) {
            const fd = new FormData();
            fd.append('file', f);
            r = await fetch(`/api/correlate?window=${wnd}`, { method: 'POST', body: fd });
        } else {
            r = await fetch(`/api/correlate?window=${wnd}`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: txt, name: t('ui_pasted_text') })
            });
        }
    } catch (e) {
        out.innerHTML = `<span style="color:var(--error);">${t('ui_send_failed', {msg: _escape(String(e))})}</span>`;
        return;
    }
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok) {
        out.innerHTML = `<span style="color:var(--error);">${_escape(d.error || ('HTTP ' + r.status))}</span>`;
        return;
    }
    _corrResult = d;
    document.getElementById('corr-explain-btn').style.display = '';
    out.innerHTML = _corrRender(d);
}

function _corrRender(d) {
    const s = d.souhrn || {};
    const i = d.indikatory || {};
    let h = `<div style="font-size:.85em;margin-bottom:8px;">
        <b>${_escape(d.zdroj || '')}</b> — ${t('ui_corr_indicators')}: ${s.indikatoru || 0},
        ${t('ui_corr_matched')}: <span style="color:var(--error);">${s.se_shodou || 0}</span>,
        ${t('ui_corr_unmatched')}: <span style="color:var(--warning,#f59e0b);">${s.bez_shody || 0}</span>,
        ${t('ui_corr_window')} ${s.okno_minut || '?'} min</div>`;
    if (i.zkraceno) {
        h += `<div style="font-size:.8em;color:var(--warning,#f59e0b);margin-bottom:6px;">
              ${t('ui_corr_truncated')}</div>`;
    }

    const block = (titleText, colorVal, itemList) => {
        if (!itemList || !itemList.length) return '';
        let t = `<div style="font-size:.8em;text-transform:uppercase;letter-spacing:.05em;
                 color:${colorVal};margin:10px 0 4px;">${titleText}</div>`;
        t += itemList.map(p => {
            const findings = (p.nalezy || []).map(n =>
                `<div style="font-size:.78em;color:var(--text-muted);padding:1px 0 1px 14px;">
                   <b>${_escape(n.kde || '')}</b> — ${_escape(n.co || '')}
                   ${n.uzel ? ' @ ' + _escape(n.uzel) : ''}
                   ${n.kdy ? ' · ' + _escape(String(n.kdy)) : ''}
                   ${n.detail ? '<br><span style="padding-left:14px;">' + _escape(String(n.detail)) + '</span>' : ''}
                 </div>`).join('');
            const note = p.poznamka
                ? `<div style="font-size:.76em;color:var(--warning,#f59e0b);padding-left:14px;">${_escape(p.poznamka)}</div>`
                : '';
            return `<div style="padding:4px 0;border-bottom:1px solid var(--border);">
                      <span style="font-family:monospace;">${_escape(p.hodnota || '')}</span>
                      <span style="font-size:.75em;color:var(--text-muted);"> (${_escape(p.typ || '')})</span>
                      ${note}${findings}</div>`;
        }).join('');
        return t;
    };

    h += block(t('ui_corr_found'), 'var(--error)', d.shody);
    h += block(t('ui_corr_gap'), 'var(--warning,#f59e0b)', d.bez_shody);

    if ((d.casova_okna || []).length) {
        h += `<div style="font-size:.8em;text-transform:uppercase;letter-spacing:.05em;
              color:var(--accent);margin:10px 0 4px;">${t('ui_corr_same_time')}</div>`;
        h += d.casova_okna.map(o => `<div style="padding:3px 0;border-bottom:1px solid var(--border);">
              <span style="font-family:monospace;font-size:.8em;">${_escape(o.cas)}</span>
              ${(o.nalezy || []).map(n => `<div style="font-size:.78em;color:var(--text-muted);padding-left:14px;">
                  <b>${_escape(n.kde)}</b> ${n.uzel ? '@ ' + _escape(n.uzel) : ''} · ${_escape(String(n.kdy || ''))}
                  ${n.detail ? '<br><span style="padding-left:14px;">' + _escape(String(n.detail)) + '</span>' : ''}</div>`).join('')}
            </div>`).join('');
    }
    h += `<div id="corr-ai" style="margin-top:10px;"></div>`;
    return h;
}

async function _corrExplain() {
    if (!_corrResult) return;
    const el = document.getElementById('corr-ai');
    el.innerHTML = '<span style="color:var(--text-muted);font-size:.85em;">' + t('ui_model_working') + '</span>';
    let r;
    try {
        r = await fetch('/api/correlate/explain', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ result: _corrResult })
        });
    } catch (e) {
        el.innerHTML = `<span style="color:var(--error);font-size:.85em;">${_escape(String(e))}</span>`;
        return;
    }
    let d = {};
    try { d = await r.json(); } catch (e) {}
    if (!r.ok) {
        el.innerHTML = `<span style="color:var(--error);font-size:.85em;">${_escape(d.error || ('HTTP ' + r.status))}</span>`;
        return;
    }
    el.innerHTML = `<div style="font-size:.86em;white-space:pre-wrap;background:rgba(0,0,0,.15);
        border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:4px;
        padding:8px 10px;">${_escape(d.reply || '')}</div>`;
}


// ── My notifications (per user) ─────────────────────────────────────────────
// Every admin/superadmin sets their own targets (Home Assistant, e-mail)
// and filters. The server never returns the HA token — only a "set" flag.
async function _loadMyNotify(el) {
    let d;
    try {
        const r = await fetch('/api/me/notify');
        if (r.status === 403) { el.innerHTML = `<div style="color:var(--text-muted);padding:12px;">${t('mynotify_forbidden')}</div>`; return; }
        d = await r.json();
    } catch (e) {
        el.innerHTML = `<div style="color:var(--error);">${_escape(e.message)}</div>`; return;
    }
    const o = d.options || {categories: [], severities: [], reports: []};
    const esc = v => _escape(String(v ?? ''));
    const lab = (txt) => `<label style="display:block;font-size:.76em;color:var(--text-muted);margin:8px 0 3px;text-transform:uppercase;letter-spacing:.04em;">${txt}</label>`;
    const inp = (id, val, type, ph) => `<input id="mn-${id}" type="${type||'text'}" value="${esc(val)}" placeholder="${esc(ph||'')}" autocomplete="${type==='password'?'new-password':'off'}" style="width:100%;padding:7px 9px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.88em;box-sizing:border-box;">`;
    const chk = (id, txt, on) => `<label style="display:inline-flex;align-items:center;gap:6px;margin:2px 12px 2px 0;cursor:pointer;font-size:.88em;"><input type="checkbox" id="mn-${id}" ${on?'checked':''} style="accent-color:var(--accent);width:16px;height:16px;"> ${txt}</label>`;
    const sectionEl = (iconHtml, heading, bodyHtml) => `<div style="border:1px solid var(--border);border-radius:6px;padding:10px 12px;margin-bottom:10px;"><div style="font-size:.78rem;font-weight:700;text-transform:uppercase;letter-spacing:.06em;color:var(--accent);margin-bottom:4px;"><i class="fa-solid ${iconHtml}"></i> ${heading}</div>${bodyHtml}</div>`;
    const katLabel = {security: t('mynotify_cat_security'), root: t('mynotify_cat_root'), agent: t('mynotify_cat_agent'), infra: t('mynotify_cat_infra'), autonomy: t('mynotify_cat_autonomy'), maintenance: t('mynotify_cat_maintenance'), prediction: t('mynotify_cat_prediction'), seccenter: t('mynotify_cat_seccenter')};
    const repLabel = {daily: t('mynotify_rep_daily'), weekly: t('mynotify_rep_weekly'), ai_digest: t('mynotify_rep_ai')};
    window._mnMute = new Set(d.mute || []);
    window._mnOff = new Set(d.off || []);
    window._mnSum = new Set(d.digest || []);
    window._mnKat = {};
    window._mnKatLabel = katLabel;
    o.categories.filter(k => k !== 'root' || d.root_visible).forEach(k => {
        window._mnKat[k] = (d.categories || []).includes(k) ? 'on' : ((d.categories_off || []).includes(k) ? 'off' : 'crit');
    });
    const category = `<div id="mn-filtr-souhrn"></div>
        <button onclick="_myNotifyFilter()" style="margin-top:8px;width:100%;padding:8px;background:transparent;border:1px solid var(--accent);color:var(--accent);border-radius:4px;cursor:pointer;font-size:.86em;"><i class="fa-solid fa-sliders"></i> ${t('mynotify_filter_open')}</button>
        <button onclick="_myNotifyLog()" style="margin-top:6px;width:100%;padding:8px;background:transparent;border:1px solid var(--border);color:var(--text-main);border-radius:4px;cursor:pointer;font-size:.86em;"><i class="fa-solid fa-clock-rotate-left"></i> ${t('nlog_open')}</button>`;
    const sev = `<select id="mn-sev" style="padding:6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;">`
        + o.severities.map(x => `<option value="${x}" ${d.min_severity===x?'selected':''}>${x}</option>`).join('') + `</select>`;
    const reports = o.reports.map(k => chk('rep-' + k, repLabel[k] || k, (d.reports||[]).includes(k))).join('');
    const mkBtn = (target) => `<button onclick="_myNotifyTest('${target}')" style="margin-top:8px;padding:6px 12px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;font-size:.82em;"><i class="fa-solid fa-paper-plane"></i> ${t('mynotify_test')}</button>`;

    el.innerHTML = `
        <div style="font-size:.85em;color:var(--text-muted);margin-bottom:10px;">${t('mynotify_intro')}</div>
        ${sectionEl('fa-house-signal', 'Home Assistant',
            chk('ha_on', t('mynotify_enabled'), d.ha_on)
            + lab('URL') + inp('ha_url', d.ha_url, 'text', 'https://homeassistant.example.org')
            + lab(t('mynotify_ha_webhook') + (d.ha_webhook_set ? ` · <span style="color:var(--success);">${t('mynotify_token_set')}</span>` : ''))
            + inp('ha_webhook', '', 'password', d.ha_webhook_set ? t('mynotify_keep_empty') : 'sentinel_xxxxxxxxxxxxxxxx')
            + `<details style="margin-top:6px;font-size:.8em;color:var(--text-muted);"><summary style="cursor:pointer;">${t('mynotify_ha_howto')}</summary>`
            + `<div style="margin:6px 0;">${t('mynotify_ha_howto_text')}</div>`
            + `<pre style="white-space:pre;overflow-x:auto;background:rgba(0,0,0,.25);padding:8px;border-radius:4px;font-size:.95em;">alias: Sentinel
triggers:
  - trigger: webhook
    webhook_id: sentinel_xxxxxxxxxxxxxxxx
    allowed_methods: [POST]
    local_only: false
actions:
  - action: notify.mobile_app_telefon
    data:
      title: "{{ trigger.json.title }}"
      message: "{{ trigger.json.message }}"</pre></details>`
            + (d.crypto_ready ? '' : `<div style="color:var(--error);font-size:.8em;margin-top:4px;">${t('mynotify_no_crypto')}</div>`)
            + mkBtn('ha'))}
        ${sectionEl('fa-envelope', t('mynotify_email'),
            chk('email_on', t('mynotify_enabled'), d.email_on)
            + lab(t('mynotify_email_addr')) + inp('email', d.email, 'email', 'jmeno@example.org')
            + (d.smtp_ready ? '' : `<div style="color:var(--warning,#f59e0b);font-size:.8em;margin-top:4px;">${t('mynotify_smtp_missing')}</div>`)
            + mkBtn('email'))}
        ${sectionEl('fa-filter', t('mynotify_filters'),
            lab(t('mynotify_categories')) + category
            + lab(t('mynotify_min_sev')) + sev
            + lab(t('mynotify_lang')) + `<select id="mn-lang" style="padding:6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;">`
                + [['cs', 'Čeština'], ['en', 'English']].map(([k, n]) => `<option value="${k}" ${(d.lang || 'cs') === k ? 'selected' : ''}>${n}</option>`).join('') + `</select>`
            + lab(t('mynotify_hosts')) + inp('hosts', (d.hosts||[]).join(', '), 'text', t('mynotify_hosts_ph'))
            + lab(t('mynotify_quiet')) + `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">${inp('quiet_from', d.quiet_from, 'time').replace('width:100%','width:120px')} – ${inp('quiet_to', d.quiet_to, 'time').replace('width:100%','width:120px')}</div>`
            + `<div style="font-size:.8em;color:var(--text-muted);margin-top:8px;"><i class="fa-solid fa-circle-exclamation" style="color:var(--error);"></i> ${t('mynotify_critical_always')}</div>`)}
        ${sectionEl('fa-server', t('mynotify_servers'),
            `<div style="font-size:.8em;color:var(--text-muted);margin-bottom:6px;">${t('mynotify_servers_hint')}</div>`
            + `<div id="mn-servers">${(d.servers || []).map(r => _mnServerRow(r, o, katLabel)).join('')}</div>`
            + `<button onclick="_mnServerAdd()" style="margin-top:6px;padding:6px 12px;background:transparent;border:1px dashed var(--accent);color:var(--accent);border-radius:4px;cursor:pointer;font-size:.84em;"><i class="fa-solid fa-plus"></i> ${t('mynotify_server_add')}</button>`
            + lab(t('mynotify_others'))
            + `<select id="mn-others" style="padding:6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;">`
            + [['', t('mynotify_others_default')], ['high', t('mynotify_others_high')], ['critical', t('mynotify_others_critical')]]
                .map(([k, n]) => `<option value="${k}" ${(d.others_min_severity || '') === k ? 'selected' : ''}>${n}</option>`).join('')
            + `</select>`)}
        ${sectionEl('fa-newspaper', t('mynotify_reports'), reports + `<div style="font-size:.78em;color:var(--text-muted);margin-top:4px;">${t('mynotify_reports_hint')}</div>`)}
        <button onclick="_myNotifySave()" style="width:100%;padding:9px;background:var(--accent);color:#fff;border:none;border-radius:4px;cursor:pointer;font-weight:600;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button>
        <div id="mn-result" style="margin-top:8px;font-size:.85em;min-height:18px;text-align:center;"></div>`;
    window._mnOpts = {o, katLabel};
    _myNotifySummary();
}

// One "My servers" row: name pattern, categories (empty = as default), min. severity.
function _mnServerRow(r, o, katLabel) {
    r = r || {pattern: '', categories: [], min_severity: 'low'};
    const kat = (o.categories || []).map(k => `<label style="display:inline-flex;align-items:center;gap:4px;margin:2px 8px 2px 0;font-size:.82em;cursor:pointer;">
        <input type="checkbox" class="mn-srv-kat" value="${k}" ${(r.categories || []).includes(k) ? 'checked' : ''} style="accent-color:var(--accent);"> ${_escape(katLabel[k] || k)}</label>`).join('');
    const sev = (o.severities || []).map(x => `<option value="${x}" ${(r.min_severity || 'low') === x ? 'selected' : ''}>${x}</option>`).join('');
    return `<div class="mn-srv" style="border:1px solid var(--border);border-radius:6px;padding:8px;margin-bottom:6px;">
        <div style="display:flex;gap:6px;align-items:center;">
          <input class="mn-srv-pat" type="text" value="${_escape(r.pattern || '')}" placeholder="${_escape(t('mynotify_server_pattern_ph'))}"
            style="flex:1;padding:6px 8px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;font-size:.86em;">
          <select class="mn-srv-sev" title="${_escape(t('mynotify_min_sev'))}" style="padding:6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;">${sev}</select>
          <button onclick="this.closest('.mn-srv').remove()" title="${_escape(t('delete_btn'))}" style="padding:6px 9px;background:transparent;border:1px solid var(--border);color:var(--error);border-radius:4px;cursor:pointer;"><i class="fa-solid fa-trash"></i></button>
        </div>
        <div style="margin-top:4px;">${kat}</div>
        <div style="font-size:.74em;color:var(--text-muted);">${t('mynotify_server_cats_hint')}</div>
      </div>`;
}

function _mnServerAdd() {
    const box = document.getElementById('mn-servers');
    if (!box || !window._mnOpts) return;
    box.insertAdjacentHTML('beforeend', _mnServerRow(null, window._mnOpts.o, window._mnOpts.katLabel));
    box.lastElementChild?.querySelector('.mn-srv-pat')?.focus();
}

function _myNotifyCollect() {
    const v = id => { const e = document.getElementById('mn-' + id); return e ? (e.type === 'checkbox' ? e.checked : e.value.trim()) : undefined; };
    const selection = pref => [...document.querySelectorAll(`[id^="mn-${pref}-"]`)].filter(e => e.checked).map(e => e.id.slice(pref.length + 4));
    const out = {
        ha_on: v('ha_on'), ha_url: v('ha_url'),
        email_on: v('email_on'), email: v('email'),
        categories: Object.keys(window._mnKat || {}).filter(k => window._mnKat[k] === 'on'),
        categories_off: Object.keys(window._mnKat || {}).filter(k => window._mnKat[k] === 'off'),
        min_severity: v('sev'),
        lang: v('lang') || 'cs',
        hosts: (v('hosts') || '').split(',').map(x => x.trim()).filter(Boolean),
        quiet_from: v('quiet_from'), quiet_to: v('quiet_to'), quiet_allow_critical: true,
        reports: selection('rep'),
        mute: [...(window._mnMute || [])],
        off: [...(window._mnOff || [])],
        digest: [...(window._mnSum || [])],
        servers: [...document.querySelectorAll('#mn-servers .mn-srv')].map(r => ({
            pattern: r.querySelector('.mn-srv-pat').value.trim(),
            min_severity: r.querySelector('.mn-srv-sev').value,
            categories: [...r.querySelectorAll('.mn-srv-kat')].filter(c => c.checked).map(c => c.value),
        })).filter(r => r.pattern),
        others_min_severity: v('others') || '',
    };
    const wh = v('ha_webhook'); if (wh) out.ha_webhook = wh;
    return out;
}

async function _myNotifySave() {
    const res = document.getElementById('mn-result');
    res.style.color = 'var(--text-muted)'; res.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const r = await fetch('/api/me/notify', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(_myNotifyCollect())});
        const d = await r.json();
        if (r.ok && d.status === 'ok') {
            res.style.color = 'var(--success)'; res.textContent = '✓ ' + t('mynotify_saved');
            const tokEl = document.getElementById('mn-ha_webhook'); if (tokEl) tokEl.value = '';
            if (typeof _syncChannelNotifyBtn === 'function' && typeof currentOpenChannel !== 'undefined') _syncChannelNotifyBtn(currentOpenChannel);
        } else {
            res.style.color = 'var(--error)'; res.textContent = (d.errors || [d.error || '?']).join(' · ');
        }
    } catch (e) { res.style.color = 'var(--error)'; res.textContent = e.message; }
}

async function _myNotifyTest(target) {
    const res = document.getElementById('mn-result');
    res.style.color = 'var(--text-muted)'; res.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> ' + t('mynotify_testing');
    try {
        const r = await fetch('/api/me/notify/test', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({target: target})});
        const d = await r.json();
        res.style.color = d.status === 'ok' ? 'var(--success)' : 'var(--error)';
        res.textContent = (d.status === 'ok' ? '✓ ' : '✗ ') + (d.reply || '');
    } catch (e) { res.style.color = 'var(--error)'; res.textContent = e.message; }
}


// "What I receive": categories and their detectors (including agent parts), each
// with three states. On = by min. severity; Critical only = default for
// unselected ones (critical must not get lost); Off = nothing, not even critical — a choice
// for a specific item, e.g. Icinga, which has its own alerting.
const _MN_STATES = [['on', 'mynotify_state_on', 'var(--success)'], ['sum', 'mynotify_state_sum', '#0ea5e9'], ['crit', 'mynotify_state_crit', '#f59e0b'], ['off', 'mynotify_state_off', 'var(--error)']];

function _mnDetectorState(id) {
    return window._mnOff.has(id) ? 'off' : (window._mnMute.has(id) ? 'crit' : (window._mnSum.has(id) ? 'sum' : 'on'));
}

// Categories that in the "not on" state go to the daily summary, not "critical only"
// (maintenance is never critical) — server: user_notify.SOUHRN_KATEGORIE.
const _MN_SUMMARY_CAT = ['maintenance', 'prediction', 'seccenter'];

function _mnCategoryState(id, state) {
    // the internal state 'crit' is shown as 'sum' for summary categories
    return (_MN_SUMMARY_CAT.includes(id) && state === 'crit') ? 'sum' : state;
}

function _mnSwitch(kind, id, state) {
    // Daily summary is a choice for detectors; categories have three states. A summary
    // category (maintenance) has "daily summary" instead of "critical only" — internally crit.
    if (kind === 'kat' && _MN_SUMMARY_CAT.includes(id)) {
        return `<span class="mn-seg" role="group">` + _MN_STATES.filter(([k]) => k !== 'crit').map(([k, lbl, colorVal]) => {
            const internal = k === 'sum' ? 'crit' : k;
            return `<button type="button" data-druh="${kind}" data-id="${_escape(id)}" data-stav="${internal}" onclick="_mnSet(this)"
            class="${state === internal ? 'on' : ''}" style="--c:${colorVal}">${t(lbl)}</button>`;
        }).join('') + `</span>`;
    }
    return `<span class="mn-seg" role="group">` + _MN_STATES.filter(([k]) => kind === 'det' || k !== 'sum').map(([k, lbl, colorVal]) =>
        `<button type="button" data-druh="${kind}" data-id="${_escape(id)}" data-stav="${k}" onclick="_mnSet(this)"
            class="${state === k ? 'on' : ''}" style="--c:${colorVal}">${t(lbl)}</button>`).join('') + `</span>`;
}

function _mnSet(btn) {
    const {druh: kind, id, stav: state} = btn.dataset;
    if (kind === 'kat') {
        window._mnKat[id] = state;
    } else {
        window._mnMute.delete(id); window._mnOff.delete(id); window._mnSum.delete(id);
        if (state === 'sum') window._mnSum.add(id);
        if (state === 'crit') window._mnMute.add(id);
        if (state === 'off') window._mnOff.add(id);
    }
    btn.parentElement.querySelectorAll('button').forEach(b => b.classList.toggle('on', b === btn));
    // Detectors of a disabled category have no effect — grey them out so it is visible.
    if (kind === 'kat') {
        const block = document.getElementById('mn-kat-det-' + id);
        if (block) block.style.opacity = state === 'off' ? '.4' : '';
    }
    _myNotifySummary();
}

function _myNotifySummary() {
    const el = document.getElementById('mn-filtr-souhrn');
    if (!el || !window._mnKat) return;
    el.innerHTML = Object.keys(window._mnKat).map(k => {
        const st = _mnCategoryState(k, window._mnKat[k]);
        const [, lbl, colorVal] = _MN_STATES.find(x => x[0] === st);
        const offCount = [...window._mnOff].filter(m => m.startsWith(k + ':')).length;
        const jc = [...window._mnMute].filter(m => m.startsWith(k + ':')).length;
        const sm = [...window._mnSum].filter(m => m.startsWith(k + ':')).length;
        const det = (offCount || jc || sm) ? ` <span style="color:var(--text-muted);">· ${t('mynotify_det_summary2', {off: offCount, crit: jc, sum: sm})}</span>` : '';
        return `<div style="display:flex;justify-content:space-between;gap:8px;padding:3px 0;border-bottom:1px solid var(--border);font-size:.86em;">
            <span>${_escape(window._mnKatLabel[k] || k)}${det}</span><b style="color:${colorVal};white-space:nowrap;">${t(lbl)}</b></div>`;
    }).join('');
}

// ── History of sent notifications ───────────────────────────────────────────
let _nlogAll = false, _nlogErrors = false;

async function _myNotifyLog() {
    let m = document.getElementById('mn-log-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'mn-log-modal'; m.className = 'modal-overlay';
        m.style.zIndex = '1200';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = (e) => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const close = `document.getElementById('mn-log-modal').style.display='none'`;
    m.innerHTML = `<div class="modal" style="width:720px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;">
        <div class="modal-header"><span><i class="fa-solid fa-clock-rotate-left" style="color:var(--accent);"></i> ${t('nlog_title')}</span>
        <i class="fa-solid fa-times" style="cursor:pointer" title="${t('close')}" onclick="${close}"></i></div>
        <div class="modal-body" id="mn-log-body" style="overflow-y:auto;padding:12px 16px;"><i class="fa-solid fa-spinner fa-spin"></i></div></div>`;
    m.style.display = 'flex';
    await _nlogLoad();
}

async function _nlogLoad() {
    const el = document.getElementById('mn-log-body');
    let d;
    try {
        const q = new URLSearchParams({limit: 200});
        if (_nlogAll) q.set('all', '1');
        if (_nlogErrors) q.set('failed', '1');
        d = await (await fetch('/api/notify_log?' + q)).json();
    } catch (e) {
        el.innerHTML = `<div class="pr-empty">${t('data_load_failed')}</div>`; return;
    }
    const dest = {email: 'fa-envelope', ha: 'fa-house-signal', teams: 'fa-users'};
    const tz = (k, fb) => { const v = t(k); return (!v || v === k) ? fb : v; };
    const kind = k => k.startsWith('report:') ? t('nlog_kind_report') : tz('nlog_kind_' + k, k);
    const filters = `<div class="pr-filtry">
        <label><input type="checkbox" ${_nlogErrors ? 'checked' : ''} onchange="_nlogErrors=this.checked;_nlogLoad()"> ${t('nlog_failed_only')}</label>
        ${d.can_all ? `<label><input type="checkbox" ${_nlogAll ? 'checked' : ''} onchange="_nlogAll=this.checked;_nlogLoad()"> ${t('nlog_all_users')}</label>` : ''}
        <span style="margin-left:auto;">${t('nlog_retention')}</span></div>`;
    const itemList = (d.items || []).map(x => `<details class="nlog-row${x.ok ? '' : ' chyba'}">
        <summary>
            <span class="nlog-cas">${timeHtml((x.ts || '').replace(' ', 'T') + 'Z')}</span>
            <i class="fa-solid ${dest[x.target] || 'fa-paper-plane'}" title="${_escape(x.target)}"></i>
            <span class="nlog-komu">${x.username === '*' ? t('nlog_instance') : _escape(x.username)}</span>
            <span class="nlog-druh">${_escape(kind(x.kind || ''))}${x.channel ? ' · ' + _escape(tz('mynotify_cat_' + x.channel, x.channel)) : ''}</span>
            <span class="nlog-titulek">${_escape(x.title || '')}</span>
            <span class="nlog-stav">${x.ok ? '<i class="fa-solid fa-check" style="color:var(--success)"></i>' : `<i class="fa-solid fa-xmark" style="color:var(--error)" title="${_escape(x.error || '')}"></i>`}</span>
        </summary>
        <div class="nlog-telo">${_escape(x.body || '')}${x.ok ? '' : `<div class="nlog-err">${t('nlog_error')}: ${_escape(x.error || '')}</div>`}</div>
    </details>`).join('');
    el.innerHTML = filters + (itemList || `<div class="pr-empty">${t('nlog_empty')}</div>`);
}

async function _myNotifyFilter() {
    let m = document.getElementById('mn-det-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'mn-det-modal'; m.className = 'modal-overlay';
        m.style.zIndex = '1200';   // above the notifications window it is opened from
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = (e) => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const close = `document.getElementById('mn-det-modal').style.display='none'`;
    m.innerHTML = `<div class="modal" style="width:640px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;">
        <div class="modal-header"><span><i class="fa-solid fa-sliders" style="color:var(--accent);"></i> ${t('mynotify_filter_title')}</span>
        <i class="fa-solid fa-times" style="cursor:pointer" title="${t('close')}" onclick="${close}"></i></div>
        <div class="modal-body" id="mn-det-body" style="overflow-y:auto;padding:12px 16px;"><i class="fa-solid fa-spinner fa-spin"></i></div>
        <div class="modal-footer" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
            <button onclick="${close}" style="background:transparent;border:1px solid var(--border);color:var(--text-muted);padding:7px 14px;border-radius:4px;cursor:pointer;">${t('cancel')}</button>
            <button onclick="${close};_myNotifySave()" style="background:var(--accent);color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button></div></div>`;
    m.style.display = 'flex';
    const body = document.getElementById('mn-det-body');
    let d = {};
    try { d = await (await fetch('/api/me/notify/detectors')).json(); } catch (e) {}
    const legendHtml = `<div class="mn-legenda">
        <div><b style="color:var(--success)">${t('mynotify_state_on')}</b> — ${t('mynotify_state_on_help')}</div>
        <div><b style="color:#0ea5e9">${t('mynotify_state_sum')}</b> — ${t('mynotify_state_sum_help')}</div>
        <div><b style="color:#f59e0b">${t('mynotify_state_crit')}</b> — ${t('mynotify_state_crit_help')}</div>
        <div><b style="color:var(--error)">${t('mynotify_state_off')}</b> — ${t('mynotify_state_off_help')}</div></div>`;
    body.innerHTML = legendHtml + Object.keys(window._mnKat).map(k => {
        const det = d[k] || [];
        const rowList = det.length ? det.map(x => {
            const id = `${k}:${x.plugin}`;
            const agent = x.plugin.startsWith('agent_');
            const nameText = (typeof currentLang !== 'undefined' && currentLang === 'en' ? x.name_en : x.name_cs)
                || x.plugin.replace(/^agent_/, '').replace(/^detector_/, '').replace(/_/g, ' ');
            return `<div class="mn-det-radek">
                <span class="mn-det-nazev" title="${_escape(x.plugin)}">${agent ? `<span class="mn-agent">${t('mynotify_agent_part')}</span>` : ''}${_escape(nameText)}
                    <small>${x.count}× / 30 d</small></span>
                ${_mnSwitch('det', id, _mnDetectorState(id))}</div>`;
        }).join('') : `<div style="color:var(--text-muted);font-size:.82em;padding:4px 0;">${t('mynotify_detectors_none')}</div>`;
        return `<div class="mn-kat">
            <div class="mn-kat-hlava"><b>${_escape(window._mnKatLabel[k] || k)}</b>${_mnSwitch('kat', k, window._mnKat[k])}</div>
            <div id="mn-kat-det-${k}" style="${window._mnKat[k] === 'off' ? 'opacity:.4' : ''}">${rowList}</div></div>`;
    }).join('');
}



// ─── AI window: model, gateway, queue, knowledge base ───────────────────────
// One button in the top bar instead of the queue and RAG badges.

let _aiActive = 'overview';
let _aiInterval = null;

function openAiModal(tab) {
    document.getElementById('ai-modal').style.display = 'flex';
    _aiTab(tab || _aiActive || 'overview');
}

function closeAiModal() {
    document.getElementById('ai-modal').style.display = 'none';
    if (_aiInterval) { clearInterval(_aiInterval); _aiInterval = null; }
    _queueExpandedRows.clear();
}

function _aiTab(tab) {
    _aiActive = tab;
    document.querySelectorAll('#ai-modal .ai-tab').forEach(b => {
        const on = b.dataset.tab === tab;
        b.classList.toggle('active', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('#ai-modal .ai-panel').forEach(p => { p.style.display = p.dataset.panel === tab ? '' : 'none'; });
    if (_aiInterval) { clearInterval(_aiInterval); _aiInterval = null; }
    _aiRefresh();
    // The queue and overview change at runtime, the other tabs do not.
    if (tab === 'queue') _aiInterval = setInterval(loadQueueDetails, 10000);
    if (tab === 'overview') _aiInterval = setInterval(_aiOverview, 10000);
}

function _aiRefresh() {
    if (_aiActive === 'overview') _aiOverview();
    else if (_aiActive === 'backend') _aiBackend();
    else if (_aiActive === 'queue') loadQueueDetails();
    else if (_aiActive === 'kb') _ragLoad();
}

async function _aiData() {
    const r = await fetch('/api/ai/overview');
    if (!r.ok) throw new Error(r.status === 403 ? t('ai_admin_only') : 'HTTP ' + r.status);
    return r.json();
}

function _aiMode(m) {
    return { gateway: t('ai_mode_gateway'), direct: t('ai_mode_direct') }[m] || m;
}

function _aiRow(label, value, mono) {
    return `<div class="ai-row"><span class="ai-row-l">${label}</span><span class="ai-row-v${mono ? ' mono' : ''}">${value}</span></div>`;
}

function _aiBackendCard(b) {
    const state = b.available
        ? `<span class="ai-pill ok"><i class="fa-solid fa-circle-check"></i> ${t('ai_backend_available')}</span>`
        : `<span class="ai-pill bad"><i class="fa-solid fa-circle-xmark"></i> ${t('ai_backend_skipped', {s: b.unavailable_for_s})}</span>`;
    const req = b.requests || {};
    const lat = b.avg_latency_s == null ? '—' : b.avg_latency_s.toFixed(1).replace('.', currentLang === 'cs' ? ',' : '.') + ' s';
    return `<div class="ai-card">
        <div class="ai-card-h"><b>${_escape(b.name)}</b> <span class="ai-muted">${_escape(b.type || '')} · ${_escape(b.model || '')}</span> ${state}</div>
        <div class="ai-grid">
            <div><span class="ai-muted">${t('ai_gw_running')}</span><b>${b.running}/${b.max_concurrency}</b></div>
            <div><span class="ai-muted">${t('ai_queued')}</span><b>${b.queued}</b></div>
            <div><span class="ai-muted">${t('ai_requests')}</span><b>${req.ok || 0}</b>${req.error ? ` <span class="ai-err">+${req.error}&nbsp;${t('ai_errors')}</span>` : ''}</div>
            <div><span class="ai-muted">${t('ai_latency')}</span><b>${lat}</b></div>
        </div>
        ${b.last_error ? `<div class="ai-muted ai-small">${t('ai_last_error')}:&nbsp;<span class="mono">${_escape(b.last_error)}</span></div>` : ''}
    </div>`;
}

async function _aiOverview() {
    const el = document.getElementById('ai-panel-overview');
    if (!el.dataset.nacteno) el.innerHTML = '<div class="ai-muted" style="text-align:center;padding:20px;"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    let d;
    try { d = await _aiData(); } catch (e) { el.innerHTML = `<div class="ai-err">${_escape(e.message)}</div>`; return; }
    el.dataset.nacteno = '1';
    const gw = d.gateway || {};
    let gwHtml = '';
    if (d.mode === 'gateway') {
        if (gw.error || !gw.reachable) {
            gwHtml = `<div class="ai-card"><span class="ai-pill bad"><i class="fa-solid fa-triangle-exclamation"></i> ${t('ai_gateway_unreachable')}</span> <span class="ai-muted mono">${_escape(gw.error || '')}</span></div>`;
        } else {
            const routes = gw.routes || {};
            const routeList = Object.keys(routes).filter(k => (routes[k] || []).length)
                .map(k => `<span class="ai-muted">${t('ai_route_' + k)}:</span> ${routes[k].map(_escape).join(' → ')}`).join(' &nbsp;·&nbsp; ');
            gwHtml = `<div class="ai-section">${t('ai_backends')} <span class="ai-muted ai-small">${t('ai_gateway_version')} ${_escape(gw.version || '')}</span></div>
                ${(gw.backends || []).map(_aiBackendCard).join('')}
                ${routeList ? `<div class="ai-small" style="margin-top:6px;">${routeList}</div>` : ''}`;
        }
    }
    const zap = v => v ? `<span class="ai-pill ok">${t('ai_on')}</span>` : `<span class="ai-pill">${t('ai_off')}</span>`;
    el.innerHTML = `
        <div class="ai-card">
            ${_aiRow(t('ai_mode'), `<b>${_aiMode(d.mode)}</b>`)}
            ${d.mode === 'gateway' ? _aiRow(t('ai_gateway_url'), _escape(gw.url || ''), true) : _aiRow(t('ai_model'), _escape(d.model || ''), true) + _aiRow('URL', _escape(d.url || ''), true)}
            ${_aiRow(t('ai_workers'), d.workers)}
        </div>
        ${gwHtml}
        <div class="ai-section">${t('ai_behaviour')}</div>
        <div class="ai-card">
            ${_aiRow(t('ai_auto_severity'), zap(d.auto_severity_enabled))}
            ${_aiRow(t('ai_auto_remediation'), zap(d.auto_remediation_enabled) + (d.auto_remediation_scope ? `&nbsp;<span class="ai-muted">${_escape(d.auto_remediation_scope)}</span>` : ''))}
        </div>
        ${d.mode !== 'gateway' ? `<div class="ai-hint"><i class="fa-solid fa-circle-info"></i> ${t('ai_hint_gateway')}</div>` : ''}`;
}

async function _aiBackend() {
    const el = document.getElementById('ai-panel-backend');
    el.innerHTML = '<div class="ai-muted" style="text-align:center;padding:20px;"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    let d;
    try { d = await _aiData(); } catch (e) { el.innerHTML = `<div class="ai-err">${_escape(e.message)}</div>`; return; }
    const gw = d.gateway || {};
    const permitted = window.currentRole === 'superadmin';
    const dis = permitted ? '' : 'disabled';
    el.innerHTML = `
        <div class="ai-hint"><i class="fa-solid fa-circle-info"></i> ${t('ai_gateway_explain')}</div>
        <div class="ai-card ai-form">
            <label class="ai-check"><input type="checkbox" id="ai-gw-enabled" ${gw.enabled ? 'checked' : ''} ${dis}> ${t('ai_gateway_use')}</label>
            <label>${t('ai_gateway_url')}<input type="url" id="ai-gw-url" value="${_escape(gw.url || '')}" placeholder="http://127.0.0.1:5057" ${dis}></label>
            <label>${t('ai_gateway_key')}<input type="password" id="ai-gw-key" autocomplete="new-password" placeholder="${gw.api_key_set ? t('ai_key_saved') : t('ai_key_none')}" ${dis}></label>
            ${gw.api_key_set && permitted ? `<label class="ai-check"><input type="checkbox" id="ai-gw-key-clear"> ${t('ai_key_clear')}</label>` : ''}
            <div class="ai-actions">
                ${permitted ? `<button class="log-tool-btn" onclick="_aiTest()"><i class="fa-solid fa-plug-circle-check"></i> ${t('ai_test')}</button>
                <button class="log-tool-btn primary" onclick="_aiSave()"><i class="fa-solid fa-floppy-disk"></i> ${t('ai_save')}</button>` : `<span class="ai-muted ai-small">${t('ai_superadmin_only')}</span>`}
            </div>
            <div id="ai-gw-vysledek" class="ai-small"></div>
        </div>
        <div class="ai-section">${t('ai_direct_title')}</div>
        <div class="ai-card">
            ${_aiRow(t('ai_model'), _escape(d.model || ''), true)}
            ${_aiRow('URL', _escape(d.url || ''), true)}
            ${_aiRow(t('ai_ctx'), d.num_ctx)}
            ${Object.keys(d.extra_body || {}).length ? _aiRow('extra_body', _escape(JSON.stringify(d.extra_body)), true) : ''}
            <div class="ai-muted ai-small" style="margin-top:6px;">${d.mode === 'gateway' ? t('ai_direct_overridden') : t('ai_direct_note')}</div>
        </div>`;
}

function _aiForm() {
    const clr = document.getElementById('ai-gw-key-clear');
    return {
        enabled: document.getElementById('ai-gw-enabled').checked,
        url: document.getElementById('ai-gw-url').value.trim(),
        api_key: document.getElementById('ai-gw-key').value,
        clear_api_key: !!(clr && clr.checked),
    };
}

async function _aiTest() {
    const out = document.getElementById('ai-gw-vysledek');
    const f = _aiForm();
    out.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    try {
        const r = await fetch('/api/ai/gateway/test', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({url: f.url, api_key: f.api_key})});
        const d = await r.json();
        if (d.status === 'error') { out.innerHTML = `<span class="ai-err">${_escape(d.message || '')}</span>`; return; }
        const h = d.health || {};
        out.innerHTML = `<span class="ai-pill ${d.status === 'ok' ? 'ok' : 'bad'}">${d.status === 'ok' ? t('ai_test_ok') : t('ai_test_degraded')}</span>
            <span class="ai-muted">${t('ai_backends')}: ${h.backends_available ?? '?'}/${h.backends_total ?? '?'}</span>
            ${(d.models || []).length ? `<div style="margin-top:4px;">${t('ai_models')}: <span class="mono">${d.models.map(_escape).join(', ')}</span></div>` : ''}`;
    } catch (e) { out.innerHTML = `<span class="ai-err">${_escape(e.message)}</span>`; }
}

async function _aiSave() {
    const out = document.getElementById('ai-gw-vysledek');
    try {
        const r = await fetch('/api/ai/gateway', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(_aiForm())});
        const d = await r.json();
        if (d.status !== 'ok') { out.innerHTML = `<span class="ai-err">${_escape(d.message || '')}</span>`; return; }
        await _aiBackend();
        document.getElementById('ai-gw-vysledek').innerHTML = `<span class="ai-pill ok">${t('ai_saved')}</span>`;
    } catch (e) { out.innerHTML = `<span class="ai-err">${_escape(e.message)}</span>`; }
}

// ─── Local accounts (superadmin) ────────────────────────────────────────────
let _luMin = 12;

function openLocalUsers() {
    const m = document.getElementById('lu-modal');
    if (!m) return;
    m.style.display = 'flex';
    _luLoad();
}
function closeLocalUsers() { const m = document.getElementById('lu-modal'); if (m) m.style.display = 'none'; }

// Strong password from crypto.getRandomValues; without confusable characters (0/O, 1/l/I),
// always at least one character from each selected class.
function _luPwd(length, symbols) {
    const classes = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789'];
    if (symbols) classes.push('!#$%&*+-=?@^_~');
    const all = classes.join('');
    const rand = n => { const b = new Uint32Array(1); crypto.getRandomValues(b); return b[0] % n; };
    const z = classes.map(tr => tr[rand(tr.length)]);
    while (z.length < length) z.push(all[rand(all.length)]);
    for (let i = z.length - 1; i > 0; i--) { const j = rand(i + 1); [z[i], z[j]] = [z[j], z[i]]; }
    return z.join('');
}

function _luStrength(fieldId, idStrength) {
    const h = document.getElementById(fieldId).value || '';
    const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(h)).length;
    const el = document.getElementById(idStrength);
    let st, txt;
    if (!h) { st = ''; txt = ''; }
    else if (h.length < _luMin || (classes < 3 && h.length < 20)) { st = 'bad'; txt = t('lu_weak', {n: _luMin}); }
    else if (h.length >= 20 && classes >= 3) { st = 'ok'; txt = t('lu_strong'); }
    else { st = 'mid'; txt = t('lu_ok'); }
    el.className = 'lu-sila ' + st; el.textContent = txt;
}

function _luGenerate(fieldId, idStrength) {
    const length = parseInt(document.getElementById('lu-len')?.value || '20', 10);
    const sym = document.getElementById('lu-sym')?.checked !== false;
    document.getElementById(fieldId).value = _luPwd(length, sym);
    _luStrength(fieldId, idStrength);
}

function _luCopy(fieldId) {
    const v = document.getElementById(fieldId).value;
    if (v && navigator.clipboard) navigator.clipboard.writeText(v).then(() => _luMsg(t('lu_copied'), false));
}

async function _luLoad() {
    const el = document.getElementById('lu-list');
    el.innerHTML = '<div class="ra-empty"><i class="fa-solid fa-spinner fa-spin"></i></div>';
    const r = await fetch('/api/local_users');
    if (!r.ok) { el.innerHTML = `<div class="ra-empty" style="color:var(--error);">${t('load_error')}</div>`; return; }
    const d = await r.json();
    _luMin = d.min_length || 12;
    const dt = v => v ? new Date(v).toLocaleString(typeof currentLang !== 'undefined' && currentLang === 'en' ? 'en-GB' : 'cs-CZ') : '—';
    const cfg = `<div class="lu-row lu-cfg"><div><b>${_escape(d.config_account)}</b><span class="ra-sub">${t('lu_config_account')}</span></div>
        <div><span class="ra-chip warn">superadmin</span></div><div class="ra-sub">${t('lu_config_note')}</div><div></div></div>`;
    el.innerHTML = cfg + (d.users || []).map(u => `<div class="lu-row${u.enabled ? '' : ' off'}" data-u="${_escape(u.username)}">
        <div><b>${_escape(u.username)}</b>${u.note ? `<span class="ra-sub">${_escape(u.note)}</span>` : ''}</div>
        <div><span class="ra-chip ${u.role === 'superadmin' ? 'warn' : u.role === 'admin' ? 'info' : ''}">${_escape(u.role)}</span>
            ${u.enabled ? '' : `<span class="ra-chip bad">${t('lu_disabled')}</span>`}</div>
        <div class="ra-sub">${t('lu_created', {kdy: dt(u.created_at), kdo: _escape(u.created_by || '—')})}<br>
            ${t('lu_last_login', {kdy: dt(u.last_login)})} · ${t('lu_pw_changed', {kdy: dt(u.password_changed_at)})}</div>
        <div class="lu-btns">
            <button class="log-tool-btn" onclick="_luReset(this)" title="${t('lu_reset')}"><i class="fa-solid fa-key"></i></button>
            <button class="log-tool-btn" onclick="_luEnable(this, ${!u.enabled})" title="${u.enabled ? t('lu_disable') : t('lu_enable')}"><i class="fa-solid ${u.enabled ? 'fa-user-slash' : 'fa-user-check'}"></i></button>
            <button class="log-tool-btn" onclick="_luDelete(this)" title="${t('lu_delete')}" style="color:var(--error);"><i class="fa-solid fa-trash"></i></button>
        </div></div>`).join('');
}

function _luMsg(txt, errMsg) {
    const m = document.getElementById('lu-msg');
    m.className = 'lu-msg ' + (errMsg ? 'bad' : 'ok'); m.textContent = txt;
}

async function _luCreate() {
    const body = {username: document.getElementById('lu-name').value.trim(), role: document.getElementById('lu-role').value,
                  note: document.getElementById('lu-note').value.trim(), password: document.getElementById('lu-pw').value};
    const r = await fetch('/api/local_users', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { _luMsg(d.message || t('ui_error'), true); return; }
    _luMsg(t('lu_created_ok', {u: body.username}), false);
    document.getElementById('lu-name').value = ''; document.getElementById('lu-note').value = '';
    // The password stays in the field so it can be copied — after closing the window nobody will see it again.
    _luLoad();
}

function _luU(btn) { return btn.closest('.lu-row').dataset.u; }

async function _luReset(btn) {
    const u = _luU(btn);
    const pwd = _luPwd(parseInt(document.getElementById('lu-len')?.value || '20', 10), document.getElementById('lu-sym')?.checked !== false);
    if (!confirm(t('lu_reset_confirm', {u}))) return;
    const r = await fetch(`/api/local_users/${encodeURIComponent(u)}/password`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({password: pwd})});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { _luMsg(d.message || t('ui_error'), true); return; }
    document.getElementById('lu-pw').value = pwd; _luStrength('lu-pw', 'lu-sila');
    _luMsg(t('lu_reset_ok', {u, n: d.sessions_revoked || 0}), false);
    _luLoad();
}

async function _luEnable(btn, turnOn) {
    const u = _luU(btn);
    const r = await fetch(`/api/local_users/${encodeURIComponent(u)}/enabled`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({enabled: turnOn})});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { _luMsg(d.message || t('ui_error'), true); return; }
    _luLoad();
}

async function _luDelete(btn) {
    const u = _luU(btn);
    if (!confirm(t('lu_delete_confirm', {u}))) return;
    const r = await fetch(`/api/local_users/${encodeURIComponent(u)}`, {method: 'DELETE'});
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { _luMsg(d.message || t('ui_error'), true); return; }
    _luLoad();
}
