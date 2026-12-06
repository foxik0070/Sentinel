// UI etapa 5: paleta Ctrl+K (13), karta hostu s metrikami (15, 30),
// levy panel jako lista ikon (16).

function _navEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ── Paleta prikazu (13) ─────────────────────────────────────────────────────
const _PAL_PRIKAZY = [
    ['fa-list-check', 'inc_all_title', () => openIncidents()],
    ['fa-skull-crossbones', 'ov_critical', () => openIncidents('critical')],
    ['fa-server', 'manage_agents', () => openAgentManager()],
    ['fa-book', 'docs_title', () => openDocs()],
    ['fa-palette', 'theme_title', () => openThemeModal()],
    ['fa-bell', 'ix_notif_integrations', () => openNotificationsModal()],
    ['fa-magnifying-glass-chart', 'forensics_heading', () => typeof openForensics === 'function' && openForensics()],
    ['fa-robot', 'autonomy_title', () => typeof openAutonomy === 'function' && openAutonomy()],
    ['fa-gear', 'hdr_settings', () => typeof openSettingsModal === 'function' && openSettingsModal()],
    ['fa-language', 'hdr_language', () => toggleLang()],
    ['fa-moon', 'toggle_theme', () => toggleTheme()],
    ['fa-sign-out-alt', 'logout', () => { window.location.href = '/logout'; }],
];
let _palVysledky = [], _palIndex = 0, _palHosty = null, _palIssues = null, _palDocsTimer = null;

async function _palNactiZdroje() {
    if (!_palHosty) {
        try {
            const a = await (await fetch('/api/agents/list')).json();
            _palHosty = (a.agents || []).map(x => x.hostname).filter(Boolean);
        } catch (e) { _palHosty = []; }
    }
    try {
        const d = await (await fetch('/api/v1/issues')).json();
        _palIssues = d.issues || [];
        _palIssues.forEach(i => { if (i.host && !_palHosty.includes(i.host)) _palHosty.push(i.host); });
    } catch (e) { _palIssues = _palIssues || []; }
}

function openPalette() {
    let m = document.getElementById('palette-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'palette-modal'; m.className = 'modal-overlay pal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = e => { if (e.target === m) _palZavri(); };
        m.innerHTML = `<div class="modal pal">
            <div class="pal-in"><i class="fa-solid fa-magnifying-glass"></i>
            <input id="pal-q" type="search" autocomplete="off" aria-label="Search">
            <i class="fa-solid fa-xmark pal-x" data-close onclick="_palZavri()"></i></div>
            <div id="pal-list" class="pal-list" role="listbox"></div>
            <div class="pal-foot muted">↑↓ Enter · Esc</div></div>`;
        document.body.appendChild(m);
        const q = m.querySelector('#pal-q');
        q.addEventListener('input', () => _palHledej(q.value));
        q.addEventListener('keydown', e => {
            if (e.key === 'ArrowDown') { e.preventDefault(); _palOznac(_palIndex + 1); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); _palOznac(_palIndex - 1); }
            else if (e.key === 'Enter') { e.preventDefault(); _palSpust(_palIndex); }
        });
    }
    m.querySelector('#pal-q').placeholder = t('pal_placeholder');
    m.style.display = 'flex';
    const q = m.querySelector('#pal-q');
    q.value = '';
    _palHledej('');
    setTimeout(() => q.focus(), 30);
    _palNactiZdroje().then(() => _palHledej(q.value));
}

function _palZavri() { const m = document.getElementById('palette-modal'); if (m) m.style.display = 'none'; }

function _palHledej(text) {
    const q = text.trim().toLowerCase();
    const shoda = s => String(s || '').toLowerCase().includes(q);
    const out = [];
    _PAL_PRIKAZY.forEach(([ik, klic, fn]) => { if (!q || shoda(t(klic))) out.push({ sk: 'cmd', ik, txt: t(klic), fn }); });
    if (q) {
        (_palHosty || []).filter(shoda).slice(0, 8).forEach(h =>
            out.push({ sk: 'host', ik: 'fa-desktop', txt: h, fn: () => openHostCard(h) }));
        (_palIssues || []).filter(i => shoda(i.host) || shoda(i.last_line) || shoda(i.plugin_name)).slice(0, 8).forEach(i =>
            out.push({ sk: 'issue', ik: 'fa-triangle-exclamation', txt: `${i.host || '?'} — ${String(i.last_line || '').slice(0, 90)}`,
                       fn: () => _openIssueDrawer(_ovB64(i.key)) }));
    }
    _palVysledky = out;
    _palVykresli();
    clearTimeout(_palDocsTimer);
    if (q.length >= 2) _palDocsTimer = setTimeout(async () => {
        try {
            const d = await (await fetch(`/api/docs/search?lang=${currentLang}&q=${encodeURIComponent(q)}`)).json();
            if (document.getElementById('pal-q')?.value.trim().toLowerCase() !== q) return;
            (d.results || []).slice(0, 5).forEach(r => _palVysledky.push({ sk: 'doc', ik: 'fa-book', txt: `${r.title}${r.heading && r.heading !== r.title ? ' › ' + r.heading : ''}`,
                fn: () => openDocs(r.slug) }));
            _palVykresli();
        } catch (e) {}
    }, 250);
}

function _palVykresli() {
    const el = document.getElementById('pal-list');
    if (!el) return;
    const sekce = { cmd: 'pal_commands', host: 'pal_hosts', issue: 'pal_issues', doc: 'docs_title' };
    let posledni = '';
    _palIndex = Math.min(_palIndex, Math.max(0, _palVysledky.length - 1));
    el.innerHTML = _palVysledky.length ? _palVysledky.map((r, i) => {
        const hl = r.sk !== posledni ? `<div class="pal-sec">${t(sekce[r.sk])}</div>` : '';
        posledni = r.sk;
        return `${hl}<button type="button" role="option" class="pal-item ${i === _palIndex ? 'on' : ''}" data-i="${i}"
            onmouseenter="_palOznac(${i}, true)" onclick="_palSpust(${i})"><i class="fa-solid ${r.ik}"></i><span>${_navEsc(r.txt)}</span></button>`;
    }).join('') : `<div class="pal-empty muted">${t('inc_no_match')}</div>`;
}

function _palOznac(i, mys) {
    if (!_palVysledky.length) return;
    _palIndex = (i + _palVysledky.length) % _palVysledky.length;
    document.querySelectorAll('#pal-list .pal-item').forEach(b => b.classList.toggle('on', +b.dataset.i === _palIndex));
    if (!mys) document.querySelector(`#pal-list .pal-item[data-i="${_palIndex}"]`)?.scrollIntoView({ block: 'nearest' });
}

function _palSpust(i) {
    const r = _palVysledky[i];
    if (!r) return;
    _palZavri();
    setTimeout(() => r.fn(), 0);
}

document.addEventListener('keydown', e => {
    const vPoli = e.target && (e.target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName));
    // Ctrl+K obsluhuje script-ui.js (vola openPalette); tady jen "/".
    if (e.key === '/' && !vPoli && !e.ctrlKey && !e.metaKey) { e.preventDefault(); openPalette(); }
});

// ── Karta hostu (15) s metrikami (30) ───────────────────────────────────────
function _navGraf(body) {
    const vals = body.map(p => +p[1]).filter(v => !isNaN(v));
    if (vals.length < 2) return '<span class="muted">—</span>';
    const min = Math.min(...vals), max = Math.max(...vals), w = 240, h = 40, rozsah = max - min || 1;
    const pts = vals.map((v, i) => `${(i / (vals.length - 1) * w).toFixed(1)},${(h - (v - min) / rozsah * (h - 4) - 2).toFixed(1)}`).join(' ');
    return `<svg viewBox="0 0 ${w} ${h}" class="hc-graf" preserveAspectRatio="none" aria-hidden="true">
        <polyline points="${pts}" fill="none" stroke="var(--accent)" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`;
}

async function openHostCard(host) {
    let m = document.getElementById('host-card-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'host-card-modal'; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = e => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const zavrit = `document.getElementById('host-card-modal').style.display='none'`;
    m.innerHTML = `<div class="modal hc"><div class="modal-header"><span><i class="fa-solid fa-desktop" style="color:var(--accent)"></i> ${_navEsc(host)}</span>
        <i class="fa-solid fa-xmark" data-close onclick="${zavrit}"></i></div>
        <div class="modal-body">${'<div class="skeleton-row"></div>'.repeat(3)}</div></div>`;
    const maxZ = Math.max(500, ...[...document.querySelectorAll('.modal-overlay')].filter(x => x !== m && getComputedStyle(x).display !== 'none').map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    m.style.zIndex = String(maxZ + 1);
    m.style.display = 'flex';
    let d;
    try {
        const r = await fetch('/api/host/' + encodeURIComponent(host));
        if (!r.ok) throw new Error('HTTP ' + r.status);
        d = await r.json();
    } catch (e) {
        m.querySelector('.modal-body').innerHTML = `<div class="inc-empty"><i class="fa-solid fa-triangle-exclamation"></i><p>${t('load_error')}</p></div>`;
        return;
    }
    const a = d.agent;
    const agent = a ? `<dl class="inc-d-meta">
        <dt>${t('hc_state')}</dt><dd>${a.online ? `<span class="chip" style="color:var(--success);border-color:var(--success)">● ${t('online_status')}</span>` : `<span class="chip" style="color:var(--sev-critical);border-color:var(--sev-critical)">● ${t('offline_status')}</span>`}</dd>
        <dt>${t('inc_last_seen')}</dt><dd>${timeHtml(a.last_seen)}</dd>
        ${a.os_name ? `<dt>OS</dt><dd>${_navEsc(a.os_name)}</dd>` : ''}
        ${a.agent_version ? `<dt>${t('hc_version')}</dt><dd><code>${_navEsc(a.agent_version)}</code></dd>` : ''}
        ${a.agent_group || a.category ? `<dt>${t('hc_group')}</dt><dd>${_navEsc(a.agent_group || a.category)}</dd>` : ''}
        ${d.ai_sessions !== null && d.ai_sessions !== undefined ? `<dt>${t('hc_ai')}</dt><dd>${d.ai_sessions}</dd>` : ''}
        </dl>` : `<div class="muted" style="margin-bottom:10px">${t('hc_no_agent')}</div>`;
    const inc = d.issues.length ? d.issues.map(i => `<button type="button" class="ov-new" onclick="_openIssueDrawer('${_ovB64(i.key)}')">
        ${sevBadge(i.severity)}<span class="ov-new-txt">${_navEsc(i.text)}</span>${timeHtml(i.last_seen)}</button>`).join('')
        : `<div class="ov-empty-state"><i class="fa-solid fa-circle-check"></i> ${t('ov_all_clear')}</div>`;
    const grafy = d.series.length ? `<div class="hc-grafy">${d.series.map(s => {
        const posl = s.points.length ? s.points[s.points.length - 1][1] : null;
        return `<div class="hc-g"><div class="hc-g-h"><span title="${_navEsc(s.name)}">${_navEsc(s.name)}</span><b>${posl !== null ? (+posl).toFixed(1) : '—'}</b></div>${_navGraf(s.points)}</div>`;
    }).join('')}</div>` : `<div class="muted" style="font-size:var(--fs-sm)">${t('hc_no_series')}</div>`;
    m.querySelector('.modal-body').innerHTML = `${agent}
        <div class="sec-title">${t('hc_issues')} (${d.issues.length})</div>${inc}
        <div class="sec-title">${t('hc_metrics')}</div>${grafy}`;
}

// Jmena hostu jsou klikaci tam, kde je to prirozene (heatmapa, detail incidentu).
document.addEventListener('click', e => {
    const el = e.target.closest && e.target.closest('.ov-hm tbody th, .inc-drawer .modal-header b');
    if (el && el.textContent.trim()) openHostCard(el.textContent.trim());
});

// ── Levy panel jako lista ikon (16) ─────────────────────────────────────────
function _railStav() { try { return localStorage.getItem('sentinel_rail') === '1'; } catch (e) { return false; } }

function toggleRail() {
    const zap = !document.body.classList.contains('rail');
    document.body.classList.toggle('rail', zap);
    try { localStorage.setItem('sentinel_rail', zap ? '1' : '0'); } catch (e) {}
    const b = document.getElementById('rail-btn');
    if (b) b.innerHTML = `<i class="fa-solid fa-angles-${zap ? 'right' : 'left'}"></i>`;
}

document.addEventListener('DOMContentLoaded', () => {
    const p = document.getElementById('tools-panel');
    if (!p) return;
    // Popisky pro listu ikon: bez textu by tlacitko nebylo jak poznat.
    p.querySelectorAll('.tool-btn, details.qa-group > summary').forEach(b => {
        if (!b.title) b.title = b.innerText.trim();
    });
    const b = document.createElement('button');
    b.id = 'rail-btn'; b.type = 'button'; b.className = 'rail-btn';
    b.setAttribute('aria-label', 'Panel');
    b.onclick = toggleRail;
    p.appendChild(b);
    if (_railStav() && window.innerWidth > 850) document.body.classList.add('rail');
    b.innerHTML = `<i class="fa-solid fa-angles-${document.body.classList.contains('rail') ? 'right' : 'left'}"></i>`;
    // V liste ikon klik na skupinu panel rozbali (podmenu by bylo schovane).
    p.addEventListener('click', e => {
        if (document.body.classList.contains('rail') && e.target.closest('details.qa-group > summary')) toggleRail();
    });
});
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('#tools-panel .tool-btn, #tools-panel details.qa-group > summary').forEach(b => { b.title = b.innerText.trim(); });
});
