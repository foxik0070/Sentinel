// UI etapa 3: uvodni prehled, co je noveho, heatmapa hostu, chytrejsi
// odznaky v liste a stav spojeni. Data z /api/overview (jeden dotaz).

const _OV_KLIC_NAVSTEVA = 'sentinel_last_visit';
let _ovSince = '';
let _ovData = null;

function _ovLs(k, v) {
    try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; }
}

// Klic issue v base64 stejne jako na serveru (UTF-8).
function _ovB64(s) {
    const b = new TextEncoder().encode(String(s || ''));
    let bin = '';
    b.forEach(x => { bin += String.fromCharCode(x); });
    return btoa(bin);
}

function _ovEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ── Uvodni prehled (5) + co je noveho (6) + heatmapa (7) ────────────────────
function _ovSbaleno() {
    // Na telefonu ve vychozim stavu sbaleno (jen dlazdice) — rozbaleny prehled
    // by zabral pul obrazovky. Volba uzivatele ma prednost.
    const v = _ovLs('sentinel_dash_collapsed');
    return v === null ? window.innerWidth <= 768 : v === '1';
}

function _ovPrepni() {
    _ovLs('sentinel_dash_collapsed', _ovSbaleno() ? '0' : '1');
    _ovVykresli();
}

function _ovTrend(hodiny) {
    const max = Math.max(1, ...hodiny);
    const w = 4, g = 2, h = 26;
    const sloupce = hodiny.map((n, i) => {
        const v = Math.max(n ? 2 : 1, Math.round(n / max * h));
        return `<rect x="${i * (w + g)}" y="${h - v}" width="${w}" height="${v}" rx="1" fill="${n ? 'var(--accent)' : 'var(--border)'}"><title>${n}</title></rect>`;
    }).join('');
    return `<svg class="ov-trend" viewBox="0 0 ${hodiny.length * (w + g)} ${h}" preserveAspectRatio="none" aria-hidden="true">${sloupce}</svg>`;
}

function _ovDlazdice(ikona, popis, hodnota, trida, akce, pod) {
    return `<button type="button" class="ov-tile ${trida || ''}" onclick="${akce}">
        <i class="fa-solid ${ikona}"></i><b>${hodnota}</b><span>${popis}</span>${pod || ''}</button>`;
}

function _ovVykresli() {
    const el = _ovEl || document.getElementById('dash-home');
    if (!el || !_ovData) return;
    const d = _ovData;
    const s = d.issues.podle_sev, k = d.issues.podle_kanalu;
    const sbaleno = _ovSbaleno();
    const hlava = `<div class="ov-head"><span><i class="fa-solid fa-gauge-high"></i> ${t('ov_title')}</span>
        <button type="button" class="btn btn-ghost btn-sm" onclick="_ovPrepni()" aria-expanded="${!sbaleno}">
        <i class="fa-solid fa-chevron-${sbaleno ? 'down' : 'up'}"></i></button></div>`;
    const dlazdice = `<div class="ov-tiles">
        ${_ovDlazdice('fa-skull-crossbones', t('ov_critical'), s.critical || 0, (s.critical ? 'ov-bad' : 'ov-ok'), "openIncidents('critical')")}
        ${_ovDlazdice('fa-shield-halved', t('ov_security'), k.security || 0, (k.security ? 'ov-warn' : 'ov-ok'), "openIncidents(null,'security')")}
        ${_ovDlazdice('fa-server', t('ov_agents_offline'), `${d.agenti.offline}<small>/${d.agenti.celkem}</small>`, (d.agenti.offline ? 'ov-warn' : 'ov-ok'), "openAgentManager()")}
        ${d.autonomie
            ? _ovDlazdice('fa-robot', t('ov_autonomy_24h'), d.autonomie.zasahu, (d.autonomie.chyb ? 'ov-warn' : ''), "typeof openAutonomy==='function'&&openAutonomy()",
                d.autonomie.chyb ? `<em>${t('ov_failed', { n: d.autonomie.chyb })}</em>` : '')
            : _ovDlazdice('fa-circle-check', t('ov_resolved_24h'), d.trend.vyreseno_24h, '', "openIssuesModal('infra')")}
        <div class="ov-tile ov-tile-trend"><span>${t('ov_new_24h')}: <b>${d.trend.nove_po_hodinach.reduce((a, b) => a + b, 0)}</b></span>${_ovTrend(d.trend.nove_po_hodinach)}</div>
    </div>`;
    if (sbaleno) { el.innerHTML = hlava + dlazdice; return; }

    let novinky = '';
    if (d.od_posledne) {
        const o = d.od_posledne;
        const pol = (o.polozky || []).map(p => { const kb = _ovB64(p.key); return `<button type="button" class="ov-new" onclick="_openIssueDrawer('${kb}')">
            ${typeof sevBadge === 'function' ? sevBadge(p.severity) : ''}<span class="ov-new-host">${_ovEsc(p.host)}</span>
            <span class="ov-new-txt">${_ovEsc(p.text)}</span>${typeof timeHtml === 'function' ? timeHtml(p.first_seen) : ''}</button>`; }).join('');
        novinky = `<div class="ov-box"><div class="sec-title">${t('ov_since_last')} ${typeof timeHtml === 'function' ? timeHtml(o.since) : ''}</div>
            <div class="ov-since"><span><b>+${o.nove}</b> ${t('ov_new')}</span><span><b>${o.vyresene}</b> ${t('ov_resolved')}</span></div>
            ${pol || `<div class="muted" style="font-size:var(--fs-sm)">${t('ov_nothing_new')}</div>`}</div>`;
    }

    const hm = d.heatmapa;
    let mapa = '';
    if (hm.hosty.length) {
        const hl = hm.kategorie.map(c => `<th>${_ovEsc(t('mynotify_cat_' + c))}</th>`).join('');
        const radky = hm.hosty.map(h => `<tr><th title="${_ovEsc(h.host)}">${_ovEsc(h.host)}</th>` + hm.kategorie.map(c => {
            const sev = h[c];
            return sev ? `<td><button type="button" class="ov-cell sev-${sev}" title="${_ovEsc(h.host)} · ${_ovEsc(t('mynotify_cat_' + c))} · ${_ovEsc(t('sev_' + sev))}"
                onclick="openIncidents('${sev}','${c}')"><i class="fa-solid ${(_SEV_IKONY || {})[sev] || 'fa-circle'}"></i></button></td>` : '<td><span class="ov-cell ov-empty"></span></td>';
        }).join('') + '</tr>').join('');
        mapa = `<div class="ov-box"><div class="sec-title">${t('ov_heatmap')}</div>
            <div class="ov-hm-wrap"><table class="ov-hm"><thead><tr><th></th>${hl}</tr></thead><tbody>${radky}</tbody></table></div></div>`;
    } else {
        mapa = `<div class="ov-box"><div class="sec-title">${t('ov_heatmap')}</div><div class="ov-empty-state"><i class="fa-solid fa-circle-check"></i> ${t('ov_all_clear')}</div></div>`;
    }
    el.innerHTML = hlava + dlazdice + `<div class="ov-grid">${novinky}${mapa}</div>`;
}

async function _ovNacti() {
    try {
        const r = await fetch('/api/overview' + (_ovSince ? '?since=' + encodeURIComponent(_ovSince) : ''));
        if (!r.ok) return;
        _ovData = await r.json();
        _ovVykresli();
    } catch (e) { /* prehled je doplnek, chat jede dal */ }
}

// Prehled sedi v historii chatu hned pod zkracenym uvitanim: roluje se zpravami
// a ma plnou vysku. Driv visel nad chatem s pevnou max. vyskou, takze nebyl
// videt cely a prekryval uvitani. Vymazani chatu ho odpoji z DOM — proto se
// prvek drzi v promenne a znovu umisti.
let _ovEl = null;
function _ovUmisti() {
    const hist = document.getElementById('chat-history');
    if (!hist) return;
    if (!_ovEl) {
        _ovEl = document.createElement('section');
        _ovEl.id = 'dash-home';
        _ovEl.className = 'ov';
        _ovEl.setAttribute('aria-label', 'Overview');
    }
    const uvitani = hist.querySelector('.chat-welcome');
    if (uvitani) uvitani.after(_ovEl);
    else hist.insertBefore(_ovEl, hist.firstChild);
}

document.addEventListener('DOMContentLoaded', () => {
    if (!document.getElementById('chat-history')) return;
    _ovUmisti();
    // "Od posledni navstevy": hodnota z minula, nova se ulozi az po chvili
    // (aby obnoveni stranky nesmazalo, co uzivatel jeste nevidel).
    _ovSince = _ovLs(_OV_KLIC_NAVSTEVA) || '';
    setTimeout(() => _ovLs(_OV_KLIC_NAVSTEVA, new Date().toISOString()), 60000);
    _ovNacti();
    setInterval(_ovNacti, 60000);
});
document.addEventListener('sentinel:lang', _ovVykresli);

// ── Chytrejsi odznaky (8) ───────────────────────────────────────────────────
// Najeti (nebo podrzeni prstu) na odznak kanalu ukaze 5 nejzavaznejsich hlaseni.
const _OV_ODZNAKY = { 'security-status-indicator': 'security', 'agent-status-indicator': 'agent',
    'status-indicator': 'infra', 'root-status-indicator': 'root', 'rt-status-indicator': 'rt' };
let _ovIssues = null, _ovIssuesTs = 0, _ovPopTimer = null;

async function _ovIssuesCache() {
    if (_ovIssues && Date.now() - _ovIssuesTs < 30000) return _ovIssues;
    try {
        const r = await fetch('/api/v1/issues');
        const d = await r.json();
        _ovIssues = d.issues || d || [];
        _ovIssuesTs = Date.now();
    } catch (e) { _ovIssues = _ovIssues || []; }
    return _ovIssues;
}

function _ovSevOf(i) {
    // Pole `severity` z /api/v1/issues je odvozene z kanalu (security = vzdy
    // CRITICAL) — pro nahled klame. Skutecna je db_severity; kdyz chybi,
    // odvodit jako notifikace: security/root = high, jinak medium.
    const s = String(i.db_severity || '').toLowerCase();
    if (['critical', 'high', 'medium', 'low'].includes(s)) return s;
    const ch = String(i.channel_type || i.channelType || '').toLowerCase();
    return ['security', 'root'].includes(ch) ? 'high' : 'medium';
}

async function _ovPopover(badge, kanal) {
    const vse = await _ovIssuesCache();
    const rad = { critical: 0, high: 1, medium: 2, low: 3 };
    const jeKanal = i => String(i.channel_type || i.channelType || '').toLowerCase() === kanal
        || (kanal === 'infra' && !['security', 'agent', 'root', 'rt'].includes(String(i.channel_type || i.channelType || '').toLowerCase()));
    const vyber = vse.filter(jeKanal).sort((a, b) => rad[_ovSevOf(a)] - rad[_ovSevOf(b)]).slice(0, 5);
    let p = document.getElementById('ov-pop');
    if (!p) { p = document.createElement('div'); p.id = 'ov-pop'; p.setAttribute('role', 'tooltip'); document.body.appendChild(p); }
    p.innerHTML = vyber.length
        ? vyber.map(i => `<div class="ov-pop-row">${sevBadge(_ovSevOf(i))}<b>${_ovEsc(i.host)}</b><span>${_ovEsc(String(i.last_line || i.lastLine || '').slice(0, 90))}</span></div>`).join('')
          + `<div class="ov-pop-foot">${t('ov_click_for_all')}</div>`
        : `<div class="ov-pop-row muted">${t('ov_all_clear')}</div>`;
    const r = badge.getBoundingClientRect();
    p.style.display = 'block';
    p.style.top = Math.round(r.bottom + 6) + 'px';
    p.style.left = Math.round(Math.max(8, Math.min(r.left, innerWidth - p.offsetWidth - 8))) + 'px';
}

function _ovSkryj() { clearTimeout(_ovPopTimer); const p = document.getElementById('ov-pop'); if (p) p.style.display = 'none'; }

document.addEventListener('DOMContentLoaded', () => {
    Object.entries(_OV_ODZNAKY).forEach(([id, kanal]) => {
        const b = document.getElementById(id);
        if (!b) return;
        b.addEventListener('mouseenter', () => { clearTimeout(_ovPopTimer); _ovPopTimer = setTimeout(() => _ovPopover(b, kanal), 350); });
        b.addEventListener('mouseleave', _ovSkryj);
        b.addEventListener('click', _ovSkryj);
        // Telefon: podrzeni prstu ukaze nahled, kratke klepnuti otevre seznam.
        b.addEventListener('contextmenu', e => { e.preventDefault(); _ovPopover(b, kanal); setTimeout(_ovSkryj, 4000); });
    });
});

// ── Stav spojeni (24) ───────────────────────────────────────────────────────
// Kratky vypadek neukazovat (blikalo by to); po 5 s pruh, po navratu toast.
let _ovOdpojeno = 0, _ovPruhTimer = null;
function _ovPruh(ukaz) {
    let b = document.getElementById('conn-banner');
    if (ukaz) {
        if (!b) {
            b = document.createElement('div');
            b.id = 'conn-banner'; b.setAttribute('role', 'status');
            document.body.appendChild(b);
        }
        b.innerHTML = `<i class="fa-solid fa-rotate fa-spin"></i> ${t('ov_conn_lost')} <button type="button" class="btn btn-sm" onclick="location.reload()">${t('ov_reload')}</button>`;
        b.style.display = 'flex';
    } else if (b) {
        b.style.display = 'none';
    }
}
if (typeof socket !== 'undefined' && socket && socket.on) {
    socket.on('disconnect', () => {
        _ovOdpojeno = Date.now();
        clearTimeout(_ovPruhTimer);
        _ovPruhTimer = setTimeout(() => _ovPruh(true), 5000);
    });
    socket.on('connect', () => {
        clearTimeout(_ovPruhTimer);
        const bylo = _ovOdpojeno && Date.now() - _ovOdpojeno > 5000;
        _ovOdpojeno = 0;
        _ovPruh(false);
        if (bylo) { showToast(t('ov_conn_back'), 'success'); _ovNacti(); }
    });
}
