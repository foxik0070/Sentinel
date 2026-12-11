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
        ${(d.rt && d.rt.celkem) ? _ovDlazdice('fa-ticket', t('ov_rt_critical'), `${d.rt.kriticke}<small>/${d.rt.celkem}</small>`, (d.rt.kriticke ? 'ov-bad' : 'ov-ok'), "openIssuesModal('rt')") : ''}
        ${_ovDlazdice('fa-server', t('ov_agents_offline'), `${d.agenti.offline}<small>/${d.agenti.celkem}</small>`, (d.agenti.offline ? 'ov-warn' : 'ov-ok'), d.agenti.offline ? "openAgentManager('offline')" : "openAgentManager('all')")}
        ${d.autonomie
            ? _ovDlazdice('fa-robot', t('ov_autonomy_24h'), d.autonomie.zasahu, (d.autonomie.chyb ? 'ov-warn' : ''), "typeof openAutonomy==='function'&&openAutonomy()",
                d.autonomie.chyb ? `<em>${t('ov_failed', { n: d.autonomie.chyb })}</em>` : '')
            : _ovDlazdice('fa-circle-check', t('ov_resolved_24h'), d.trend.vyreseno_24h, '', "_ovVyreseno()")}
        <div class="ov-tile ov-tile-trend"><span>${t('ov_new_24h')}: <b>${d.trend.nove_po_hodinach.reduce((a, b) => a + b, 0)}</b></span>${_ovTrend(d.trend.nove_po_hodinach)}</div>
    </div>`;
    if (sbaleno) { el.innerHTML = hlava + dlazdice; return; }

    // Strucne: jen pocty, podrobnosti v okne (driv roztazene pres celou sirku).
    let novinky = '';
    if (d.od_posledne) {
        const o = d.od_posledne;
        novinky = `<button type="button" class="ov-box ov-compact" onclick="_ovDetailNovinky()">
            <span class="sec-title">${t('ov_since_last')} ${typeof timeHtml === 'function' ? timeHtml(o.since) : ''}</span>
            <span class="ov-since"><span><b>+${o.nove}</b> ${t('ov_new')}</span><span><b>${o.vyresene}</b> ${t('ov_resolved')}</span></span>
            <span class="ov-more">${t('ov_detail')} <i class="fa-solid fa-chevron-right"></i></span></button>`;
    }

    const hm = d.heatmapa;
    let mapa = '';
    if (hm.hosty.length) {
        const nejhorsi = hm.hosty.slice(0, 3).map(h => {
            const sev = hm.kategorie.map(c => h[c]).filter(Boolean).sort((a, b) => (_OV_PORADI[b] || 0) - (_OV_PORADI[a] || 0))[0] || 'low';
            return `<span class="ov-chip sev-${sev}">${_ovEsc(h.host)} · ${h.n}</span>`;
        }).join('');
        mapa = `<button type="button" class="ov-box ov-compact" onclick="_ovDetailMapa()">
            <span class="sec-title">${t('ov_heatmap')}</span>
            <span class="ov-since"><span><b>${hm.hosty.length}</b> ${t('ov_hosts_with_findings')}</span></span>
            <span class="ov-chips">${nejhorsi}</span>
            <span class="ov-more">${t('ov_detail')} <i class="fa-solid fa-chevron-right"></i></span></button>`;
    } else {
        mapa = `<div class="ov-box"><div class="sec-title">${t('ov_heatmap')}</div><div class="ov-empty-state"><i class="fa-solid fa-circle-check"></i> ${t('ov_all_clear')}</div></div>`;
    }
    el.innerHTML = hlava + dlazdice + `<div class="ov-grid">${novinky}${mapa}</div>`;
}

const _OV_PORADI = {critical: 4, high: 3, medium: 2, low: 1};

function _ovModal(titul, obsah) {
    let m = document.getElementById('ov-detail-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'ov-detail-modal'; m.className = 'modal-overlay';
        m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
        m.onclick = (e) => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    m.innerHTML = `<div class="modal" style="width:760px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;">
        <div class="modal-header"><span>${titul}</span><i class="fa-solid fa-times" style="cursor:pointer" title="${t('close')}"
            onclick="document.getElementById('ov-detail-modal').style.display='none'"></i></div>
        <div class="modal-body" style="overflow-y:auto;padding:12px 16px;">${obsah}</div></div>`;
    m.style.display = 'flex';
}

function _ovDetailNovinky() {
    const o = (_ovData || {}).od_posledne; if (!o) return;
    const pol = (o.polozky || []).map(p => { const kb = _ovB64(p.key); return `<button type="button" class="ov-new" onclick="document.getElementById('ov-detail-modal').style.display='none';_openIssueDrawer('${kb}')">
        ${typeof sevBadge === 'function' ? sevBadge(p.severity) : ''}<span class="ov-new-host">${_ovEsc(p.host)}</span>
        <span class="ov-new-txt">${_ovEsc(p.text)}</span>${typeof timeHtml === 'function' ? timeHtml(p.first_seen) : ''}</button>`; }).join('');
    _ovModal(`${t('ov_since_last')} ${typeof timeHtml === 'function' ? timeHtml(o.since) : ''}`,
        `<div class="ov-since"><span><b>+${o.nove}</b> ${t('ov_new')}</span><span><b>${o.vyresene}</b> ${t('ov_resolved')}</span></div>
         ${pol || `<div class="muted">${t('ov_nothing_new')}</div>`}`);
}

function _ovDetailMapa() {
    const hm = (_ovData || {}).heatmapa; if (!hm) return;
    const hl = hm.kategorie.map(c => `<th>${_ovEsc(t('mynotify_cat_' + c))}</th>`).join('');
    const radky = hm.hosty.map(h => `<tr><th title="${_ovEsc(h.host)}">${_ovEsc(h.host)}</th>` + hm.kategorie.map(c => {
        const sev = h[c];
        return sev ? `<td><button type="button" class="ov-cell sev-${sev}" title="${_ovEsc(h.host)} · ${_ovEsc(t('mynotify_cat_' + c))} · ${_ovEsc(t('sev_' + sev))}"
            onclick="document.getElementById('ov-detail-modal').style.display='none';openIncidents('${sev}','${c}')"><i class="fa-solid ${(_SEV_IKONY || {})[sev] || 'fa-circle'}"></i></button></td>` : '<td><span class="ov-cell ov-empty"></span></td>';
    }).join('') + '</tr>').join('');
    _ovModal(t('ov_heatmap'), `<div class="ov-hm-wrap"><table class="ov-hm"><thead><tr><th></th>${hl}</tr></thead><tbody>${radky}</tbody></table></div>`);
}

function _ovVyreseno() {
    // Vyresene za 24 h = historie (driv otevrelo seznam AKTIVNICH infra — prazdne)
    if (typeof openToolsModal !== 'function') return;
    openToolsModal('issue_history');
    const s = document.getElementById('ih-days');
    if (s) { s.value = '1'; if (typeof _ihSearch === 'function') _ihSearch(); }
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
    // Vlastni panel (zalozka Prehled) — uz ne v historii chatu.
    const pane = document.getElementById('ov-pane');
    if (!pane) return;
    if (!_ovEl) {
        _ovEl = document.createElement('section');
        _ovEl.id = 'dash-home';
        _ovEl.className = 'ov';
        _ovEl.setAttribute('aria-label', 'Overview');
    }
    if (_ovEl.parentNode !== pane) pane.appendChild(_ovEl);
}

// ── Zalozky Prehled / Chat ──────────────────────────────────────────────────
let _mtAktivni = 'overview', _mtNovych = 0;
function _mainTab(tab) {
    _mtAktivni = tab === 'chat' ? 'chat' : 'overview';
    try { localStorage.setItem('sentinel_main_tab', _mtAktivni); } catch (e) {}
    const ov = document.getElementById('ov-pane'), ch = document.getElementById('chat-history');
    if (ov) ov.hidden = _mtAktivni !== 'overview';
    if (ch) ch.hidden = _mtAktivni !== 'chat';
    document.getElementById('mt-overview')?.setAttribute('aria-selected', String(_mtAktivni === 'overview'));
    document.getElementById('mt-chat')?.setAttribute('aria-selected', String(_mtAktivni === 'chat'));
    if (_mtAktivni === 'chat') {
        _mtNovych = 0;
        const b = document.getElementById('mt-chat-badge'); if (b) b.hidden = true;
        if (ch) requestAnimationFrame(() => { ch.scrollTop = ch.scrollHeight; });
    }
}
// Nova zprava v chatu: na zalozce Prehled jen odznak, uzivatelova zprava prepne do chatu.
function _mtNovaZprava(odesilatel) {
    if (odesilatel === 'user') { if (_mtAktivni !== 'chat') _mainTab('chat'); return; }
    if (_mtAktivni === 'chat') return;
    _mtNovych++;
    const b = document.getElementById('mt-chat-badge');
    if (b) { b.textContent = _mtNovych; b.hidden = false; }
}

document.addEventListener('DOMContentLoaded', () => {
    if (!document.getElementById('chat-history')) return;
    _ovUmisti();
    let t0 = 'overview';
    try { t0 = localStorage.getItem('sentinel_main_tab') || 'overview'; } catch (e) {}
    _mainTab(t0);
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
    // Stejne trideni jako lista a okna (pole `seznam` z kanaly.seznam). Driv
    // se tridilo podle channel_type, ktery RT tikety nepozna: padaly pod
    // Zaznamy z logu a nahled RT ukazoval "zadne incidenty".
    const jeKanal = i => i.seznam ? i.seznam === kanal
        : (String(i.channel_type || i.channelType || '').toLowerCase() === kanal
           || (kanal === 'infra' && !['security', 'agent', 'root', 'rt'].includes(String(i.channel_type || i.channelType || '').toLowerCase())));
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
