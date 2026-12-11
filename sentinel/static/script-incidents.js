// UI etapa 4: jednotny seznam incidentu s filtry a ulozenymi pohledy (9),
// detail v postrannim panelu (11) s casovou osou (12) a "Zpet" misto
// potvrzovani (23). Karty sklada server; tady se jen filtruji a doplnuji.

function _incEsc(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function _incLs(k, v) {
    try { if (v === undefined) return JSON.parse(localStorage.getItem(k) || 'null'); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; }
}

// ── Filtry (9) ──────────────────────────────────────────────────────────────
const _INC_SEV = ['critical', 'high', 'medium', 'low'];
const _INC_CH = ['security', 'agent', 'infra', 'root'];
let _incFiltr = { sev: [], ch: [] };

function _incAktivniFiltr() { return _incFiltr.sev.length || _incFiltr.ch.length; }

function _incPrepni(druh, hodnota) {
    const a = _incFiltr[druh];
    const i = a.indexOf(hodnota);
    if (i >= 0) a.splice(i, 1); else a.push(hodnota);
    _incLista();
    _incAplikuj();
}

function _incZrusFiltr() { _incFiltr = { sev: [], ch: [] }; _incLista(); _incAplikuj(); }

function _incPohledy() { return _incLs('sentinel_inc_views') || {}; }

function _incUlozPohled() {
    const nazev = prompt(t('inc_view_name'));
    if (!nazev) return;
    const p = _incPohledy();
    p[nazev.slice(0, 40)] = { kanal: currentOpenChannel, sev: [..._incFiltr.sev], ch: [..._incFiltr.ch] };
    _incLs('sentinel_inc_views', p);
    showToast(t('inc_view_saved', { name: nazev }), 'success');
    _incLista();
}

function _incOtevriPohled(nazev) {
    const v = _incPohledy()[nazev];
    if (!v) return;
    _incFiltr = { sev: [...(v.sev || [])], ch: [...(v.ch || [])] };
    if (v.kanal && v.kanal !== currentOpenChannel) openIssuesModal(v.kanal);
    else { _incLista(); _incAplikuj(); }
}

function _incSmazPohled(nazev) {
    const p = _incPohledy();
    delete p[nazev];
    _incLs('sentinel_inc_views', p);
    _incLista();
}

function _incLista() {
    const modal = document.getElementById('dedicated-issues-modal');
    const body = document.getElementById('dedicated-modal-body');
    if (!modal || !body) return;
    let bar = document.getElementById('inc-filter-bar');
    if (!bar) {
        bar = document.createElement('div');
        bar.id = 'inc-filter-bar';
        body.parentElement.insertBefore(bar, body);
    }
    // "Smazat vse v kategorii" nema v seznamu vsech incidentu smysl.
    const smazVse = modal.querySelector('[onclick="deleteAllInChannel()"]');
    if (smazVse) smazVse.style.display = currentOpenChannel === 'all' ? 'none' : '';
    if (currentOpenChannel === 'rt') { bar.style.display = 'none'; return; }
    bar.style.display = '';
    const chip = (druh, v, txt, extra) => `<button type="button" class="chip inc-chip ${_incFiltr[druh].includes(v) ? 'on' : ''} ${extra || ''}"
        onclick="_incPrepni('${druh}','${v}')" aria-pressed="${_incFiltr[druh].includes(v)}">${txt}</button>`;
    const sev = _INC_SEV.map(s => chip('sev', s, `<i class="fa-solid ${(_SEV_IKONY || {})[s] || ''}"></i>${t('sev_' + s)}`, 'sev-' + s)).join('');
    const ch = currentOpenChannel === 'all'
        ? _INC_CH.filter(c => c !== 'root' || ['admin', 'superadmin'].includes(window.currentRole)).map(c => chip('ch', c, t('mynotify_cat_' + c))).join('') : '';
    const pohledy = Object.keys(_incPohledy());
    const vyber = pohledy.length ? `<select class="field inc-views" onchange="if(this.value)_incOtevriPohled(this.value);this.value=''" aria-label="${t('inc_views')}">
        <option value="">${t('inc_views')} (${pohledy.length})</option>${pohledy.map(n => `<option value="${_incEsc(n)}">${_incEsc(n)}</option>`).join('')}</select>` : '';
    bar.innerHTML = `<div class="inc-row">${sev}${ch ? '<span class="inc-sep"></span>' + ch : ''}</div>
        <div class="inc-row inc-row2">${vyber}
        <button type="button" class="btn btn-sm" onclick="_incUlozPohled()"><i class="fa-solid fa-bookmark"></i> ${t('inc_save_view')}</button>
        ${_incAktivniFiltr() ? `<button type="button" class="btn btn-sm btn-ghost" onclick="_incZrusFiltr()"><i class="fa-solid fa-xmark"></i> ${t('inc_clear_filter')}</button>` : ''}
        <span class="inc-count muted" id="inc-count"></span></div>`;
}

// Filtruje karty po kazdem prekresleni seznamu; prazdne skupiny schova.
function _incAplikuj() {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    const karty = [...body.querySelectorAll('[data-issue-card]')];
    let videt = 0;
    karty.forEach(k => {
        const skryta = _incSkryte.has(k.getAttribute('data-issue-key'));
        const ok = !skryta
            && (!_incFiltr.sev.length || _incFiltr.sev.includes(k.dataset.sev))
            && (!_incFiltr.ch.length || _incFiltr.ch.includes(k.dataset.ch));
        k.style.display = ok ? '' : 'none';
        if (ok) videt++;
    });
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        if (!d.querySelector('[data-issue-card]')) return;
        const n = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none').length;
        d.style.display = n ? '' : 'none';
    });
    let prazdno = document.getElementById('inc-empty');
    if (karty.length && !videt && _incAktivniFiltr()) {
        if (!prazdno) {
            prazdno = document.createElement('div');
            prazdno.id = 'inc-empty';
            prazdno.className = 'inc-empty';
            body.appendChild(prazdno);
        }
        prazdno.innerHTML = `<i class="fa-solid fa-filter-circle-xmark"></i><p>${t('inc_no_match')}</p>
            <button type="button" class="btn" onclick="_incZrusFiltr()">${t('inc_clear_filter')}</button>`;
    } else if (prazdno) prazdno.remove();
    const c = document.getElementById('inc-count');
    if (c) c.textContent = karty.length ? t('inc_shown', { n: videt, total: karty.length }) : '';
    _incDavka(!!_incTextQ);
}

// ── Etapa 6 (27): dlouhy seznam po davkach ─────────────────────────────────
// Stovky karet se vykresli jen do _incLimit; zbytek se schova tridou (ne
// style.display, ktery ridi filtry) a ukaze tlacitkem. Limit prezije
// automatickou obnovu po 3 s, novy kanal ho vraci na zacatek. Pri textovem
// hledani se nedavkuje — nalezena karta nesmi zustat za hranici.
const _INC_DAVKA = 50;
let _incLimit = _INC_DAVKA, _incTextQ = '';

function _incDalsi() { _incLimit += _INC_DAVKA; _incDavka(false); }

function _incDavka(vypnout) {
    const body = document.getElementById('dedicated-modal-body');
    if (!body) return;
    body.querySelectorAll('.inc-pozdeji').forEach(el => el.classList.remove('inc-pozdeji'));
    let tl = document.getElementById('inc-more');
    const videt = [...body.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
    const zbyva = vypnout ? 0 : Math.max(0, videt.length - _incLimit);
    if (!zbyva) { if (tl) tl.remove(); return; }
    videt.slice(_incLimit).forEach(k => k.classList.add('inc-pozdeji'));
    // skupina, ve ktere je vse az za hranici, se schova taky
    body.querySelectorAll('details[data-group-key]').forEach(d => {
        const karty = [...d.querySelectorAll('[data-issue-card]')].filter(k => k.style.display !== 'none');
        if (karty.length && karty.every(k => k.classList.contains('inc-pozdeji'))) d.classList.add('inc-pozdeji');
    });
    if (!tl) {
        tl = document.createElement('button');
        tl.id = 'inc-more';
        tl.type = 'button';
        tl.className = 'btn inc-more';
        tl.onclick = _incDalsi;
    }
    // Jen kdyz neni posledni: presun uzlu je zmena childList, kterou sleduje
    // MutationObserver nad seznamem — jinak by se volal donekonecna.
    if (body.lastElementChild !== tl) body.appendChild(tl);
    tl.textContent = t('inc_show_more', { n: Math.min(_INC_DAVKA, zbyva), rest: zbyva });
}

document.addEventListener('DOMContentLoaded', () => {
    const body = document.getElementById('dedicated-modal-body');
    if (body) new MutationObserver(() => { _incLista(); _incAplikuj(); }).observe(body, { childList: true });
    const modal = document.getElementById('dedicated-issues-modal');
    // Novy kanal = cisty filtr (ulozene pohledy si ho nastavi samy).
    if (modal) new MutationObserver(() => {
        if (getComputedStyle(modal).display === 'none') { _incFiltr = { sev: [], ch: [] }; _incLimit = _INC_DAVKA; _incTextQ = ''; }
    }).observe(modal, { attributes: true, attributeFilter: ['style'] });
});
document.addEventListener('sentinel:lang', () => { _incLista(); _incAplikuj(); });

// Jednotny seznam ma vlastni titulek.
function _incTitulek() {
    if (currentOpenChannel !== 'all') return;
    const el = document.getElementById('dedicated-modal-title');
    if (el) el.innerHTML = `<i class="fa-solid fa-list-check" style="color:var(--accent)"></i> ${t('inc_all_title')}`;
}
document.addEventListener('DOMContentLoaded', () => {
    const el = document.getElementById('dedicated-modal-title');
    if (el) new MutationObserver(() => { if (currentOpenChannel === 'all' && !el.textContent.includes(t('inc_all_title'))) _incTitulek(); })
        .observe(el, { childList: true, characterData: true, subtree: true });
});

// Otevrit jednotny seznam rovnou s filtrem (z dlazdic prehledu).
function openIncidents(sev, ch) {
    openIssuesModal('all');
    _incFiltr = { sev: sev ? [sev] : [], ch: ch ? [ch] : [] };
    _incTitulek();
    setTimeout(() => { _incLista(); _incAplikuj(); }, 0);
}

// ── Zpet misto potvrzovani (23) ─────────────────────────────────────────────
// Akce se v UI projevi hned (karta zmizi), na server odejde az po 8 s.
// Zpet ji zrusi. Pri zavreni stranky se cekajici akce odeslou (keepalive).
const _incSkryte = new Set();
const _incCekajici = new Map();

function _incOdlozenaAkce(kb64, url, hlaska, chyba) {
    if (_incCekajici.has(kb64)) return;
    _incSkryte.add(kb64);
    _incAplikuj();
    _openIssueDrawerClose(kb64);
    const odeslat = async () => {
        _incCekajici.delete(kb64);
        try {
            const r = await fetch(url, { method: 'POST' });
            if (!r.ok) throw new Error('HTTP ' + r.status);
        } catch (e) {
            _incSkryte.delete(kb64);
            _incAplikuj();
            showToast(chyba + ' (' + e.message + ')', 'error');
            return;
        }
        if (typeof refreshModalIssuesContent === 'function') await refreshModalIssuesContent(false);
        _incSkryte.delete(kb64);
    };
    const timer = setTimeout(odeslat, 8000);
    _incCekajici.set(kb64, { timer, url });
    showToast({ body: hlaska, type: 'info', timeout: 8000, action: { label: t('inc_undo'), fn: () => {
        clearTimeout(timer);
        _incCekajici.delete(kb64);
        _incSkryte.delete(kb64);
        _incAplikuj();
    } } });
}

window.addEventListener('pagehide', () => {
    _incCekajici.forEach(v => { clearTimeout(v.timer); try { fetch(v.url, { method: 'POST', keepalive: true }); } catch (e) {} });
    _incCekajici.clear();
});

// ── Detail v postrannim panelu (11) + casova osa (12) ───────────────────────
const _INC_UDALOSTI = {
    opened: ['fa-circle-plus', 'inc_ev_opened'], repeated: ['fa-repeat', 'inc_ev_repeated'], ack: ['fa-check', 'inc_ev_ack'],
    resolved: ['fa-circle-check', 'inc_ev_resolved'], opened_before: ['fa-clock-rotate-left', 'inc_ev_opened_before'],
    comment: ['fa-comment', 'inc_ev_comment'], action_proposed: ['fa-lightbulb', 'inc_ev_action_proposed'],
    action_done: ['fa-terminal', 'inc_ev_action_done'], fix: ['fa-wrench', 'inc_ev_fix'], autonomy: ['fa-robot', 'inc_ev_autonomy'],
};
let _drawerKey = null;

// 501: opakovany nalez agenta -> navrh trvale upravy configu (promenna role
// v Ansiblu), ne jednorazovy prikaz. Jen pomucka: nic se samo nemeni.
function _incCfgHint(h) {
    if (!h || !h.yaml) return '';
    return `<div class="sec-title">${t('inc_cfg_hint_title')}</div>
        <div class="inc-cfg-hint">
            <p>${_incEsc(t('inc_cfg_hint_' + h.reason, { n: h.repeats }))}</p>
            <pre><code>${_incEsc(h.yaml)}</code></pre>
            <div class="inc-cfg-hint-foot">
                <small>${t('inc_cfg_hint_where')}</small>
                <button type="button" class="btn btn-sm" onclick="_incCfgCopy(this)"><i class="fa-regular fa-copy"></i> ${t('inc_cfg_copy')}</button>
            </div>
        </div>`;
}

function _incCfgCopy(btn) {
    const kod = btn.closest('.inc-cfg-hint').querySelector('code').textContent;
    try { navigator.clipboard.writeText(kod).then(() => _showToast(t('inc_cfg_copied'), 'success')); }
    catch (e) { _showToast(t('inc_cfg_copy_failed'), 'error'); }
}

function _openIssueDrawerClose(kb64) {
    if (kb64 && kb64 !== _drawerKey) return;
    const d = document.getElementById('issue-drawer');
    if (d) d.style.display = 'none';
    _drawerKey = null;
}

async function _openIssueDrawer(kb64) {
    let d = document.getElementById('issue-drawer');
    if (!d) {
        d = document.createElement('div');
        d.id = 'issue-drawer';
        d.className = 'modal-overlay inc-drawer-overlay';
        d.setAttribute('role', 'dialog'); d.setAttribute('aria-modal', 'true');
        d.onclick = e => { if (e.target === d) _openIssueDrawerClose(); };
        document.body.appendChild(d);
    }
    _drawerKey = kb64;
    // Nad nejvyssim otevrenym oknem: aplikace oknum z-index zvedá za behu,
    // pevna hodnota skoncila pod oknem incidentu.
    const maxZ = Math.max(600, ...[...document.querySelectorAll('.modal-overlay')]
        .filter(x => x !== d && getComputedStyle(x).display !== 'none')
        .map(x => parseInt(getComputedStyle(x).zIndex) || 0));
    d.style.zIndex = String(maxZ + 1);
    d.innerHTML = `<aside class="modal inc-drawer"><div class="modal-header"><span>${t('inc_detail')}</span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">${'<div class="skeleton-row"></div>'.repeat(4)}</div></aside>`;
    d.style.display = 'flex';
    let data;
    try {
        const r = await fetch(`/api/issues/${kb64}/detail?lang=${encodeURIComponent(typeof currentLang !== 'undefined' ? currentLang : 'cs')}`);
        if (!r.ok) throw new Error('HTTP ' + r.status);
        data = await r.json();
    } catch (e) {
        d.querySelector('.modal-body').innerHTML = `<div class="inc-empty"><i class="fa-solid fa-triangle-exclamation"></i><p>${t('load_error')} (${_incEsc(e.message)})</p></div>`;
        return;
    }
    if (_drawerKey !== kb64) return;
    const i = data.issue || {};
    const osa = (data.events || []).map(u => {
        const [ik, klic] = _INC_UDALOSTI[u.typ] || ['fa-circle', u.typ];
        const kdo = u.by ? ` · <b>${_incEsc(u.by)}</b>` : '';
        const navic = u.typ === 'repeated' ? ` ×${u.n}` : '';
        const stav = u.typ === 'autonomy' ? (u.ok ? ' ✓' : ' ✗') : (u.status ? ` · ${_incEsc(u.status)}` : '');
        return `<li class="inc-ev inc-ev-${u.typ}"><i class="fa-solid ${ik}"></i><div><div class="inc-ev-h">${t(klic)}${navic}${kdo}${stav}
            <span>${timeHtml(u.ts)}</span></div>${u.text ? `<div class="inc-ev-t">${_incEsc(u.text)}</div>` : ''}</div></li>`;
    }).join('');
    const ch = i.channel || '';
    d.querySelector('.inc-drawer').innerHTML = `<div class="modal-header"><span>${sevBadge(i.severity)} <b>${_incEsc(i.host || '')}</b></span>
        <i class="fa-solid fa-xmark" data-close onclick="_openIssueDrawerClose()"></i></div>
        <div class="modal-body">
            <div class="inc-d-text">${_incEsc(i.text || '')}</div>
            <dl class="inc-d-meta">
                <dt>${t('inc_channel')}</dt><dd>${_incEsc(t('mynotify_cat_' + (['security', 'agent', 'root', 'autonomy', 'maintenance', 'prediction'].includes(ch) ? ch : 'infra')))}</dd>
                <dt>${t('inc_detector')}</dt><dd>${_incEsc(i.plugin_label || i.plugin || '—')}${i.plugin && i.plugin_label && i.plugin_label !== i.plugin ? ` <code style="opacity:.6;font-size:.8em;">${_incEsc(i.plugin)}</code>` : ''}</dd>
                <dt>${t('inc_first_seen')}</dt><dd>${timeHtml(i.first_seen)}</dd>
                <dt>${t('inc_last_seen')}</dt><dd>${timeHtml(i.last_seen)}</dd>
                <dt>${t('inc_count')}</dt><dd>${i.count || 1}×</dd>
            </dl>
            ${i.key ? `<div class="inc-d-actions">
                <button type="button" class="btn btn-sm" onclick="_resolveIssue('${kb64}')"><i class="fa-solid fa-circle-check"></i> ${t('sv_mark_resolved')}</button>
                <button type="button" class="btn btn-sm" onclick="typeof _analyzeIssue==='function'&&_analyzeIssue('${kb64}')"><i class="fa-solid fa-brain"></i> ${t('inc_analyze')}</button>
                <button type="button" class="btn btn-sm" onclick="_ignoreIssue('${kb64}')"><i class="fa-solid fa-eye-slash"></i> ${t('sv_ignore_permanently')}</button>
                <button type="button" class="btn btn-sm btn-danger" onclick="_deleteIssue('${kb64}')"><i class="fa-solid fa-trash"></i> ${t('sv_delete_record')}</button>
            </div>` : ''}
            ${_incCfgHint(data.config_hint)}
            <div class="sec-title">${t('inc_timeline')}</div>
            ${osa ? `<ol class="inc-timeline">${osa}</ol>` : `<div class="muted">${t('inc_no_events')}</div>`}
        </div>`;
}
