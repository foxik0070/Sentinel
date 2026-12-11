// Zaklady UI sdilene vsemi skripty (nacita se hned po i18n.js):
// toasty, casy, zavaznost a klavesnice v modalech.

// ── Toasty ──────────────────────────────────────────────────────────────────
// Driv: showToast neexistoval (volani tise mizela nebo hazela ReferenceError)
// a _showToast mel jedinou bublinu, kterou dalsi hlaska prepsala.
// Podporovane podoby volani:
//   showToast(zprava)                     showToast(zprava, 'success'|'error'|'warning'|'info')
//   showToast(titulek, text, typ)         showToast({title, body, type, action: {label, fn}, timeout})
const _TOAST_TYPY = { success: 'fa-circle-check', error: 'fa-circle-xmark', warning: 'fa-triangle-exclamation', info: 'fa-circle-info' };

function showToast(a, b, c) {
    let o;
    if (a && typeof a === 'object') o = a;
    else if (c !== undefined || (b && !_TOAST_TYPY[b])) o = { title: a, body: b, type: c };
    else o = { body: a, type: b };
    const typ = _TOAST_TYPY[o.type] ? o.type : 'info';
    let box = document.getElementById('toast-stack');
    if (!box) {
        box = document.createElement('div');
        box.id = 'toast-stack';
        box.setAttribute('aria-live', 'polite');
        document.body.appendChild(box);
    }
    const el = document.createElement('div');
    el.className = 'toast toast-' + typ;
    el.setAttribute('role', typ === 'error' ? 'alert' : 'status');
    const esc = s => String(s ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
    el.innerHTML = `<i class="fa-solid ${_TOAST_TYPY[typ]} toast-ic"></i>
        <div class="toast-txt">${o.title ? `<b>${esc(o.title)}</b>` : ''}${o.body ? `<span>${esc(o.body)}</span>` : ''}</div>
        ${o.action ? `<button type="button" class="toast-act">${esc(o.action.label)}</button>` : ''}
        <button type="button" class="toast-x" aria-label="${esc(typeof t === 'function' ? t('close') : 'Close')}">&times;</button>`;
    const zavri = () => { el.classList.add('out'); setTimeout(() => el.remove(), 200); };
    el.querySelector('.toast-x').onclick = zavri;
    if (o.action) el.querySelector('.toast-act').onclick = () => { try { o.action.fn(); } finally { zavri(); } };
    box.appendChild(el);
    while (box.children.length > 4) box.firstElementChild.remove();
    const doba = o.timeout ?? (typ === 'error' ? 7000 : (o.action ? 10000 : 4000));
    if (doba > 0) setTimeout(zavri, doba);
    return { close: zavri };
}
const _showToast = (msg, type) => showToast(msg, type === 'success' ? 'success' : (type || 'error'));

// ── Casy ────────────────────────────────────────────────────────────────────
// Relativni cas ("pred 5 min") a presny cas v titulku; <time data-rel> se
// samo prepocitava kazdou minutu.
function fmtRel(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    const s = (d.getTime() - Date.now()) / 1000;
    const loc = (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en' : 'cs';
    let rtf;
    try { rtf = new Intl.RelativeTimeFormat(loc, { numeric: 'auto', style: 'short' }); } catch (e) { return d.toLocaleString(); }
    const a = Math.abs(s);
    if (a < 45) return rtf.format(Math.round(s), 'second');
    if (a < 2700) return rtf.format(Math.round(s / 60), 'minute');
    if (a < 79200) return rtf.format(Math.round(s / 3600), 'hour');
    if (a < 86400 * 26) return rtf.format(Math.round(s / 86400), 'day');
    return typeof fmtTs === 'function' ? fmtTs(iso) : d.toLocaleString();
}

function timeHtml(iso) {
    if (!iso) return '—';
    const presne = typeof fmtTs === 'function' ? fmtTs(iso) : String(iso);
    return `<time data-rel datetime="${String(iso).replace(/"/g, '')}" title="${presne}">${fmtRel(iso)}</time>`;
}

setInterval(() => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
}, 60000);
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('time[data-rel]').forEach(el => { el.textContent = fmtRel(el.getAttribute('datetime')); });
});

// ── Zavaznost ───────────────────────────────────────────────────────────────
// Barva + ikona + text: zavaznost nesmi nest jen barva (barvoslepost).
const _SEV_IKONY = { critical: 'fa-skull-crossbones', high: 'fa-triangle-exclamation', medium: 'fa-circle-exclamation', low: 'fa-circle-info', info: 'fa-circle-info' };

function sevBadge(sev) {
    const s = String(sev || 'low').toLowerCase();
    const k = _SEV_IKONY[s] ? s : 'low';
    const txt = typeof t === 'function' ? t('sev_' + k) : k;
    return `<span class="sev sev-${k}"><i class="fa-solid ${_SEV_IKONY[k]}" aria-hidden="true"></i>${txt}</span>`;
}

// ── Klavesnice v modalech ───────────────────────────────────────────────────
// Esc zavre nejvrchnejsi okno jeho vlastnim tlacitkem (to zastavi i jeho
// obnovovaci intervaly — prosté display:none by je nechalo bezet), Tab
// zustane v okne a po zavreni se fokus vrati tam, odkud prisel.
function _otevreneModaly() {
    return [...document.querySelectorAll('.modal-overlay, .docs-modal')]
        .filter(m => m.offsetParent !== null || getComputedStyle(m).display !== 'none')
        .filter(m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden');
}

function _nejvrchnejsi() {
    const o = _otevreneModaly();
    if (!o.length) return null;
    return o.sort((a, b) => (parseInt(getComputedStyle(a).zIndex) || 0) - (parseInt(getComputedStyle(b).zIndex) || 0)
        || (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1)).pop();
}

function _zavritModal(m) {
    const btn = m.querySelector('[data-close], .modal-header .fa-times, .modal-header .fa-xmark, .modal-header [onclick*="close" i], .docs-close');
    if (btn) btn.click();
    else m.style.display = 'none';
}

const _FOKUSOVATELNE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

document.addEventListener('keydown', e => {
    const m = _nejvrchnejsi();
    if (!m) return;
    if (e.key === 'Escape') {
        // Rozbalovaci nabidky a vyhledavani si Esc resi samy.
        if (e.target.closest && e.target.closest('.hdr-menu, .docs-results')) return;
        e.preventDefault();
        // Starsi handler v script-ui.js zavira take nejvrchnejsi okno — bez
        // tohohle by jedno Esc zavrelo dve okna najednou.
        e.stopImmediatePropagation();
        _zavritModal(m);
    } else if (e.key === 'Tab') {
        const prvky = [...m.querySelectorAll(_FOKUSOVATELNE)].filter(el => el.offsetParent !== null);
        if (!prvky.length) return;
        const prvni = prvky[0], posledni = prvky[prvky.length - 1];
        if (!m.contains(document.activeElement)) { e.preventDefault(); prvni.focus(); }
        else if (e.shiftKey && document.activeElement === prvni) { e.preventDefault(); posledni.focus(); }
        else if (!e.shiftKey && document.activeElement === posledni) { e.preventDefault(); prvni.focus(); }
    }
});

// Navrat fokusu: pamatuje se posledni prvek mimo modaly; kdyz zadny modal
// neni otevreny a fokus spadl na body, vrati se tam.
let _fokusPred = null;
document.addEventListener('focusin', e => {
    if (!e.target.closest || !e.target.closest('.modal-overlay, .docs-modal')) _fokusPred = e.target;
});
setInterval(() => {
    if (!_otevreneModaly().length && document.activeElement === document.body && _fokusPred && document.contains(_fokusPred)) {
        try { _fokusPred.focus({ preventScroll: true }); } catch (e) {}
        _fokusPred = null;
    }
}, 400);

// Nahrada window.alert(): neblokuje okno a na telefonu nevypada jako
// systemova hlaska. Chyba se pozna podle textu.
function _uiAlert(msg) {
    const s = String(msg ?? '');
    showToast(s, /chyb|error|selhal|fail|nelze|neplatn|nepoda|denied|zamítnut|odepřen|invalid/i.test(s) ? 'error' : 'info');
}

// ── Zpet = zavrit okno (14) ─────────────────────────────────────────────────
// Otevreni modalu prida zaznam do historie; systemove Zpet (Android, gesto,
// tlacitko prohlizece) zavre nejvrchnejsi okno misto opusteni aplikace.
// Zavreni krizkem zaznam odebere, aby se historie nehromadila.
(function () {
    let otevreno = 0, ignorovatPop = 0, zaviramZPop = false;
    const stav = new WeakMap();
    const viditelny = m => getComputedStyle(m).display !== 'none' && getComputedStyle(m).visibility !== 'hidden';

    function zmena(m) {
        const ted = viditelny(m), predtim = stav.get(m) || false;
        if (ted === predtim) return;
        stav.set(m, ted);
        if (ted) {
            otevreno++;
            history.pushState({ sentinelModal: otevreno }, '', location.href);
        } else if (otevreno > 0) {
            otevreno--;
            // Zpet jen kdyz je aktualni zaznam nas a zadny navrat uz neceka.
            // Jinak by dalsi history.back() (napr. dve okna zavrena rychle za
            // sebou, nebo okno, ktere zaznam nevytvorilo) odesel z aplikace
            // na predchozi stranku — prihlasovaci formular, coz vypadalo jako
            // odhlaseni. Neodebrany zaznam neskodi: Zpet na nem nic nezavre.
            if (!zaviramZPop && ignorovatPop === 0 && history.state && history.state.sentinelModal) {
                ignorovatPop++; history.back();
            }
        }
    }

    window.addEventListener('popstate', () => {
        if (ignorovatPop > 0) { ignorovatPop--; return; }
        const m = _nejvrchnejsi();
        if (!m) return;
        zaviramZPop = true;
        try { _zavritModal(m); zmena(m); } finally { zaviramZPop = false; }
    });

    function sleduj(m) {
        if (m._sentinelSleduje) return;
        m._sentinelSleduje = true;
        // Vychozi "zavreno" a hned vyhodnotit: modal vytvoreny za behu se
        // casto zobrazi drive, nez ho pozorovatel zacne sledovat — jinak by
        // jeho otevreni nevytvorilo zaznam a Zpet by opustilo aplikaci.
        stav.set(m, false);
        zmena(m);
        new MutationObserver(() => zmena(m)).observe(m, { attributes: true, attributeFilter: ['style', 'class'] });
    }
    document.addEventListener('DOMContentLoaded', () => {
        document.querySelectorAll('.modal-overlay, .docs-modal').forEach(sleduj);
        // Modaly vytvarene za behu (document.createElement) se pridaji samy.
        new MutationObserver(muts => muts.forEach(mu => mu.addedNodes.forEach(n => {
            if (n.nodeType === 1 && n.matches && n.matches('.modal-overlay, .docs-modal')) sleduj(n);
        }))).observe(document.body, { childList: true });
    });
})();

// ── Etapa 6 (32): PWA — instalace na plochu/telefon ─────────────────────────
// Service worker cachuje jen verzované statické soubory; HTML ani API nikdy.
if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
}

// Locale pro datum a cas podle jazyka UI (driv napevno cs-CZ i v anglictine).
function _uiLoc() { return (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en-GB' : 'cs-CZ'; }
