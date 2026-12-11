// Telefon: spodni lista, prehled incidentu, gesta na kartach, klavesnice.
// Na desktopu se nic z toho neprojevi (lista je skryta v CSS, gesta jen na dotyk).

function _mobJeTelefon() { return window.innerWidth <= 768; }

// ── Spodni lista ────────────────────────────────────────────────────────────
function _mobAktivni(id) {
    document.querySelectorAll('#mob-nav button').forEach(b => b.classList.toggle('on', b.id === id));
}

function _mobChat() {
    _mobAktivni('mob-chat');
    document.querySelectorAll('.modal-overlay, .docs-modal').forEach(m => {
        if (getComputedStyle(m).display !== 'none') _zavritModal(m);
    });
    const p = document.getElementById('tools-panel');
    if (p && p.classList.contains('open') && typeof toggleMobileMenu === 'function') toggleMobileMenu();
    document.getElementById('user-input')?.focus({ preventScroll: true });
}

function _mobNastroje() {
    _mobAktivni('mob-tools');
    if (typeof toggleMobileMenu === 'function') toggleMobileMenu();
}

function _mobAgenti() {
    _mobAktivni('mob-agents');
    if (typeof openAgentManager === 'function') openAgentManager();
}

// Pocty a kanaly berou z odznaku v horni liste (stejna data, zadny dalsi dotaz).
const _MOB_KANALY = [
    ['security', 'security-status-indicator', 'fa-shield-halved', 'security_records'],
    ['agent', 'agent-status-indicator', 'fa-server', 'agent_records'],
    ['infra', 'status-indicator', 'fa-file-lines', 'log_records'],
    ['root', 'root-status-indicator', 'fa-user-secret', 'root_records'],
    ['rt', 'rt-status-indicator', 'fa-ticket', 'rt_tickets'],
];

function _mobPocet(id) {
    const el = document.getElementById(id);
    if (!el || getComputedStyle(el).display === 'none') return null;
    const n = parseInt((el.querySelector('span')?.textContent || '').replace(/\D/g, ''), 10);
    return isNaN(n) ? 0 : n;
}

function _mobIncidenty() {
    _mobAktivni('mob-issues');
    let m = document.getElementById('mob-issues-sheet');
    if (!m) {
        m = document.createElement('div');
        m.id = 'mob-issues-sheet'; m.className = 'modal-overlay';
        m.onclick = e => { if (e.target === m) m.style.display = 'none'; };
        document.body.appendChild(m);
    }
    const radky = _MOB_KANALY.map(([kanal, id, ikona, klic]) => {
        const n = _mobPocet(id);
        if (n === null) return '';
        return `<button type="button" class="mob-row" onclick="document.getElementById('mob-issues-sheet').style.display='none';openIssuesModal('${kanal}')">
            <i class="fa-solid ${ikona}"></i><span>${t(klic)}</span><b class="${n ? 'mob-n-on' : ''}">${n}</b><i class="fa-solid fa-chevron-right muted"></i></button>`;
    }).join('');
    const vse = `<button type="button" class="mob-row" onclick="document.getElementById('mob-issues-sheet').style.display='none';openIncidents()">
        <i class="fa-solid fa-list-check"></i><span><b>${t('inc_all_title')}</b></span><i class="fa-solid fa-chevron-right muted"></i></button>`;
    m.innerHTML = `<div class="modal mob-sheet">
        <div class="modal-header"><span><i class="fa-solid fa-triangle-exclamation" style="color:var(--accent)"></i> ${t('mob_issues')}</span>
        <i class="fa-solid fa-times" data-close onclick="document.getElementById('mob-issues-sheet').style.display='none'"></i></div>
        <div class="modal-body">${vse}${radky}</div></div>`;
    m.style.display = 'flex';
}

function _mobSoucet() {
    const n = _MOB_KANALY.reduce((s, [, id]) => s + (_mobPocet(id) || 0), 0);
    const el = document.getElementById('mob-issues-n');
    if (el) { el.textContent = n > 99 ? '99+' : String(n); el.style.display = n ? '' : 'none'; }
}
setInterval(_mobSoucet, 5000);
document.addEventListener('DOMContentLoaded', () => setTimeout(_mobSoucet, 3000));

// ── Gesta na kartach issue ──────────────────────────────────────────────────
// Prejeti doprava = vyresit, doleva = ignorovat. Jen dotyk a jen vodorovny
// pohyb — svisle se dal normalne posouva seznam.
(function () {
    let karta = null, x0 = 0, y0 = 0, dx = 0, smer = null;
    const PRAH = 90;
    document.addEventListener('touchstart', e => {
        const k = e.target.closest && e.target.closest('[data-issue-card]');
        if (!k || e.target.closest('button, a, input, textarea, select, .issue-menu')) return;
        karta = k; x0 = e.touches[0].clientX; y0 = e.touches[0].clientY; dx = 0; smer = null;
    }, { passive: true });
    document.addEventListener('touchmove', e => {
        if (!karta) return;
        const mx = e.touches[0].clientX - x0, my = e.touches[0].clientY - y0;
        if (smer === null && (Math.abs(mx) > 12 || Math.abs(my) > 12)) smer = Math.abs(mx) > Math.abs(my) ? 'h' : 'v';
        if (smer !== 'h') return;
        dx = mx;
        karta.style.transform = `translateX(${dx}px)`;
        karta.classList.toggle('swipe-ok', dx > PRAH);
        karta.classList.toggle('swipe-ign', dx < -PRAH);
    }, { passive: true });
    document.addEventListener('touchend', () => {
        if (!karta) return;
        const k = karta, key = k.getAttribute('data-issue-key');
        karta = null;
        k.style.transition = 'transform .18s';
        k.style.transform = '';
        setTimeout(() => { k.style.transition = ''; k.classList.remove('swipe-ok', 'swipe-ign'); }, 200);
        if (smer !== 'h' || !key) return;
        if (dx > PRAH && typeof _resolveIssue === 'function') _resolveIssue(key);
        else if (dx < -PRAH && typeof _ignoreIssue === 'function') _ignoreIssue(key);
    });
})();

// ── Klavesnice na telefonu ──────────────────────────────────────────────────
// Kdyz je otevrena, spodni lista zmizi, aby pole pro psani zustalo nad ni.
if (window.visualViewport) {
    const upd = () => {
        const kb = window.innerHeight - window.visualViewport.height > 150;
        document.body.classList.toggle('kb-open', kb && _mobJeTelefon());
    };
    window.visualViewport.addEventListener('resize', upd);
}
