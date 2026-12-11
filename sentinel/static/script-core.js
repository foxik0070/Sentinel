// 231: CSRF — globální fetch wrapper přidá X-CSRF-Token ke všem state-changing requestům

/** Bezpečný zápis do localStorage — v private mode / při plné kvótě
    setItem hodí QuotaExceededError a přerušil by volající funkci. */
function _lsSet(key, val) {
    try { localStorage.setItem(key, val); return true; }
    catch (e) { console.warn('localStorage nedostupné:', e.name); return false; }
}

(function() {
    function _getCsrfToken() {
        const m = document.querySelector('meta[name="csrf-token"]');
        if (m && m.content) return m.content;
        const c = document.cookie.split(';').find(s => s.trim().startsWith('csrf_token='));
        return c ? c.trim().split('=')[1] : '';
    }
    const _origFetch = window.fetch;
    window.fetch = function(url, opts = {}) {
        const method = (opts.method || 'GET').toUpperCase();
        if (['POST','PUT','DELETE','PATCH'].includes(method)) {
            const token = _getCsrfToken();
            if (token) {
                opts.headers = Object.assign({'X-CSRF-Token': token}, opts.headers || {});
            }
        }
        return _origFetch(url, opts);
    };
})();

console.time('[Sentinel] socket-connect');
const socket = io({
    transports: ['polling', 'websocket'],
    upgrade: true,
    reconnection: true,
    reconnectionAttempts: 15,
    reconnectionDelay: 1000,
    reconnectionDelayMax: 15000,
    randomizationFactor: 0.3,
    timeout: 10000,
});

// --- MODAL Z-INDEX MANAGER ---
// Každý nový modal dostane vyšší z-index → vždy v popředí
let _modalZBase = 1000;
const _modalZSet = new WeakMap(); // el → poslední z-index který jsme nastavili (prevence smyčky)

(function _patchModalZIndex() {
    const obs = new MutationObserver(mutations => {
        mutations.forEach(m => {
            if (m.type !== 'attributes' || m.attributeName !== 'style') return;
            const el = m.target;
            if (!el.classList.contains('modal-overlay')) return;
            if (el.style.display !== 'flex') return;
            const currentZ = parseInt(el.style.zIndex) || 0;
            // Pokud jsme tento z-index nastavili sami, ignoruj (prevence nekonečné smyčky)
            if (_modalZSet.get(el) === currentZ) return;
            _modalZBase += 10;
            _modalZSet.set(el, _modalZBase);
            el.style.zIndex = _modalZBase;
        });
    });
    document.addEventListener('DOMContentLoaded', () => {
        const sleduj = el => {
            if (el._zSleduje) return;
            el._zSleduje = true;
            obs.observe(el, {attributes: true, attributeFilter: ['style']});
            // Okno vytvorene za behu uz muze byt zobrazene — dat ho dopredu hned.
            if (el.style.display === 'flex') { _modalZBase += 10; _modalZSet.set(el, _modalZBase); el.style.zIndex = _modalZBase; }
        };
        document.querySelectorAll('.modal-overlay').forEach(sleduj);
        // Okna vytvarena za behu (napr. AI analyza) — driv zustala na z-index
        // 100 z CSS, tedy POD oknem, ze ktereho se otevrela.
        new MutationObserver(muts => muts.forEach(mu => mu.addedNodes.forEach(n => {
            if (n.nodeType === 1 && n.classList && n.classList.contains('modal-overlay')) sleduj(n);
        }))).observe(document.body, { childList: true });
    });
})();

// --- GLOBAL STATE ---
// 010: Channel colors (loaded from server, fallback defaults)
window._channelColors = {
    SECURITY: '#dc3545', INFRA: '#17a2b8', ICINGA: '#17a2b8',
    ROOT: '#ffc107', LOGIN: '#6f42c1', AGENT: '#0078d4'
};
fetch('/api/channel-colors').then(r=>r.json()).then(d=>{
    if (d.colors) Object.assign(window._channelColors, d.colors);
}).catch(()=>{});
function _chColor(channel) {
    return window._channelColors[(channel||'').toUpperCase()] || '#aaa';
}

let notificationsEnabled = false;
let lastIssueCount = -1;
let activeNotification = null; 
let titleInterval = null;
let originalTitle = document.title;

const chatHistory = document.getElementById('chat-history');
const input = document.getElementById('user-input');
const sendBtn = document.getElementById('send-btn');
const timerDisplay = document.getElementById('request-timer');

let currentActionId = null;
let isProcessing = false;
let timerInterval = null;

let chartInstance = null;
window.predictionData = {}; 

// Agent Management state
let agentRefreshInterval = null;

// ── Modal Breadcrumb System ──────────────────────────────────────────────────
let _breadcrumbStack = [];

function _pushBreadcrumb(modalId, parentLabel, backFn) {
    const overlay = document.getElementById(modalId);
    if (!overlay) return;
    const modal = overlay.querySelector('.modal');
    if (!modal) return;
    // Remove any existing breadcrumb in this modal
    modal.querySelectorAll('.modal-breadcrumb').forEach(el => el.remove());
    _breadcrumbStack = _breadcrumbStack.filter(b => b.modalId !== modalId);
    _breadcrumbStack.push({modalId, parentLabel, backFn});
    const bc = document.createElement('div');
    bc.className = 'modal-breadcrumb';
    bc.style.cssText = 'padding:5px 14px; background:rgba(0,0,0,.15); font-size:.78em; color:var(--text-muted); cursor:pointer; border-bottom:1px solid var(--border); display:flex; align-items:center; user-select:none;';
    bc.innerHTML = `<i class="fa-solid fa-chevron-left" style="margin-right:6px; font-size:.85em;"></i>${parentLabel}`;
    bc.onclick = () => {
        overlay.style.display = 'none';
        modal.querySelectorAll('.modal-breadcrumb').forEach(el => el.remove());
        _breadcrumbStack = _breadcrumbStack.filter(b => b.modalId !== modalId);
        backFn();
    };
    modal.insertBefore(bc, modal.firstChild);
}

function _clearBreadcrumb(modalId) {
    const overlay = document.getElementById(modalId);
    if (overlay) overlay.querySelector('.modal')?.querySelectorAll('.modal-breadcrumb').forEach(el => el.remove());
    _breadcrumbStack = _breadcrumbStack.filter(b => b.modalId !== modalId);
}

// Hoisted — used before their original declaration sites
let _showSnoozed = false;
let _commentsKey = null;
let _bulkMode = false;
const _bulkSelected = new Set();
let _liveTailES = null;

window.onload = () => {
    printWelcomeMessage();
    // Motiv vklada server primo do stranky (theme.py), synchronizace netreba.

    const savedState = localStorage.getItem('sentinel_notifications');
    if (savedState === 'true') {
        if ("Notification" in window && Notification.permission === "granted") {
            notificationsEnabled = true;
            updateNotificationIconUI(true);
            console.log("Notifications restored: ON");
        } else {
            localStorage.setItem('sentinel_notifications', 'false');
            console.log("Notifications restored: OFF (Missing permission)");
        }
    }
    // Stav za posledni hodinu (driv: od posledniho prihlaseni)
    _checkChangesSinceLogin();
    // 270: Obnov zvukový stav
    const soundBtn = document.getElementById('alert-sound-btn');
    if (soundBtn && _alertSoundEnabled) {
        soundBtn.style.color = 'var(--accent)';
        soundBtn.title = t('ag_sound_on');
        soundBtn.className = soundBtn.className.replace('fa-volume-xmark', 'fa-volume-high');
    }
};

async function _checkChangesSinceLogin() {
    // Driv to hlasilo "od posledniho prihlaseni", jenze hranice se brala
    // z posledniho heartbeatu relace a navic se porovnavaly dva rozdilne
    // formaty casu, takze cisla nic nerikala. Nove je to jasne ohranicene
    // okno — stav za posledni hodinu.
    try {
        const r = await fetch('/api/analytics/changes_recent?hours=1');
        const d = await r.json();
        const total = (d.new_count || 0) + (d.resolved_count || 0);
        if (total === 0) return;
        const ch = document.getElementById('chat-history');
        if (!ch) return;
        const bubble = document.createElement('div');
        bubble.style.cssText = 'align-self:center;background:rgba(0,120,212,.08);border:1px solid rgba(0,120,212,.25);border-radius:8px;padding:10px 16px;font-size:.82em;color:var(--text-muted);text-align:center;margin:4px 0;max-width:90%;';
        bubble.title = d.since ? t('ag_since', {time: fmtTs(d.since)}) : '';
        bubble.className = 'chat-hour-summary';
        bubble.dataset.n = d.new_count; bubble.dataset.r = d.resolved_count;
        bubble.innerHTML = t('ag_last_hour_summary', {new: d.new_count, resolved: d.resolved_count});
        ch.appendChild(bubble);
        ch.scrollTop = ch.scrollHeight;
    } catch(e) { /* silent */ }
}

function updateNotificationIconUI(enabled) {
    const btn = document.getElementById('notification-btn');
    if (!btn) return;
    
    if (enabled) {
        btn.className = 'fa-solid fa-bell icon-btn-header';
        btn.title = t('notifications_on_title');
        btn.style.color = "var(--accent)";
    } else {
        btn.className = 'fa-solid fa-bell-slash icon-btn-header';
        btn.title = t('notifications_off_title');
        btn.classList.remove('notification-active');
        btn.style.color = "";
    }
}

// 20: Obohacení dotazu o aktuální stav issues při LIVE prefixu
async function _enrichWithLiveContext(text) {
    const cleanText = text.replace(/^\[?LIVE\]?\s+/i, '').trim();
    try {
        const r = await fetch('/api/v1/issues');
        const d = await r.json();
        const issues = (d.issues || []).slice(0, 30);
        if (!issues.length) return cleanText;
        const summary = issues.map(i =>
            `[${(i.channel_type||'?').toUpperCase()}] ${i.host||'?'} / ${i.plugin_name||'?'}: ${(i.last_line||'').slice(0,100)}`
        ).join('\n');
        return `[LIVE KONTEXT — ${issues.length} aktivních issues]\n${summary}\n\nDotaz: ${cleanText}`;
    } catch(e) {
        return cleanText;
    }
}

function getWelcomeHTML() {
    // Zkracene: nazev, jedna veta a prikazy na jednom radku. Pod nim je Prehled
    // (script-overview.js) a teprve pak zpravy.
    return `
        <div class="welcome-compact">
            <i class="fa-solid fa-shield-halved" aria-hidden="true"></i>
            <div>
                <b>Sentinel Commander</b>
                <span>${t('welcome_short')}</span>
                <small>${t('welcome_cmds_short')}</small>
            </div>
        </div>`;
}

function printWelcomeMessage() {
    const div = document.createElement('div');
    div.className = 'chat-welcome';
    div.innerHTML = getWelcomeHTML();
    chatHistory.appendChild(div);
    // Prehled patri hned pod uvitani (i po vymazani chatu).
    if (typeof _ovUmisti === 'function') _ovUmisti();
    chatHistory.scrollTop = 0;
}

function toggleStatus(headerEl) {
    const wrapper = headerEl.closest('.status-wrapper');
    if (wrapper.classList.contains('minimized')) {
        document.querySelectorAll('.status-wrapper:not(.minimized)').forEach(el => {
            if (el !== wrapper) el.classList.add('minimized');
        });
    }
    wrapper.classList.toggle('minimized');
}

async function shareIssue(text, btnElement) {
    const showSuccess = () => {
        const icon = btnElement.querySelector('i');
        const originalClass = icon.className;
        icon.className = 'fa-solid fa-check';
        icon.style.color = '#107c10';
        setTimeout(() => {
            icon.className = originalClass;
            icon.style.color = '';
        }, 1500);
    };

    if (navigator.clipboard && window.isSecureContext) {
        try {
            await navigator.clipboard.writeText(text);
            showSuccess();
            return;
        } catch (err) {
            console.warn('Clipboard API failed, trying fallback...', err);
        }
    }

    // execCommand fallback (deprecated but still works in some contexts)
    try {
        const textArea = document.createElement("textarea");
        textArea.value = text;
        textArea.style.cssText = "position:fixed;left:-9999px;top:0;opacity:0;";
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        const successful = document.execCommand('copy');
        document.body.removeChild(textArea);
        if (successful) { showSuccess(); return; }
    } catch (_) {}

    // Last resort: show text in a modal for manual copy
    _showCopyFallbackModal(text);
}

function _showCopyFallbackModal(text) {
    let m = document.getElementById('copy-fallback-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'copy-fallback-modal';
        m.style.cssText = 'display:none;position:fixed;inset:0;background:rgba(0,0,0,0.7);z-index:9999;align-items:center;justify-content:center;';
        m.innerHTML = `<div style="background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:20px;max-width:560px;width:90%;box-shadow:0 8px 32px rgba(0,0,0,0.4);">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
                <span style="font-weight:bold;color:var(--accent);">${t('ag_copy_manually')}</span>
                <i class="fa-solid fa-times" style="cursor:pointer;color:var(--text-muted);" onclick="document.getElementById('copy-fallback-modal').style.display='none';"></i>
            </div>
            <textarea id="copy-fallback-text" style="width:100%;height:80px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:4px;padding:8px;font-size:0.85em;resize:vertical;" readonly></textarea>
            <div style="text-align:right;margin-top:10px;">
                <button onclick="document.getElementById('copy-fallback-modal').style.display='none';" style="padding:6px 16px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:4px;cursor:pointer;">${t('close')}</button>
            </div>
        </div>`;
        m.addEventListener('click', e => { if (e.target === m) m.style.display = 'none'; });
        document.body.appendChild(m);
    }
    document.getElementById('copy-fallback-text').value = text;
    m.style.display = 'flex';
    setTimeout(() => { const ta = document.getElementById('copy-fallback-text'); ta.focus(); ta.select(); }, 50);
}

async function safeCopyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
        try { await navigator.clipboard.writeText(text); return; } catch (_) {}
    }
    try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
        document.body.appendChild(ta);
        ta.focus(); ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        if (ok) return;
    } catch (_) {}
    _showCopyFallbackModal(text);
}

function clearConsole() {
    chatHistory.innerHTML = '';
    printWelcomeMessage();
    console.log("Console cleared.");
}

function startTimer(duration = 600) {
    let timeLeft = duration;
    timerDisplay.style.display = 'inline-block';
    timerDisplay.style.color = '#ffc107';
    timerDisplay.innerText = `${timeLeft}s`;
    
    if (timerInterval) clearInterval(timerInterval);
    
    timerInterval = setInterval(() => {
        timeLeft--;
        timerDisplay.innerText = `${timeLeft}s`;
        if (timeLeft < 30) timerDisplay.style.color = '#ff4444';
        if (timeLeft <= 0) {
            clearInterval(timerInterval);
            timerDisplay.innerText = t('timeout_label');
        }
    }, 1000);
}

function stopTimer() {
    if (timerInterval) clearInterval(timerInterval);
    timerDisplay.style.display = 'none';
}

// --- SOCKETS ---
let _wsWasConnected = false;

// 140: Multi-tab sync — ostatní záložky dostanou status_update i bez vlastního WebSocket eventu
const _bc = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('sentinel_status') : null;
if (_bc) {
    _bc.onmessage = (e) => {
        if (e.data === 'status_update' && typeof updateStatus === 'function') updateStatus();
    };
}

// Stav spojeni: tecka u nazvu instance. Text jen kdyz neni vse v poradku.
let _connOdpojenoOd = 0, _connTimer = null;
function _connStav(stav, extra) {
    const b = document.getElementById('online-badge');
    if (!b) return;
    b.className = 'badge conn-state ' + stav;
    const txt = b.querySelector('.conn-txt');
    clearInterval(_connTimer); _connTimer = null;
    const verze = (document.querySelector('.hdr-version, .version-txt') || {}).textContent || '';
    const popis = {ok: t('conn_ok'), polling: t('conn_polling'), off: t('conn_off'), reconnect: t('conn_reconnect'), failed: t('ag_connection_lost')}[stav];
    const rtt = window._lastRttMs ? ` · ${t('conn_rtt', {ms: window._lastRttMs})}` : '';
    b.title = `${popis}${rtt}${verze ? ' · ' + verze.trim() : ''}\n${t('conn_modal_title')}`;
    const ik = b.querySelector('.conn-ik');
    if (ik) ik.className = 'fa-solid conn-ik ' + ({ok: 'fa-signal', polling: 'fa-signal', off: 'fa-ban', reconnect: 'fa-rotate fa-spin', failed: 'fa-triangle-exclamation'}[stav] || 'fa-signal');
    if (stav === 'off' || stav === 'reconnect' || stav === 'failed') {
        if (!_connOdpojenoOd) _connOdpojenoOd = Date.now();
        const tik = () => { if (txt) txt.textContent = stav === 'failed' ? t('ag_connection_lost')
            : `${t('offline_status')} ${Math.round((Date.now() - _connOdpojenoOd) / 1000)} s${extra ? ' · ' + extra : ''}`; };
        tik(); _connTimer = setInterval(tik, 1000);
    } else {
        _connOdpojenoOd = 0;
        if (txt) txt.textContent = stav === 'polling' ? t('conn_polling_short') : t('online_status');
    }
}
function _connTransport() {
    try { return socket.io.engine.transport.name === 'websocket' ? 'ok' : 'polling'; } catch (e) { return 'ok'; }
}

socket.on('connect', () => {
    console.timeEnd('[Sentinel] socket-connect');
    _connStav(_connTransport());
    try { socket.io.engine.once('upgrade', () => _connStav('ok')); } catch (e) {}

    if (window.currentClientIP) {
        socket.emit('join_private', { room_id: window.currentClientIP, user: window.currentUsername });
    }

    if (_wsWasConnected) {
        // Reconnect — refresh all data immediately
        updateStatus();
        // Restart live tail SSE if modal is open but SSE was closed
        const ltModal = document.getElementById('live-tail-modal');
        const ltFile  = document.getElementById('live-tail-fname');
        if (ltModal && ltModal.style.display === 'flex' && ltFile && ltFile.textContent && !_liveTailES) {
            openLiveTail(ltFile.textContent);
        }
    }
    _wsWasConnected = true;
});

socket.on('disconnect', (reason) => {
    _connStav('off');
    // Transport closed by server — Socket.IO will auto-reconnect
});

socket.on('reconnect_attempt', (attempt) => {
    _connStav('reconnect', `${attempt}/15`);
});

socket.on('reconnect_failed', () => {
    _connStav('failed');
});

socket.on('connect_error', (err) => {
    if (!socket.connected) _connStav('off');
});
socket.on('new_alert', (payload) => {
    updateStatus();
    _bc?.postMessage('status_update');
    if (payload && payload.type === 'new_action') {
        const modal = document.getElementById('pending-actions-modal');
        if (modal && modal.style.display === 'flex') loadPendingActions(true);
    }
});

socket.on('issue_resolved', () => {
    updateStatus();
    _bc?.postMessage('status_update');
});

// Motiv je u uctu na serveru (theme.py); tady se jen aplikuje odpoved.
function _systemLight() {
    return !!(window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches);
}

function _applyTheme(d) {
    if (!d) return;
    window.__themeAuto = d.preset === 'auto' || !!d.auto;
    document.body.classList.toggle('light-mode', window.__themeAuto ? _systemLight() : !!d.light);
    document.documentElement.classList.remove('light-mode-pre');
    const st = document.getElementById('user-theme');
    if (st) st.textContent = d.css || '';
}

async function _saveTheme(data) {
    try {
        const r = await fetch('/api/user/theme', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(data)});
        const d = await r.json();
        if (r.ok) _applyTheme(d);
        return d;
    } catch (e) { return null; }
}

// Rychly prepinac v nabidce: tmavy <-> svetly (vlastni barvy se zahodi).
function toggleTheme() {
    _saveTheme({preset: document.body.classList.contains('light-mode') ? 'dark' : 'light'});
}

// "Podle systemu": svetly/tmavy hned pri nacteni a pri kazde zmene v systemu.
if (window.__themeAuto) document.body.classList.toggle('light-mode', _systemLight());
document.documentElement.classList.remove('light-mode-pre');
if (window.matchMedia) {
    try {
        matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
            if (window.__themeAuto) document.body.classList.toggle('light-mode', _systemLight());
        });
    } catch (e) {}
}

// 138+24: Převede AI markdown výstup na HTML
function _processCodeBlocks(html) {
    return html.replace(/```(\w*)<br>([\s\S]*?)```/g, (_, lang, code) => {
        const cls = lang ? ` class="language-${lang}"` : '';
        const cleaned = code.replace(/<br\s*\/?>/gi, '\n').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>');
        return `<pre style="margin:6px 0;border-radius:6px;overflow:auto;"><code${cls}>${cleaned.replace(/</g,'&lt;').replace(/>/g,'&gt;')}</code></pre>`;
    });
}

function _mdRender(text) {
    // 24: Render markdown formatting in AI responses
    let h = text;
    // code blocks first (protected from further processing)
    h = _processCodeBlocks(h);
    // headings
    h = h.replace(/(?:^|<br>)(#{1,3}) (.+?)(?=<br>|$)/g, (_, hashes, content) => {
        const lvl = hashes.length;
        const sz = lvl === 1 ? '1.05em' : lvl === 2 ? '.95em' : '.88em';
        return `<br><span style="font-weight:700;font-size:${sz};color:var(--accent);display:block;margin:6px 0 2px;">${content}</span>`;
    });
    // inline code
    h = h.replace(/`([^`]+)`/g, '<code style="background:rgba(255,255,255,.08);padding:1px 5px;border-radius:3px;font-family:monospace;font-size:.88em;">$1</code>');
    // bold
    h = h.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
    // italic
    h = h.replace(/\*([^*\n]+?)\*/g, '<em>$1</em>');
    // bullet list lines: "- text" or "* text" after <br>
    h = h.replace(/(?:<br>)([-*]) (.+?)(?=<br>|$)/g, '<br><span style="display:inline-block;margin-left:10px;">• $2</span>');
    return h;
}

function appendMessage(text, sender) {
    if (typeof _mtNovaZprava === 'function') _mtNovaZprava(sender);
    const div = document.createElement('div');
    div.className = `message ${sender}`;
    div.innerHTML = sender === 'bot' ? _mdRender(text) : text;
    chatHistory.appendChild(div);
    if (sender === 'bot' && typeof hljs !== 'undefined') {
        div.querySelectorAll('pre code').forEach(el => hljs.highlightElement(el));
    }
    requestAnimationFrame(() => { chatHistory.scrollTop = chatHistory.scrollHeight; });
}

// 139: Zkopírovat poslední odpověď AI
async function copyLastReply() {
    const msgs = chatHistory.querySelectorAll('.message.bot');
    if (!msgs.length) return;
    const last = msgs[msgs.length - 1];
    const text = (last.innerText || last.textContent || '').trim();
    await safeCopyText(text);
    const btn = document.getElementById('copy-reply-btn');
    if (btn) {
        btn.innerHTML = '<i class="fa-solid fa-check" style="color:var(--success);"></i>';
        setTimeout(() => { btn.innerHTML = '<i class="fa-solid fa-copy"></i>'; }, 1500);
    }
}

function _addThinkingBubble() {
    const div = document.createElement('div');
    div.id = 'thinking-bubble';
    div.className = 'message bot';
    div.innerHTML = `<div class="thinking-bubble">
        <i class="fa-solid fa-shield-halved" style="color:var(--accent); font-size:1.1em; flex-shrink:0;"></i>
        <div class="thinking-dots"><span></span><span></span><span></span></div>
    </div>`;
    chatHistory.appendChild(div);
    chatHistory.scrollTop = chatHistory.scrollHeight;
    return div;
}

async function sendMessage(forceAllow = false) {
    let text = input.value.trim();
    if (!text) return;

    // 20: LIVE tag — přidá aktuální issues jako kontext do dotazu
    if (/^\[?LIVE\]?\s+/i.test(text)) {
        text = await _enrichWithLiveContext(text);
    }

    const isAutofix = text.startsWith('autofix_');
    const isSilentCmd = text.startsWith('ignore_') || text.startsWith('unignore_') || text.startsWith('delete_');
    const isNonBlocking = ['stav', 'status', 'pending', 'clear file'].includes(text.toLowerCase()) ||
                          isSilentCmd || text.startsWith('autofix_key');

    // Commands that don't use AI streaming
    const isCommand = isNonBlocking || isAutofix ||
        text.startsWith('approve ') || text.startsWith('reject ') ||
        text.startsWith('confirm_approve') || text.startsWith('save_action ') ||
        text === 'delete_all_issues';

    if (isProcessing && !isNonBlocking && !forceAllow) return;

    if (!isNonBlocking) {
        isProcessing = true;
        input.disabled = true;
        sendBtn.disabled = true;
        sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
        startTimer(600);
    }

    if (!isAutofix && !isSilentCmd) {
        appendMessage(text.replace(/</g, "&lt;"), 'user');
    }

    let thinkingEl = null;
    if (!isNonBlocking) {
        thinkingEl = _addThinkingBubble();
    }

    input.value = '';

    try {
        if (!isCommand) {
            // ── Real AI query → streaming SSE ──────────────────────────────
            await _sendStreaming(text, thinkingEl);
            thinkingEl = null;
        } else {
            // ── Command → regular JSON response ────────────────────────────
            const response = await fetch('/api/chat', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ message: text })
            });
            if (response.status === 401) { location.reload(); return; }
            const data = await response.json();

            if (thinkingEl) { thinkingEl.remove(); thinkingEl = null; }

            if (data.silent) {
                updateStatus();
                refreshModalIfOpen();
                return;
            }
            if (data.confirm_required) showModal(data.action_id, data.cluster, data.command);
            else if (data.reply) appendMessage(data.reply, 'bot');
            if (data.file_cleared) resetFileUI();
        }

        updateStatus();

    } catch (error) {
        if (thinkingEl) thinkingEl.remove();
        if (!isNonBlocking) appendMessage(t('comm_error'), 'bot');
    } finally {
        if (!isNonBlocking) {
            isProcessing = false;
            input.disabled = false;
            sendBtn.disabled = false;
            sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i>';
            stopTimer();
            input.focus();
        }
    }
}

async function _sendStreaming(text, thinkingEl) {
    let botDiv = null;
    let contentEl = null;
    let accumulated = '';

    try {
        const response = await fetch('/api/chat/stream', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ message: text })
        });
        if (response.status === 401) { location.reload(); return; }
        if (!response.ok) {
            // Fall back to regular /api/chat if stream endpoint fails
            const data = await response.json().catch(() => ({}));
            if (thinkingEl) thinkingEl.remove();
            if (data.reply) appendMessage(data.reply, 'bot');
            return;
        }

        // thinkingEl removed on first token — keeps spinner visible during reasoning phase

        // Create streaming bot message div
        botDiv = document.createElement('div');
        botDiv.className = 'message bot';
        contentEl = document.createElement('span');
        contentEl.className = 'streaming-content';
        botDiv.appendChild(contentEl);
        chatHistory.appendChild(botDiv);

        let thinkEl = null;
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });

            const lines = buffer.split('\n');
            buffer = lines.pop(); // keep incomplete last line

            for (const line of lines) {
                if (!line.startsWith('data:')) continue;
                const raw = line.slice(5).trim();
                if (!raw || raw === '[DONE]') continue;
                try {
                    const ev = JSON.parse(raw);
                    if (ev.token) {
                        if (ev.reasoning) {
                            if (!thinkEl) {
                                if (thinkingEl) { thinkingEl.remove(); thinkingEl = null; }
                                thinkEl = document.createElement('div');
                                thinkEl.style.cssText = 'color:var(--text-muted);font-style:italic;font-size:0.8em;margin-bottom:4px;max-height:80px;overflow-y:auto;border-left:2px solid var(--text-muted);padding-left:6px;opacity:0.75;';
                                thinkEl._raw = '';
                                contentEl.before(thinkEl);
                            }
                            thinkEl._raw += ev.token;
                            thinkEl.innerHTML = '&#129300; ' + _formatStreamOutput(thinkEl._raw);
                        } else {
                            if (thinkingEl) { thinkingEl.remove(); thinkingEl = null; }
                            accumulated += ev.token;
                            contentEl.innerHTML = _formatStreamOutput(accumulated);
                        }
                        chatHistory.scrollTop = chatHistory.scrollHeight;
                    }
                    if (ev.done) {
                        const dur = ev.duration ? ` <span style="font-size:0.72em; color:var(--text-muted);">(${ev.duration}s)</span>` : '';
                        botDiv.innerHTML = `<b style="color:var(--accent);"><i class="fa-solid fa-shield-halved" style="font-size:0.9em;"></i> Sentinel${dur}:</b><br>${_formatStreamOutput(accumulated)}${ev.warning_html || ''}`;
                        reader.cancel().catch(() => {});
                        return;
                    }
                } catch(e) {}
            }
        }

        if (!accumulated) {
            botDiv.innerHTML = `<span style="color:var(--text-muted);">${t('comm_error')}</span>`;
        }

    } catch(e) {
        if (thinkingEl) thinkingEl.remove();
        if (botDiv) botDiv.innerHTML = `<span style="color:var(--error);">${t('comm_error')}</span>`;
        else appendMessage(t('comm_error'), 'bot');
    }
    chatHistory.scrollTop = chatHistory.scrollHeight;
}

function _formatStreamOutput(text) {
    return text
        .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
        .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
        .replace(/`([^`]+)`/g, '<code style="background:var(--panel);padding:1px 4px;border-radius:3px;font-size:.9em;">$1</code>')
        .replace(/\n/g, '<br>');
}

function refreshModalIfOpen() {
    if (document.getElementById('dedicated-issues-modal')?.style.display === 'flex') {
        refreshModalIssuesContent?.();
    }
}

input.addEventListener('keypress', (e) => { if (e.key === 'Enter') sendMessage(); });
function sendCmd(cmd, force = false) { input.value = cmd; sendMessage(force); }
function triggerAction(cmd) { input.value = cmd; sendMessage(true); }

// Zarazeni navrhu Autofixu do fronty: cilovy stroj zadava clovek (driv se
// akce zakladala bez cile a spoustela by se na serveru Sentinelu).
function _afQueue(b64) {
    const host = (prompt(t('af_queue_host')) || '').trim();
    if (!host) return;
    triggerAction('save_action ' + b64 + ' ' + host);
}

// 526: hodnocení AI odpovědi. U 👎 se ptáme na důvod — bez něj víme jen
// ŽE je návrh špatný, ne PROČ, a to se nedá použít ke zlepšení promptů.
async function aiFeedback(btn, kind, rating, suggestionB64, extra = {}) {
    let reason = '';
    if (rating === 'down') {
        reason = prompt(t('ag_feedback_prompt')) || '';
    }
    const box = btn.parentElement;
    try {
        const resp = await fetch('/api/ai/feedback', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                kind, rating, reason,
                suggestion: suggestionB64 ? atob(suggestionB64) : '',
                ...extra
            })
        });
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        box.innerHTML = rating === 'up'
            ? `<span style='font-size:0.75em;color:#28a745;'>${t('ag_feedback_thanks')}</span>`
            : `<span style='font-size:0.75em;color:#dc3545;'>${t('ag_feedback_noted')}</span>`;
    } catch (e) {
        box.innerHTML = `<span style='font-size:0.75em;color:var(--text-muted);'>${t('ag_save_failed')}</span>`;
    }
}

async function analyzeFile(group, filename, isBulk = false) {
    if (isProcessing && !isBulk) return;
    if (!isBulk) {
       isProcessing = true; 
       input.disabled = true; 
       sendBtn.disabled = true;
       sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
       startTimer(600);
    }
    
    appendMessage(t('starting_analysis', {filename}), 'user');
    const thinkingEl = _addThinkingBubble();
    try {
        const response = await fetch('/api/analyze_single_file', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ group: group, file: filename })
        });
        const data = await response.json();
        thinkingEl.remove();
        appendMessage(data.reply, 'bot');
    } catch (e) { thinkingEl.remove(); appendMessage(t('analyze_error'), 'bot'); }
    finally { 
        if (!isBulk) {
            isProcessing = false; 
            input.disabled = false; 
            sendBtn.disabled = false; 
            sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i>'; 
            stopTimer(); 
        }
    }
}

async function analyzeGroup(groupName, mode = 'separate') {
    if (isProcessing) { _uiAlert(t('operation_in_progress')); return; }
    
    if (mode === 'complex') {
        isProcessing = true;
        input.disabled = true;
        sendBtn.disabled = true;
        sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
        startTimer(600); 

        appendMessage(t('starting_complex_analysis', {group: groupName}), 'user');
        const thinkingElC = _addThinkingBubble();
        try {
            const response = await fetch('/api/analyze_group_complex', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ group: groupName })
            });
            const data = await response.json();
            thinkingElC.remove();
            appendMessage(data.reply, 'bot');
        } catch (e) {
            thinkingElC.remove();
            appendMessage(t('group_analyze_error', {group: groupName}), 'bot');
        } finally {
            isProcessing = false;
            input.disabled = false;
            sendBtn.disabled = false;
            sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i>';
            stopTimer();
        }
        return;
    }

    const files = window.logGroupsData[groupName];
    if (!files) return;
    
    appendMessage(t('starting_seq_analysis', {group: groupName, count: files.length}), 'user');
    
    isProcessing = true;
    input.disabled = true; 
    sendBtn.disabled = true;
    sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';
    startTimer(600 * files.length);

    for (const file of files) { 
        await analyzeFile(groupName, file, true); 
        await new Promise(r => setTimeout(r, 800)); 
    }
    
    isProcessing = false; 
    input.disabled = false; 
    sendBtn.disabled = false; 
    sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i>';
    stopTimer();
}

async function selectLogContext(filename) {
    try {
        const res = await fetch('/api/set_active_log', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ filename: filename })
        });
        const data = await res.json();
        if(data.status === 'ok') {
            document.getElementById('fname-text').innerText = `${data.filename} (${data.lines} ${t('lines_count')})`;
            document.getElementById('file-name-display').style.display = 'block';
            appendMessage(t('context_set', {filename: data.filename}), 'bot');
        }
    } catch(e) { _uiAlert(t('connection_error')); }
}

function showModal(id, cluster, cmd) {
    currentActionId = id;
    document.getElementById('modal-cluster').innerText = cluster;
    document.getElementById('modal-cmd').innerText = cmd;
    document.getElementById('confirm-modal').style.display = 'flex';
}
function closeModal() { document.getElementById('confirm-modal').style.display = 'none'; }
function confirmAction() { if (currentActionId) { input.value = `confirm_approve ${currentActionId}`; sendMessage(); closeModal(); } }

async function handleFileUpload(inputElem) {
    if (inputElem.files.length > 0) {
        const formData = new FormData(); formData.append('file', inputElem.files[0]);
        try {
            const res = await fetch('/api/upload_file', { method: 'POST', body: formData });
            const d = await res.json();
            if (d.status === 'ok') {
                document.getElementById('fname-text').innerText = inputElem.files[0].name;
                document.getElementById('file-name-display').style.display = 'block';
            }
        } catch (e) { _uiAlert("Upload error"); }
    }
}
function clearFile() { input.value = 'clear file'; sendMessage(); }
function resetFileUI() { document.getElementById('file-name-display').style.display = 'none'; document.getElementById('file-upload').value = ''; }

let _currentLogFilename = '';
let _currentLogContent  = '';
let _logWrap = true;

async function openLogViewer() { document.getElementById('log-modal').style.display = 'flex'; await loadLogList(); }
function closeLogModal() { document.getElementById('log-modal').style.display = 'none'; }
function _logToggleFileList() {
    const list = document.getElementById('log-file-list');
    if (list) list.classList.toggle('mobile-open');
}

async function loadLogList() {
    const listEl = document.getElementById('log-file-list');
    listEl.innerHTML = t('loading_dots');
    const res = await fetch('/api/logs/list');
    const data = await res.json();
    if (data.files) {
        listEl.innerHTML = '';
        data.files.forEach(f => {
            const item = document.createElement('div');
            item.className = 'log-item';
            item.style.cssText = 'display:flex; align-items:center; gap:4px; padding:0;';

            const nameDiv = document.createElement('div');
            nameDiv.style.cssText = 'flex:1; padding:8px; cursor:pointer;';
            nameDiv.innerHTML = `<b>${_escape(f.name)}</b><div class="log-meta">${_escape(f.size)} | ${_escape(f.mtime)}</div>`;
            nameDiv.onclick = () => loadLogContent(f.name, item);

            const liveBtn = document.createElement('i');
            liveBtn.className = 'fa-solid fa-satellite-dish';
            liveBtn.title = t('live_tail_btn');
            liveBtn.style.cssText = 'padding:10px 8px; color:var(--accent); opacity:0.5; cursor:pointer; font-size:0.8em; flex-shrink:0;';
            liveBtn.onmouseover = () => { liveBtn.style.opacity = '1'; };
            liveBtn.onmouseout  = () => { liveBtn.style.opacity = '0.5'; };
            liveBtn.onclick = (e) => { e.stopPropagation(); openLiveTail(f.name); };

            item.appendChild(nameDiv);
            item.appendChild(liveBtn);
            listEl.appendChild(item);
        });
    }
}

async function loadLogContent(filename, elem) {
    document.querySelectorAll('.log-item').forEach(e => e.classList.remove('active'));
    elem.classList.add('active');
    _currentLogFilename = filename;
    // Na mobilu zavřít file list overlay po výběru
    const list = document.getElementById('log-file-list');
    if (list) list.classList.remove('mobile-open');
    const contentEl = document.getElementById('log-file-content');
    contentEl.innerHTML = `<div style="color:var(--text-muted); padding:20px;">${t('reading_file')}</div>`;
    const res = await fetch('/api/logs/view', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ filename: filename })
    });
    const data = await res.json();
    _currentLogContent = data.content || '';
    _logRenderContent(_currentLogContent);
    contentEl.scrollTop = contentEl.scrollHeight;
}

function _logRenderContent(text) {
    const contentEl = document.getElementById('log-file-content');
    const q = (document.getElementById('log-search')?.value || '').toLowerCase();
    const lvl = (document.getElementById('log-level-filter')?.value || '').toLowerCase();
    const lines = text.split('\n');
    let visible = 0;
    const html = lines.map(line => {
        const tl = line.toLowerCase();
        let color = '';
        if (/\b(error|critical|crit|emerg|alert|fatal)\b/.test(tl)) color = '#f87171';
        else if (/\b(warn|warning)\b/.test(tl)) color = '#ffc107';
        let esc = _escape(line) || '&nbsp;';
        if (q && tl.includes(q)) {
            const re = new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
            esc = esc.replace(re, m => `<mark>${m}</mark>`);
        }
        const qHide = q && !tl.includes(q);
        const lvlHide = lvl && !tl.includes(lvl);
        const hide = qHide || lvlHide;
        if (!hide) visible++;
        const styleVal = [color ? `color:${color}` : '', hide ? 'display:none' : ''].filter(Boolean).join(';');
        return `<div class="log-line"${styleVal ? ` style="${styleVal}"` : ''}>${esc}</div>`;
    }).join('');
    contentEl.innerHTML = html;
    contentEl.style.whiteSpace = _logWrap ? 'pre-wrap' : 'pre';
    const cnt = document.getElementById('log-line-count');
    if (cnt) cnt.textContent = (q || lvl) ? `${visible}/${lines.length}` : `${lines.length} ${t('lines_count')}`;
}

function _logSearch(q) {
    if (!_currentLogContent) return;
    _logRenderContent(_currentLogContent);
}

function _logTail() {
    const el = document.getElementById('log-file-content');
    if (el) el.scrollTop = el.scrollHeight;
}

function _logCopy() {
    if (!_currentLogContent) return;
    const q = (document.getElementById('log-search')?.value || '').toLowerCase();
    const lvl = (document.getElementById('log-level-filter')?.value || '').toLowerCase();
    let text = _currentLogContent;
    if (q || lvl) {
        text = text.split('\n').filter(l => {
            const tl = l.toLowerCase();
            return (!q || tl.includes(q)) && (!lvl || tl.includes(lvl));
        }).join('\n');
    }
    navigator.clipboard?.writeText(text).then(() => {
        const btn = document.getElementById('log-copy-btn');
        if (btn) { btn.style.color = 'var(--success)'; setTimeout(() => btn.style.color = '', 1500); }
    });
}

function _logWrapToggle() {
    _logWrap = !_logWrap;
    const btn = document.getElementById('log-wrap-btn');
    if (btn) btn.style.color = _logWrap ? 'var(--accent)' : '';
    const el = document.getElementById('log-file-content');
    if (el) el.style.whiteSpace = _logWrap ? 'pre-wrap' : 'pre';
}

function _logDownload() {
    if (!_currentLogContent) return;
    const q = (document.getElementById('log-search')?.value || '').toLowerCase();
    const text = q
        ? _currentLogContent.split('\n').filter(l => l.toLowerCase().includes(q)).join('\n')
        : _currentLogContent;
    const a = document.createElement('a');
    a.href = 'data:text/plain;charset=utf-8,' + encodeURIComponent(text);
    a.download = _currentLogFilename || 'log.txt';
    a.click();
}

let _detPatterns = [];

function _logToggleDetector() {
    const panel = document.getElementById('log-detector-panel');
    const btn   = document.getElementById('log-det-toggle-btn');
    if (!panel) return;
    const open = panel.style.display === 'none';
    panel.style.display = open ? 'flex' : 'none';
    if (btn) btn.style.color = open ? 'var(--accent)' : 'var(--text-muted)';
    if (open) {
        _logDetectorReload();
        setTimeout(() => {
            const ta = document.getElementById('log-det-input');
            if (ta && !ta.value.trim() && _currentLogContent)
                ta.value = _currentLogContent.slice(0, 4000);
            const lbl = document.getElementById('log-det-file-label');
            const fname = document.getElementById('log-file-title')?.textContent?.trim() || '';
            if (lbl) lbl.textContent = fname ? fname : '';
        }, 100);
    }
}

async function _logDetectorReload() {
    const el = document.getElementById('log-det-patterns');
    if (!el) return;
    el.innerHTML = '<i class="fa-solid fa-spinner fa-spin" style="color:var(--text-muted); padding:8px;"></i>';
    try {
        const r = await fetch('/api/patterns');
        const d = await r.json();
        _detPatterns = d.patterns || [];
        _renderDetPatterns();
    } catch(e) {
        el.innerHTML = `<span style="color:var(--error); font-size:.75em; padding:6px;">${t('ag_error_msg', {msg: _escape(String(e))})}</span>`;
    }
}

function _renderDetPatterns() {
    const el = document.getElementById('log-det-patterns');
    if (!el) return;
    if (!_detPatterns.length) {
        el.innerHTML = `<span style="color:var(--text-muted); font-size:.75em; padding:6px;">${t('ag_no_patterns')}</span>`;
        return;
    }
    el.innerHTML = _detPatterns.map((p, i) =>
        `<div style="display:flex; align-items:center; gap:4px; padding:3px 6px; border-bottom:1px solid var(--border);" data-pid="${p.id}">
            <input type="checkbox" ${p.enabled ? 'checked' : ''} onchange="_detToggle(${p.id}, this.checked)" style="accent-color:var(--accent); cursor:pointer; flex-shrink:0;">
            <span style="flex:1; font-size:.75em; font-family:monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; cursor:pointer;" title="${_escape(p.pattern)}" onclick="_detEditInline(${i})">${_escape(p.name || p.pattern)}</span>
            <i class="fa-solid fa-trash" style="font-size:.7em; color:var(--text-muted); cursor:pointer; opacity:.5;" onmouseover="this.style.opacity=1" onmouseout="this.style.opacity=.5" onclick="_detDelete(${p.id})"></i>
        </div>`
    ).join('');
}

async function _detToggle(pid, enabled) {
    await fetch(`/api/patterns/${pid}/toggle`, {method:'POST'});
    const p = _detPatterns.find(x => x.id === pid);
    if (p) p.enabled = enabled;
}

async function _detDelete(pid) {
    if (!confirm(t('ag_confirm_delete_pattern'))) return;
    await fetch(`/api/patterns/${pid}`, {method:'DELETE'});
    await _logDetectorReload();
}

function _detEditInline(idx) {
    const p = _detPatterns[idx];
    if (!p) return;
    const name    = prompt(t('ag_name_prompt'), p.name || '');
    if (name === null) return;
    const pattern = prompt('Regex pattern:', p.pattern);
    if (!pattern) return;
    fetch('/api/patterns', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({name, pattern})
    }).then(() => {
        fetch(`/api/patterns/${p.id}`, {method:'DELETE'}).then(() => _logDetectorReload());
    });
}

function _logDetectorAddPattern() {
    const el = document.getElementById('log-det-patterns');
    if (!el) return;
    // Inline formulář nahoře v seznamu
    const existing = el.querySelector('.det-add-form');
    if (existing) { existing.remove(); return; }
    const form = document.createElement('div');
    form.className = 'det-add-form';
    form.style.cssText = 'padding:6px; background:rgba(0,120,212,.08); border:1px solid var(--accent); border-radius:4px; margin-bottom:4px;';
    form.innerHTML = `
        <input id="det-new-name" placeholder="${t('ag_pattern_name_ph')}" style="width:100%;box-sizing:border-box;padding:3px 6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:3px;font-size:.78em;margin-bottom:4px;">
        <input id="det-new-regex" placeholder="${t('ag_regex_ph')}" style="width:100%;box-sizing:border-box;padding:3px 6px;background:var(--input-bg);color:var(--text-main);border:1px solid var(--border);border-radius:3px;font-size:.75em;font-family:monospace;margin-bottom:4px;">
        <div style="display:flex;gap:4px;">
            <button onclick="_detAddSubmit()" style="flex:1;padding:3px;background:var(--accent);color:#fff;border:none;border-radius:3px;cursor:pointer;font-size:.75em;">${t('comments_add_btn')}</button>
            <button onclick="document.querySelector('.det-add-form').remove()" style="padding:3px 8px;background:transparent;border:1px solid var(--border);color:var(--text-muted);border-radius:3px;cursor:pointer;font-size:.75em;">×</button>
        </div>`;
    el.insertBefore(form, el.firstChild);
    el.querySelector('#det-new-name')?.focus();
}
async function _detAddSubmit() {
    const name    = document.getElementById('det-new-name')?.value.trim();
    const pattern = document.getElementById('det-new-regex')?.value.trim();
    if (!name || !pattern) return;
    await fetch('/api/patterns', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({name, pattern})
    });
    document.querySelector('.det-add-form')?.remove();
    await _logDetectorReload();
}

function _logDetectorFromFile() {
    const ta = document.getElementById('log-det-input');
    if (ta && _currentLogContent) ta.value = _currentLogContent.slice(0, 8000);
}

async function _logDetectorRun() {
    const ta  = document.getElementById('log-det-input');
    const out = document.getElementById('log-det-results');
    if (!ta || !out) return;
    const lines = ta.value.split('\n').filter(l => l.trim());
    if (!lines.length) { out.innerHTML = `<span style="color:var(--text-muted)">${t('ag_no_lines')}</span>`; return; }

    out.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';

    const activePatterns = _detPatterns.filter(p => {
        const cb = document.querySelector(`[data-pid="${p.id}"] input[type=checkbox]`);
        return cb ? cb.checked : p.enabled;
    });

    if (!activePatterns.length) { out.innerHTML = `<span style="color:var(--text-muted)">${t('ag_no_active_patterns')}</span>`; return; }

    const results = [];
    for (const line of lines) {
        for (const pat of activePatterns) {
            try {
                const m = new RegExp(pat.pattern).exec(line);
                if (m) results.push({ name: pat.name || pat.pattern, line, match: m[0] });
            } catch(_) {}
        }
    }

    if (!results.length) {
        out.innerHTML = `<span style="color:var(--success)"><i class="fa-solid fa-check"></i> ${t('ag_no_match', {p: activePatterns.length, l: lines.length})}</span>`;
    } else {
        out.innerHTML = results.map(r =>
            `<div style="margin-bottom:5px; border-left:2px solid var(--accent); padding-left:6px;">` +
            `<div style="color:var(--accent); font-size:.72em; margin-bottom:1px;">${_escape(r.name)}</div>` +
            `<div style="color:var(--text-main); word-break:break-all;">${_escape(r.line)}</div>` +
            `<div style="color:#ffc107; font-size:.72em;">↳ <b>${_escape(r.match)}</b></div>` +
            `</div>`
        ).join('') + `<div style="color:var(--text-muted); margin-top:6px; font-size:.72em; border-top:1px solid var(--border); padding-top:4px;">${t('ag_match_summary', {r: results.length, l: lines.length, p: activePatterns.length})}</div>`;
    }
}

let _predShowHidden = false;

async function openPredictions() {
    document.getElementById('pred-modal').style.display = 'flex';
    await _loadPredictions();
}

// ── Predikce & Trendy (z dennich souhrnu hardwaru) ─────────────────────────
// Co nastane (predpovedi podle toho, co prijde nejdriv), co se meni (posun
// proti minulemu tydnu), stabilni jen jako souhrn, detail stroje s grafy.
let _prHorizont = 30, _prHost = '', _prDetailDni = 30, _prGrafy = [], _prZdroj = 'hw';

function _prLang() { return (typeof currentLang !== 'undefined' && currentLang === 'en') ? 'en' : 'cs'; }

function _prSparkline(series) {
    if (!series || series.length < 2) return '';
    const w = 120, h = 28, vals = series.map(x => x[1]);
    const lo = Math.min(...vals), hi = Math.max(...vals), sp = (hi - lo) || 1;
    const pts = vals.map((v, i) => [Math.round(i / (vals.length - 1) * (w - 6)) + 3, Math.round(h - 4 - (v - lo) / sp * (h - 8))]);
    const last = pts[pts.length - 1];
    const tip = series.map(x => `${x[0]}: ${x[1]}`).join('\n');
    return `<svg class="pr-spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><title>${_escape(tip)}</title>
        <polyline points="${pts.map(p => p.join(',')).join(' ')}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
        <circle cx="${last[0]}" cy="${last[1]}" r="3" fill="var(--accent)"/></svg>`;
}

function _prSev(sev) {
    const ik = {high: 'fa-triangle-exclamation', medium: 'fa-circle-exclamation', low: 'fa-circle-info'}[sev] || 'fa-circle-info';
    return `<span class="pr-sev sev-${sev}"><i class="fa-solid ${ik}"></i> ${t('pr_sev_' + sev)}</span>`;
}

async function _loadPredictions() {
    const el = document.getElementById('pred-content');
    el.innerHTML = `<div class="pr-loading"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    _prGrafy.forEach(g => { try { g.destroy(); } catch (e) {} }); _prGrafy = [];
    let d;
    try {
        const q = new URLSearchParams({horizon: _prHorizont, lang: _prLang(), zdroj: _prZdroj});
        if (_prHost) q.set('host', _prHost);
        d = await (await fetch('/api/predictions/overview?' + q)).json();
    } catch (e) {
        el.innerHTML = `<div class="pr-empty">${t('data_load_failed')}</div>`;
        return;
    }
    const hosty = (d.hosty || []).map(h => `<option value="${_escape(h)}"${h === _prHost ? ' selected' : ''}>${_escape(h)}</option>`).join('');
    const horiz = [7, 30, 90, 365].map(n => `<option value="${n}"${n === _prHorizont ? ' selected' : ''}>${t('pr_days', {n})}</option>`).join('');
    const zdroje = ['hw', 'senzory'].map(z => `<button type="button" class="${z === _prZdroj ? 'on' : ''}" onclick="_prZdroj='${z}';_prHost='';_loadPredictions()">${t('pr_src_' + z)}</button>`).join('');
    let html = `<div class="pr-filtry"><span class="pr-dny pr-zdroje">${zdroje}</span>
        <label>${t('pr_horizon')} <select onchange="_prHorizont=+this.value;_loadPredictions()">${horiz}</select></label>
        <label>${t('pr_host')} <select onchange="_prHost=this.value;_loadPredictions()"><option value="">${t('pr_all_hosts')}</option>${hosty}</select></label>
    </div>`;
    if (d.zdroj === 'senzory' && d.dni_dat < (d.min_historie || 14)) {
        html += `<div class="pr-pozn"><i class="fa-solid fa-hourglass-half"></i> ${t('pr_sens_collecting', {n: d.dni_dat, z: Math.max(1, (d.min_historie || 14) - d.dni_dat)})}</div>`;
    } else if (d.dni_dat < 7) {
        const od = d.data_od ? d.data_od.split('-').reverse().slice(0, 2).join('. ') + '.' : '—';
        html += `<div class="pr-pozn"><i class="fa-solid fa-hourglass-half"></i> ${t('pr_collecting', {od, n: d.dni_dat, z: Math.max(1, 7 - d.dni_dat)})}</div>`;
    }
    html += `<h4 class="pr-nadpis">${t('pr_will_happen')}</h4>`;
    html += (d.co_nastane || []).length ? d.co_nastane.map(p => `
        <div class="pr-karta" onclick="_prDetail('${_escape(p.host)}')" role="button" tabindex="0">
            <div class="pr-hlava">${_prSev(p.severity)}<span class="pr-host">${_escape(p.host)}</span>
                <span class="pr-jistota" title="${t('pr_data_days', {n: p.data_days})}">${t('pr_conf')}: ${t('pr_conf_' + p.confidence)}</span></div>
            <div class="pr-telo"><div class="pr-text">${_escape(p.text)}</div>${_prSparkline(p.series)}</div>
        </div>`).join('') : `<div class="pr-empty">${t('pr_none_happen', {n: _prHorizont})}</div>`;
    html += `<h4 class="pr-nadpis">${t('pr_changing')}</h4>`;
    html += (d.co_se_meni || []).length ? d.co_se_meni.map(z => `
        <div class="pr-radek" onclick="_prDetail('${_escape(z.host)}')" role="button" tabindex="0">
            <i class="fa-solid ${z.delta > 0 ? 'fa-arrow-trend-up' : 'fa-arrow-trend-down'} pr-sipka"></i>
            <div class="pr-text">${_escape(z.text)}</div>${_prSparkline(z.series)}
        </div>`).join('') : `<div class="pr-empty">${t('pr_none_change')}</div>`;
    html += `<div class="pr-stabilni"><i class="fa-solid fa-check"></i> ${t(d.zdroj === 'senzory' ? 'pr_stable_sens' : 'pr_stable', {n: d.stabilni, h: d.hostu})}
        <div class="pr-hosty">${(d.hosty || []).map(h => `<button onclick="_prDetail('${_escape(h)}')">${_escape(h)}</button>`).join('')}</div></div>`;
    el.innerHTML = html;
}

async function _prDetail(host) {
    const el = document.getElementById('pred-content');
    _prGrafy.forEach(g => { try { g.destroy(); } catch (e) {} }); _prGrafy = [];
    el.innerHTML = `<div class="pr-loading"><i class="fa-solid fa-spinner fa-spin"></i></div>`;
    let d;
    try {
        d = await (await fetch('/api/predictions/host?' + new URLSearchParams({host, days: _prDetailDni, lang: _prLang(), zdroj: _prZdroj}))).json();
    } catch (e) {
        el.innerHTML = `<div class="pr-empty">${t('data_load_failed')}</div>`;
        return;
    }
    const dny = [7, 30, 180].map(n => `<button class="${n === _prDetailDni ? 'on' : ''}" onclick="_prDetailDni=${n};_prDetail('${_escape(host)}')">${t('pr_days', {n})}</button>`).join('');
    let html = `<div class="pr-filtry"><button class="pr-zpet" onclick="_loadPredictions()"><i class="fa-solid fa-arrow-left"></i> ${t('pr_back')}</button>
        <strong class="pr-host-nazev">${_escape(host)}</strong><span class="pr-dny">${dny}</span></div>`;
    if (!(d.metrics || []).length) {
        el.innerHTML = html + `<div class="pr-empty">${t('pr_no_hw')}</div>`;
        return;
    }
    // Metrika, ktera se v obdobi nehnula (typicky citac na nule), nepotrebuje
    // graf — staci jeden radek. Grafy jen tam, kde je co videt.
    const nazev = m => _escape(m.name.charAt(0).toUpperCase() + m.name.slice(1)) + (m.unit ? ' (' + _escape(m.unit) + ')' : '');
    const plocha = m => new Set(m.series.map(x => x[1])).size === 1 && !m.projection.length;
    const grafy = d.metrics.filter(m => !plocha(m)), klidne = d.metrics.filter(plocha);
    html += grafy.map((m, i) => `<div class="pr-graf">
        <div class="pr-graf-nazev">${nazev(m)}</div>
        ${m.forecast ? `<div class="pr-graf-odhad"><i class="fa-solid fa-wand-magic-sparkles"></i> ${_escape(m.forecast)}</div>` : ''}
        <div class="pr-graf-plocha"><canvas id="pr-c-${i}"></canvas></div></div>`).join('');
    if (klidne.length) html += `<div class="pr-stabilni"><i class="fa-solid fa-check"></i> ${t('pr_unchanged')}
        <ul class="pr-klidne">${klidne.map(m => `<li>${nazev(m)}: <strong>${m.series[m.series.length - 1][1]}</strong></li>`).join('')}</ul></div>`;
    el.innerHTML = html;
    const css = getComputedStyle(document.documentElement);
    const acc = css.getPropertyValue('--accent').trim() || '#0078d4';
    const muted = css.getPropertyValue('--text-muted').trim() || '#888';
    const grid = css.getPropertyValue('--border').trim() || '#333';
    grafy.forEach((m, i) => {
        const dny = [...new Set(m.series.map(x => x[0]).concat(m.projection.map(x => x[0])))].sort();
        const mapa = (rada) => dny.map(den => { const b = rada.find(x => x[0] === den); return b ? b[1] : null; });
        const sady = [{label: m.name, data: mapa(m.series), borderColor: acc, backgroundColor: acc, borderWidth: 2, pointRadius: 3, spanGaps: true}];
        if (m.projection.length) sady.push({label: t('pr_forecast'), data: mapa(m.projection), borderColor: acc, borderDash: [6, 4], borderWidth: 2, pointRadius: 0, spanGaps: true});
        try {
            _prGrafy.push(new Chart(document.getElementById('pr-c-' + i), {
                type: 'line', data: {labels: dny, datasets: sady},
                options: {responsive: true, maintainAspectRatio: false, animation: false,
                    interaction: {mode: 'index', intersect: false},
                    plugins: {legend: {display: sady.length > 1, labels: {color: muted, boxWidth: 18}},
                              tooltip: {callbacks: {label: c => `${c.dataset.label}: ${c.parsed.y}${m.unit ? ' ' + m.unit : ''}`}}},
                    // Procenta vzdy 0-100: jinak se rozdil 26,21 -> 26,22 % roztahne
                    // na celou vysku a stabilni disk vypada jako strmy rust.
                    scales: {x: {ticks: {color: muted, maxTicksLimit: 6}, grid: {color: grid}},
                             y: Object.assign({ticks: {color: muted}, grid: {color: grid}},
                                 m.unit === '%' ? {min: 0, max: 100} : (m.unit ? {grace: '10%'} : {beginAtZero: true, ticks: {color: muted, precision: 0}}))}}
            }));
        } catch (e) { console.error(e); }
    });
}

function closePredModal() { document.getElementById('pred-modal').style.display = 'none'; _predShowHidden = false; }

async function _toggleHiddenSensor(metricB64) {
    const metric = decodeURIComponent(escape(atob(metricB64)));
    await fetch('/api/predictions/toggle_hidden', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({metric})
    });
    _loadPredictions();
}

async function _resetHiddenSensors() {
    await fetch('/api/predictions/reset_hidden', {method: 'POST'});
    _predShowHidden = false;
    _loadPredictions();
}

let _currentGraphMetric = null;

// ── Detail metriky: graf historie + predikce ────────────────────────────────
// Barvy se čtou z CSS proměnných, aby graf fungoval v obou motivech — dřív
// byly natvrdo tmavé a ve světlém motivu byl popis nečitelný.
const _GRAPH_SERIES = {
    // Slot 1 a 2 validované palety (ΔE 33.6 normal, 24.7 protan na obou plochách)
    light: {metric: '#2a78d6', compare: '#eb6834'},
    dark:  {metric: '#3987e5', compare: '#d95926'},
};

function _graphTheme() {
    const cs = getComputedStyle(document.documentElement);
    const v = n => (cs.getPropertyValue(n) || '').trim();
    const panel = v('--panel') || '#1a1a1a';
    // Tmavý motiv poznáme podle jasu plochy, ne podle třídy — ta se liší
    const dark = (parseInt(panel.slice(1, 3), 16) || 0) < 128;
    return {
        dark,
        series: dark ? _GRAPH_SERIES.dark : _GRAPH_SERIES.light,
        text: v('--text-main') || (dark ? '#fff' : '#201f1e'),
        muted: v('--text-muted') || (dark ? '#888' : '#605e5c'),
        grid: dark ? 'rgba(255,255,255,.07)' : 'rgba(0,0,0,.07)',
        panel,
    };
}

function _hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

// Svislice pod kurzorem — bez ní se u víc sérií špatně čte, který bod k čemu patří
const _crosshairPlugin = {
    id: 'sentinelCrosshair',
    afterDatasetsDraw(chart) {
        const act = chart.tooltip?.getActiveElements?.() || [];
        if (!act.length) return;
        const x = act[0].element.x, {top, bottom} = chart.chartArea, c = chart.ctx;
        c.save();
        c.beginPath();
        c.moveTo(x, top); c.lineTo(x, bottom);
        c.lineWidth = 1;
        c.strokeStyle = chart.$sentinelMuted || 'rgba(128,128,128,.5)';
        c.setLineDash([3, 3]);
        c.stroke();
        c.restore();
    },
};

function _linearForecast(history, steps) {
    if (history.length < 2) return null;
    const n = Math.min(12, history.length);
    const y = history.slice(-n);
    let sx = 0, sy = 0, sxy = 0, sxx = 0;
    for (let i = 0; i < n; i++) { sx += i; sy += y[i]; sxy += i * y[i]; sxx += i * i; }
    const denom = n * sxx - sx * sx;
    if (!denom) return null;
    const slope = (n * sxy - sx * sy) / denom;
    const intercept = (sy - slope * sx) / n;
    return Array.from({length: steps}, (_, i) => slope * (n - 1 + i + 1) + intercept);
}

function _fmtVal(v) {
    if (v === null || v === undefined || isNaN(v)) return '—';
    const a = Math.abs(v);
    return a >= 100 ? v.toFixed(0) : a >= 1 ? v.toFixed(1) : v.toFixed(2);
}

function _graphStatTile(label, value, color) {
    return `<div style="background:var(--panel); border:1px solid var(--border); border-radius:6px; padding:8px 10px;">
        <div style="font-size:.68em; color:var(--text-muted); text-transform:uppercase; letter-spacing:.4px;">${label}</div>
        <div style="font-size:1.15em; font-weight:700; color:${color || 'var(--text-main)'};">${value}</div>
    </div>`;
}

function _baseScales(th, showX) {
    return {
        x: {
            display: !!showX,
            grid: {display: false},
            ticks: {color: th.muted, font: {size: 10}, maxRotation: 0, autoSkipPadding: 16},
        },
        y: {
            grid: {color: th.grid, drawTicks: false},
            border: {display: false},
            ticks: {color: th.muted, font: {size: 10}, padding: 6},
        },
    };
}

function openGraphModal(metricName) {
    const history = window.predictionData[metricName];
    if (!history || history.length === 0) return;
    _currentGraphMetric = metricName;

    document.getElementById('graph-metric-name').innerText = metricName;
    document.getElementById('graph-modal').style.display = 'flex';

    const sel = document.getElementById('graph-compare-select');
    if (sel) {
        const metrics = Object.keys(window.predictionData || {}).filter(m => m !== metricName);
        sel.innerHTML = `<option value="">${t('graph_pick_metric')}</option>` +
            metrics.map(m => `<option value="${_escape(m)}">${_escape(m)}</option>`).join('');
    }
    document.getElementById('graph-compare-area').style.display = 'none';
    const cmpWrap = document.getElementById('graph-compare-wrap');
    if (cmpWrap) cmpWrap.style.display = 'none';
    if (window._compareChart) { window._compareChart.destroy(); window._compareChart = null; }

    const th = _graphTheme();
    const STEP_MIN = 5, FUTURE = 12;
    const fc = _linearForecast(history, FUTURE);

    // Popisky: minulost zaporne, budoucnost kladne — osa x uz neni skryta
    const labels = history.map((_, i) => `${(i - history.length + 1) * STEP_MIN}m`);
    for (let i = 1; i <= FUTURE; i++) labels.push(`+${i * STEP_MIN}m`);

    // Predikce navazuje na posledni namerenou hodnotu, aby cara nemela skok
    const predData = new Array(history.length - 1).fill(null);
    predData.push(history[history.length - 1]);
    if (fc) fc.forEach(v => predData.push(v));

    const last = history[history.length - 1];
    const prev = history.length > 1 ? history[history.length - 2] : last;
    const delta = last - prev;
    const forecastVal = fc ? fc[fc.length - 1] : null;
    const deltaColor = delta > 0 ? 'var(--warning)' : delta < 0 ? 'var(--success)' : 'var(--text-muted)';
    document.getElementById('graph-stats').innerHTML =
        _graphStatTile(t('graph_current'), _fmtVal(last)) +
        _graphStatTile(t('graph_change'),
            `${delta > 0 ? '↗' : delta < 0 ? '↘' : '→'} ${_fmtVal(Math.abs(delta))}`, deltaColor) +
        _graphStatTile(`${t('graph_forecast')} +${FUTURE * STEP_MIN}m`, _fmtVal(forecastVal)) +
        _graphStatTile(t('graph_samples'), String(history.length));

    const ctx = document.getElementById('metricChart').getContext('2d');
    if (chartInstance) chartInstance.destroy();

    chartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels,
            datasets: [
                {
                    label: t('graph_history'),
                    data: history,
                    borderColor: th.series.metric,
                    backgroundColor: _hexA(th.series.metric, 0.12),
                    borderWidth: 2,
                    tension: 0.25,
                    fill: true,
                    pointRadius: 0,
                    pointHoverRadius: 5,
                    pointHoverBorderWidth: 2,
                    pointHoverBorderColor: th.panel,
                    pointHoverBackgroundColor: th.series.metric,
                },
                {
                    label: t('graph_prediction'),
                    data: predData,
                    borderColor: th.series.metric,
                    borderWidth: 2,
                    borderDash: [4, 4],
                    tension: 0,
                    fill: false,
                    pointRadius: 0,
                    pointHoverRadius: 5,
                    pointHoverBorderWidth: 2,
                    pointHoverBorderColor: th.panel,
                    pointHoverBackgroundColor: th.series.metric,
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {mode: 'index', intersect: false},
            scales: _baseScales(th, true),
            plugins: {
                legend: {
                    labels: {color: th.text, usePointStyle: true, pointStyle: 'line',
                             boxWidth: 18, font: {size: 11}},
                },
                tooltip: {
                    backgroundColor: th.panel,
                    titleColor: th.text,
                    bodyColor: th.text,
                    borderColor: th.grid,
                    borderWidth: 1,
                    padding: 10,
                    displayColors: true,
                    usePointStyle: true,
                    callbacks: {
                        title: it => (it[0]?.label || '').startsWith('+')
                            ? `${t('graph_forecast')} ${it[0].label}` : `${it[0]?.label} ${t('graph_ago')}`,
                        label: c => c.parsed.y === null ? null : ` ${c.dataset.label}: ${_fmtVal(c.parsed.y)}`,
                    },
                },
            },
        },
        plugins: [_crosshairPlugin],
    });
    chartInstance.$sentinelMuted = th.muted;
}

function closeGraphModal() {
    document.getElementById('graph-modal').style.display = 'none';
    document.getElementById('graph-compare-area').style.display = 'none';
    // Bez destroy() zustane Chart.js instance viset na canvasu a pri dalsim
    // otevreni se prekresluje pres starou.
    const wrap = document.getElementById('graph-compare-wrap');
    if (wrap) wrap.style.display = 'none';
    if (window._compareChart) { window._compareChart.destroy(); window._compareChart = null; }
}

function _toggleCompareArea() {
    const area = document.getElementById('graph-compare-area');
    if (!area) return;
    area.style.display = area.style.display === 'none' ? 'block' : 'none';
}

function _compareMetricAdd(metricName) {
    const wrap = document.getElementById('graph-compare-wrap');
    const hist2 = (window.predictionData || {})[metricName];
    if (window._compareChart) { window._compareChart.destroy(); window._compareChart = null; }
    if (!metricName || !hist2 || !chartInstance) {
        if (wrap) wrap.style.display = 'none';
        return;
    }

    // Druhy graf, ne druha osa y. Dve osy na jednom grafu umi vyrobit
    // libovolnou korelaci pouhym posunutim meritka — dve metriky s ruznym
    // rozsahem patri pod sebe se spolecnou osou x.
    const th = _graphTheme();
    const labels = chartInstance.data.labels;
    const data = new Array(labels.length).fill(null);
    const off = Math.max(0, (window.predictionData[_currentGraphMetric] || []).length - hist2.length);
    hist2.forEach((v, i) => { if (off + i < labels.length) data[off + i] = v; });

    document.getElementById('graph-compare-name').innerHTML =
        `<span style="display:inline-block;width:9px;height:9px;border-radius:2px;background:${th.series.compare};margin-right:6px;"></span>${_escape(metricName)}`;
    wrap.style.display = 'block';

    window._compareChart = new Chart(
        document.getElementById('metricChartCompare').getContext('2d'), {
        type: 'line',
        data: {labels, datasets: [{
            label: metricName,
            data,
            borderColor: th.series.compare,
            backgroundColor: _hexA(th.series.compare, 0.12),
            borderWidth: 2,
            tension: 0.25,
            fill: true,
            pointRadius: 0,
            pointHoverRadius: 5,
            pointHoverBorderWidth: 2,
            pointHoverBorderColor: th.panel,
            pointHoverBackgroundColor: th.series.compare,
        }]},
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {mode: 'index', intersect: false},
            scales: _baseScales(th, true),
            plugins: {
                legend: {display: false},   // jedna serie — nazev je v hlavicce
                tooltip: {
                    backgroundColor: th.panel, titleColor: th.text, bodyColor: th.text,
                    borderColor: th.grid, borderWidth: 1, padding: 10, usePointStyle: true,
                    callbacks: {label: c => ` ${_fmtVal(c.parsed.y)}`},
                },
            },
        },
        plugins: [_crosshairPlugin],
    });
    window._compareChart.$sentinelMuted = th.muted;
}

function updateActionTimers() {
    const now = new Date();
    document.querySelectorAll('.action-timer').forEach(el => {
        const createdStr = el.getAttribute('data-created');
        if (!createdStr) return;
        
        const created = new Date(createdStr);
        const expires = new Date(created.getTime() + 15 * 60000); // +15 mins
        const diff = expires - now;

        if (diff <= 0) {
            el.innerText = t('expired');
            el.style.color = "#c50f1f";
            el.style.fontWeight = "bold";
            
            const card = el.closest('.action-card');
            if (card) {
                card.style.opacity = "0.5";
                card.querySelectorAll('button').forEach(b => b.disabled = true);
            }
        } else {
            const m = Math.floor(diff / 60000);
            const s = Math.floor((diff % 60000) / 1000);
            el.innerText = t('expires_in', {time: `${m}:${s.toString().padStart(2, '0')}`});
        }
    });
}
setInterval(updateActionTimers, 1000);

// --- NOTIFICATION LOGIC ---
async function toggleNotifications() {
    const btn = document.getElementById('notification-btn');
    if (!btn) return;

    if (!notificationsEnabled) {
        if (!("Notification" in window)) {
            _uiAlert(t('ag_no_browser_notifications'));
            return;
        }

        const permission = await Notification.requestPermission();
        
        if (permission === "granted") {
            notificationsEnabled = true;
            localStorage.setItem('sentinel_notifications', 'true'); 
            updateNotificationIconUI(true);
            
            new Notification("Sentinel", { 
                body: t('ag_notifications_enabled'), 
                icon: "/static/favicon.ico" 
            });
        } else {
            _uiAlert(t('ag_notifications_denied'));
        }
    } 
    else {
        notificationsEnabled = false;
        localStorage.setItem('sentinel_notifications', 'false');
        updateNotificationIconUI(false);
    }
}

// 270: Zvuk při novém alertu — per-user toggle (localStorage)
let _alertSoundEnabled = localStorage.getItem('sentinel_alert_sound') === '1';
function toggleAlertSound() {
    _alertSoundEnabled = !_alertSoundEnabled;
    localStorage.setItem('sentinel_alert_sound', _alertSoundEnabled ? '1' : '0');
    const btn = document.getElementById('alert-sound-btn');
    if (btn) {
        btn.title = _alertSoundEnabled ? t('ag_sound_on') : t('ag_sound_off');
        btn.style.color = _alertSoundEnabled ? 'var(--accent)' : '';
    }
}
function _playAlertSound() {
    if (!_alertSoundEnabled) return;
    try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain); gain.connect(ctx.destination);
        osc.frequency.setValueAtTime(880, ctx.currentTime);
        osc.frequency.setValueAtTime(660, ctx.currentTime + 0.1);
        gain.gain.setValueAtTime(0.3, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.4);
        osc.start(ctx.currentTime); osc.stop(ctx.currentTime + 0.4);
    } catch(e) { /* AudioContext not available */ }
}

function checkNewIssues(currentCount) {
    if (lastIssueCount === -1) {
        lastIssueCount = currentCount;
        if (currentCount > 0 && notificationsEnabled) {
            triggerVisualAlert(currentCount);
        }
        return;
    }

    if (currentCount > lastIssueCount) {
        if (notificationsEnabled) triggerVisualAlert(currentCount);
        _playAlertSound();
    }

    lastIssueCount = currentCount;
}

function triggerVisualAlert(count) {
    const btn = document.getElementById('notification-btn');
    
    if (btn) {
        btn.classList.add('notification-active');
        setTimeout(() => btn.classList.remove('notification-active'), 15000);
    }

    if (!notificationsEnabled) return;

    // 393: Toast queue — max 3 visible, remove oldest if exceeded
    const existingToasts = document.querySelectorAll('.sentinel-toast');
    if (existingToasts.length >= 3) {
        existingToasts[0].remove();
    }

    const toast = document.createElement('div');
    toast.className = 'sentinel-toast';
    toast.innerHTML = `
        <i class="fa-solid fa-triangle-exclamation"></i>
        <div>
            <div style="font-weight:bold; margin-bottom:4px;">Sentinel Alert</div>
            <div style="font-size:0.9em; color:#ccc;">${t('ag_new_problem')}<br>${t('ag_total_errors')} <b>${count}</b></div>
        </div>
    `;
    toast.onclick = () => { stopBlinking(); toast.remove(); };
    document.body.appendChild(toast);
    setTimeout(() => { if(document.body.contains(toast)) toast.remove(); }, 10000);

    if (!titleInterval) {
        let state = false;
        titleInterval = setInterval(() => {
            document.title = state ? t('alert_title_warn', {count}) : t('new_error_title');
            state = !state;
        }, 1000);
    }

    try {
        const audio = new Audio("https://actions.google.com/sounds/v1/alarms/beep_short.ogg");
        audio.volume = 1.0; 
        
        const playPromise = audio.play();
        
        if (playPromise !== undefined) {
            playPromise.catch(error => {
                console.log("Zvuk zablokovan prohlizecem. Uzivatel musi nejprve kliknout na stranku.");
            });
        }
    } catch(e) { console.error("Audio error", e); }
}

function stopBlinking() {
    if (titleInterval) {
        clearInterval(titleInterval);
        titleInterval = null;
        document.title = originalTitle;
    }
}

window.addEventListener('focus', stopBlinking);
window.addEventListener('click', stopBlinking);
window.addEventListener('mousemove', () => {
    if (titleInterval) stopBlinking();
});

// --- MAIN STATUS LOOP ---
async function updateStatus() {
    try {
        const _t0 = performance.now();
        const res = await fetch('/api/status_check');
        const d = await res.json();
        const _dt = Math.round(performance.now() - _t0);
        window._lastRttMs = _dt;
        if (_dt > 500) console.warn(`[Sentinel] status_check slow: ${_dt}ms`);

        const integ = document.getElementById('integ-dot');
        const integAlert = document.getElementById('integ-alert');
        const iStav = !d.mqtt_enabled ? 'off' : (d.mqtt_connected ? 'ok' : 'err');
        if (integ) {
            integ.className = 'integ-dot ' + iStav;
            integ.title = iStav === 'ok' ? t('mqtt_connected') : iStav === 'err' ? t('mqtt_disconnected') : t('mqtt_disabled_cfg');
        }
        if (integAlert) integAlert.style.display = iStav === 'err' ? 'block' : 'none';

        const ind = document.getElementById('status-indicator');
        const pendingBtn = document.getElementById('pending-actions-btn');
        const aiBadge = document.getElementById('ai-badge');
        if (aiBadge) {
            const q = d.queue_depth || 0;
            aiBadge.classList.toggle('busy', q > 0);
            aiBadge.innerHTML = `<i class="fa-solid fa-brain"></i> <span>AI${q > 0 ? ' · ' + q : ''}</span>`;
            const n = document.getElementById('ai-tab-queue-n');
            if (n) n.textContent = q > 0 ? `(${q})` : '';
        }

        // 1. INFRA LOG ISSUES
        if (d.issues > 0) {
            ind.className = 'badge badge-status active';
            ind.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> <span> ${d.issues}</span>`;
        } else {
            ind.className = 'badge badge-status ok'; 
            ind.innerHTML = `<i class="fa-solid fa-check-circle"></i> <span> OK</span>`;
        }

        // 2. AGENTS GENERIC ISSUES
        const agentInd = document.getElementById('agent-status-indicator');
        if(agentInd) {
            if (d.agent_issues > 0) {
                agentInd.style.background = 'var(--error)';
                agentInd.style.color = 'white';
                agentInd.style.border = 'none';
                agentInd.querySelector('span').innerText = ` ${d.agent_issues}`;
            } else {
                agentInd.style.background = 'rgba(255,255,255,0.05)';
                agentInd.style.color = 'var(--success)';
                agentInd.style.border = '1px solid #444';
                agentInd.querySelector('span').innerText = ' OK';
            }
        }

        // 3. ROOT SESSIONS ISSUES
        const rootInd = document.getElementById('root-status-indicator');
        if(rootInd) {
            if (d.root_issues > 0) {
                rootInd.style.background = '#ffc107'; // Orange for root
                rootInd.style.color = '#111';
                rootInd.style.border = 'none';
                rootInd.querySelector('span').innerText = ` ${d.root_issues}`;
            } else {
                rootInd.style.background = 'rgba(255,255,255,0.05)';
                rootInd.style.color = 'var(--success)';
                rootInd.style.border = '1px solid #444';
                rootInd.querySelector('span').innerText = ' OK';
            }
        }

        // 4. SECURITY ISSUES
        const secInd = document.getElementById('security-status-indicator');
        if(secInd) {
            if (d.security_issues > 0) {
                secInd.style.background = 'var(--error)';
                secInd.style.animation = 'pulse 1.5s infinite';
                secInd.style.color = 'white';
                secInd.style.border = 'none';
                secInd.querySelector('span').innerText = ` ${d.security_issues}`;
            } else {
                secInd.style.background = 'rgba(255,255,255,0.05)';
                secInd.style.color = 'var(--success)';
                secInd.style.border = '1px solid #444';
                secInd.style.animation = 'none';
                secInd.querySelector('span').innerText = ' OK';
            }
        }

        // 5. RT TICKETS
        const rtInd = document.getElementById('rt-status-indicator');
        if(rtInd) {
            if (d.rt_enabled) {
                rtInd.style.display = 'flex';
                if (d.rt_issues > 0) {
                    rtInd.style.background = '#0078d4';
                    rtInd.style.color = 'white';
                    rtInd.style.border = 'none';
                    rtInd.querySelector('span').innerText = ` ${d.rt_issues}`;
                } else {
                    rtInd.style.background = 'rgba(255,255,255,0.05)';
                    rtInd.style.color = 'var(--success)';
                    rtInd.style.border = '1px solid #444';
                    rtInd.querySelector('span').innerText = ' OK';
                }
            } else {
                rtInd.style.display = 'none';
            }
        }

        // 6. BĚŽÍCÍ AI SEZENÍ — informativní, ne alert: nebliká a nebarví se červeně.
        const aiInd = document.getElementById('ai-sessions-indicator');
        if (aiInd) {
            const n = d.ai_sessions || 0;
            aiInd.style.background = 'rgba(255,255,255,0.05)';
            aiInd.style.border = '1px solid #444';
            aiInd.style.color = n > 0 ? 'var(--accent)' : 'var(--text-muted)';
            aiInd.querySelector('span').innerText = ` ${n}`;
        }

        // 7. INFRASTRUCTURE (overwatch): dot = reporters (red only when one
        // stops reporting), number = active findings of the overwatch hosts
        // coloured by the worst severity. Node counts go to the tooltip.
        const owInd = document.getElementById('overwatch-indicator');
        if (owInd) {
            const ow = d.overwatch || {};
            if (ow.reporters > 0 || (d.overwatch_nodes || 0) > 0) {
                owInd.style.display = '';
                const dot = owInd.querySelector('.ow-dot');
                if (dot) dot.style.background = ow.offline ? 'var(--error)' : 'var(--success)';
                const n = owInd.querySelector('.ow-n');
                const barva = {critical: 'var(--error)', high: 'var(--error)', medium: 'var(--warning)'}[ow.worst] || 'var(--text-muted)';
                if (n) { n.textContent = ow.findings ? ' ' + ow.findings : ''; n.style.color = barva; }
                owInd.style.borderColor = ow.offline ? 'var(--error)' : '#444';
                owInd.title = t('ow_badge_title', {rep: ow.reporters || 0, off: ow.offline || 0, f: ow.findings || 0,
                                                   bad: d.overwatch_bad || 0, tot: d.overwatch_nodes || 0});
            } else {
                owInd.style.display = 'none';
            }
        }

        // 8. AEGIS sitova sonda: tecka = sonda hlasi, cislo = vyznamne IDS alerty za 24 h
        if (typeof _aegBadge === 'function') _aegBadge(d);

        if (lastIssueCount !== -1 && d.issues !== lastIssueCount) {
            refreshLastStatusTable();
        }

        // Favicon badge s počtem kritických alertů
        const _totalAlerts = (d.issues||0) + (d.agent_issues||0) + (d.security_issues||0) + (d.rt_issues||0);
        _updateFaviconBadge(_totalAlerts);
        _checkPushNotification(d);  // 007: browser push

        updateSentinelAlertBadge();

        // Accumulate count for Toast alert
        const totalIssues = d.issues + d.agent_issues + d.root_issues + d.security_issues + (d.rt_issues||0);
        checkNewIssues(totalIssues);

        if (d.pending > 0) {
            if(pendingBtn) {
                pendingBtn.innerHTML = `<i class="fa-solid fa-robot"></i> ${t('actions_ai')} <span style="background:#ffc107;color:#000;border-radius:10px;padding:0 6px;font-size:0.8em;margin-left:4px;">${d.pending}</span>`;
                pendingBtn.classList.add("pending-blink");
            }
        } else {
            if(pendingBtn) {
                pendingBtn.innerHTML = `<i class="fa-solid fa-robot"></i> ${t('actions_ai')}`;
                pendingBtn.classList.remove("pending-blink");
            }
        }

        if (lastIssueCount !== -1 && d.issues !== lastIssueCount) {
            refreshLastStatusTable();
        }

        checkNewIssues(d.issues);

        // Skrýt startup loading bar po prvním úspěšném načtení
        const lb = document.getElementById('startup-loading-bar');
        if (lb) { lb.style.opacity = '0'; setTimeout(() => lb.remove(), 500); }

    } catch (e) { console.error("Status update failed:", e); }
}

async function refreshLastStatusTable() {
    const wrappers = document.querySelectorAll('.status-wrapper');
    
    if (wrappers.length === 0) return; 

    const lastWrapper = wrappers[wrappers.length - 1];

    try {
        const res = await fetch('/api/get_status_html');
        const data = await res.json();
        
        if (data.html) {
            const tempDiv = document.createElement('div');
            tempDiv.innerHTML = data.html;
            const newWrapper = tempDiv.firstChild;

            if (lastWrapper.classList.contains('minimized')) {
                newWrapper.classList.add('minimized');
            }

            lastWrapper.replaceWith(newWrapper);
            console.log("Status table updated via Auto-Refresh");
        }
    } catch (e) {
        console.error("Auto-refresh error:", e);
    }
}

setInterval(async () => {
    const monitors = document.querySelectorAll('.sys-monitor-live');
    if (monitors.length === 0) return;

    const newestIndex = monitors.length - 1;

    monitors.forEach((m, index) => {
        const body = m.querySelector('.sys-body');
        
        if (index < newestIndex) {
            if (body && !body.classList.contains('minimized')) {
                body.classList.add('minimized');
            }
            m.classList.remove('sys-monitor-live');
            const title = m.querySelector('.sys-header span');
            if (title) title.innerHTML = `<i class='fa-solid fa-clock-rotate-left'></i> ${t('system_snapshot')}`;
        }
    });

    const activeMonitor = monitors[newestIndex];
    const activeBody = activeMonitor.querySelector('.sys-body');

    if (activeBody && activeBody.classList.contains('minimized')) return;

    try {
        const res = await fetch('/api/sys_monitor_html');
        if (res.ok) {
            const data = await res.json();
            if (data.html && activeBody) {
                activeBody.innerHTML = data.html;
                _dashApply();
            }
        }
    } catch (e) {
        console.error("Sys monitor refresh failed:", e);
    }
}, 3000);

// 255: WebSocket heartbeat watchdog — force reconnect pokud 45s žádná zpráva
let _wsLastMsg = Date.now();
socket.onAny(() => { _wsLastMsg = Date.now(); });
setInterval(() => {
    if (Date.now() - _wsLastMsg > 45000) {
        console.warn('[Sentinel] WS silent >45s, reconnecting…');
        socket.disconnect();
        socket.connect();
        _wsLastMsg = Date.now();
    }
}, 15000);

// Start loop (5s interval)
setInterval(updateStatus, 30000);

// Sparklines — načíst jednou za 5 minut
window.addEventListener('load', () => { if (typeof _loadSparklineData === 'function') _loadSparklineData(); });
setInterval(() => { if (typeof _loadSparklineData === 'function') _loadSparklineData(); }, 300000); 
updateStatus();

// ==========================================================================
// OFF-CANVAS MOBILE MENU LOGIC
// ==========================================================================

function toggleMobileMenu() {
    if (window.innerWidth > 850) return;
    
    const panel = document.getElementById('tools-panel');
    const backdrop = document.getElementById('mobile-backdrop');
    
    if (panel) {
        panel.classList.toggle('open');
    }
    
    if (backdrop && panel) {
        if (panel.classList.contains('open')) {
            backdrop.style.display = 'block';
        } else {
            backdrop.style.display = 'none';
        }
    }
}

document.addEventListener('DOMContentLoaded', () => {
    const mobileTriggerElements = document.querySelectorAll('.tool-btn, .group-action-btn, .file-actions i');
    
    mobileTriggerElements.forEach(btn => {
        btn.addEventListener('click', () => {
            if (window.innerWidth <= 850) {
                toggleMobileMenu();
            }
        });
    });
});

// ==========================================================================
// SENTINEL AGENT MANAGEMENT SYSTEM
// ==========================================================================

function openAgentManager(filtr) {
    // Z dlazdice prehledu ("offline 5/13") rovnou s filtrem a rozbalenymi
    // skupinami — jinak ulozeny filtr/sbalena skupina agenty tise schovaly.
    if (filtr) { _agStav.filtr = filtr; _agStav.q = ''; _agStav.zavrene = {}; _agUloz(); }
    document.getElementById('sentinel-alert-modal').style.display = 'flex';
    const td = document.getElementById('agent-token-display');
    if (td) td.style.display = 'none';
    const rh = document.getElementById('agent-reg-hostname');
    if (rh) rh.value = '';
    switchSatTab('agents');
    if (agentRefreshInterval) clearInterval(agentRefreshInterval);
    agentRefreshInterval = setInterval(() => loadAgentsList(true), 30000);
}

function closeAgentModal() {
    closeSentinelAlertModal();
}

async function loadAgentsList(isAutoRefresh = false) {
    const tbody = document.getElementById('agent-table-body');
    
    if (!isAutoRefresh) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:#666;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading_agents')}</td></tr>`;
    }

    try {
        const res = await fetch('/api/agents/list');
        const data = await res.json();

        if(data.status === 'ok') {
            if(data.agents.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:#666;">${t('no_agents_registered_table')}</td></tr>`;
                return;
            }

            // Filtrovat Satellite zařízení — ta patří do Sentinel Satellites modalu
            const filteredAgents = data.agents.filter(a =>
                a.category !== 'alert' && a.category !== 'hw' && a.category !== 'overwatch'
            );

            if (filteredAgents.length === 0) {
                tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:#666;">${t('no_agents_registered_table')}</td></tr>`;
                return;
            }

            _agData = filteredAgents;
            _agRender();
        }
    } catch(e) {
        if (!isAutoRefresh) {
            tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:var(--error);">${t('api_load_error')}</td></tr>`;
        }
    }
}

// ── Etapa 6: tabulka agentů — sloupce, řazení, filtr, seskupení ──────────────
// Data přicházejí jedním dotazem (/api/agents/list nese i cluster a souhrn
// incidentů). Dřív se pro každého agenta zvlášť stahovala telemetrie na
// miniaturní grafy CPU/RAM, které zůstávaly prázdné — agenti tyhle řady
// průběžně neposílají.
let _agData = [];
const _agStav = (() => {
    let v = {};
    try { v = JSON.parse(localStorage.getItem('sentinel_ag_view') || '{}') || {}; } catch (e) {}
    return Object.assign({sort: 'host', dir: 1, filtr: 'all', q: '', zavrene: {}}, v);
})();
function _agUloz() { try { localStorage.setItem('sentinel_ag_view', JSON.stringify(_agStav)); } catch (e) {} }

const _AG_SEV = {critical: 0, high: 1, medium: 2, low: 3};

function _agVerzeFlotily(list) {
    const n = {};
    list.filter(a => a.status === 'ONLINE' && a.agent_version)
        .forEach(a => { n[a.agent_version] = (n[a.agent_version] || 0) + 1; });
    let best = '', max = 0;
    for (const [v, c] of Object.entries(n)) if (c > max || (c === max && v > best)) { best = v; max = c; }
    return best;
}

function _agSkupina(a) { return a.agent_group || a.cluster || ''; }

function _agSort(klic) {
    if (_agStav.sort === klic) _agStav.dir = -_agStav.dir; else { _agStav.sort = klic; _agStav.dir = 1; }
    _agUloz(); _agRender();
}
function _agFiltr(f) { _agStav.filtr = f; _agUloz(); _agRender(); }
function _agHledej(q) { _agStav.q = q; _agUloz(); _agRender(); }
function _agSkupinaToggle(k) {
    if (_agStav.zavrene[k]) delete _agStav.zavrene[k]; else _agStav.zavrene[k] = 1;
    _agUloz(); _agRender();
}

function _agRender() {
    const tbody = document.getElementById('agent-table-body');
    if (!tbody) return;
    const flotila = _agVerzeFlotily(_agData);
    const q = (_agStav.q || '').trim().toLowerCase();
    const inp = document.getElementById('ag-q');
    if (inp && document.activeElement !== inp) inp.value = _agStav.q || '';
    const pocty = {all: _agData.length, online: 0, offline: 0, old: 0, issues: 0};
    _agData.forEach(a => {
        a._old = !!(flotila && a.agent_version && a.agent_version !== flotila);
        if (a.status === 'ONLINE') pocty.online++; else pocty.offline++;
        if (a._old) pocty.old++;
        if ((a.issues || {}).count) pocty.issues++;
    });
    document.querySelectorAll('[data-ag-filtr]').forEach(b => {
        const f = b.dataset.agFiltr;
        b.classList.toggle('active', f === _agStav.filtr);
        const c = b.querySelector('.ag-n'); if (c) c.textContent = pocty[f];
    });
    document.querySelectorAll('[data-ag-sort]').forEach(th => {
        const k = th.dataset.agSort;
        th.setAttribute('aria-sort', k === _agStav.sort ? (_agStav.dir > 0 ? 'ascending' : 'descending') : 'none');
    });
    let list = _agData.filter(a => {
        if (_agStav.filtr === 'online' && a.status !== 'ONLINE') return false;
        if (_agStav.filtr === 'offline' && a.status === 'ONLINE') return false;
        if (_agStav.filtr === 'old' && !a._old) return false;
        if (_agStav.filtr === 'issues' && !(a.issues || {}).count) return false;
        if (q && ![a.hostname, a.os_name, a.agent_version, _agSkupina(a)].join(' ').toLowerCase().includes(q)) return false;
        return true;
    });
    const klic = {
        host: a => a.hostname.toLowerCase(),
        status: a => (a.status === 'ONLINE' ? 1 : 0),
        version: a => a.agent_version || '',
        os: a => (a.os_name || '').toLowerCase(),
        issues: a => {const i = a.issues || {}; return i.count ? (10 - (_AG_SEV[i.worst] ?? 5)) * 1000 + i.count : 0;},
        seen: a => a.last_seen || '',
    }[_agStav.sort] || (a => a.hostname);
    list.sort((x, y) => { const a = klic(x), b = klic(y); return (a < b ? -1 : a > b ? 1 : 0) * _agStav.dir || x.hostname.localeCompare(y.hostname); });

    if (!list.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="ag-empty">${t('ag_nothing_matches')}
            ${_agData.length ? ` <button type="button" onclick="_agVse()">${t('ag_show_all')}</button>` : ''}</td></tr>`;
        return;
    }
    // Seskupení podle clusteru/skupiny — jen když je skupin víc než jedna.
    const skupiny = {};
    list.forEach(a => { (skupiny[_agSkupina(a)] = skupiny[_agSkupina(a)] || []).push(a); });
    const klice = Object.keys(skupiny).sort((a, b) => (a === '') - (b === '') || a.localeCompare(b));
    const seskupit = klice.length > 1;
    let html = '';
    for (const k of klice) {
        const radky = skupiny[k];
        const zavrena = seskupit && !!_agStav.zavrene[k];
        if (seskupit) {
            const on = radky.filter(a => a.status === 'ONLINE').length;
            const inc = radky.reduce((s, a) => s + ((a.issues || {}).count || 0), 0);
            html += `<tr class="ag-grp" onclick="_agSkupinaToggle('${_escape(k)}')"><td colspan="8">
                <i class="fa-solid fa-chevron-${zavrena ? 'right' : 'down'}"></i>
                <b>${_escape(k || t('ag_group_none'))}</b>
                <span class="ag-grp-meta">${on}/${radky.length} online${inc ? ` · ${t('ag_issues_n', {n: inc})}` : ''}</span></td></tr>`;
        }
        if (zavrena) continue;
        for (const a of radky) html += _agRadek(a, flotila);
    }
    // Kdyz neco skryva filtr, hledani nebo sbalena skupina, rict to — driv
    // svitilo "5/13 offline" a seznam ukazal 8 agentu bez vysvetleni.
    const videt = klice.reduce((s, k) => s + ((seskupit && _agStav.zavrene[k]) ? 0 : skupiny[k].length), 0);
    if (videt < _agData.length) {
        html = `<tr class="ag-info"><td colspan="8"><i class="fa-solid fa-filter"></i> ${t('ag_shown_of', {n: videt, m: _agData.length})}
            <button type="button" onclick="_agVse()">${t('ag_show_all')}</button></td></tr>` + html;
    }
    tbody.innerHTML = html;
}

function _agVse() { _agStav.filtr = 'all'; _agStav.q = ''; _agStav.zavrene = {}; _agUloz();
    const s = document.getElementById('ag-q'); if (s) s.value = ''; _agRender(); }

function _agRadek(a, flotila) {
    const h = _escape(a.hostname);
    const online = a.status === 'ONLINE';
    const ignored = a.ignore_offline === true || a.ignore_offline === '1' || a.ignore_offline === 1;
    const maint = a.maintenance_until && new Date(a.maintenance_until) > new Date();
    let ips = [];
    try { ips = JSON.parse(a.ip_addresses || '[]') || []; } catch (e) {}
    const ver = a.agent_version
        ? `<span class="ag-ver ${a._old ? 'old' : 'ok'}" title="${a._old ? _escape(t('ag_ver_differs', {v: flotila})) : _escape(t('ag_ver_current'))}">${a._old ? '⬆ ' : ''}${_escape(a.agent_version)}</span>`
        : '<span class="ag-muted">—</span>';
    const i = a.issues || {};
    const inc = i.count
        ? `<span class="ag-inc sev-${_escape(i.worst || 'low')}" title="${_escape(t('ag_issues_n', {n: i.count}))}">${i.count}</span>`
        : '<span class="ag-muted">0</span>';
    const bulkChecked = _agentBulkSel.has(a.hostname) ? 'checked' : '';
    const ignoreTitle = ignored ? t('ag_offline_reported_title') : t('ag_ignore_offline_nc_title');
    return `<tr class="ag-row${ignored ? ' ag-ignored' : ''}" onclick="openDeviceDetailModal('${h}', 'agent')">
        <td data-l="" onclick="event.stopPropagation()"><input type="checkbox" data-agent-cb="${h}" ${bulkChecked}
            onchange="_agentBulkToggle('${h}', this.checked)" aria-label="${h}"></td>
        <td data-l="Host" class="ag-host"><b>${h}</b>${ips.length ? `<small>${_escape(ips.slice(0, 2).join(', '))}</small>` : ''}</td>
        <td data-l="${_escape(t('ag_col_status'))}"><span class="ag-st ${online ? 'on' : 'off'}">● ${online ? 'ONLINE' : 'OFFLINE'}</span>${maint ? ` <i class="fa-solid fa-wrench ag-muted" title="maintenance"></i>` : ''}${ignored && !online ? ` <small class="ag-muted">${t('ag_ignored_paren')}</small>` : ''}</td>
        <td data-l="${_escape(t('ag_col_version'))}">${ver}</td>
        <td data-l="OS" class="ag-os">${_escape(a.os_name || '—')}</td>
        <td data-l="${_escape(t('ag_col_issues'))}" class="ag-c">${inc}</td>
        <td data-l="${_escape(t('ag_col_seen'))}" class="ag-seen" title="${_escape(a.last_seen ? new Date(a.last_seen).toLocaleString() : '')}">${_escape(_relTime(a.last_seen))}</td>
        <td data-l="" class="ag-c ag-act" onclick="event.stopPropagation()">
            <button class="ag-ib" onclick="toggleAgentIgnoreOffline('${h}', ${ignored})" title="${_escape(ignoreTitle)}" aria-label="${_escape(ignoreTitle)}"><i class="fa-solid ${ignored ? 'fa-bell-slash' : 'fa-bell'}"></i></button>
            <button class="ag-ib danger" onclick="deleteAgentSubmit('${h}')" title="${_escape(t('delete_agent_title'))}" aria-label="${_escape(t('delete_agent_title'))}"><i class="fa-solid fa-trash"></i></button>
        </td></tr>`;
}

// ── 385: Multi-select agentů — hromadné operace ──────────────────────────────
const _agentBulkSel = new Set();

function _agentBulkToggle(hostname, checked) {
    if (checked) _agentBulkSel.add(hostname); else _agentBulkSel.delete(hostname);
    _agentBulkRender();
}

function _agentBulkAll(checked) {
    document.querySelectorAll('[data-agent-cb]').forEach(cb => {
        cb.checked = checked;
        if (checked) _agentBulkSel.add(cb.dataset.agentCb); else _agentBulkSel.delete(cb.dataset.agentCb);
    });
    _agentBulkRender();
}

function _agentBulkClear() {
    _agentBulkSel.clear();
    document.querySelectorAll('[data-agent-cb]').forEach(cb => cb.checked = false);
    const all = document.getElementById('agent-bulk-all');
    if (all) all.checked = false;
    _agentBulkRender();
}

function _agentBulkRender() {
    const bar = document.getElementById('agent-bulk-bar');
    const cnt = document.getElementById('agent-bulk-count');
    if (!bar) return;
    bar.style.display = _agentBulkSel.size ? 'flex' : 'none';
    if (cnt) cnt.textContent = t('selected_count', {count: _agentBulkSel.size});
}

async function _agentBulkRun(label, fn) {
    const hosts = [..._agentBulkSel];
    if (!hosts.length) return;
    let ok = 0, fail = 0;
    for (const h of hosts) {
        try { const r = await fn(h); (r && r.ok) ? ok++ : fail++; }
        catch { fail++; }
    }
    _uiAlert(t('ag_bulk_result', {label, ok}) + (fail ? t('ag_bulk_failed', {n: fail}) : ''));
    _agentBulkClear();
    loadAgentsList(false);
}

function _agentBulkGroup() {
    const group = prompt(t('ag_group_prompt'), '');
    if (group === null) return;
    _agentBulkRun(t('ag_group'), h => fetch(`/api/agents/${encodeURIComponent(h)}/group`, {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({group: group.trim()})
    }));
}

function _agentBulkMaintenance(enable) {
    let minutes = 240;
    if (enable) {
        const v = prompt(t('ag_maint_hours_prompt'), '4');
        if (v === null) return;
        minutes = Math.round((parseFloat(v) || 4) * 60);
    }
    _agentBulkRun(`Maintenance ${enable ? 'ON' : 'OFF'}`, h => fetch(`/api/agents/${encodeURIComponent(h)}/maintenance`, {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(enable ? {minutes} : {clear: true})
    }));
}

function _agentBulkIgnore() {
    _agentBulkRun(t('ag_ignore_offline'), h => fetch('/api/agents/ignore_offline', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({hostname: h, ignore: true})
    }));
}

function _agentBulkDelete() {
    if (!confirm(t('ag_confirm_bulk_delete_agents', {n: _agentBulkSel.size}))) return;
    _agentBulkRun(t('ag_deletion'), h => fetch('/api/agents/delete', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({hostname: h})
    }));
}

async function toggleAgentIgnoreOffline(hostname, currentIgnored) {
    try {
        const res = await fetch('/api/agents/ignore_offline', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname: hostname, ignore: !currentIgnored })
        });
        const data = await res.json();
        if (data.status === 'ok') {
            // Obnovit na miste: s "Nacitam…" se seznam zkratil a okno odskocilo nahoru.
            loadAgentsList(true);
            if (typeof _devAktualizuj === 'function') _devAktualizuj();
        } else {
            _uiAlert(t('api_comm_error') + ' ' + (data.message || ''));
        }
    } catch(e) {
        _uiAlert(t('api_comm_error'));
    }
}

async function registerAgentSubmit() {
    const hostnameInput = document.getElementById('agent-reg-hostname');
    const hostname = hostnameInput.value.trim();

    if(!hostname) {
        _uiAlert(t('enter_valid_hostname'));
        return;
    }

    try {
        const res = await fetch('/api/agents/register', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname: hostname })
        });
        const data = await res.json();

        if(data.status === 'ok') {
            hostnameInput.value = '';
            showTokenModal(hostname, data.token);
            loadAgentsList(false);
        } else {
            _uiAlert(t('register_failed', {msg: data.message || 'Unknown error'}));
        }
    } catch(e) {
        _uiAlert(t('api_write_error'));
    }
}

async function deleteAgentSubmit(hostname) {
    if(!confirm(t('confirm_remove_agent', {hostname}))) return;

    try {
        const res = await fetch('/api/agents/delete', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname: hostname })
        });
        const data = await res.json();
        if(data.status === 'ok') {
            loadAgentsList(false);
        } else {
            _uiAlert(t('remove_failed'));
        }
    } catch(e) {
        _uiAlert(t('api_error'));
    }
}

// ==========================================================================
// SENTINEL-ALERT NETWORK (multi-agent LAN monitor + honeypot)
// ==========================================================================
let saRefreshInterval = null;
let saNetworkData = null;
let saLoadingInProgress = false;

async function fetchSentinelAlertNetwork() {
    try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 5000);
        const res = await fetch('/api/sentinel-alerts/list', { signal: controller.signal });
        clearTimeout(timeout);
        if (!res.ok) {
            console.error('fetchSentinelAlertNetwork failed:', res.status, res.statusText);
            return null;
        }
        const data = await res.json();
        return (data && data.status === 'ok') ? data : null;
    } catch(e) {
        console.error('fetchSentinelAlertNetwork error:', e.message);
        return null;
    }
}

async function updateSentinelAlertBadge() {
    const badge = document.getElementById('sentinel-alert-status-indicator');
    if (!badge) return;
    const span = badge.querySelector('span');

    // Fetch both alert nodes and HW devices
    const [alertData, hwRes] = await Promise.allSettled([
        fetchSentinelAlertNetwork(),
        fetch('/api/sentinel-hw/list', {signal: AbortSignal.timeout(5000)}).then(r => r.json()).catch(() => null)
    ]);

    const alertAgents = (alertData.status === 'fulfilled' && alertData.value?.agents) ? alertData.value.agents : [];
    const hwDevices   = (hwRes.status === 'fulfilled' && hwRes.value?.devices) ? hwRes.value.devices : [];

    const allNodes   = [...alertAgents, ...hwDevices];
    const monitored  = allNodes.filter(n => !n.ignore_offline);
    const monTotal   = monitored.length;
    const online     = monitored.filter(n => n.online).length;
    const displayCnt = allNodes.length;

    if (displayCnt === 0) {
        badge.style.background = 'rgba(255,255,255,0.05)';
        badge.style.color = '#aaa';
        badge.style.border = '1px solid #444';
        badge.style.animation = 'none';
        if (span) span.innerText = ' 0';
    } else {
        if (monTotal === 0 || online === monTotal) {
            badge.style.background = 'rgba(255,255,255,0.05)';
            badge.style.color = 'var(--success)';
            badge.style.border = '1px solid #444';
            badge.style.animation = 'none';
        } else if (online > 0) {
            badge.style.background = 'rgba(255,165,0,0.2)';
            badge.style.color = '#ffa500';
            badge.style.border = '1px solid #ffa500';
            badge.style.animation = 'none';
        } else {
            badge.style.background = 'var(--error)';
            badge.style.color = 'white';
            badge.style.border = 'none';
            badge.style.animation = 'pulse 1.5s infinite';
        }
        if (span) span.innerText = ` ${displayCnt}`;
    }
}

function openSentinelAlertModal() {
    document.getElementById('sentinel-alert-modal').style.display = 'flex';
    switchSatTab('alert');
    if (saRefreshInterval) clearInterval(saRefreshInterval);
    saRefreshInterval = setInterval(loadSentinelAlertAgents, 30000);
}

function closeSentinelAlertModal() {
    document.getElementById('sentinel-alert-modal').style.display = 'none';
    if (saRefreshInterval) { clearInterval(saRefreshInterval); saRefreshInterval = null; }
    if (agentRefreshInterval) { clearInterval(agentRefreshInterval); agentRefreshInterval = null; }
}

async function loadSentinelAlertAgents() {
    const tbody = document.getElementById('sa-agents-tbody');
    if (!tbody) return;
    if (!tbody.querySelector('tr[data-online]')) tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:20px; color:#666;"><i class="fa-solid fa-spinner fa-spin"></i> ${t('loading')}</td></tr>`;
    try {
        const res = await fetch('/api/sentinel-alerts/list');
        const data = await res.json();
        if (!data || data.status !== 'ok') {
            tbody.innerHTML = `<tr><td colspan="8" style="padding:20px; color:var(--error); text-align:center;">${t('api_load_error')}</td></tr>`;
            return;
        }
        if (!data.agents || data.agents.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" style="padding:20px; text-align:center; color:#888;">${t('no_agents_registered')}</td></tr>`;
            return;
        }
        let html = '';
        data.agents.forEach(agent => {
            const statusColor = agent.online ? 'var(--success)' : 'var(--error)';
            const statusTxt = agent.online ? '🟢 Online' : '🔴 Offline';
            const lastSeen = agent.last_seen ? new Date(agent.last_seen).toLocaleString(_uiLoc()) : '—';
            const ignored  = !!agent.ignore_offline;
            const bellIcon = ignored
                ? `<i class="fa-solid fa-bell-slash" style="color:var(--text-muted);" title="${t('ag_offline_ignored_title')}"></i>`
                : `<i class="fa-solid fa-bell" style="color:var(--success);" title="${t('ag_ignore_offline_title')}"></i>`;
            const safeUrl = (agent.web_ui_url || '').replace(/'/g, "\\'");
            html += `
                <tr data-online="${agent.online ? 1 : 0}" style="border-bottom:1px solid var(--border); ${ignored ? 'opacity:0.65;' : ''}">
                    <td style="padding:10px; font-weight:bold; cursor:pointer;" onclick="openDeviceDetailModal('${agent.hostname}', 'alert', '${safeUrl}')">
                        <i class="fa-solid fa-tower-broadcast" style="color:var(--accent); margin-right:5px;"></i>${agent.hostname}
                    </td>
                    <td style="padding:10px;"><span style="color:${statusColor}; font-weight:bold;">${statusTxt}</span>${ignored && !agent.online ? ` <span style="font-size:0.75em;color:var(--text-muted);">${t('ag_ignored_paren')}</span>` : ''}</td>
                    <td style="padding:10px; font-family:monospace; color:#aaa; font-size:0.85em;">${lastSeen}</td>
                    <td style="padding:10px; text-align:center; color:${agent.active_issues > 0 ? 'var(--error)' : 'var(--success)'}; font-weight:bold;">${agent.active_issues}</td>
                    <td style="padding:10px; text-align:center; display:flex; gap:6px; justify-content:center;" onclick="event.stopPropagation()">
                        <span style="cursor:pointer;" onclick="toggleAgentIgnoreOffline('${agent.hostname}', ${ignored}).then(loadSentinelAlertAgents)">${bellIcon}</span>
                        <button onclick="setSAUrl('${agent.hostname}', '${safeUrl}')" style="padding:4px 8px; font-size:0.75em; background:transparent; border:1px solid #666; cursor:pointer;" title="${t('ag_set_url')}"><i class="fa-solid fa-link"></i></button>
                        ${agent.has_token ? `<button onclick="revokeTokenSA('${agent.hostname}')" style="padding:4px 8px; font-size:0.75em; background:transparent; border:1px solid #666; cursor:pointer;" title="${t('ag_revoke_token')}"><i class="fa-solid fa-ban"></i></button>` : ''}
                        <button onclick="deleteAgentSA('${agent.hostname}')" style="padding:4px 8px; font-size:0.75em; background:transparent; border:1px solid var(--error); color:var(--error); cursor:pointer;" title="${t('delete_agent_title')}"><i class="fa-solid fa-trash"></i></button>
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
        if (typeof _devFiltr === "function") _devFiltr();
    } catch (e) {
        tbody.innerHTML = `<tr><td colspan="8" style="padding:20px; color:var(--error); text-align:center;">${t('load_error_detail', {msg: e.message})}</td></tr>`;
    }
}

async function showSACredentials(hostname) {
    const modal = document.getElementById('sa-credentials-modal');
    const urlEl = document.getElementById('sa-cred-url');
    const tokenEl = document.getElementById('sa-cred-token');

    const data = await fetchSentinelAlertNetwork();
    if (data && data.ingest_url) {
        urlEl.innerText = data.ingest_url;
    }

    // Security: tokens are NEVER stored/retrievable after generation
    // Only show if just generated (in registerNewSentinelAlert flow)
    tokenEl.innerText = t('token_shown_once');

    modal.style.display = 'flex';
}

function closeSACredsModal() {
    document.getElementById('sa-credentials-modal').style.display = 'none';
}

function copySAUrl() {
    const el = document.getElementById('sa-cred-url');
    const text = el.innerText.trim();
    if (text && text !== '—') safeCopyText(text);
}

function copySAToken() {
    const el = document.getElementById('sa-cred-token');
    const text = el.innerText.trim();
    if (text && text !== '—' && !text.includes('(')) safeCopyText(text);
}

async function registerNewSentinelAlert() {
    const input    = document.getElementById('sa-new-hostname');
    const urlInput = document.getElementById('sa-new-url');
    const hostname = input.value.trim();
    const web_ui_url = (urlInput?.value || '').trim();
    if (!hostname) { _uiAlert(t('enter_valid_hostname')); return; }

    try {
        const res = await fetch('/api/agents/register', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname, web_ui_url, category: 'alert' })
        });
        const data = await res.json();
        if (data.status === 'ok') {
            input.value = '';
            if (urlInput) urlInput.value = '';
            showTokenModal(hostname, data.token);
            loadSentinelAlertAgents();
            updateSentinelAlertBadge();
        } else {
            _uiAlert(t('registration_error', {msg: data.message || 'Unknown'}));
        }
    } catch(e) { _uiAlert(t('api_error')); }
}

function copyToClipboard(el) {
    const r = document.createRange();
    r.selectNode(el);
    window.getSelection().removeAllRanges();
    window.getSelection().addRange(r);
    try { document.execCommand('copy'); } catch(e) {}
}

async function regenerateTokenSA(hostname) {
    if (!confirm(t('ag_confirm_regenerate_token', {host: hostname}))) return;
    try {
        const res = await fetch('/api/agents/register', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname })
        });
        const data = await res.json();
        if (data.status === 'ok') {
            _uiAlert(t('ag_token_alert', {host: hostname, token: data.token}));
            loadSentinelAlertAgents();
            updateSentinelAlertBadge();
        } else {
            _uiAlert(t('api_comm_error') + ' ' + (data.message || ''));
        }
    } catch(e) { _uiAlert(t('api_error')); }
}

async function revokeTokenSA(hostname) {
    if (!confirm(t('ag_confirm_new_token', {host: hostname}))) return;
    try {
        const res = await fetch(`/api/sentinel-alert/${hostname}/revoke-token`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'}
        });
        const data = await res.json();
        if (data.status === 'ok') {
            loadSentinelAlertAgents();
            updateSentinelAlertBadge();
            showTokenModal(hostname, data.token);
        } else {
            _uiAlert(t('api_comm_error') + ' ' + (data.message || ''));
        }
    } catch(e) { _uiAlert(t('api_error')); }
}

async function deleteAgentSA(hostname) {
    if (!confirm(t('confirm_delete_agent', {hostname}))) return;
    try {
        const res = await fetch('/api/agents/delete', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ hostname })
        });
        const data = await res.json();
        if (data.status === 'ok') {
            loadSentinelAlertAgents();
            updateSentinelAlertBadge();
        } else {
            _uiAlert(t('api_comm_error') + ' ' + (data.message || ''));
        }
    } catch(e) { _uiAlert(t('api_error')); }
}

async function setSAUrl(hostname, currentUrl) {
    const url = prompt(t('ag_url_for', {host: hostname}), currentUrl || '');
    if (url === null) return;
    try {
        const res = await fetch(`/api/sentinel-alert/${encodeURIComponent(hostname)}/set-url`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ url })
        });
        const d = await res.json();
        if (d.status === 'ok') loadSentinelAlertAgents();
        else _uiAlert(t('api_comm_error') + ' ' + (d.message || ''));
    } catch(e) { _uiAlert(t('api_error')); }
}

function copySentinelAlertUrl() {
    const el = document.getElementById('sa-ingest-url');
    if (!el) return;
    const text = el.innerText.trim();
    if (!text || text === '—') return;
    safeCopyText(text);
}


// ── Formátování časů ────────────────────────────────────────────────────────
// Server posílá ISO 8601 v UTC s příponou +00:00. Řezání takového řetězce
// (slice(0,16)) tu příponu zahodí a zobrazí UTC jako místní čas — v zimě
// o hodinu zpět, v létě o dvě. Proto se vždy převádí přes Date, které
// posun podle zóny prohlížeče udělá samo.
// Format podle jazyka UI, ne podle nastaveni prohlizece. Jinak ceske UI
// ukazuje americky format s AM/PM, coz se u casu v jedne tabulce plete.
function _uiLocale() {
    try {
        return (typeof currentLang !== 'undefined' && currentLang === 'en')
            ? 'en-GB' : 'cs-CZ';
    } catch (e) { return 'cs-CZ'; }
}

function fmtTs(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    return d.toLocaleString(_uiLocale(), {
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit'
    });
}

function fmtDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return isNaN(d) ? String(iso) : d.toLocaleDateString(_uiLocale());
}

// Jen HH:MM — pro osy grafů, kde se nevejde datum.
function fmtClock(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d)) return String(iso);
    return d.toLocaleTimeString(_uiLocale(), { hour: '2-digit', minute: '2-digit' });
}

// Hodiny v hlavičce: ukazují čas prohlížeče, tedy tentýž základ, v jakém se
// formátují všechny ostatní časy v UI. Když nesedí s logy na serveru, je
// rozdíl v zóně stroje, ne v Sentinelu.
function _tickHeaderClock() {
    const el = document.getElementById('header-clock');
    if (!el) return;
    const now = new Date();
    // Rozdelene na casti, aby se na uzkych obrazovkach dalo necim ustoupit
    // CSS-kou. Driv to byl jeden retezec v rade odznaku, ktera se vodorovne
    // scrolluje se SKRYTYM scrollbarem — cas se odsunul mimo a nebylo ani
    // poznat, ze tam je.
    const d = now.toLocaleDateString(_uiLocale(), {
        day: '2-digit', month: '2-digit', year: 'numeric'
    });
    const hm = now.toLocaleTimeString(_uiLocale(), {
        hour: '2-digit', minute: '2-digit'
    });
    const ss = String(now.getSeconds()).padStart(2, '0');
    el.innerHTML = '<span class="clock-date"></span>'
                 + '<span class="clock-hm"></span>'
                 + '<span class="clock-sec"></span>';
    el.querySelector('.clock-date').textContent = d + ' ';
    el.querySelector('.clock-hm').textContent = hm;
    el.querySelector('.clock-sec').textContent = ':' + ss;
    el.title = `${d} ${hm}:${ss}`
             + '\n' + t('ag_browser_tz', {tz: Intl.DateTimeFormat().resolvedOptions().timeZone || '?'})
             + ` (UTC${now.getTimezoneOffset() <= 0 ? '+' : '-'}${Math.abs(now.getTimezoneOffset() / 60)})`;
}

document.addEventListener('DOMContentLoaded', () => {
    _tickHeaderClock();
    setInterval(_tickHeaderClock, 1000);
});

// ─────────────────────────────────────────────────────────────────────────
// Nalez AI na stroji — vyrazne upozorneni a zapis do chatu
//
// Ma vlastni udalost, protoze pres `new_alert` by splynul s beznym
// hlasenim. Clovek ma tohle videt hned.
// ─────────────────────────────────────────────────────────────────────────

function _aiEsc(s) {
    return String(s === null || s === undefined ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Posledni zobrazene nalezy, aby tentyz nevyskakoval pri kazdem hlaseni.
const _aiAlertSeen = new Map();
const _AI_ALERT_REPEAT_MS = 10 * 60 * 1000;

function _aiAlertBanner(data) {
    let pruh = document.getElementById('ai-alert-banner');
    if (!pruh) {
        pruh = document.createElement('div');
        pruh.id = 'ai-alert-banner';
        pruh.style.cssText = [
            'position:fixed', 'top:0', 'left:0', 'right:0', 'z-index:10000',
            'background:var(--danger, #e03131)', 'color:#fff',
            'padding:10px 16px', 'font-size:0.92em',
            'box-shadow:0 2px 12px rgba(0,0,0,.45)',
            'display:flex', 'align-items:flex-start', 'gap:12px',
        ].join(';');
        document.body.appendChild(pruh);
    }

    const kdy = data.ts ? (typeof fmtTs === 'function' ? fmtTs(data.ts) : data.ts) : '';
    const titulek = data._titulek || (data.acted
        ? t('ai_alert_acted_title')
        : t('ai_alert_title'));

    pruh.innerHTML = `
        <i class="fa-solid fa-triangle-exclamation" style="font-size:1.3em; margin-top:2px;"></i>
        <div style="flex:1; min-width:0;">
            <b>${_aiEsc(titulek)}</b>
            <div style="margin-top:3px; opacity:.95;">
                <span style="font-family:monospace;">${_aiEsc(data.host || '?')}</span>
                ${kdy ? ` · <span style="opacity:.8;">${_aiEsc(kdy)}</span>` : ''}
            </div>
            <div style="margin-top:5px; font-size:0.9em; opacity:.9; word-break:break-word;">
                ${_aiEsc((data.message || '').slice(0, 400))}
            </div>
        </div>
        <button onclick="_aiAlertClose()" title="${_aiEsc(t('close'))}"
                style="background:transparent; border:1px solid rgba(255,255,255,.55);
                       color:#fff; border-radius:3px; cursor:pointer; padding:2px 9px;">
            <i class="fa-solid fa-times"></i>
        </button>`;
    pruh.style.display = 'flex';
}

function _aiAlertClose() {
    const pruh = document.getElementById('ai-alert-banner');
    if (pruh) pruh.style.display = 'none';
}

function _aiAlertToChat(data) {
    // Text od agenta je NEDUVERYHODNY: slozi se escapovany a vlozi jako
    // hotove HTML, ne pres markdown.
    if (typeof chatHistory === 'undefined' || !chatHistory) return;
    const kdy = data.ts ? (typeof fmtTs === 'function' ? fmtTs(data.ts) : data.ts) : '';
    const titulek = data._titulek || (data.acted ? t('ai_alert_acted_title') : t('ai_alert_title'));
    const div = document.createElement('div');
    div.className = 'message system ai-alert';
    div.style.cssText = 'border-left:3px solid var(--danger, #e03131); padding-left:10px;';
    div.innerHTML = `
        <b style="color:var(--danger, #e03131);">
            <i class="fa-solid fa-triangle-exclamation"></i> ${_aiEsc(titulek)}
        </b><br>
        <span style="font-family:monospace;">${_aiEsc(data.host || '?')}</span>
        ${kdy ? ` · <span style="opacity:.7;">${_aiEsc(kdy)}</span>` : ''}
        <div style="margin-top:4px; white-space:pre-wrap; word-break:break-word;">${_aiEsc(data.message || '')}</div>`;
    chatHistory.appendChild(div);
    requestAnimationFrame(() => { chatHistory.scrollTop = chatHistory.scrollHeight; });
}

socket.on('ai_alert', (data) => {
    if (!data) return;
    // Tentyz nalez se nepripomina pri kazdem hlaseni agenta.
    const klic = `${data.key || ''}|${data.acted ? 1 : 0}`;
    const naposledy = _aiAlertSeen.get(klic) || 0;
    if (Date.now() - naposledy < _AI_ALERT_REPEAT_MS) return;
    _aiAlertSeen.set(klic, Date.now());

    _aiAlertBanner(data);
    _aiAlertToChat(data);
    if (typeof _showToast === 'function') {
        _showToast(data.acted ? t('ai_alert_acted_title') : t('ai_alert_title'), 'error');
    }
    updateStatus();
});

// Bezpecnostni udalost z auditu API. Pouziva tentyz vyrazny pruh a zapis
// do chatu jako nalez AI — je to stejne zavazna vec a ma se ukazat hned.
socket.on('api_watch_alert', (data) => {
    if (!data) return;
    const klic = `api_watch|${data.kind || ''}|${data.ip || ''}`;
    const naposledy = _aiAlertSeen.get(klic) || 0;
    if (Date.now() - naposledy < _AI_ALERT_REPEAT_MS) return;
    _aiAlertSeen.set(klic, Date.now());

    const prelozene = {
        host: data.ip || '?',
        message: data.message || '',
        ts: data.ts || new Date().toISOString(),
        acted: false,
        _titulek: t('api_watch_alert_title'),
    };
    _aiAlertBanner(prelozene);
    _aiAlertToChat(prelozene);
    if (typeof _showToast === 'function') {
        _showToast(t('api_watch_alert_title'), 'error');
    }
    updateStatus();
});

// Uvitani a hodinovy souhrn se v chatu kresli jednou — po zmene jazyka znovu.
document.addEventListener('sentinel:lang', () => {
    document.querySelectorAll('.chat-welcome').forEach(el => { el.innerHTML = getWelcomeHTML(); });
    document.querySelectorAll('.chat-hour-summary').forEach(el => {
        el.innerHTML = t('ag_last_hour_summary', {new: el.dataset.n, resolved: el.dataset.r});
    });
});

// Uzivatelska nabidka v hlavicce (nastaveni, motiv, jazyk, upozorneni, zvuk, odhlaseni).
function _hdrMenu(ev) {
    ev.stopPropagation();
    const m = document.getElementById('hdr-menu');
    if (!m) return;
    m.classList.toggle('open');
    // Na telefonu je nabidka fixni pres sirku obrazovky; svisle tesne pod
    // tlacitkem (vyska hlavicky se meni podle toho, co se do ni vejde).
    if (m.classList.contains('open') && window.innerWidth <= 850) {
        const b = ev.currentTarget || document.querySelector('.hdr-user-btn');
        if (b && b.getBoundingClientRect) m.style.top = Math.round(b.getBoundingClientRect().bottom + 6) + 'px';
    } else {
        m.style.top = '';
    }
}
document.addEventListener('click', ev => {
    const m = document.getElementById('hdr-menu');
    if (!m || !m.classList.contains('open')) return;
    // Polozka se provede a nabidka zavre; klik mimo ji jen zavre.
    if (!m.contains(ev.target) || ev.target.closest('a')) m.classList.remove('open');
});
document.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') document.getElementById('hdr-menu')?.classList.remove('open');
});

// ── Vzhled (predvolby + vlastni barvy) ──────────────────────────────────────
let _themeDraft = null, _themeOrig = null, _themeInfo = null;

function _themeCss(preset, custom) {
    const v = Object.assign({}, (_themeInfo.presets[preset] || {}).vars || {}, custom || {});
    const r = Object.entries(v).filter(([k, x]) => /^#[0-9a-f]{3,6}$/i.test(x)).map(([k, x]) => `--${k}:${x};`);
    if (v['text-main']) r.push(`--text:${v['text-main']};`);
    if (v.panel) r.push(`--msg-bot:${v.panel};`);
    return r.length ? 'body,body.light-mode{' + r.join('') + '}' : '';
}

function _themePreview() {
    const base = (_themeInfo.presets[_themeDraft.preset] || {}).base;
    _applyTheme({preset: _themeDraft.preset, light: base === 'light', css: _themeCss(_themeDraft.preset, _themeDraft.custom)});
}

function _themeColorsNow() {
    // Aktualni hodnoty promennych pro vyber barev (vychozi tmavy/svetly je v style.css).
    const cs = getComputedStyle(document.body);
    const out = {};
    _themeInfo.vars.forEach(k => {
        let v = cs.getPropertyValue('--' + k).trim();
        if (/^#[0-9a-f]{3}$/i.test(v)) v = '#' + v.slice(1).split('').map(c => c + c).join('');
        out[k] = /^#[0-9a-f]{6}$/i.test(v) ? v.toLowerCase() : '#000000';
    });
    return out;
}

function _themeRender() {
    const box = document.getElementById('theme-modal-body');
    const karty = Object.keys(_themeInfo.presets).map(p => {
        const v = Object.assign({}, _themeInfo.presets[p].vars);
        if (_themeInfo.presets[p].base === 'auto') {
            return `<button type="button" class="theme-card ${_themeDraft.preset === p ? 'on' : ''}" onclick="_themePick('${p}')">
            <span class="theme-sw" style="background:linear-gradient(135deg,#f3f2f1 50%,#0f0f0f 50%)"><span style="background:#0078d4"></span></span>
            <span>${t('theme_preset_' + p)}</span></button>`;
        }
        const light = _themeInfo.presets[p].base === 'light';
        const bg = v.bg || (light ? '#f3f2f1' : '#0f0f0f'), pn = v.panel || (light ? '#ffffff' : '#1a1a1a'),
              ac = v.accent || '#0078d4', tx = v['text-main'] || (light ? '#201f1e' : '#ffffff');
        return `<button type="button" class="theme-card ${_themeDraft.preset === p ? 'on' : ''}" onclick="_themePick('${p}')">
            <span class="theme-sw" style="background:${bg}"><span style="background:${pn}"></span><span style="background:${ac}"></span><span style="background:${tx}"></span></span>
            <span>${t('theme_preset_' + p)}</span></button>`;
    }).join('');
    const barvy = _themeColorsNow();
    const vlastni = _themeInfo.vars.map(k => `<label class="theme-color">
        <input type="color" value="${barvy[k]}" oninput="_themeSet('${k}', this.value)"> <span>${t('theme_var_' + k.replace('-', '_'))}</span></label>`).join('');
    box.innerHTML = `<div class="theme-cards">${karty}</div>
        <div class="theme-sec">${t('theme_custom')} <small>${t('theme_custom_hint')}</small></div>
        <div class="theme-colors">${vlastni}</div>`;
}

function _themePick(p) { _themeDraft = {preset: p, custom: {}}; _themePreview(); _themeRender(); }
function _themeSet(k, v) { _themeDraft.custom[k] = v; _themePreview(); }
function _themeReset() { _themeDraft.custom = {}; _themePreview(); _themeRender(); }
function _themeCancel() {
    document.getElementById('theme-modal').style.display = 'none';
    if (_themeOrig) _applyTheme(_themeOrig);
}
async function _themeSave() {
    const d = await _saveTheme(_themeDraft);
    if (d && d.status === 'ok') { _themeOrig = d; document.getElementById('theme-modal').style.display = 'none'; }
    else if (typeof showToast === 'function') showToast(t('ui_error'), (d && d.error) || '', 'error');
}

async function openThemeModal() {
    let m = document.getElementById('theme-modal');
    if (!m) {
        m = document.createElement('div');
        m.id = 'theme-modal'; m.className = 'modal-overlay';
        m.style.zIndex = '1150';
        m.onclick = e => { if (e.target === m) _themeCancel(); };
        document.body.appendChild(m);
    }
    m.innerHTML = `<div class="modal" style="width:560px;max-width:96%;max-height:88vh;display:flex;flex-direction:column;">
        <div class="modal-header"><span><i class="fa-solid fa-palette" style="color:var(--accent);"></i> ${t('theme_title')}</span>
            <i class="fa-solid fa-times" style="cursor:pointer" onclick="_themeCancel()"></i></div>
        <div class="modal-body" id="theme-modal-body" style="overflow-y:auto;padding:14px 16px;"><i class="fa-solid fa-spinner fa-spin"></i></div>
        <div class="modal-footer" style="display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;">
            <button onclick="_themeReset()" style="margin-right:auto;background:transparent;border:1px solid var(--border);color:var(--text-muted);padding:7px 12px;border-radius:4px;cursor:pointer;">${t('theme_reset')}</button>
            <button onclick="_themeCancel()" style="background:transparent;border:1px solid var(--border);color:var(--text-muted);padding:7px 14px;border-radius:4px;cursor:pointer;">${t('cancel')}</button>
            <button onclick="_themeSave()" style="background:var(--accent);color:#fff;border:none;padding:7px 16px;border-radius:4px;cursor:pointer;"><i class="fa-solid fa-floppy-disk"></i> ${t('mynotify_save')}</button></div></div>`;
    m.style.display = 'flex';
    try { _themeInfo = await (await fetch('/api/user/theme')).json(); } catch (e) { return; }
    _themeOrig = {preset: _themeInfo.preset, light: _themeInfo.light, css: _themeInfo.css};
    _themeDraft = {preset: _themeInfo.preset, custom: Object.assign({}, _themeInfo.custom)};
    _themeRender();
}
