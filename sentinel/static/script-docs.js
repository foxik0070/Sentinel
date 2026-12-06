// Vestavena dokumentace (sentinel-docs) — modal s menu, hledanim a obsahem.
// Obsah vykresluje server (docs_view.py), tady jen navigace.

let _docsSlug = 'index';
let _docsNavLang = null;
let _docsHledTimer = null;

function _dEsc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function openDocs(slug) {
  const m = document.getElementById('docs-modal');
  if (!m) return;
  m.style.display = 'flex';
  const prvni = _docsNavLang === null;
  if (_docsNavLang !== currentLang) await _docsNacistMenu();
  // Na telefonu je menu vysouvaci — pri prvnim otevreni bez konkretni
  // stranky ho ukazat, jinak ho nikdo nenajde.
  const naTelefonu = window.innerWidth <= 768;
  await _docsOtevrit(slug || _docsSlug);
  if (naTelefonu && prvni && !slug) m.classList.add('docs-nav-open');
}

function closeDocs() {
  const m = document.getElementById('docs-modal');
  if (m) m.style.display = 'none';
  _docsToc?.disconnect();
  if (location.hash.startsWith('#docs/')) history.replaceState(null, '', location.pathname + location.search);
}

// Odkaz na kapitolu: #docs/<stranka>:<kapitola> — da se poslat a prezije reload.
// Dvojtecka, ne lomitko: stranky samy lomitko obsahuji (sentinel/user_documentation).
function _docsHash(slug, kotva) {
  history.replaceState(null, '', `#docs/${slug}${kotva ? ':' + kotva : ''}`);
}

let _docsToc = null;
function _docsKapitoly(kapitoly) {
  const el = document.getElementById('docs-toc');
  _docsToc?.disconnect();
  if (!kapitoly || !kapitoly.length) { el.innerHTML = ''; el.style.display = 'none'; return; }
  el.style.display = '';
  el.innerHTML = `<details${window.innerWidth > 768 ? ' open' : ''}><summary>${_dEsc(t('docs_chapters'))}</summary><ul>`
    + kapitoly.map(k => `<li class="toc-l${k.level}"><a href="#" data-anchor="${_dEsc(k.id)}">${_dEsc(k.text)}</a></li>`).join('')
    + '</ul></details>';
  el.querySelectorAll('a[data-anchor]').forEach(a => a.addEventListener('click', ev => {
    ev.preventDefault();
    _docsSkoc(a.dataset.anchor);
  }));
  if (!window.IntersectionObserver) return;
  // Zvyrazni kapitolu, ktera je prave nahore v obsahu.
  const odkazy = new Map([...el.querySelectorAll('a[data-anchor]')].map(a => [a.dataset.anchor, a]));
  const videt = new Set();
  _docsToc = new IntersectionObserver(zaznamy => {
    zaznamy.forEach(z => z.isIntersecting ? videt.add(z.target.id) : videt.delete(z.target.id));
    const ted = kapitoly.map(k => k.id).find(id => videt.has(id));
    if (ted) odkazy.forEach((a, id) => a.classList.toggle('active', id === ted));
  }, { root: document.getElementById('docs-content'), rootMargin: '0px 0px -70% 0px' });
  kapitoly.forEach(k => { const h = document.getElementById(k.id); if (h) _docsToc.observe(h); });
}

function _docsMenuToggle() {
  document.getElementById('docs-modal')?.classList.toggle('docs-nav-open');
}

async function _docsNacistMenu() {
  const el = document.getElementById('docs-nav');
  try {
    const r = await fetch(`/api/docs/nav?lang=${currentLang}`);
    const d = await r.json();
    _docsNavLang = currentLang;
    if (!d.available) {
      el.innerHTML = '';
      document.getElementById('docs-content').innerHTML =
        `<div class="docs-empty"><i class="fas fa-book"></i><p>${_dEsc(t('docs_missing'))}</p></div>`;
      return;
    }
    const uzel = u => u.children
      ? `<details open><summary>${_dEsc(u.title)}</summary>${u.children.map(uzel).join('')}</details>`
      : `<a href="#" class="docs-link" data-slug="${_dEsc(u.slug)}" onclick="_docsOtevrit(this.dataset.slug);return false;">${_dEsc(u.title)}</a>`;
    el.innerHTML = d.nav.map(uzel).join('');
  } catch (e) {
    el.innerHTML = `<div class="docs-empty">${_dEsc(t('docs_load_error'))}</div>`;
  }
}

async function _docsOtevrit(slug, kotva) {
  const c = document.getElementById('docs-content');
  _docsSlug = slug || 'index';
  document.getElementById('docs-modal')?.classList.remove('docs-nav-open');
  document.querySelectorAll('#docs-nav .docs-link').forEach(a => a.classList.toggle('active', a.dataset.slug === _docsSlug));
  try {
    const r = await fetch(`/api/docs/page?slug=${encodeURIComponent(_docsSlug)}&lang=${currentLang}`);
    if (!r.ok) throw new Error(r.status);
    const d = await r.json();
    const pozn = d.fallback ? `<div class="docs-lang-note"><i class="fa-solid fa-language"></i> ${_dEsc(t('docs_only_in', {lang: (d.lang || '').toUpperCase()}))}</div>` : '';
    c.innerHTML = `<article class="docs-article">${pozn}${d.html}</article>`;
    _docsDiagramy(c);
    _docsKapitoly(d.chapters);
    _docsHash(_docsSlug, kotva);
    document.getElementById('docs-title').textContent = d.title;
    c.querySelectorAll('a[data-doc]').forEach(a => a.addEventListener('click', ev => {
      ev.preventDefault();
      _docsOtevrit(a.dataset.doc, a.dataset.anchor);
    }));
    c.querySelectorAll('a[href^="#"]:not([data-doc])').forEach(a => a.addEventListener('click', ev => {
      ev.preventDefault();
      _docsSkoc(decodeURIComponent(a.getAttribute('href').slice(1)));
    }));
    c.querySelectorAll('a[href^="http"]').forEach(a => { a.target = '_blank'; a.rel = 'noopener'; });
    c.scrollTop = 0;
    if (kotva) _docsSkoc(kotva);
  } catch (e) {
    c.innerHTML = `<div class="docs-empty">${_dEsc(t('docs_load_error'))}</div>`;
  }
}

function _docsSkoc(id) {
  const el = document.getElementById(id);
  if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (el) _docsHash(_docsSlug, id);
}

function _docsHledej(q) {
  clearTimeout(_docsHledTimer);
  const box = document.getElementById('docs-results');
  if ((q || '').trim().length < 2) { box.style.display = 'none'; box.innerHTML = ''; return; }
  _docsHledTimer = setTimeout(async () => {
    try {
      const r = await fetch(`/api/docs/search?lang=${currentLang}&q=${encodeURIComponent(q.trim())}`);
      const d = await r.json();
      const ql = q.trim().toLowerCase();
      const zvyrazni = s => {
        const i = s.toLowerCase().indexOf(ql);
        return i < 0 ? _dEsc(s) : _dEsc(s.slice(0, i)) + '<mark>' + _dEsc(s.slice(i, i + ql.length)) + '</mark>' + _dEsc(s.slice(i + ql.length));
      };
      box.innerHTML = d.results.length
        ? d.results.map(x => `<a href="#" class="docs-hit" data-slug="${_dEsc(x.slug)}" data-h="${_dEsc(x.heading)}">
             <b>${_dEsc(x.title)}</b>${x.heading && x.heading !== x.title ? ` › ${_dEsc(x.heading)}` : ''}
             <small>${zvyrazni(x.snippet)}</small></a>`).join('')
        : `<div class="docs-empty">${_dEsc(t('docs_no_results'))}</div>`;
      box.style.display = 'block';
      box.querySelectorAll('.docs-hit').forEach(a => a.addEventListener('click', async ev => {
        ev.preventDefault();
        box.style.display = 'none';
        await _docsOtevrit(a.dataset.slug);
        const h = [...document.querySelectorAll('#docs-content h1,#docs-content h2,#docs-content h3')]
          .find(e => e.textContent.trim() === a.dataset.h);
        if (h) h.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }));
    } catch (e) { box.style.display = 'none'; }
  }, 250);
}

document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && document.getElementById('docs-modal')?.style.display === 'flex') closeDocs();
});
document.addEventListener('sentinel:lang', () => {
  if (document.getElementById('docs-modal')?.style.display === 'flex') openDocs(_docsSlug);
});

// Otevreni z odkazu (#docs/stranka:kapitola) po nacteni stranky.
document.addEventListener('DOMContentLoaded', () => {
  const m = location.hash.match(/^#docs\/([A-Za-z0-9_\-\/]+)(?::([^:]+))?$/);
  if (!m) return;
  setTimeout(async () => {
    await openDocs(m[1]);
    if (m[2]) _docsSkoc(decodeURIComponent(m[2]));
  }, 300);
});


// ── Diagramy (Mermaid) ──────────────────────────────────────────────────────
// Bloky ```mermaid se vykresli lokalni knihovnou (bez internetu). Nacita se
// az na strance, ktera diagram ma — knihovna je velka.
let _docsMermaid = null;
function _docsNactiMermaid() {
  if (_docsMermaid) return _docsMermaid;
  _docsMermaid = new Promise((ok, chyba) => {
    const s = document.createElement('script');
    s.src = '/static/vendor/mermaid-10.9.1.js';
    s.onload = () => {
      try {
        window.mermaid.initialize({startOnLoad: false, securityLevel: 'strict', theme: 'base',
          themeVariables: {primaryColor: '#e0ecff', primaryBorderColor: '#2563eb', primaryTextColor: '#1f2937',
                           lineColor: '#64748b', secondaryColor: '#ecfdf5', tertiaryColor: '#fff7ed',
                           fontFamily: 'inherit', fontSize: '14px'}});
        ok(window.mermaid);
      } catch (e) { chyba(e); }
    };
    s.onerror = chyba;
    document.head.appendChild(s);
  });
  return _docsMermaid;
}

async function _docsDiagramy(kontejner) {
  const bloky = [...kontejner.querySelectorAll('pre > code.language-mermaid')];
  if (!bloky.length) return;
  const uzly = bloky.map(code => {
    const div = document.createElement('div');
    div.className = 'mermaid docs-diagram';
    div.textContent = code.textContent;
    code.parentElement.replaceWith(div);
    return div;
  });
  try {
    const m = await _docsNactiMermaid();
    await m.run({nodes: uzly});
  } catch (e) {
    uzly.forEach(u => u.classList.add('docs-diagram-err'));
    console.error('Mermaid:', e);
  }
}
