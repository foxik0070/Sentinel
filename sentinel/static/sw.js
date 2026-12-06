/* Sentinel — service worker (PWA).
 *
 * Zamerne MINIMALNI: cachuje jen verzovane staticke soubory (/static/...?v=),
 * ktere se podle verze stejne nemeni. HTML stranky ani API se NIKDY necachuji —
 * monitoring nesmi ukazovat stara data jako aktualni. Bez site se misto
 * stranky ukaze jen hlaska, ze server neni dostupny.
 */
const CACHE = 'sentinel-static-v1';

self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

const OFFLINE = `<!doctype html><html lang="cs"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sentinel</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f0f0f;color:#e5e5e5;
font:16px system-ui,sans-serif;text-align:center;padding:16px}button{margin-top:16px;padding:10px 18px;
border:1px solid #0078d4;background:none;color:#4aa3ff;border-radius:6px;font:inherit;cursor:pointer}</style>
</head><body><div><h1 style="font-size:1.3em">Sentinel není dostupný</h1>
<p>Server neodpovídá nebo nejste připojeni k síti. / Server is unreachable.</p>
<button onclick="location.reload()">Zkusit znovu / Retry</button></div></body></html>`;

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  if (url.pathname.startsWith('/static/') && url.searchParams.has('v')) {
    e.respondWith((async () => {
      const c = await caches.open(CACHE);
      const hit = await c.match(req);
      if (hit) return hit;
      const res = await fetch(req);
      if (res.ok) c.put(req, res.clone());
      return res;
    })());
    return;
  }

  if (req.mode === 'navigate') {
    e.respondWith(fetch(req).catch(() =>
      new Response(OFFLINE, {status: 503, headers: {'Content-Type': 'text/html; charset=utf-8'}})));
  }
});
