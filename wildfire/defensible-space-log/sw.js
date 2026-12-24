/* Keeps a copy of this one page on the device so it opens with no internet.
   It shows the saved copy, then fetches a newer one for next time. Nothing you type is in here. */
const PAGE = new URL('./', self.location).href;
const CACHE = 'wildfire:' + PAGE, MARK = 'name="wildfire-tool" content="defensible-space-log"';
async function refresh() {
  const res = await fetch(PAGE, { cache: 'no-cache' });
  /* a Wi-Fi sign-in page must never replace the tool */
  if (!res.ok || res.redirected || !(await res.clone().text()).includes(MARK)) throw new Error('not the tool');
  await (await caches.open(CACHE)).put(PAGE, res);
}
self.addEventListener('install', e => e.waitUntil(refresh().then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url), at = u.origin + u.pathname;
  if (e.request.mode !== 'navigate' || (at !== PAGE && at !== PAGE + 'index.html')) return;
  e.respondWith(caches.open(CACHE).then(c => c.match(PAGE)).then(hit => {
    if (!hit) return fetch(e.request);
    e.waitUntil(refresh().catch(() => {}));
    return hit;
  }));
});
