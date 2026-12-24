/* Keeps a copy of the bench tracker page on the phone so it opens with no signal.
   It opens the saved copy first, then quietly fetches a newer one for next time. Your data is not in here. */
const CACHE = 'bench-tracker-page';
const PAGE = new URL(new URL(self.location).searchParams.get('page') || './', self.location).href;
async function refresh() {
  const res = await fetch(PAGE, { cache: 'no-cache' });
  /* a Wi-Fi sign-in page must never replace the tracker */
  if (!res.ok || res.redirected || !(await res.clone().text()).includes('bench-tracker-app')) throw new Error('not the tracker page');
  await (await caches.open(CACHE)).put(PAGE, res);
}
self.addEventListener('install', e => e.waitUntil(refresh().then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.mode !== 'navigate' || u.origin + u.pathname !== PAGE) return;
  e.respondWith(caches.open(CACHE).then(c => c.match(PAGE)).then(hit => {
    if (!hit) return fetch(e.request);
    e.waitUntil(refresh().catch(() => {}));
    return hit;
  }));
});
