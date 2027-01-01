// Keeps the app shell available offline. Calendar data never goes through here.
const CACHE = "siuuuuu-v1";
const FILES = ["/siuuuuu/", "/siuuuuu/app.js", "/siuuuuu/manifest.webmanifest", "/siuuuuu/icon.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  const { pathname } = new URL(e.request.url);
  if (e.request.method !== "GET" || !FILES.includes(pathname)) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const res = await fetch(e.request);
      if (res.ok && !res.redirected) await cache.put(pathname, res.clone());
      return res;
    } catch (err) {
      const hit = await cache.match(pathname);
      if (hit) return hit;
      throw err;
    }
  })());
});
