// Minimal service worker: lets the app install, and shows the last page if you are offline.
// Network first, so updates always arrive. Never caches the API or your audio.
const V = "ls-v1";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(
  caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== V).map((k) => caches.delete(k)))).then(() => self.clients.claim())
));
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin ||
      u.pathname.startsWith("/api") || u.pathname.startsWith("/audio")) return;
  e.respondWith(
    fetch(e.request)
      .then((r) => { const c = r.clone(); caches.open(V).then((ch) => ch.put(e.request, c)); return r; })
      .catch(() => caches.match(e.request).then((r) => r || caches.match("/")))
  );
});
