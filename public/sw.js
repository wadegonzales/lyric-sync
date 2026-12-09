// Service worker: lets the app install and keeps working on a weak connection.
// Pages and files: network first, so updates always arrive (the last copy is shown if you are offline).
// Library lists and song lyrics: network first too, and the last copy is used when offline.
// Never cached here: uploads, YouTube lookups/search, share and password calls. Audio is kept by the page itself (see "ls-audio").
const V = "ls-v2";
const API_KEEP = [/^\/api\/library(\/[a-f0-9]{16})?$/, /^\/api\/demo(\/[a-f0-9]{16})?$/, /^\/api\/playlists$/, /^\/api\/guest\/(library|playlists)$/, /^\/api\/guest\/song\/[a-f0-9]{16}$/, /^\/api\/shared\/[a-f0-9]{16}$/];
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(
  caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== V && k !== "ls-audio").map((k) => caches.delete(k)))).then(() => self.clients.claim())
));
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || u.pathname.startsWith("/audio")) return;
  if (u.pathname.startsWith("/api")) {
    if (!API_KEEP.some((r) => r.test(u.pathname))) return;
    // key by path + query token only (never by the password header)
    const key = new Request(u.pathname + u.search);
    e.respondWith(
      fetch(e.request)
        .then((r) => { if (r.ok) { const c = r.clone(); caches.open(V).then((ch) => ch.put(key, c)); } return r; })
        .catch(() => caches.match(key).then((r) => r || new Response(JSON.stringify({ error: "You are offline." }), { status: 503, headers: { "Content-Type": "application/json" } })))
    );
    return;
  }
  e.respondWith(
    fetch(e.request)
      .then((r) => { const c = r.clone(); caches.open(V).then((ch) => ch.put(e.request, c)); return r; })
      .catch(() => caches.match(e.request).then((r) => r || caches.match("/")))
  );
});
