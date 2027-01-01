// Vaegis servis çalışanı: uygulamayı yüklenebilir yapar ve dosyaları önbelleğe alır.
const CACHE = "vaegis-v29";
const SHELL = ["./", "index.html", "stil.css", "uygulama.js", "ses-efekt.js", "lib/mqtt.min.js", "lib/qrcode.js",
  "yazi/geist-latin.woff2", "yazi/geist-latin-ext.woff2", "yazi/geist-mono-latin.woff2",
  "manifest.webmanifest", "icon-192.png", "icon-512.png", "icon-maskable-512.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE)
    .then(c => Promise.all(SHELL.map(u => c.add(u).catch(() => {}))))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Önce ağ (güncellemeler hemen gelsin), ağ yoksa ya da çok yavaşsa önbellek
  e.respondWith((async () => {
    const hit = await caches.match(req, { ignoreSearch: req.mode === "navigate" });
    const net = fetch(req).then(res => { if (res.ok && res.status === 200){ const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); } return res; });
    if (!hit) return net.catch(() => req.mode === "navigate" ? caches.match("index.html") : Response.error());
    return Promise.race([net.catch(() => hit), new Promise(r => setTimeout(() => r(hit), 4000))]);
  })());
});

// Bildirime dokununca uygulamayı öne getir
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    for (const c of list) if ("focus" in c) return c.focus();
    return self.clients.openWindow("./");
  }));
});
