// Service worker template. tools/postbuild replaces the two placeholders below and writes
// the result to sw.js. Both placeholders keep this file valid JavaScript before rendering.
// Update policy (decision D3): a new build activates on the next full app launch.
const BUILD_ID = "__BUILD_ID__";
const PRECACHE = __PRECACHE__;

const CACHE_PREFIX = "paycrypto-lab-";
const CACHE_NAME = CACHE_PREFIX + BUILD_ID;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) =>
      // cache: "reload" bypasses the HTTP cache. If any file fails, the install fails and
      // the previous version stays active.
      cache.addAll(PRECACHE.map((url) => new Request(url, { cache: "reload" })))
    )
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) =>
        Promise.all(
          names
            .filter((name) => name.startsWith(CACHE_PREFIX) && name !== CACHE_NAME)
            .map((name) => caches.delete(name))
        )
      )
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") {
    return;
  }
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) {
    return;
  }
  if (request.mode === "navigate") {
    // Single-page app: every navigation gets the cached shell, which is also the offline page.
    event.respondWith(
      caches
        .match("/index.html", { cacheName: CACHE_NAME })
        .then((cached) => cached || fetch(request))
    );
    return;
  }
  // Cache-first from the build cache. A miss goes to the network and is never stored.
  event.respondWith(
    caches
      .match(request, { cacheName: CACHE_NAME })
      .then((cached) => cached || fetch(request))
  );
});
