const CACHE_NAME = "spotidy-app-shell-v14";
const SHELL_URL = new URL("./", self.registration.scope).href;

self.addEventListener("install", event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    try {
      await cache.add(new Request(SHELL_URL, { cache: "reload" }));
    } catch (error) {
      // The next successful online visit can populate the app shell.
    }
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", event => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names.filter(name => name.startsWith("spotidy-app-shell-") && name !== CACHE_NAME).map(name => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.mode !== "navigate") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith((async () => {
    try {
      const response = await fetch(request);
      if (response.ok) {
        const cache = await caches.open(CACHE_NAME);
        cache.put(SHELL_URL, response.clone()).catch(() => {});
      }
      return response;
    } catch (error) {
      return (await caches.match(SHELL_URL)) || Response.error();
    }
  })());
});
