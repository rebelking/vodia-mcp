// The phone app's background worker: shows "waiting for your approval" notifications and opens the page on a tap.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch {}
  const url = typeof data.url === "string" && data.url.startsWith(self.location.origin + "/") ? data.url : self.location.origin + "/setup";
  event.waitUntil(self.registration.showNotification(String(data.title || "Vodia MCP").slice(0, 80), {
    body: String(data.body || "").slice(0, 200), tag: String(data.tag || "vodia"), renotify: true,
    icon: "/setup-assets/app-icon-192.png", badge: "/setup-assets/app-icon-192.png", data: { url },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = event.notification.data?.url || self.location.origin + "/setup";
  event.waitUntil((async () => {
    const open = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of open) {
      if (client.url.startsWith(self.location.origin)) { await client.navigate(url).catch(() => {}); return client.focus(); }
    }
    return self.clients.openWindow(url);
  })());
});
