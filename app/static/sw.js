self.addEventListener("push", (e) => {
  const d = e.data?.json() ?? { title: "Wardmon", body: "Neuer Alarm", path: "/problems" };
  e.waitUntil(self.registration.showNotification(d.title, {
    body: d.body, icon: "/static/icon-192.png", data: d.path, requireInteraction: true,
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = new URL(e.notification.data || "/problems", self.location.origin);
  e.waitUntil(clients.matchAll({ type: "window" }).then((w) => w.length ? w[0].focus().then((c) => c.navigate(url)) : clients.openWindow(url)));
});
