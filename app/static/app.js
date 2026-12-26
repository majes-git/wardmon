// Lädt den Inhaltsbereich regelmäßig nach, ohne Eingaben oder Scrollposition zu verlieren.
const live = document.querySelector("#live[data-live]");
if (live) {
  setInterval(async () => {
    if (document.hidden || live.contains(document.activeElement) && document.activeElement.matches("input, select, textarea")) return;
    try {
      const r = await fetch(location.href, { headers: { "X-Live": "1" } });
      if (r.status === 401) return location.assign("/login");
      if (!r.ok) return;
      const doc = new DOMParser().parseFromString(await r.text(), "text/html");
      live.replaceChildren(...doc.querySelector("#live").childNodes);
      const badge = doc.querySelector('.navbar a[href="/problems"]');
      document.querySelector('.navbar a[href="/problems"]').replaceChildren(...badge.childNodes);
    } catch { /* Server kurz nicht erreichbar, nächster Versuch folgt */ }
  }, live.dataset.live * 1000);
}

// Push auf diesem Gerät einschalten. Auf dem iPhone geht das nur in der zum Home-Bildschirm hinzugefügten App.
const push = document.querySelector("#push");
if (push) {
  const hint = document.querySelector("#push-hint");
  const button = push.querySelector("button");
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
    button.disabled = true;
    hint.textContent = /iPhone|iPad/.test(navigator.userAgent)
      ? "Auf dem iPhone zuerst über „Teilen“ und „Zum Home-Bildschirm“ als App hinzufügen und dort öffnen."
      : "Dieser Browser unterstützt keine Push-Nachrichten, oder die Verbindung ist nicht vertrauenswürdig.";
  }
  button.addEventListener("click", async () => {
    try {
      if (await Notification.requestPermission() !== "granted") throw new Error("Mitteilungen sind für diese App nicht erlaubt.");
      await navigator.serviceWorker.register("/sw.js");
      const reg = await navigator.serviceWorker.ready;
      const key = Uint8Array.from(atob(push.dataset.key.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
      const ua = navigator.userAgent;
      push.elements.subscription.value = JSON.stringify(sub);
      push.elements.label.value = ["iPhone", "iPad", "Android", "Macintosh", "Windows", "Linux"].find((n) => ua.includes(n))?.replace("Macintosh", "Mac") ?? "Gerät";
      push.submit();
    } catch (err) {
      hint.textContent = `Einschalten fehlgeschlagen: ${err.message}`;
    }
  });
}
