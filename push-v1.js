// Phone notifications for the Vodia MCP phone app (the setup page added to a home screen).
// Two things are sent: "a change is waiting for your approval" (a tap opens the approval page), and PBX watch
// alerts such as a phone or trunk going down and coming back (a tap opens the setup page).
// The tap only opens the page; approving still needs the person to be signed in there.
import webpush from "web-push";

const now = () => Math.floor(Date.now() / 1000);
const plain = (value, max) => String(value ?? "").replace(/[\r\n\0]/g, " ").trim().slice(0, max);
// Push services the phone browsers use. Anything else is refused, so a subscription cannot point the server elsewhere.
const PUSH_HOSTS = /^https:\/\/([a-z0-9-]+\.)*(push\.apple\.com|fcm\.googleapis\.com|googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)\//i;

export function createPush({ db, publicBase, audit = () => {}, sender = webpush }) {
  db.exec("CREATE TABLE IF NOT EXISTS mcp_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_at INTEGER NOT NULL, changed_by TEXT NOT NULL)");
  db.exec(`CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY, user_id TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at INTEGER NOT NULL)`);
  // The server's own key pair, made once and kept with the other settings.
  const keys = (() => {
    const saved = db.prepare("SELECT value FROM mcp_settings WHERE name='push-keys'").get()?.value;
    if (saved) { try { return JSON.parse(saved); } catch {} }
    const made = webpush.generateVAPIDKeys();
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('push-keys',?,?,'server') ON CONFLICT(name) DO UPDATE SET value=excluded.value").run(JSON.stringify(made), Date.now());
    return made;
  })();
  const contact = (() => { try { return `mailto:admin@${new URL(publicBase).hostname}`; } catch { return "mailto:admin@localhost"; } })();

  function subscribe(userId, sub) {
    const endpoint = String(sub?.endpoint || ""), p256dh = String(sub?.keys?.p256dh || ""), auth = String(sub?.keys?.auth || "");
    if (!PUSH_HOSTS.test(endpoint) || endpoint.length > 1000) throw Object.assign(new Error("This browser's notification service is not supported."), { status: 422 });
    if (!/^[A-Za-z0-9_-]{20,200}$/.test(p256dh) || !/^[A-Za-z0-9_-]{8,100}$/.test(auth)) throw Object.assign(new Error("The phone sent an unreadable subscription."), { status: 422 });
    db.prepare("INSERT INTO push_subscriptions (endpoint,user_id,p256dh,auth,created_at) VALUES (?,?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,p256dh=excluded.p256dh,auth=excluded.auth")
      .run(endpoint, userId, p256dh, auth, now());
    return { ok: true };
  }
  const unsubscribe = (userId, endpoint) => { db.prepare("DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?").run(userId, String(endpoint || "")); return { ok: true }; };
  const count = (userId) => db.prepare("SELECT COUNT(*) AS n FROM push_subscriptions WHERE user_id=?").get(userId).n;

  async function sendTo(rows, message) {
    let sent = 0;
    await Promise.all(rows.map(async (row) => {
      try {
        await sender.sendNotification({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, JSON.stringify(message),
          { vapidDetails: { subject: contact, publicKey: keys.publicKey, privateKey: keys.privateKey }, TTL: 600, urgency: "high" });
        sent++;
      } catch (error) {
        // The phone removed the app or turned notifications off.
        if (error?.statusCode === 404 || error?.statusCode === 410) db.prepare("DELETE FROM push_subscriptions WHERE endpoint=?").run(row.endpoint);
        else audit("push_failed", { status: error?.statusCode || 0 });
      }
    }));
    return sent;
  }
  // Called for every approval-desk event; only waiting changes go to phones, and only to administrators.
  function notify(event, details, adminIds) {
    if (event !== "change_approval_requested") return;
    if (!publicBase || !/^[\w-]{6,80}$/.test(String(details?.request_id || ""))) return;
    const ids = [...adminIds];
    if (!ids.length) return;
    const rows = db.prepare(`SELECT * FROM push_subscriptions WHERE user_id IN (${ids.map(() => "?").join(",")})`).all(...ids);
    if (!rows.length) return;
    const where = details.where ? ` on ${plain(details.where, 80)}` : "";
    sendTo(rows, { title: "Waiting for your approval", body: `${plain(details.title, 100) || "A Vodia change"}${where}. Tap to approve or say no.`, url: `${publicBase}/approve#${details.request_id}`, tag: details.request_id })
      .catch(() => {});
  }
  // A PBX watch alert (a phone or trunk down, or back) for every administrator's phone. The same tag is used for
  // "down" and "back", so the "back" notification replaces the "down" one on the phone. Returns how many got it.
  function alert(event, adminIds) {
    const ids = [...adminIds];
    if (!ids.length || !event || (event.type !== "trouble" && event.type !== "recovered")) return Promise.resolve(0);
    const rows = db.prepare(`SELECT * FROM push_subscriptions WHERE user_id IN (${ids.map(() => "?").join(",")})`).all(...ids);
    if (!rows.length) return Promise.resolve(0);
    const where = event.domain ? ` on ${plain(event.domain, 80)}` : "";
    const title = event.type === "trouble" ? plain(event.title, 80) || "PBX trouble" : plain(event.title, 80) || "Back to normal";
    const body = event.type === "trouble" ? `${plain(event.detail, 120) || "The watch noticed this."}${where}` : `Cleared${where}.`;
    return sendTo(rows, { title, body, url: `${publicBase}/setup#watch`, tag: `watch:${plain(event.id, 120)}` }).catch(() => 0);
  }
  const test = (userId) => sendTo(db.prepare("SELECT * FROM push_subscriptions WHERE user_id=?").all(userId),
    { title: "Vodia MCP", body: "Notifications are on. You'll get one here when a change is waiting for you.", url: `${publicBase}/setup#phone`, tag: "test" });

  return { publicKey: keys.publicKey, subscribe, unsubscribe, count, notify, alert, test };
}
