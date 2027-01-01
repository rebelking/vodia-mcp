// Phone notifications for the Vodia MCP phone app (the setup page added to a home screen).
// Two things are sent: "a change is waiting for your approval" (a tap opens the approval page), and PBX watch
// alerts such as a phone or trunk going down and coming back (a tap opens the setup page).
// The tap only opens the page; approving still needs the person to be signed in there.
import webpush from "web-push";

const now = () => Math.floor(Date.now() / 1000);
// Waits before trying a failed push again. Set VODIA_PUSH_RETRY_MS="" in tests to not wait.
const RETRY_WAITS_MS = (process.env.VODIA_PUSH_RETRY_MS ?? "1000,3000").split(",").map(Number).filter((n) => Number.isFinite(n) && n >= 0);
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

  // Which push service a phone uses, for the alert log. The full address is a secret of the phone, so only the
  // service's name is kept.
  const serviceOf = (endpoint) => /push\.apple\.com/i.test(endpoint) ? "Apple (iPhone)" : /googleapis\.com/i.test(endpoint) ? "Google (Android/Chrome)" : /mozilla/i.test(endpoint) ? "Mozilla (Firefox)" : /windows/i.test(endpoint) ? "Microsoft (Windows)" : "other";
  const errorText = (error) => plain(error?.body || error?.message || error, 160);
  // Sends to each phone, trying again (after 1 s, then 3 s) when the push service fails for a reason that may
  // pass. A phone the push service says is gone (404/410) is removed and not tried again.
  // Returns { devices, sent, failed, removed, attempts, phones: [{ service, outcome, status, error, tries }] }.
  async function deliver(rows, message) {
    const result = { devices: rows.length, sent: 0, failed: 0, removed: 0, attempts: 0, phones: [] };
    await Promise.all(rows.map(async (row) => {
      const phone = { service: serviceOf(row.endpoint), outcome: "failed", status: null, error: null, tries: 0 };
      for (let tryNo = 1; tryNo <= 1 + RETRY_WAITS_MS.length; tryNo++) {
        phone.tries = tryNo; result.attempts++;
        try {
          await sender.sendNotification({ endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } }, JSON.stringify({ ...message, ttl: undefined }),
            { vapidDetails: { subject: contact, publicKey: keys.publicKey, privateKey: keys.privateKey }, TTL: message.ttl || 600, urgency: "high" });
          phone.outcome = "sent"; phone.status = null; phone.error = null;
          break;
        } catch (error) {
          phone.status = error?.statusCode || 0; phone.error = errorText(error);
          // The phone removed the app or turned notifications off.
          if (error?.statusCode === 404 || error?.statusCode === 410) { db.prepare("DELETE FROM push_subscriptions WHERE endpoint=?").run(row.endpoint); phone.outcome = "removed"; break; }
          // A refused request (bad key, too big) will not pass by trying again.
          if (error?.statusCode && error.statusCode >= 400 && error.statusCode < 500 && error.statusCode !== 429) break;
          if (tryNo <= RETRY_WAITS_MS.length) await new Promise((wait) => setTimeout(wait, RETRY_WAITS_MS[tryNo - 1]));
        }
      }
      if (phone.outcome === "sent") result.sent++;
      else if (phone.outcome === "removed") result.removed++;
      else { result.failed++; audit("push_failed", { status: phone.status || 0, service: phone.service, tries: phone.tries }); }
      result.phones.push(phone);
    }));
    return result;
  }
  const sendTo = async (rows, message) => (await deliver(rows, message)).sent;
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
  // report (optional) gets the full delivery result, for the alert log.
  function alert(event, adminIds, report) {
    const ids = [...adminIds];
    const tell = (result) => { try { report?.(result); } catch {} return result.sent; };
    if (!event || (event.type !== "trouble" && event.type !== "recovered" && event.type !== "reminder" && event.type !== "briefing")) return Promise.resolve(0);
    if (!ids.length) return Promise.resolve(tell({ devices: 0, sent: 0, failed: 0, removed: 0, attempts: 0, phones: [], why: "no active administrators" }));
    const rows = db.prepare(`SELECT * FROM push_subscriptions WHERE user_id IN (${ids.map(() => "?").join(",")})`).all(...ids);
    if (!rows.length) return Promise.resolve(tell({ devices: 0, sent: 0, failed: 0, removed: 0, attempts: 0, phones: [], why: "no phone has notifications turned on for an administrator" }));
    const where = event.domain ? ` on ${plain(event.domain, 80)}` : "";
    const title = event.type === "trouble" ? plain(event.title, 80) || "PBX trouble" : plain(event.title, 80) || "Back to normal";
    if (event.type === "briefing") return deliver(rows, { title, body: String(event.detail || "").split("\n").map((line) => plain(line, 330)).join("\n"), url: `${publicBase}/setup#briefing`, tag: "briefing", ttl: 6 * 3600 }).then(tell, () => tell({ devices: rows.length, sent: 0, failed: rows.length, removed: 0, attempts: 0, phones: [] }));
    if (event.type === "reminder") return deliver(rows, { title, body: `${plain(event.detail, 220)}${event.domain ? ` (${plain(event.domain, 80)})` : ""}`, url: `${publicBase}/setup#reminders`, tag: `reminder:${plain(event.id, 60)}`, ttl: 12 * 3600 }).then(tell, () => tell({ devices: rows.length, sent: 0, failed: rows.length, removed: 0, attempts: 0, phones: [] })); // kept for a phone that is off
    const body = event.type === "trouble" ? `${plain(event.detail, event.kind === "security" ? 220 : 240) || "The watch noticed this."}${where}` : `Cleared${where}.`;
    return deliver(rows, { title, body, url: `${publicBase}/setup#${event.kind === "security" ? "security" : "watch"}`, tag: `watch:${plain(event.id, 120)}` }).then(tell, (error) => tell({ devices: rows.length, sent: 0, failed: rows.length, removed: 0, attempts: 0, phones: [], why: errorText(error) }));
  }
  // A test watch alert to every administrator's phone, so the whole chain can be checked without a phone going down.
  function testAlert(adminIds) {
    const ids = [...adminIds];
    const rows = ids.length ? db.prepare(`SELECT * FROM push_subscriptions WHERE user_id IN (${ids.map(() => "?").join(",")})`).all(...ids) : [];
    if (!rows.length) return Promise.resolve({ devices: 0, sent: 0, failed: 0, removed: 0, attempts: 0, phones: [], why: ids.length ? "no phone has notifications turned on for an administrator" : "no active administrators" });
    return deliver(rows, { title: "Vodia MCP test alert", body: "This is a test. Watch alerts (a phone or trunk going down) will arrive like this.", url: `${publicBase}/setup#watch`, tag: `watch-test:${Date.now()}` });
  }
  // Phones with notifications on, per administrator, by push service (no addresses).
  const devices = (adminIds) => [...adminIds].map((id) => ({ admin: id, phones: db.prepare("SELECT endpoint FROM push_subscriptions WHERE user_id=?").all(id).map((row) => serviceOf(row.endpoint)) }));
  const test = (userId) => sendTo(db.prepare("SELECT * FROM push_subscriptions WHERE user_id=?").all(userId),
    { title: "Vodia MCP", body: "Notifications are on. You'll get one here when a change is waiting for you.", url: `${publicBase}/setup#phone`, tag: "test" });

  return { publicKey: keys.publicKey, subscribe, unsubscribe, count, notify, alert, testAlert, devices, test };
}
