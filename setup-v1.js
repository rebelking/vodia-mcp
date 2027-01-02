// Vodia MCP setup page: one login for the PBX connection, the AI apps and people.
import { lookup } from "node:dns/promises";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadProviderConnections, saveProviderConnection } from "./provider-connections-store-v1.js";
import { installSignIn } from "./signin-v1.js";
import { aiApp } from "./auth.js";
import { createEmailAlerts, EmailProblem } from "./email-v1.js";
import { startPbxWatch } from "./watch-v1.js";
import { createWatchList, WatchListProblem } from "./watch-list-v1.js";
import { createOutageLog } from "./outage-log-v1.js";
import { createSecurityWatch, SecurityProblem, startSecurityWatch } from "./security-watch-v1.js";
import { startGeo } from "./geo-v1.js";
import { liveCheck, tenantsOf } from "./certs-v1.js";
import { createLookInto } from "./look-into-v1.js";
import { createHealthWatch, healthIssues } from "./health-v1.js";
import { createReminders, ReminderProblem } from "./reminders-v1.js";
import { createHeartbeat, HeartbeatProblem } from "./heartbeat-v1.js";
import { BriefingProblem, createBriefing } from "./briefing-v1.js";
import { BlockProblem, readTarget, STATE_TEXT } from "./block-address-v1.js";
import { createThreatCheck, ThreatProblem } from "./threat-v1.js";
import { CHANGE_EVENTS, createChangeReader, createQualityLog, lastDay, trends } from "./trends-v1.js";
import { createAlertLog, setAlertDebug } from "./alert-log-v1.js";
import { noteCause, showAlso, troubleNow } from "./watch-v1.js";
import { renderEmail } from "./email-html-v1.js";
import { BUILD, CONNECTOR_VERSION } from "./version.js";
import { createUpdates, UPDATE_REPO, UPDATE_TEST_BRANCH } from "./updates-v1.js";
import QRCode from "qrcode";
import { createPush } from "./push-v1.js";
import { buildOverview } from "./overview-v1.js";
import { readCallRecord } from "./call-view-v1.js";
import { resolveCallRecordId } from "./calls.js";
import { setAiKeyStore, aiKeyStatus, saveAiKey, removeAiKey, tenantAiKeys } from "./ai-keys-v1.js";
import { redactSensitive } from "./redact.js";
import { SYMPTOMS } from "./diagnose-v1.js";
import { checkPhone, checkTenant } from "./find-problem-v1.js";
import { checkUpload, majorOf } from "./certs-v1.js";
import { installSchedules } from "./schedule-v1.js";
import { reachOf, noDns } from "./openai-setup-v1.js";
import { approvalSnapshot, byPerson, NotApproved, createApprovalDesk, PERMISSIONS, profileAllows, useApprovalDesk } from "./approvals.js";

const WEB = join(dirname(fileURLToPath(import.meta.url)), "setup");
const LINK_DAYS = 7;
const now = () => Math.floor(Date.now() / 1000);
const sha = (value) => createHash("sha256").update(String(value)).digest("hex");
class Problem extends Error { constructor(status, message) { super(message); this.status = status; } }

// Signs in to the PBX once. Never logs or returns the password.
export async function checkPbx({ address, username, password }) {
  let reply;
  try {
    reply = await fetch(`${address}/rest/system/status`, {
      headers: { authorization: "Basic " + Buffer.from(`${username}:${password}`, "utf8").toString("base64") },
      redirect: "manual",
      signal: AbortSignal.timeout(10000),
    });
    await reply.body?.cancel();
  } catch {
    return { ok: false, reason: "unreachable", message: "We could not reach the PBX at this address. Check the address." };
  }
  if (reply.status === 200) return { ok: true, message: "The PBX accepted the login." };
  if (reply.status === 401 || reply.status === 403) return { ok: false, reason: "refused", message: "We found the PBX, but it refused this login." };
  return { ok: false, reason: "other", message: `The PBX gave an unexpected answer (HTTP ${reply.status}). Check the address.` };
}

const createLinks = (db) => db.exec(`CREATE TABLE IF NOT EXISTS setup_links (
    id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, email TEXT NOT NULL, role TEXT,
    user_id TEXT, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER)`);

// A one-time link made on the server itself: the first administrator, or a lost password.
export function serverSetupLink(auth, address) {
  const db = auth.db, email = String(address || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw new Error("Enter a valid email address.");
  createLinks(db);
  const user = auth.listUsers().find((item) => item.email === email);
  if (user && user.status !== "active") throw new Error("That account is turned off. Turn it on at /setup first.");
  const token = randomBytes(32).toString("base64url");
  db.prepare("DELETE FROM setup_links WHERE email=? AND used_at IS NULL").run(email);
  db.prepare("INSERT INTO setup_links (id,token_hash,kind,email,role,user_id,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
    .run(randomUUID(), sha(token), user ? "password" : "invite", email, user ? null : "admin", user?.id ?? null, "server", now(), now() + 86400);
  return `${auth.config.publicBase}/join#${token}`;
}

export function installSetup(app, { auth, audit, express, callOperation, retrieveCallPcap, putCertificateOnPbx, waitForCertificate, blocker, tenantNames }) {
  const base = auth.config.publicBase;
  const db = auth.db;
  createLinks(db);
  const whoIs = (by) => {
    const id = /^user:(.+)$/.exec(by || "")?.[1], person = id ? auth.listUsers().find((user) => user.id === id) : null;
    return person ? person.email : by === "timer" ? "the timer" : by === "server" ? "the server command line" : by;
  };
  // Alert emails ride on the same audit lines the approval desk already writes.
  const mail = createEmailAlerts({ db, dbPath: auth.config.dbPath, audit, publicBase: base, whoIs });
  const push = createPush({ db, publicBase: base, audit });
  setAiKeyStore(db);
  const adminIds = () => auth.listUsers().filter((user) => user.role === "admin" && user.status === "active").map((user) => user.id);
  const deskAudit = (event, details) => { audit(event, details); mail.notify(event, details); try { push.notify(event, details, adminIds()); } catch {} };
  // The watch list says which phones raise an alert and how long they may be gone first.
  const watchList = createWatchList({ file: join(dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db"), "watch-list.json"), audit });
  // What went down, for how long, and what is still down: shown on the Watch list page and to the AI app.
  const outages = createOutageLog({ file: join(dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db"), "outages.json"), auditFile: process.env.VODIA_AUDIT_LOG, audit });
  // How calls sounded, hour by hour, for the Trends page.
  const callQuality = createQualityLog(db);
  // Did each watch alert reach a phone (or the mailbox)? Kept on disk for the debug tool and the setup page.
  const alerts = createAlertLog({ file: join(dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db"), "alert-log.json"), audit });
  // An alert goes where the administrator wants it (Watch list page): the phone app by default.
  // Every alert is logged with what happened to it (alert-log-v1.js), so the AI app can prove it went out.
  const sendAlert = (event) => {
    if (event.type === "reminder") return sendReminder(event);
    if (event.type === "briefing") return sendBriefing(event);
    const sendTo = watchList.get().sendTo || "phone";
    if (sendTo !== "email") push.alert(event, adminIds(), (result) => alerts.add({ event, channel: "phone", result })).then((sent) => { if (!sent) audit("watch_alert_no_phone", { domain: event.domain, title: event.title }); });
    if (sendTo !== "phone") mail.notify(event.type === "trouble" ? "pbx_trouble" : "pbx_recovered", event, (result) => alerts.add({ event, channel: "email", result }));
  };
  // A reminder goes to the person who set it when their phone has notifications on, otherwise to every administrator.
  function sendReminder(event) {
    const sendTo = watchList.get().sendTo || "phone", admins = adminIds(), mine = admins.filter((id) => id === event.userId && push.count(id) > 0), { userId, ...shown } = event;
    if (sendTo !== "email") push.alert(shown, mine.length ? mine : admins, (result) => alerts.add({ event: shown, channel: "phone", result }));
    if (sendTo !== "phone") mail.notify("pbx_reminder", shown, (result) => alerts.add({ event: shown, channel: "email", result }));
  }
  // Once a day, to every administrator. The log keeps that it went out, not the whole text.
  async function sendBriefing(event) {
    const sendTo = watchList.get().sendTo || "phone", { briefing: _whole, ...shown } = event;
    if (sendTo !== "email") await push.alert(shown, adminIds(), (result) => alerts.add({ event: shown, channel: "phone", result }));
    if (sendTo !== "phone") mail.notify("pbx_briefing", event, (result) => alerts.add({ event: shown, channel: "email", result }));
  }
  // Who is knocking on the PBX, who it blocked, and signed-in devices somewhere unexpected. The location files are
  // downloaded to this server. The threat check goes out and asks who a blocked or flooding stranger is.
  const readPbx = async (operation, params) => (await callOperation(operation, params)).data;
  const threats = createThreatCheck({ db, audit, dir: join(dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db"), "threat-lists") });
  threats.start();
  const security = createSecurityWatch({ db, audit, onAlert: sendAlert, threats });
  startGeo({ dir: join(dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db"), "geo"), audit });
  startSecurityWatch({ watch: security, threats, readPbx, audit });
  const reminders = createReminders({ db, audit, readPbx, address: (ip) => ({ ...security.address(ip), blocks: security.report({ hours: 24, ip }).addresses[0] || null }), send: async (event) => sendAlert(event) });
  reminders.start();
  // This server reads the PBX all day, so it is high on the list of connections. Its own address is named there.
  const findSelf = async () => { try { security.setSelf((await lookup(new URL(process.env.PUBLIC_BASE_URL).hostname, { all: true })).map((row) => row.address)); } catch {} };
  findSelf(); setInterval(findSelf, 6 * 3_600_000).unref();
  // Each problem is looked into before the alert goes out, so the alert says what is likely wrong and what to do first.
  const looks = createLookInto({
    readPbx, audit, send: sendAlert, note: noteCause,
    blocked: (ip) => { try { return security.address(ip).blockedNow[0] || null; } catch { return null; } },
    deep: (domain, extension) => checkPhone({ domain, extension, symptom: "bad_quality", read: readPbx }),
    mustStayUp: (domain, extension) => watchList.rule(domain, extension).listed,
    onHeld: (event, found) => alerts.add({ event, channel: "phone", result: { outcome: "skipped", reason: `its usual nightly restart, ${found.usual.nights} nights so far. An alert follows if it does not come back` } }),
  });
  // The PBX itself: does it answer, did it restart, disk, license, and the certificates it really serves.
  const pbxUrl = (() => { try { const url = new URL(process.env.VODIA_URL); return { host: url.hostname, port: Number(url.port) || (url.protocol === "http:" ? 80 : 443), tls: url.protocol === "https:" }; } catch { return null; } })();
  let healthWatch = null;
  if (pbxUrl) {
    showAlso(healthIssues);
    healthWatch = createHealthWatch({ readPbx, pbx: pbxUrl, audit, onEvent: sendAlert, onRecord: (event) => outages.add(event), certificates: async () => {
      if (!pbxUrl.tls) return []; // the port the PBX is really on, which is not always 443
      const names = [...new Set([pbxUrl.host, ...tenantsOf(await readPbx("get_rest_system_domains", {})).flatMap((tenant) => tenant.names)])].filter((name) => /\./.test(name) && !/^[\d.:]+$/.test(name)).slice(0, 60), rows = [];
      for (let i = 0; i < names.length; i += 6) rows.push(...await Promise.all(names.slice(i, i + 6).map((name) => liveCheck(name, pbxUrl.port))));
      return rows.filter((row) => row.reached && row.served && !row.problems.some((text) => /does not cover/.test(text))).map((row) => ({ host: row.host, daysLeft: row.served.daysLeft }));
    } });
    healthWatch.start();
  }
  // The trouble watch reads the PBX every minute and alerts when a trunk or phones go down.
  startPbxWatch({
    rules: (domain, extension) => watchList.rule(domain, extension),
    fast: () => watchList.fast(),
    quiet: () => watchList.quiet(),
    readPbx: async (operation, params) => {
      const data = await readPbx(operation, params);
      if (operation === "get_rest_domain_domain_registrations") { try { security.sawDevices(params.pathParams.domain, data); } catch (error) { audit("security_devices_not_read", { reason: String(error?.message || error).slice(0, 160) }); } }
      return data;
    },
    domains: async () => tenantNames((await callOperation("get_rest_system_domains", {})).data),
    onRecord: (event) => outages.add(event),
    onCalls: (domain, calls) => callQuality.add(domain, calls),
    onEvent: (event) => looks.handle(event),
    audit,
  });
  // For the AI app's alert debug tool: the chain from watch to phone, and a test alert on demand.
  // Tells a service somewhere else every minute that this server is looking after the PBX (heartbeat-v1.js).
  const outside = createHeartbeat({ db, audit, ownHost: (() => { try { return new URL(base).hostname; } catch { return ""; } })(), state: () => ({ watch: troubleNow(), pbxDown: healthIssues().some((item) => /not answering|refuses/.test(item.title)), lookedAt: healthWatch?.lookedAt(), alerts: alerts.view({ hours: 1, limit: 200 }).items }) });
  outside.start();
  setAlertDebug({
    statusNow: () => {
      const list = watchList.get(), t = troubleNow(), admins = adminIds();
      return {
        watch: { watching: t.watching, lastCheck: t.lastCheck, lastError: t.lastError, checks: t.checks ?? null, quietNow: Boolean(watchList.quiet()), speed: list.speed, sendTo: list.sendTo || "phone", summary: watchList.view().summary },
        phoneApp: { administrators: admins.length, devices: push.devices(admins) },
        email: (() => { try { const v = mail.view(); return { ready: Boolean(v.ready), troubleAlertsOn: v.alerts?.trouble === true }; } catch { return { ready: false }; } })(),
        openTrouble: t.open.length,
        outsideCheck: outside.view(),
      };
    },
    sendTest: async (actor) => {
      const list = watchList.get(), sendTo = list.sendTo || "phone", out = [];
      const event = { type: "test", id: "watch-test", title: "Test alert", domain: "" };
      if (sendTo !== "email") out.push(alerts.add({ event, channel: "phone", result: await push.testAlert(adminIds()), test: true }));
      if (sendTo !== "phone") {
        try { await mail.test(actor); out.push(alerts.add({ event, channel: "email", result: { outcome: "sent" }, test: true })); }
        catch (error) { out.push(alerts.add({ event, channel: "email", result: { outcome: "failed", reason: String(error?.message || error).slice(0, 200) }, test: true })); }
      }
      return { ok: out.every((r) => r.outcome === "sent"), results: out };
    },
  });
  const updates = createUpdates({ dataDir: dirname(auth.config.dbPath || "/var/lib/vodia-mcp/auth.db") });
  const desk = createApprovalDesk({ db, audit: deskAudit, publicBase: base, seedPermissions: true, whoIs });
  useApprovalDesk(desk);
  const briefing = createBriefing({ db, audit, send: sendAlert, sources: { trouble: troubleNow, outages: (days) => outages.view({ days }), security: (hours) => security.report({ hours }), reminders: () => reminders.open(), outside: outside.need, waiting: () => desk.waiting().map((item) => ({ title: item.view?.title })) } });
  briefing.start();

  const attempts = new Map();
  function limit(req, name, max) {
    const key = `${name}:${req.ip}`, time = now();
    if (attempts.size > 5000) attempts.clear();
    const recent = (attempts.get(key) || []).filter((at) => at > time - 900);
    if (recent.length >= max) throw new Problem(429, "Too many tries. Wait 15 minutes, then try again.");
    attempts.set(key, [...recent, time]);
  }
  const active = () => ({
    address: String(process.env.VODIA_URL || "").replace(/\/+$/, ""),
    username: process.env.VODIA_USER || "",
    password: process.env.VODIA_PASS || "",
  });
  let lastCheck = null;
  async function pbxState() {
    const login = active();
    const none = !login.address || !login.username || !login.password;
    const saved = loadProviderConnections().providers?.pbx || {};
    const restarting = Boolean(saved.credentialsVerifiedAt) &&
      (saved.baseUrl !== login.address || saved.apiUsername !== login.username || saved.apiPassword !== login.password);
    if (restarting) return { restarting, ok: false, address: saved.baseUrl, username: saved.apiUsername };
    if (none) return { restarting: false, ok: false, reason: null, message: "", address: login.address, username: login.username };
    // Cached for a minute so reloading the page cannot look like password guessing.
    if (!lastCheck || lastCheck.at < Date.now() - 60000) lastCheck = { at: Date.now(), ...(await checkPbx(login)) };
    const { at, ...result } = lastCheck;
    return { restarting, ...result, address: login.address, username: login.username };
  }
  function session(req) {
    const found = auth.getSession(req);
    const user = found?.user_id ? auth.getUser(found.user_id) : null;
    return user?.status === "active" ? { user, csrf: found.csrf_token, raw: found } : null;
  }
  function signIn(req, res, userId) {
    const old = auth.getSession(req);
    if (old) db.prepare("DELETE FROM browser_sessions WHERE session_hash=?").run(old.session_hash);
    return auth.createSession(res, userId);
  }
  const me = (user, csrf) => ({ csrf, email: user.email, name: user.display_name, admin: user.role === "admin", connectorUrl: `${base}/mcp`, version: CONNECTOR_VERSION, build: BUILD, apps: appsOf(user.id), signIn: extra.own(user.id) });
  // Which AI apps this person has connected, worked out from where each one signs in.
  const appsOf = (id) => {
    const rows = db.prepare("SELECT DISTINCT c.metadata_json AS data FROM tokens t JOIN oauth_clients c ON c.client_id=t.client_id WHERE t.user_id=? AND t.token_type='refresh' AND t.revoked_at IS NULL AND t.expires_at>?").all(id, now());
    const found = rows.map((row) => { try { const data = JSON.parse(row.data); return aiApp(data.redirect_uris[0])?.id || (/codex/i.test(data.client_name || "") ? "codex" : /claude/i.test(data.client_name || "") ? "claude" : "other"); } catch { return "other"; } });
    return [...new Set(found)];
  };

  const api = express.Router();
  const route = (method, path, access, work) => api[method](path, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    try {
      if (method === "post" && req.get("origin") !== new URL(base).origin) throw new Problem(403, "Open this page from its own address and try again.");
      const who = session(req);
      if (access !== "open") {
        if (!who) throw new Problem(401, "Please sign in.");
        if (method === "post" && req.get("x-setup-csrf") !== who.csrf) throw new Problem(403, "Refresh the page and try again.");
        if (access === "admin" && who.user.role !== "admin") throw new Problem(403, "Only an administrator can do this.");
      }
      const answer = await work(req, res, who);
      if (!res.headersSent) res.json(answer);
    } catch (error) {
      if (!(error instanceof Problem)) console.error("[vodia-mcp] setup request failed:", error?.message || error);
      res.status(error.status || 500).json({ error: error instanceof Problem ? error.message : "Something went wrong. Try again.", ...(error.reason ? { reason: error.reason } : {}), ...(error.more || {}) });
    }
  });
  const log = (event, who, details = {}) => audit(event, { actor: `user:${who.user.id}`, ...details });

  function makeLink({ kind, email, role = null, userId = null, who }) {
    const token = randomBytes(32).toString("base64url");
    db.prepare("DELETE FROM setup_links WHERE email=? AND used_at IS NULL").run(email);
    db.prepare("INSERT INTO setup_links (id,token_hash,kind,email,role,user_id,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
      .run(randomUUID(), sha(token), kind, email, role, userId, who.user.id, now(), now() + LINK_DAYS * 86400);
    // After "#" so the secret never reaches server logs.
    return { link: `${base}/join#${token}`, email, days: LINK_DAYS };
  }
  function openLink(token) {
    const row = db.prepare("SELECT * FROM setup_links WHERE token_hash=? AND used_at IS NULL AND expires_at>?").get(sha(token || ""), now());
    if (!row) throw new Problem(410, "This link has expired or was already used. Ask for a new one.");
    return row;
  }
  function person(id) {
    const user = auth.getUser(String(id));
    if (!user) throw new Problem(404, "That person no longer exists.");
    return user;
  }

  // Uses up an invite or password link and returns the account it belongs to.
  function acceptLink(token, password) {
    const row = openLink(token);
    let user;
    if (row.kind === "password") {
      if (person(row.user_id).status !== "active") throw new Problem(410, "This account is turned off.");
      user = auth.resetPassword(row.user_id, password);
      db.prepare("DELETE FROM setup_no_password WHERE user_id=?").run(user.id);
    } else {
      if (auth.listUsers().some((item) => item.email === row.email)) throw new Problem(409, "This email already has an account. Sign in instead.");
      user = auth.createUser({ email: row.email, displayName: row.email.split("@")[0], password, role: row.role });
    }
    db.prepare("UPDATE setup_links SET used_at=? WHERE id=?").run(now(), row.id);
    audit("setup_link_used", { actor: `user:${user.id}`, kind: row.kind });
    return user;
  }
  const extra = installSignIn(app, { auth, audit, route, limit, Problem, signIn, session, me, acceptLink, openLink });

  route("get", "/options", "open", () => extra.options());
  route("get", "/me", "user", (_req, _res, who) => me(who.user, who.csrf));
  route("post", "/login", "open", (req, res) => {
    limit(req, "login", 20);
    const user = auth.authenticate(req.body?.email, req.body?.password);
    if (!user) throw new Problem(401, "That email or password is not right. After 5 wrong tries, the account locks for 15 minutes.");
    return askForCode(user);
  });
  // The password was right. Nothing is signed in until the code from the authenticator app is right too.
  async function askForCode(user) {
    const started = await auth.secondFactor.start(user);
    throw Object.assign(new Problem(428, started.enroll ? "Set up your authenticator app." : "Enter the code from your authenticator app."), { reason: "code", more: started });
  }
  route("post", "/login/code", "open", (req, res) => {
    limit(req, "login", 20);
    let done;
    try { done = auth.finishSecondFactor(req.body?.ticket, req.body?.code); } catch (error) { throw new Problem(403, error.message); }
    audit("setup_second_factor_used", { actor: `user:${done.user.id}`, method: done.method, ...(done.recoveryCodes ? { enrolled: true } : {}) });
    let phone = null;
    // The phone app can send a new Face ID key along; it's saved only once the code was right.
    try { phone = extra.savePhoneKey(done.user.id, extra.checkPhoneKey(req.body?.phoneKey)); } catch { /* signing in matters more than Face ID */ }
    return { ...me(done.user, signIn(req, res, done.user.id).csrf_token), ...(done.recoveryCodes ? { recoveryCodes: done.recoveryCodes } : {}), ...(phone ? { phone } : {}) };
  });
  route("post", "/logout", "user", (_req, _res, who) => {
    db.prepare("DELETE FROM browser_sessions WHERE session_hash=?").run(who.raw.session_hash);
    return { ok: true };
  });
  route("get", "/state", "admin", async (_req, _res, who) => ({
    ...me(who.user, who.csrf),
    pbx: await pbxState(),
    sso: extra.settings(),
    changes: desk.changesOn(),
    permissions: permissionList(),
    noAskChanges: desk.noAsk("changes"),
    noAskChangesUntil: desk.goAheadUntil("changes"),
    freeMode: desk.freeMode(),
    server: approvalSnapshot(),
    waiting: desk.waiting().length,
    people: auth.listUsers().map((user) => ({ id: user.id, email: user.email, role: user.role, status: user.status, you: user.id === who.user.id, secondFactor: auth.secondFactor.enrolled(user.id) })),
    invites: db.prepare("SELECT id,email,role FROM setup_links WHERE kind='invite' AND used_at IS NULL AND expires_at>? ORDER BY email").all(now()),
  }));
  route("post", "/pbx", "admin", async (req, _res, who) => {
    limit(req, "pbx", 10);
    let address;
    try {
      const url = new URL(String(req.body?.address || "").trim());
      if (url.protocol !== "https:" || url.username || url.password) throw new Error();
      address = url.origin;
    } catch { throw new Problem(422, "The PBX address must start with https://"); }
    const username = String(req.body?.username || "").trim(), password = String(req.body?.password || "");
    if (!username || !password) throw new Problem(422, "Enter the username and password.");
    const result = await checkPbx({ address, username, password });
    if (!result.ok) throw Object.assign(new Problem(422, `${result.message} Nothing was saved.`), { reason: result.reason });
    saveProviderConnection("pbx", { baseUrl: address, apiUsername: username, apiPassword: password, credentialsVerifiedAt: new Date().toISOString() });
    log("setup_pbx_login_saved", who, { pbx: address });
    return { ok: true };
  });
  route("post", "/invites", "admin", (req, _res, who) => {
    const email = String(req.body?.email || "").trim().toLowerCase(), role = req.body?.role === "admin" ? "admin" : "viewer";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) throw new Problem(422, "Enter a valid email address.");
    if (auth.listUsers().some((user) => user.email === email)) throw new Problem(409, "That person already has an account.");
    extra.prove(req, who, `invite:${email}:${role}`);
    log("setup_invite_created", who, { email, role });
    return makeLink({ kind: "invite", email, role, who });
  });
  route("post", "/invites/:id/cancel", "admin", (req, _res, who) => {
    db.prepare("DELETE FROM setup_links WHERE id=? AND used_at IS NULL").run(req.params.id);
    log("setup_invite_cancelled", who, { invite_id: req.params.id });
    return { ok: true };
  });
  route("post", "/people/:id/password-link", "admin", (req, _res, who) => {
    const user = person(req.params.id);
    if (user.status !== "active") throw new Problem(409, "Turn this account on first.");
    extra.prove(req, who, `password-link:${user.id}`);
    log("setup_password_link_created", who, { user_id: user.id });
    return makeLink({ kind: "password", email: user.email, userId: user.id, who });
  });
  route("post", "/people/:id/second-factor-reset", "admin", (req, _res, who) => {
    const user = person(req.params.id);
    extra.prove(req, who, `second-factor-reset:${user.id}`);
    auth.resetSecondFactor(user.id);
    log("setup_second_factor_reset", who, { user_id: user.id });
    return { ok: true };
  });
  route("post", "/people/:id/access", "admin", (req, _res, who) => {
    const user = person(req.params.id);
    if (user.id === who.user.id) throw new Problem(409, "You cannot change your own access.");
    const access = String(req.body?.access || "");
    // Taking access away is always quick. Giving it needs proof.
    if (access !== "off" && access !== "viewer") extra.prove(req, who, `access:${user.id}:${access}`);
    if (access === "off") {
      auth.setUserStatus(user.id, "disabled");
      db.prepare("DELETE FROM setup_links WHERE user_id=? AND used_at IS NULL").run(user.id);
    } else if (access === "on") auth.setUserStatus(user.id, "active");
    else if (access === "viewer" || access === "admin") auth.setUserRole(user.id, access);
    else throw new Problem(422, "Choose what this person can do.");
    log("setup_access_changed", who, { user_id: user.id, access });
    return { ok: true };
  });
  // --- Changes an AI app asked for ---
  // Names who turned a switch on, by email, as it is right now.
  const byName = (by) => { const id = /^user:(.+)$/.exec(by || ""); const user = id && auth.listUsers().find((one) => one.id === id[1]); return user ? user.email : by === "timer" ? "the timer" : by === "server" ? "the server command line" : "the server settings"; };
  const shown = (item) => ({ id: item.id, seal: item.seal, view: { ...item.view, allowedBy: (item.view.allowedBy || []).map((sw) => ({ ...sw, ...permissionNow(sw.name), by: byName(permissionNow(sw.name).changedBy) })) }, who: item.who, app: item.app, asked: item.asked, until: item.until });
  const permissionNow = (name) => desk.permission(name);
  route("get", "/approvals", "admin", (req, _res, who) => {
    const one = req.query.id ? desk.get(req.query.id) : null;
    return { ...me(who.user, who.csrf), changes: desk.changesOn(), freeMode: desk.freeMode(), time: now(), waiting: desk.waiting().map(shown), ...(req.query.id ? { state: one?.state || "gone", ...(one?.state === "done" ? { result: String(one.result?.content?.[0]?.text || "").slice(0, 3000), failed: Boolean(one.result?.isError) } : {}) } : {}) };
  });
  route("post", "/approvals/decide", "admin", (req, _res, who) => {
    const id = String(req.body?.id || ""), seal = String(req.body?.seal || ""), yes = req.body?.yes === true;
    if (yes) {
      if (!desk.changesOn()) throw new Problem(409, "Changes are turned off.");
      extra.prove(req, who, `approve:${id}:${seal}`);
    }
    const item = desk.decide(id, seal, yes, `user:${who.user.id}`);
    if (!item) throw new Problem(409, "This request is no longer waiting. Nothing was changed.");
    // Approving applies it right here, so nobody has to go back to the AI app and say "approved".
    return { ok: true, applying: yes && desk.execute(item) };
  });
  // --- What AI apps may do: one switch per kind of risky change. ---
  const TIMERS = [15, 60, 240, 1440];
  function permissionList() {
    const states = desk.permissions();
    return Object.entries(PERMISSIONS).map(([name, item]) => {
      const state = states[name], by = /^user:(.+)$/.exec(state.changedBy || "");
      const person = by ? auth.listUsers().find((user) => user.id === by[1]) : null;
      return { name, title: item.title, covers: item.covers, on: state.on, until: state.until, noAsk: desk.noAsk(name), noAskUntil: desk.noAsk(name) ? desk.goAheadUntil(name) || null : null, changedAt: state.changedAt,
        changedBy: person ? person.email : state.changedBy === "timer" ? "the timer" : state.changedBy === "server" ? "the server command line" : state.changedBy || "server settings",
        allowedByProfile: profileAllows(name), profileNeeded: item.profile };
    });
  }
  route("get", "/permissions", "admin", (_req, _res, who) => ({ ...me(who.user, who.csrf), permissions: permissionList(), timers: TIMERS, server: approvalSnapshot() }));
  // "Don't ask me each time" for everyday changes or for one switch. Stopping asking needs proof; asking again does not.
  route("post", "/no-ask", "admin", (req, _res, who) => {
    const name = String(req.body?.name || ""), value = req.body?.noAsk === true;
    if (name !== "changes" && !PERMISSIONS[name]) throw new Problem(422, "Choose a switch.");
    if (value) {
      if (name === "changes" ? !desk.changesOn() : !desk.permission(name).on) throw new Problem(409, "Turn it on first.");
      extra.prove(req, who, `no-ask:${name}`);
    }
    desk.setNoAsk(name, value, `user:${who.user.id}`);
    log(value ? "setup_no_ask_on" : "setup_no_ask_off", who, { permission: name });
    return { ok: true, permissions: permissionList(), noAskChanges: desk.noAsk("changes") };
  });
  // One choice for everyday and sensitive changes: "Ask me first" or "Go ahead", with one timer.
  // Going ahead needs proof; asking again does not. It never touches the danger switches.
  const GO_AHEAD_TIMERS = [60, 1440, 10080];
  route("post", "/go-ahead", "admin", (req, _res, who) => {
    const on = req.body?.on === true;
    const minutes = req.body?.minutes == null || req.body.minutes === "" ? null : Number(req.body.minutes);
    if (on) {
      if (!desk.changesOn()) throw new Problem(409, "Turn changes on first.");
      if (minutes !== null && !GO_AHEAD_TIMERS.includes(minutes)) throw new Problem(422, "Choose how long it lasts.");
      extra.prove(req, who, `go-ahead:${minutes ?? "always"}`);
    }
    const by = `user:${who.user.id}`;
    desk.setNoAsk("changes", on, by, minutes);
    // Sensitive changes (forwarding, trunks, dial plans) follow the same choice, but only while their own switch is on.
    if (desk.permission("sensitive").on) desk.setNoAsk("sensitive", on, by, minutes);
    log(on ? "setup_go_ahead_on" : "setup_go_ahead_off", who, { minutes });
    return { ok: true, permissions: permissionList(), noAskChanges: desk.noAsk("changes"), noAskChangesUntil: desk.goAheadUntil("changes"), server: approvalSnapshot() };
  });
  // One button for "let the AI do its work": every kind of PBX change (everyday, sensitive, deletes,
  // tenant deletes, system-wide, software updates, tenants and DNS) runs with no approval link and no
  // card, for the time picked. Ends on its timer or on Stop, not on an update or restart. AWS still asks.
  const FREE_TIMERS = [15, 60, 240, 480];
  // Every kind but everyday changes: blocked until a person allows it again.
  const blockKinds = (by) => { for (const name of Object.keys(PERMISSIONS)) if (desk.permission(name).on) desk.setPermission(name, false, null, by); };
  route("post", "/work-freely", "admin", (req, _res, who) => {
    const on = req.body?.on === true, by = `user:${who.user.id}`;
    let covered = null;
    if (on) {
      const minutes = Number(req.body?.minutes);
      if (!FREE_TIMERS.includes(minutes)) throw new Problem(422, "Choose 15 minutes, 1 hour, 4 hours or 8 hours.");
      if (!profileAllows("sensitive")) throw new Problem(409, `The server settings do not allow sensitive changes. Set VODIA_ADMIN_PROFILE=${PERMISSIONS.sensitive.profile} on the server first.`);
      extra.prove(req, who, `work-freely:${minutes}`);
      // With changes off the page says everything is blocked, so nothing allowed before that may be left when free mode ends.
      if (!desk.changesOn()) blockKinds(by);
      covered = desk.startFree(minutes, by, profileAllows);
      log("setup_work_freely_on", who, { minutes, covers: covered.covers, skipped: covered.skipped });
    } else {
      desk.stopFree(by);
      log("setup_work_freely_off", who, {});
    }
    return { ok: true, permissions: permissionList(), noAskChanges: desk.noAsk("changes"), noAskChangesUntil: desk.goAheadUntil("changes"), freeMode: desk.freeMode(), skipped: covered?.skipped || [], server: approvalSnapshot() };
  });
  route("post", "/permissions", "admin", (req, _res, who) => {
    const name = String(req.body?.name || ""), on = req.body?.on === true;
    if (!PERMISSIONS[name]) throw new Problem(422, "Choose a switch.");
    let minutes = null;
    if (on) {
      if (!profileAllows(name)) throw new Problem(409, `The server settings do not allow this. Set VODIA_ADMIN_PROFILE=${PERMISSIONS[name].profile} on the server first.`);
      if (req.body?.minutes !== undefined && req.body?.minutes !== null) {
        minutes = Number(req.body.minutes);
        if (!TIMERS.includes(minutes)) throw new Problem(422, "Choose how long it stays on.");
      }
      // Turning a switch on needs a passkey or password. Turning it off is always quick.
      extra.prove(req, who, `permission:${name}:on:${minutes ?? "always"}`);
    }
    desk.setPermission(name, on, minutes, `user:${who.user.id}`);
    log(on ? "setup_permission_on" : "setup_permission_off", who, { permission: name, minutes });
    return { ok: true, permissions: permissionList(), server: approvalSnapshot() };
  });
  // --- The AI permissions page: one choice (look only, ask me first, work freely), and one level per kind of change. ---
  // "Work freely" itself is /work-freely above. Every step that allows less is instant; every step that allows more needs proof.
  const permissionAnswer = () => ({ ok: true, changes: desk.changesOn(), permissions: permissionList(), noAskChanges: desk.noAsk("changes"), noAskChangesUntil: desk.goAheadUntil("changes"), freeMode: desk.freeMode(), server: approvalSnapshot() });
  route("post", "/ai-mode", "admin", (req, _res, who) => {
    const mode = String(req.body?.mode || ""), by = `user:${who.user.id}`;
    if (mode !== "look" && mode !== "ask") throw new Problem(422, "Choose Look only or Ask me first.");
    if (mode === "ask" && !desk.changesOn()) extra.prove(req, who, "changes-on");
    // Free mode ends in both cases. Otherwise it would come back when changes are turned on again.
    if (desk.freeMode().on) desk.stopFree(by);
    if (mode === "look") { if (desk.changesOn()) desk.setChanges(false, by); }
    else {
      if (!desk.changesOn()) desk.setChanges(true, by);
      // Back to normal: everyday changes ask.
      if (desk.noAsk("changes")) desk.setNoAsk("changes", false, by);
    }
    blockKinds(by);
    log("setup_ai_permissions", who, { kind: mode === "look" ? "Look only" : "Ask me first, everything else blocked" });
    return permissionAnswer();
  });
  const LEVELS = ["block", "ask", "run"], LEVEL_TIMERS = [60, 240, 1440];
  const levelOf = (name) => name === "everyday" ? (desk.noAsk("changes") ? "run" : "ask") : !desk.permission(name).on ? "block" : desk.noAsk(name) ? "run" : "ask";
  route("post", "/permission-level", "admin", (req, _res, who) => {
    const name = String(req.body?.name || ""), level = String(req.body?.level || ""), by = `user:${who.user.id}`;
    if (name !== "everyday" && !Object.hasOwn(PERMISSIONS, name)) throw new Problem(422, "Choose a kind of change.");
    if (!LEVELS.includes(level)) throw new Problem(422, "Choose Blocked, Ask me first or Don't ask.");
    if (name === "everyday" && level === "block") throw new Problem(422, "To block everyday changes, choose Look only.");
    const minutes = req.body?.minutes == null || req.body.minutes === "" ? null : Number(req.body.minutes);
    if (minutes !== null && !LEVEL_TIMERS.includes(minutes)) throw new Problem(422, "Choose how long it lasts.");
    if (!desk.changesOn()) throw new Problem(409, "Choose Ask me first before changing these.");
    if (desk.freeMode().on) throw new Problem(409, "AI is working freely. Stop that first.");
    if (name === "sensitive" && level === "ask" && desk.noAsk("changes")) throw new Problem(409, "Sensitive settings follow everyday changes while those don't ask. Set everyday changes to Ask me first.");
    const before = levelOf(name);
    if (before === level) return permissionAnswer();
    if (LEVELS.indexOf(level) > LEVELS.indexOf(before)) {
      if (name !== "everyday" && !profileAllows(name)) throw new Problem(409, `The server settings do not allow this. Set VODIA_ADMIN_PROFILE=${PERMISSIONS[name].profile} on the server first.`);
      extra.prove(req, who, `permission-level:${name}:${level}:${minutes ?? "always"}`);
    }
    if (name === "everyday") desk.setNoAsk("changes", level === "run", by, minutes);
    else if (level === "block") desk.setPermission(name, false, null, by);
    else {
      // The time picked counts from now. A shorter time left from before must not end it early.
      const { until } = desk.permission(name), short = level === "run" && until && (minutes === null || until < Date.now() + minutes * 60_000);
      if (before === "block" || short) desk.setPermission(name, true, minutes, by);
      if (level === "run" || before === "run") desk.setNoAsk(name, level === "run", by, minutes);
    }
    log("setup_ai_permissions", who, { permission: name, kind: { block: "Blocked", ask: "Ask me first", run: "Don't ask" }[level], ...(minutes && LEVELS.indexOf(level) > LEVELS.indexOf(before) ? { minutes } : {}) });
    return permissionAnswer();
  });
  // The three dangerous switches together: one password or passkey turns them all on, for one shared timer. Off is instant.
  const DANGER = () => Object.keys(PERMISSIONS).filter((name) => name !== "sensitive");
  const ALL_TIMERS = [15, 60, 240], NO_ASK_TIMERS = [15, 60, 120, 240];
  route("post", "/permissions-all", "admin", (req, _res, who) => {
    const on = req.body?.on === true, names = DANGER();
    let minutes = null;
    if (on) {
      minutes = Number(req.body?.minutes);
      if (!ALL_TIMERS.includes(minutes)) throw new Problem(422, "Choose 15 minutes, 1 hour or 4 hours.");
      const blocked = names.filter((name) => !profileAllows(name));
      if (blocked.length) throw new Problem(409, `The server settings do not allow: ${blocked.map((name) => PERMISSIONS[name].title).join(", ")}. Nothing was turned on.`);
      extra.prove(req, who, `permissions-all:on:${minutes}`);
    }
    for (const name of names) desk.setPermission(name, on, minutes, `user:${who.user.id}`);
    log(on ? "setup_permissions_all_on" : "setup_permissions_all_off", who, { permissions: names, minutes });
    return { ok: true, permissions: permissionList(), server: approvalSnapshot() };
  });
  // The three "Ask me on the approval page" boxes together. Asking again is instant; stopping the asking needs proof, once.
  route("post", "/no-ask-all", "admin", (req, _res, who) => {
    const value = req.body?.noAsk === true, names = DANGER();
    let minutes = null;
    if (value) {
      minutes = Number(req.body?.minutes);
      if (!NO_ASK_TIMERS.includes(minutes)) throw new Problem(422, "Choose 15 minutes, 1 hour, 2 hours or 4 hours.");
      const off = names.filter((name) => !desk.permission(name).on);
      if (off.length) throw new Problem(409, `Turn these on first: ${off.map((name) => PERMISSIONS[name].title).join(", ")}. Nothing was changed.`);
      extra.prove(req, who, `no-ask-all:${minutes}`);
    }
    for (const name of names) desk.setNoAsk(name, value, `user:${who.user.id}`, minutes);
    log(value ? "setup_no_ask_all_on" : "setup_no_ask_all_off", who, { permissions: names, minutes });
    return { ok: true, permissions: permissionList(), server: approvalSnapshot() };
  });
  // Email alerts. Saving changes where alerts go, so it needs proof, like turning a switch on. Sending a test does not.
  route("get", "/email", "admin", (_req, _res, who) => ({ ...me(who.user, who.csrf), email: mail.view() }));
  route("post", "/email", "admin", (req, _res, who) => {
    extra.prove(req, who, "email-save");
    try { return { ok: true, email: mail.save(req.body || {}, `user:${who.user.id}`) }; } catch (error) { throw error instanceof EmailProblem ? new Problem(422, error.message) : error; }
  });
  route("post", "/email/test", "admin", async (req, _res, who) => {
    limit(req, "email-test", 10);
    try { return { ...(await mail.test(`user:${who.user.id}`)) }; } catch (error) { throw error instanceof EmailProblem ? new Problem(422, error.message) : error; }
  });
  // Watch list: which phones raise an alert and how long they may be gone. Saving can switch alerts off for a
  // phone, so it needs proof, like the email settings. AI apps can only read it.
  route("get", "/watch-list", "admin", (_req, _res, who) => ({ ...me(who.user, who.csrf), watchList: watchList.view(), phones: push.count(who.user.id) }));
  route("get", "/outages", "admin", (req) => outages.view({ days: Math.min(90, Math.max(1, Math.round(Number(req.query?.days)) || 1)) }));
  // The outside check. Its address is a secret, so it goes in and never comes out again.
  const checked = async (work) => { try { return await work(); } catch (error) { throw error instanceof HeartbeatProblem ? new Problem(422, error.message) : error; } };
  route("get", "/outside-check", "admin", () => outside.view());
  route("post", "/outside-check", "admin", (req, _res, who) => { limit(req, "outside-check", 20); extra.prove(req, who, "outside-check-save"); return checked(() => outside.save(req.body?.address, who.user.email)); });
  route("post", "/outside-check/remove", "admin", (req, _res, who) => { extra.prove(req, who, "outside-check-remove"); return outside.remove(who.user.email); });
  route("post", "/outside-check/test", "admin", (req, _res, who) => { limit(req, "outside-check-test", 10); extra.prove(req, who, "outside-check-test"); return checked(() => outside.pause(who.user.email)); });
  // The morning briefing: when it goes out, what it says now, and one to try.
  const briefed = async (work) => { try { return await work(); } catch (error) { throw error instanceof BriefingProblem ? new Problem(422, error.message) : error; } };
  route("get", "/briefing", "admin", () => ({ settings: briefing.view(), now: briefing.build() }));
  route("post", "/briefing", "admin", (req, _res, who) => { limit(req, "briefing", 60); return briefed(() => briefing.save(req.body || {}, who.user.email)); });
  route("post", "/briefing/send", "admin", (req, _res, who) => { limit(req, "briefing-send", 10); return briefed(() => briefing.sendNow(who.user.email)); });
  // Reminders. They change nothing on the PBX, so they need no extra proof.
  const reminded = (work) => { try { return work(); } catch (error) { throw error instanceof ReminderProblem ? new Problem(422, error.message) : error; } };
  route("get", "/reminders", "admin", () => reminders.view());
  route("post", "/reminders", "admin", (req, _res, who) => { limit(req, "reminder", 60); const b = req.body || {}; return reminded(() => reminders.add({ title: b.title, note: b.note, check: b.check, at: b.at, everyHours: b.everyHours, untilOk: b.untilOk === true }, { id: who.user.id, name: who.user.email })); });
  route("post", "/reminders/change", "admin", (req, _res, who) => { const b = req.body || {}, by = who.user.email; return reminded(() => b.action === "done" ? reminders.close(b.id, "done", by) : b.action === "delete" ? reminders.close(b.id, "deleted", by) : b.action === "move" ? reminders.snooze(b.id, { inMinutes: Number(b.minutes) }, by) : (() => { throw new ReminderProblem("Unknown action."); })()); });
  // Security: blocked addresses, web sign-ins and devices abroad. Saving can switch alerts off, so it needs proof too.
  route("get", "/security", "admin", (req) => security.report({ hours: Math.min(2160, Math.max(1, Math.round(Number(req.query?.hours)) || 24)) }));
  route("get", "/security/address", "admin", async (req) => { try { return await security.investigate(req.query?.ip); } catch (error) { throw error instanceof SecurityProblem ? new Problem(422, error.message) : error; } });
  // The AbuseIPDB and DB-IP keys for the threat check. Typed here, checked at the service, never shown again.
  // Blocking a stranger by hand, and taking it off. Who uses the address is checked on the PBX first (block-address-v1.js).
  const onAccessList = async (who, name, work) => {
    try { return await byPerson(who.user.email, name, work); }
    catch (error) { throw error instanceof BlockProblem ? new Problem(422, error.message) : error instanceof NotApproved ? new Problem(409, "Changes are turned off on this server. Turn them on under AI permissions first.") : new Problem(502, String(error?.message || "The PBX did not take it.").slice(0, 200)); }
  };
  const target = (value) => { try { return readTarget(value); } catch (error) { throw new Problem(422, error.message); } };
  route("post", "/security/block", "admin", async (req, _res, who) => {
    limit(req, "address-block", 60); const ip = target(req.body?.ip), reason = String(req.body?.reason || "").slice(0, 80);
    if (ip === String(req.ip || "").replace(/^::ffff:/, "")) throw new Problem(422, `${ip} is your own address. Blocking it would lock you out.`);
    const [state] = await onAccessList(who, "setup_address_check", () => blocker.check([ip]));
    if (state.state !== "free") throw new Problem(422, state.state === "used" ? `${ip} is in use by ${state.why}, so it was not blocked.` : `${ip} is blocked already.`);
    extra.prove(req, who, `address-block:${ip}`);
    const [done] = await onAccessList(who, "setup_address_block", () => blocker.block([ip], reason)); log("setup_address_block", who, { ip, state: done.state, why: done.why || "", reason });
    if (done.state !== "blocked") throw new Problem(502, `${STATE_TEXT[done.state]}: ${done.why}.`);
    return done;
  });
  route("post", "/security/unblock", "admin", async (req, _res, who) => {
    limit(req, "address-block", 60); const ip = target(req.body?.ip); extra.prove(req, who, `address-unblock:${ip}`);
    const done = await onAccessList(who, "setup_address_unblock", () => blocker.unblock(ip)); log("setup_address_unblock", who, { ip }); return done;
  });
  route("get", "/security/threat", "admin", () => threats.status());
  route("post", "/security/threat", "admin", async (req, _res, who) => {
    limit(req, "threat-key", 10); extra.prove(req, who, "threat-key-save");
    try { const status = await threats.save(String(req.body?.source || ""), req.body?.key, who.user.email); threats.catchUp(security.suspects()).catch(() => {}); return status; } catch (error) { throw error instanceof ThreatProblem ? new Problem(422, error.message) : error; }
  });
  route("post", "/security/threat/remove", "admin", (req, _res, who) => { extra.prove(req, who, "threat-key-remove"); try { return threats.remove(String(req.body?.source || ""), who.user.email); } catch (error) { throw error instanceof ThreatProblem ? new Problem(422, error.message) : error; } });
  route("post", "/security/settings", "admin", (req, _res, who) => {
    extra.prove(req, who, "security-settings-save");
    try { return { ok: true, settings: security.save(req.body || {}, `user:${who.user.id}`) }; } catch (error) { throw error instanceof SecurityProblem ? new Problem(422, error.message) : error; }
  });
  route("post", "/watch-list", "admin", (req, _res, who) => {
    extra.prove(req, who, "watch-list-save");
    try { return { ok: true, watchList: watchList.save(req.body || {}, `user:${who.user.id}`) }; } catch (error) { throw error instanceof WatchListProblem ? new Problem(422, error.message) : error; }
  });
  // Opens the AWS / Microsoft 365 / Cloudflare page for 15 minutes without the key from the command line.
  // Only a signed-in person who proves it with a passkey or password gets in, so an AI app cannot do this.
  route("post", "/connections/unlock", "admin", async (req, res, who) => {
    extra.prove(req, who, "connections-unlock");
    limit(req, "connections-unlock", 10);
    const keyFile = process.env.VODIA_ADMIN_CONNECTIONS_KEY_FILE || "/var/lib/vodia-mcp/admin-connections.key";
    const port = Number(process.env.VODIA_ADMIN_CONNECTIONS_PORT || 3112), host = process.env.VODIA_ADMIN_CONNECTIONS_HOST || "127.0.0.1";
    let key;
    try { key = readFileSync(keyFile, "utf8").trim(); } catch { throw new Problem(503, "The connections page is not set up on this server."); }
    let reply;
    try { reply = await fetch(`http://${host}:${port}/admin-connections-api/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ key, minutes: 15 }) }); } catch { throw new Problem(503, "The connections page is not running. Try again in a minute."); }
    const cookie = reply.headers.get("set-cookie");
    if (!reply.ok || !cookie) throw new Problem(502, "The connections page did not open. Nothing was changed.");
    res.setHeader("Set-Cookie", cookie);
    log("admin_connections_unlocked", who, { minutes: 15 });
    return { ok: true, minutes: 15 };
  });
  // History: who changed what, from this server's own audit log. Reads are left out. Administrators only.
  const GROUPS = {
    changes: CHANGE_EVENTS,
    approvals: /^(change_approval_requested|change_approved|change_denied|change_rejected|change_applying_from_page|change_approval_used)$/,
    plans: /^(plan_.*|change_planned)$/,
    setup: /^(setup_.*|permission_.*|go_ahead_.*|personal_access_token_.*|oauth_user_.*|oauth_client_grant_revoked|learned_operation_.*|email_settings_saved|cloudflare_integration_.*|forgot_password_asked|admin_connections_unlocked|.*approve_learned.*|disable_learned_operation)$/,
  };
  const wordsOf = (tool) => String(tool).replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase());
  const lineOf = (event) => {
    const d = event.details || {}, actor = typeof d.actor === "string" ? whoIs(d.actor) : "";
    const parts = [d.title, d.where && `on ${d.where}`, d.reason, d.permission && `switch ${d.permission}`, d.kind, d.minutes && `${d.minutes} minutes`].filter((part) => typeof part === "string" || typeof part === "number").map((part) => String(part).slice(0, 200));
    return { at: event.timestamp, what: wordsOf(event.tool), detail: parts.join(" · "), who: actor || (typeof d.actor === "string" ? d.actor.slice(0, 80) : ""), failed: d.failed === true || /failed/.test(event.tool), changeId: d.change_id ? String(d.change_id).slice(0, 60) : "" };
  };
  route("get", "/history", "admin", (req) => {
    const group = String(req.query?.group || "changes"), match = GROUPS[group] || GROUPS.changes;
    const find = String(req.query?.find || "").trim().toLowerCase().slice(0, 100);
    const days = Math.min(365, Math.max(1, Number(req.query?.days) || 30)), since = Date.now() - days * 86_400_000;
    // Home only wants the newest few, so it reads the end of the log first, and more only when they are not in there.
    const few = Math.min(500, Math.max(0, Math.floor(Number(req.query?.limit)) || 0));
    const file = process.env.VODIA_AUDIT_LOG;
    if (!file || !existsSync(file)) return { items: [], enabled: false, group, days };
    const look = (megabytes) => {
      const size = statSync(file).size, from = Math.max(0, size - megabytes * 1024 * 1024), fd = openSync(file, "r");
      let text = "";
      try { const buffer = Buffer.alloc(size - from); readSync(fd, buffer, 0, buffer.length, from); text = buffer.toString("utf8"); } finally { closeSync(fd); }
      // First pass: who asked and who approved each change, so every row can say so.
      const events = [], approver = new Map(), asker = new Map(), shown = new Set();
      for (const line of text.split("\n").slice(from ? 1 : 0)) {
        let event; try { event = JSON.parse(line); } catch { continue; }
        if (!event?.tool) continue;
        events.push(event);
        const d = event.details || {}, key = String(d.change_id || d.request_id || "");
        if (!key) continue;
        if (event.tool === "change_approved" && typeof d.actor === "string") approver.set(key, whoIs(d.actor));
        if (event.tool === "change_approval_requested" && typeof d.actor === "string") asker.set(key, d.actor);
        if (event.tool === "change_applied_from_page" || event.tool === "change_done_without_asking") shown.add(String(d.change_id || ""));
      }
      const items = [];
      for (const event of events) {
        if (!match.test(event.tool) || Date.parse(event.timestamp) < since) continue;
        const d = event.details || {};
        // The tool's own "applied" line repeats the page's line for the same change.
        if (event.tool !== "change_applied_from_page" && event.tool !== "change_done_without_asking" && /_applied$/.test(event.tool) && shown.has(String(d.change_id || ""))) continue;
        const item = lineOf(event), key = String(d.change_id || d.request_id || "");
        if (!item.who && approver.get(key)) item.who = approver.get(key);
        item.approvedBy = event.tool === "change_done_without_asking" ? "" : (approver.get(key) || (event.tool === "change_applied_from_page" ? item.who : ""));
        const askedBy = String(d.requested_by || asker.get(key) || (event.tool === "change_done_without_asking" ? d.actor : "") || "");
        item.askedBy = String((askedBy && whoIs(askedBy)) || askedBy).slice(0, 80);
        item.pbxUser = typeof d.pbx_user === "string" ? d.pbx_user.slice(0, 80) : "";
        if (find && !`${item.what} ${item.detail} ${item.who} ${item.approvedBy} ${item.askedBy} ${item.pbxUser} ${item.changeId}`.toLowerCase().includes(find)) continue;
        items.push(item);
      }
      return { items: items.reverse().slice(0, few || 500), enabled: true, group, days, truncated: Boolean(from) };
    };
    const end = few ? look(2) : null;
    return end && (end.items.length >= few || !end.truncated) ? end : look(16);
  });
  route("post", "/changes", "admin", (req, _res, who) => {
    const on = req.body?.on === true;
    if (on) extra.prove(req, who, "changes-on");
    desk.setChanges(on, `user:${who.user.id}`);
    return { ok: true, changes: on };
  });
  // --- Calls: the list, one call, and its capture (PCAP file). They show who called whom and can hold the sound of a call, so administrators only. ---
  async function pbxRead(operation, params) {
    const login = active();
    if (!login.address || !login.username || !login.password) throw new Problem(409, "Connect your PBX on the setup page first.");
    try { return (await callOperation(operation, params)).data; } catch { throw new Problem(502, "The PBX did not answer. Try again."); }
  }
  async function tenant(value) {
    const names = tenantNames(await pbxRead("get_rest_system_domains", {}));
    const wanted = String(value || "").trim().toLowerCase();
    if (wanted && !names.includes(wanted)) throw new Problem(404, "That tenant is not on this PBX.");
    return { names, domain: wanted || names[0] || "" };
  }
  // How many changes were made and how calls sounded, per day, week or month.
  let readChanges = null;
  route("get", "/trends", "admin", async (req) => {
    const file = process.env.VODIA_AUDIT_LOG;
    if (file) readChanges ??= createChangeReader(file);
    // The list of tenants comes from the PBX. When it does not answer, the graphs still work with the tenants already known here.
    const domains = await tenant().then((found) => found.names).catch(() => callQuality.tenants(0).map((row) => row.domain).sort()), domain = String(req.query?.domain || "").trim().toLowerCase();
    if (domain && !domains.includes(domain)) throw new Problem(404, "That tenant is not on this PBX.");
    return { enabled: Boolean(file), watching: Boolean(troubleNow().watching), domains, ...trends({ domain, by: String(req.query?.by || "day"), zone: req.query?.zone, changes: file ? await readChanges() : [], quality: callQuality }) };
  });
  // The PBX at a glance for the Home page. Kept for 30 seconds, and read once however many people open the page.
  let glance = null;
  route("get", "/overview", "admin", async () => {
    if (!glance || glance.until < Date.now()) {
      const reading = { until: Date.now() + 30_000 };
      reading.work = (async () => {
        const names = tenantNames(await pbxRead("get_rest_system_domains", {})), trouble = troubleNow();
        const seen = await buildOverview({ readPbx: pbxRead, domains: async () => names, trouble });
        const tile = (label) => seen.tiles.find((item) => item.label === label) || {}, version = tile("PBX version").value;
        // Reads that fail inside the overview are left out there. Without a version nothing answered, so say that instead of showing zeros.
        if (!version || version === "?") throw new Problem(502, "The PBX did not answer. Try again.");
        const sum = (key) => { const known = seen.tenants.filter((item) => item[key] !== null); return known.length ? known.reduce((total, item) => total + item[key], 0) : null; };
        return { at: seen.at, version, phones: sum("registered"), trunksUp: sum("trunksUp"), trunksDown: sum("trunksDown"), calls: tile("Calls now").value, disk: tile("Disk").value,
          tenants: names.length, counted: seen.tenants.length, unread: seen.tenants.filter((item) => item.registered === null || item.trunksUp === null).length, attention: seen.attention.map(({ level, text, detail }) => ({ level, text, detail: detail || "" })), watching: Boolean(trouble.watching) };
      })();
      reading.work.catch(() => { if (glance === reading) glance = null; });
      glance = reading;
    }
    return { ...(await glance.work), quality: lastDay(callQuality) };
  });
  route("get", "/calls", "admin", async (req, _res, who) => {
    const { names, domain } = await tenant(req.query.domain), page = Math.max(1, Math.min(1000, Math.floor(Number(req.query.page)) || 1));
    const rows = domain ? await pbxRead("get_rest_domain_domain_cdrs_1", { pathParams: { domain }, queryParams: { page, size: 200 } }) : [];
    const list = Array.isArray(rows) ? rows : [];
    return { ...me(who.user, who.csrf), domains: names, domain, page, read: list.length, more: list.length === 200,
      calls: list.map((row) => ({ id: String(row.id), from: String(row.from || ""), to: String(row.to || ""), start: Number(row.start) || 0, talked: row.connect ? Math.max(0, Number(row.end) - Number(row.connect)) || 0 : 0, answered: Boolean(row.connect), trunks: (Array.isArray(row.trunks) ? row.trunks : []).map(String), pcap: row.pcap === true || row.pcap === "true" })) };
  });
  // One call by its record number or its SIP Call-ID.
  route("get", "/calls/one", "admin", async (req, _res, who) => {
    limit(req, "call", 120);
    const { names, domain } = await tenant(req.query.domain), call = String(req.query.call || "").trim();
    if (!domain || !call || call.length > 256) throw new Problem(422, "Choose a call.");
    const gone = () => new Problem(404, "This call is not on the PBX. It may have been deleted, or it belongs to another tenant.");
    const id = await resolveCallRecordId({ domain, callId: call, fetchPage: ({ page, size }) => pbxRead("get_rest_domain_domain_cdrs_1", { pathParams: { domain }, queryParams: { page, size } }) }).catch((error) => { throw error instanceof Problem ? error : gone(); });
    const data = await pbxRead("get_rest_domain_domain_cdr", { pathParams: { domain }, queryParams: { id } }), record = Array.isArray(data) ? data[0] : data;
    // The number alone could point at another tenant's call, so the record itself has to say it is this tenant's.
    if (!record || typeof record !== "object" || !record.start || (record.domain && String(record.domain).toLowerCase() !== domain)) throw gone();
    log("call_opened", who, { domain, call_id: id });
    return { ...me(who.user, who.csrf), domains: names, domain, id, pcap: record.pcap === true || record.pcap === "true", call: readCallRecord(record) };
  });
  // Where does a problem come from? Without a phone every phone of the tenant is compared. The AI app's diagnosis card uses the same check.
  route("get", "/find", "admin", async (req, _res, who) => {
    if (!req.query.domain) return { domains: (await tenant()).names };
    limit(req, "find", 30);
    const { names, domain } = await tenant(req.query.domain), phone = String(req.query.phone || "").trim(), symptom = String(req.query.symptom || "bad_quality");
    if (phone && !/^[\w.+*#-]{1,32}$/.test(phone)) throw new Problem(422, "Type the extension number of the phone, for example 204.");
    if (!Object.hasOwn(SYMPTOMS, symptom)) throw new Problem(422, "Choose what is wrong.");
    log("problem_checked", who, { domain, extension: phone, symptom });
    if (!phone) return { domains: names, ...redactSensitive(await checkTenant({ domain, read: pbxRead })) };
    const { registrations, history, calls, ...found } = await checkPhone({ domain, extension: phone, symptom, read: pbxRead, readPcap: async (id) => (await retrieveCallPcap({ domain, callId: id, callOperation })).buffer });
    // Nothing at all was read: say that, instead of "no problem found".
    if (!found.sources.length) throw new Problem(502, "The PBX did not answer. Try again.");
    return { domains: names, ...redactSensitive({ ...found, looked: calls.length }) };
  });
  route("get", "/captures/file", "admin", async (req, res, who) => {
    limit(req, "pcap", 60);
    const { domain } = await tenant(req.query.domain), call = String(req.query.call || "").trim();
    if (!domain || !call || call.length > 256) throw new Problem(422, "Choose a call.");
    let file;
    try { file = (await retrieveCallPcap({ domain, callId: call, callOperation })).buffer; }
    catch (error) { throw new Problem(404, /exceeds|too large|limit/i.test(error?.message || "") ? "This capture is too big to download here. Download it on the PBX." : "The PBX has no capture for this call. It may have been deleted."); }
    // Only a real capture file is passed on, never an error page from the PBX.
    if (!["d4c3b2a1", "a1b2c3d4", "4d3cb2a1", "a1b23c4d", "0a0d0d0a"].includes(file.subarray(0, 4).toString("hex"))) throw new Problem(404, "The PBX has no capture for this call. It may have been deleted.");
    log("call_capture_downloaded", who, { domain, call_id: call, bytes: file.length });
    res.setHeader("Content-Type", "application/vnd.tcpdump.pcap");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Disposition", `attachment; filename="call-${call.replace(/[^\w.-]+/g, "_").slice(0, 80)}.pcap"`);
    res.send(file);
  });
  // "Forgot password": mails the person a one-time link that works for 15 minutes. The link only lets them choose a new password;
  // the authenticator code is still asked for afterwards. The answer is always the same, so nobody can use this to find out who has an account.
  const FORGOT_MINUTES = 15;
  route("post", "/forgot", "open", (req) => {
    limit(req, "forgot", 5);
    const email = String(req.body?.email || "").trim().toLowerCase();
    const reply = { ok: true, minutes: FORGOT_MINUTES };
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return reply;
    const user = auth.listUsers().find((item) => item.email === email);
    if (!user || user.status !== "active") { audit("forgot_password_asked", { known: false }); return reply; }
    // One link a minute per person, so this cannot be used to flood an inbox.
    if (db.prepare("SELECT 1 FROM setup_links WHERE email=? AND created_by='forgot' AND created_at>?").get(email, now() - 60)) return reply;
    const token = randomBytes(32).toString("base64url");
    db.prepare("DELETE FROM setup_links WHERE email=? AND created_by='forgot' AND used_at IS NULL").run(email);
    db.prepare("INSERT INTO setup_links (id,token_hash,kind,email,role,user_id,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?)")
      .run(randomUUID(), sha(token), "password", email, null, user.id, "forgot", now(), now() + FORGOT_MINUTES * 60);
    const link = `${base}/join#${token}`;
    // Not awaited, so the answer takes the same time whether or not the email goes out.
    mail.sendTo(email, "[Vodia MCP] Choose a new password",
      `Someone asked to reset the Vodia MCP password for this email address.\n\nOpen this link within ${FORGOT_MINUTES} minutes to choose a new password:\n${link}\n\nIt works once. You will still be asked for your authenticator code.\nIf this was not you, ignore this email. Nothing has changed.`,
      renderEmail({ tone: "info", heading: "Choose a new password", lead: `Open the link within ${FORGOT_MINUTES} minutes. It works once, and you will still be asked for your authenticator code. If this was not you, ignore this email.`, rows: [["Link", link], ["Server", base]], footer: "" }))
      .then((sent) => audit("forgot_password_asked", { known: true, sent })).catch(() => {});
    return reply;
  });
  route("post", "/join/check", "open", (req) => {
    limit(req, "join", 30);
    const row = openLink(req.body?.token);
    return { kind: row.kind, email: row.email, owner: row.kind === "invite" && row.created_by === "server", from: auth.getUser(row.created_by)?.display_name || "Your administrator" };
  });
  route("post", "/join/accept", "open", (req, res) => {
    limit(req, "join", 30);
    const password = String(req.body?.password || "");
    openLink(req.body?.token);
    if (password.length < 12) throw new Problem(422, "Use at least 12 characters.");
    const user = acceptLink(req.body?.token, password);
    return askForCode(user);
  });
  // Feature requests and bug reports from the setup page, sent through this server's own mail settings.
  const FEEDBACK_TO = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(process.env.VODIA_MCP_FEEDBACK_TO || "") ? process.env.VODIA_MCP_FEEDBACK_TO : "hc@vodia.com";
  route("post", "/feedback", "signed-in", async (req, _res, who) => {
    limit(req, "feedback", 5);
    const kind = req.body?.kind === "bug" ? "Bug" : "Feature request";
    const clean = (value, max) => String(value || "").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "").trim().slice(0, max);
    const title = clean(req.body?.title, 120).replace(/\s+/g, " "), details = clean(req.body?.details, 5000);
    if (title.length < 3 || details.length < 10) throw new Problem(422, "Add a short title and a few words about it.");
    const text = `${kind} from the Vodia MCP setup page\n\nFrom: ${who.user.email}\nServer: ${base}\nVersion: ${CONNECTOR_VERSION}${BUILD ? ` (${BUILD})` : ""}\n\n${title}\n\n${details}\n`;
    // The debug report from the person's device, plus the server's own state. Hidden values are hidden again here.
    let attachments = [];
    if (req.body?.debug && typeof req.body.debug === "object") {
      const status = (() => { try { return updates.status(); } catch { return {}; } })();
      const report = redactSensitive({ device: req.body.debug, server: { address: base, version: CONNECTOR_VERSION, build: BUILD, node: process.version, uptimeMinutes: Math.round(process.uptime() / 60), pbxConnected: Boolean(process.env.VODIA_URL && process.env.VODIA_USER), lastUpdate: status.last || null, updateLog: String(status.log || "").slice(-4000) } });
      const json = JSON.stringify(report, null, 2);
      if (json.length > 200_000) throw new Problem(413, "The debug report is too big. Send without it, or copy it instead.");
      attachments = [{ filename: `vodia-mcp-debug-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`, content: json, contentType: "application/json" }];
    }
    const sent = await mail.sendTo(FEEDBACK_TO, `[Vodia MCP] ${kind}: ${title}`, text + (attachments.length ? "\nA debug report is attached.\n" : ""), undefined, attachments);
    log("setup_feedback_sent", who, { kind, title, sent });
    if (!sent) throw Object.assign(new Problem(409, "This server can't send email yet. Set it up under Alerts, or use the GitHub link below."), { more: { github: true } });
    return { ok: true };
  });
  // Sign in a phone from a computer that is already signed in, like signing in to a TV:
  // the phone shows a short code, the person types it on the computer and confirms with their passkey or password.
  db.exec(`CREATE TABLE IF NOT EXISTS device_pairings (code_hash TEXT PRIMARY KEY, poll_hash TEXT NOT NULL UNIQUE, user_id TEXT, approved_by TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER)`);
  // The phone app can bring a Face ID key; it's saved for the person who approves the phone.
  if (!db.prepare("SELECT 1 FROM pragma_table_info('device_pairings') WHERE name='phone_key'").get()) db.exec("ALTER TABLE device_pairings ADD COLUMN phone_key TEXT");
  const PAIR_LETTERS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const pairCode = () => { const bytes = randomBytes(8); return [...bytes].map((b) => PAIR_LETTERS[b % PAIR_LETTERS.length]).join("").replace(/^(.{4})/, "$1-"); };
  const normalCode = (value) => String(value || "").toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/^(.{4})/, "$1-");
  route("post", "/pair/start", "open", (req) => {
    limit(req, "pair-start", 20);
    db.prepare("DELETE FROM device_pairings WHERE expires_at<?").run(now());
    const code = pairCode(), poll = randomBytes(24).toString("base64url"), phoneKey = extra.checkPhoneKey(req.body?.phoneKey);
    db.prepare("INSERT INTO device_pairings (code_hash,poll_hash,created_at,expires_at,phone_key) VALUES (?,?,?,?,?)").run(sha(code), sha(poll), now(), now() + 300, phoneKey ? JSON.stringify(phoneKey) : null);
    return { code, poll, seconds: 300 };
  });
  route("post", "/pair/approve", "signed-in", (req, _res, who) => {
    limit(req, "pair-approve", 10);
    const code = normalCode(req.body?.code);
    if (!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)) throw new Problem(422, "Type the 8-character code shown on the phone.");
    const row = db.prepare("SELECT * FROM device_pairings WHERE code_hash=?").get(sha(code));
    if (!row || row.expires_at < now() || row.used_at || row.user_id) throw new Problem(404, "That code isn't valid any more. Ask the phone for a new one.");
    extra.prove(req, who, `pair:${code}`);
    db.prepare("UPDATE device_pairings SET user_id=?, approved_by=? WHERE code_hash=? AND user_id IS NULL").run(who.user.id, who.user.email, sha(code));
    log("setup_phone_paired", who, {});
    return { ok: true };
  });
  route("post", "/pair/poll", "open", (req, res) => {
    limit(req, "pair-poll", 400);
    const row = db.prepare("SELECT * FROM device_pairings WHERE poll_hash=?").get(sha(String(req.body?.poll || "")));
    if (!row || row.expires_at < now() || row.used_at) throw new Problem(410, "This code ran out. Start again.");
    if (!row.user_id) return { waiting: true };
    const user = auth.getUser(row.user_id);
    if (user?.status !== "active") throw new Problem(403, "This account is turned off.");
    db.prepare("UPDATE device_pairings SET used_at=? WHERE poll_hash=?").run(now(), row.poll_hash);
    audit("setup_signed_in", { actor: `user:${user.id}`, method: "paired phone" });
    let phone = null;
    try { phone = row.phone_key ? extra.savePhoneKey(user.id, JSON.parse(row.phone_key)) : null; } catch { /* signing in matters more than Face ID */ }
    return { ...me(user, signIn(req, res, user.id).csrf_token), ...(phone ? { phone } : {}) };
  });
  // Phone notifications: only for administrators, who are the people who approve changes.
  route("get", "/push", "admin", (_req, _res, who) => ({ key: push.publicKey, devices: push.count(who.user.id) }));
  route("post", "/push/subscribe", "admin", (req, _res, who) => {
    try { push.subscribe(who.user.id, req.body?.subscription); } catch (error) { throw new Problem(error.status || 422, error.message); }
    log("setup_push_on", who);
    return { ok: true, devices: push.count(who.user.id) };
  });
  route("post", "/push/unsubscribe", "admin", (req, _res, who) => { push.unsubscribe(who.user.id, req.body?.endpoint); return { ok: true, devices: push.count(who.user.id) }; });
  route("post", "/push/test", "admin", async (req, _res, who) => { limit(req, "push-test", 10); return { sent: await push.test(who.user.id) }; });
  // AI provider keys for voice agents. Typed here, never shown again, and never sent to the AI app.
  route("get", "/ai-keys", "admin", () => ({ keys: aiKeyStatus(), tenants: tenantAiKeys() }));
  route("post", "/ai-keys", "admin", (req, _res, who) => {
    limit(req, "ai-keys", 20);
    const provider = String(req.body?.provider || "");
    try { saveAiKey(provider, req.body?.key, who.user.email, req.body?.tenant); } catch (error) { throw new Problem(error.status || 422, error.message); }
    log("setup_ai_key_saved", who, { provider, tenant: String(req.body?.tenant || "") });
    return { keys: aiKeyStatus(), tenants: tenantAiKeys() };
  });
  route("post", "/ai-keys/remove", "admin", (req, _res, who) => {
    const provider = String(req.body?.provider || "");
    try { removeAiKey(provider, req.body?.tenant); } catch (error) { throw new Problem(error.status || 422, error.message); }
    log("setup_ai_key_removed", who, { provider, tenant: String(req.body?.tenant || "") });
    return { keys: aiKeyStatus(), tenants: tenantAiKeys() };
  });
  // A certificate a person already has, for example from certbot. The files go from this page to the PBX. The private key
  // is only held while the request runs: it is not kept, not logged, not sent back, and never goes through an AI app.
  const lookAtCertificate = async (req) => {
    const { domain } = await tenant(req.body?.domain), certificate = String(req.body?.certificate || ""), privateKey = String(req.body?.privateKey || "");
    if (!domain || !String(req.body?.domain || "").trim()) throw new Problem(422, "Choose a tenant.");
    if (!certificate.trim() || !privateKey.trim()) throw new Problem(422, "Choose both files: the certificate (fullchain.pem) and the private key (privkey.pem).");
    if (certificate.length > 60_000 || privateKey.length > 20_000) throw new Problem(422, "These files are too big to be a certificate and a key.");
    const status = await pbxRead("get_rest_system_status", {}).catch(() => ({}));
    const result = checkUpload({ certificate, privateKey, host: domain, pbxMajor: majorOf(status?.version) });
    const problems = [...result.problems], warnings = [...result.warnings];
    const reach = await reachOf(domain).catch(() => null);
    if (noDns(reach)) warnings.push(`${domain} has no DNS record, so nobody can use this address until it has one`);
    return { domain, certificate, privateKey, view: { domain, status: problems.length ? "fail" : warnings.length ? "warn" : "ok", problems, warnings, checks: result.checks, pbxVersion: status?.version || null, names: result.certificate?.names || [], issuer: result.certificate?.issuer || "", until: result.certificate?.validTo || null, hasDns: !noDns(reach) } };
  };
  route("get", "/certificates", "admin", async () => ({ tenants: (await tenant("")).names }));
  route("post", "/certificates/check", "admin", async (req) => { limit(req, "certificate-check", 60); return (await lookAtCertificate(req)).view; });
  route("post", "/certificates", "admin", async (req, _res, who) => {
    limit(req, "certificate", 40);
    const { domain, certificate, privateKey, view } = await lookAtCertificate(req);
    if (view.problems.length) throw new Problem(422, `Not sent to the PBX: ${view.problems.join("; ")}.`);
    extra.prove(req, who, `certificate:${domain}`);
    try { await byPerson(who.user.email, "setup_certificate", () => putCertificateOnPbx({ certificate, privateKey })); }
    catch (error) { throw new Problem(error instanceof NotApproved ? 409 : 502, error instanceof NotApproved ? "Changes are turned off on this server. Turn them on under AI permissions first." : error.message); }
    log("setup_certificate_applied", who, { domain, issuer: view.issuer, until: view.until });
    return { ...view, ok: true, live: view.hasDns ? await waitForCertificate(domain, 3) : { good: false, problem: "it has no DNS record" } };
  });
  // A QR code for the phone app: it only holds this server's setup page address.
  let appQr = null;
  route("get", "/app-qr", "signed-in", async () => {
    appQr ??= await QRCode.toString(`${base}/setup`, { type: "svg", margin: 1, errorCorrectionLevel: "M" });
    return { link: `${base}/setup`, qr: appQr };
  });
  // Updates: which branches are on GitHub, which one is running, and installing one.
  route("get", "/updates", "admin", async (req) => {
    let branches = [], problem = "";
    // "Check now" asks GitHub again; it is limited so the page can't use up GitHub's allowance.
    const fresh = req.query?.fresh === "1";
    if (fresh) limit(req, "updates-fresh", 20);
    try { branches = await updates.branches(fresh); } catch (error) { problem = error.message; }
    return { repo: UPDATE_REPO, testBranch: UPDATE_TEST_BRANCH, version: CONNECTOR_VERSION, build: BUILD, branches, problem, checkedAt: updates.checkedAt(), ...updates.status() };
  });
  route("post", "/updates", "admin", async (req, _res, who) => {
    const ref = String(req.body?.ref || "").trim();
    extra.prove(req, who, `update:${ref}`);
    try { await updates.request(ref, who.user.email); }
    catch (error) { throw new Problem(error.status || 502, error.message); }
    log("setup_update_requested", who, { ref });
    return { ok: true, ref };
  });
  // Calendars a voice agent can book into, and the small page where one person marks busy times.
  installSchedules(app, { express, database: db, audit, base, route, limit, Problem, prove: extra.prove, tenants: () => tenant("") });
  api.use((_req, res) => res.status(404).json({ error: "Not found" }));

  app.use(["/setup", "/join", "/approve", "/pcap", "/setup-assets"], (_req, res, next) => {
    res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; manifest-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-cache");
    next();
  });
  app.use("/setup-api", api);
  // The phone app's background worker. Served from the top so it can open the approval page.
  app.get("/setup-sw.js", (_req, res) => { res.setHeader("Service-Worker-Allowed", "/"); res.setHeader("Cache-Control", "no-cache"); res.type("application/javascript").sendFile(join(WEB, "sw.js")); });
  // Each part of the setup page has its own address, such as /setup/history. The page itself picks the part.
  app.get(["/setup", "/setup/", "/setup/:page", "/join", "/join/", "/approve", "/approve/", "/pcap", "/pcap/"], (_req, res) => res.sendFile(join(WEB, "index.html"), { cacheControl: false }));
  app.use("/setup-assets", express.static(WEB, { index: false, cacheControl: false }));
}
