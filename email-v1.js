// Email alerts. An administrator enters their own SMTP settings on the setup page; the server then emails
// a short note when a change is made, a timer runs out, or a dangerous switch is turned on.
// The SMTP password is kept encrypted on the server and is never sent back to a browser or an AI app.
// No email ever holds an approval link, a password, a code or a setup link.
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { dirname, join } from "node:path";
import nodemailer from "nodemailer";
import { renderEmail } from "./email-html-v1.js";

export const ALERTS = {
  summary: "Once a day, a summary of the changes that were made (only on days with changes)",
  timer: "A timer runs out",
  danger: "A dangerous switch is turned on or its asking is stopped",
  approval: "A change is waiting for my approval (with a button to the approval page)",
  trouble: "PBX trouble: a trunk goes down or phones lose their registration (and when it is back)",
};
const SECURITY = ["starttls", "ssl", "none"];
const MAX_PER_HOUR = 10;
const KEEP = 500;
const EMAIL = /^[^\s@,;<>"'()]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}$/;
const HOST = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$/;
const FOOT = "You are getting this because email alerts are turned on on the Vodia MCP setup page. This email never contains passwords or codes. Approval links only open the approval page: you still sign in there to approve.";
const plain = (value, max) => String(value ?? "").replace(/[\r\n\0]/g, " ").trim().slice(0, max);

export class EmailProblem extends Error { constructor(message) { super(message); this.status = 422; } }

export function createEmailAlerts({ db, dbPath, audit, publicBase, whoIs }) {
  const keyPath = join(dirname(dbPath), "email.key");
  const key = () => {
    mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 });
    if (!existsSync(keyPath)) writeFileSync(keyPath, randomBytes(32), { mode: 0o600, flag: "wx" });
    chmodSync(keyPath, 0o600);
    return readFileSync(keyPath);
  };
  const lock = (text) => {
    const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", key(), iv);
    const data = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    return [iv, cipher.getAuthTag(), data].map((part) => part.toString("base64")).join(".");
  };
  const unlock = (text) => {
    const [iv, tag, data] = String(text || "").split(".").map((part) => Buffer.from(part, "base64"));
    const decipher = createDecipheriv("aes-256-gcm", key(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  };
  const row = () => { try { return JSON.parse(db.prepare("SELECT value FROM mcp_settings WHERE name='email'").get()?.value || "null"); } catch { return null; } };
  const empty = { host: "", port: 587, security: "starttls", user: "", fromEmail: "", fromName: "Vodia MCP", to: [], alerts: { summary: true, timer: false, danger: true, approval: true, trouble: true }, summaryHour: 18, pw: "" };
  const load = () => ({ ...empty, ...(row() || {}), alerts: { ...empty.alerts, ...((row() || {}).alerts || {}) } });
  const ready = (config) => Boolean(config.host && config.fromEmail && config.to.length);

  // What the setup page may see. The password itself never leaves the server.
  const view = () => { const { pw, ...config } = load(); return { ...config, hasPassword: Boolean(pw), ready: ready(load()), alertNames: ALERTS }; };

  function save(input, by) {
    const before = load(), config = { ...before };
    const host = plain(input.host, 253), port = Number(input.port), security = plain(input.security, 10);
    if (host && !HOST.test(host)) throw new EmailProblem("The mail server name looks wrong. Use a name like smtp.example.com.");
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new EmailProblem("The port must be a number from 1 to 65535.");
    if (!SECURITY.includes(security)) throw new EmailProblem("Choose STARTTLS, SSL or none.");
    const fromEmail = plain(input.fromEmail, 254);
    if (fromEmail && !EMAIL.test(fromEmail)) throw new EmailProblem("The From address is not a valid email address.");
    const to = [...new Set((Array.isArray(input.to) ? input.to : String(input.to || "").split(/[\s,;]+/)).map((item) => plain(item, 254).toLowerCase()).filter(Boolean))];
    if (to.length > 10) throw new EmailProblem("Use at most 10 recipient addresses.");
    for (const address of to) if (!EMAIL.test(address)) throw new EmailProblem(`"${address.slice(0, 60)}" is not a valid email address.`);
    Object.assign(config, { host, port, security, user: plain(input.user, 254), fromEmail, fromName: plain(input.fromName, 80) || "Vodia MCP", to });
    // A blank password keeps the one already saved.
    if (typeof input.password === "string" && input.password !== "") config.pw = lock(input.password.slice(0, 500));
    if (input.clearPassword === true) config.pw = "";
    const hour = input.summaryHour === undefined ? before.summaryHour : Number(input.summaryHour);
    if (!Number.isInteger(hour) || hour < 0 || hour > 23) throw new EmailProblem("Choose an hour from 0 to 23 for the daily summary.");
    config.summaryHour = hour;
    config.alerts = Object.fromEntries(Object.keys(ALERTS).map((name) => [name, input.alerts && name in input.alerts ? input.alerts[name] === true : before.alerts[name]]));
    db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('email',?,?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at,changed_by=excluded.changed_by").run(JSON.stringify(config), Date.now(), by);
    audit("email_settings_saved", { actor: by, host: config.host, port: config.port, recipients: config.to.length, passwordChanged: config.pw !== before.pw });
    return view();
  }

  async function deliver(config, subject, text, html, attachments) {
    if (!ready(config)) throw new EmailProblem("Fill in the mail server, the From address and at least one recipient first.");
    const transport = nodemailer.createTransport({
      host: config.host, port: config.port, secure: config.security === "ssl", requireTLS: config.security === "starttls", ignoreTLS: config.security === "none",
      auth: config.user ? { user: config.user, pass: config.pw ? unlock(config.pw) : "" } : undefined,
      connectionTimeout: 10_000, greetingTimeout: 10_000, socketTimeout: 20_000, tls: { rejectUnauthorized: true },
    });
    try {
      await transport.sendMail({ from: { name: config.fromName, address: config.fromEmail }, to: config.to, subject, text, ...(html ? { html } : {}), ...(attachments?.length ? { attachments } : {}) });
    } finally { transport.close(); }
  }
  // A short reason a person can act on. Never the server's full answer, which could hold addresses or tokens.
  const reasonOf = (error) => {
    const code = String(error?.code || ""), text = String(error?.message || "");
    if (/EAUTH|535|534|authentication/i.test(code + text)) return "The mail server refused the username or password.";
    if (/ENOTFOUND|EDNS/i.test(code)) return "The mail server name was not found.";
    if (/ECONNREFUSED/.test(code)) return "The mail server refused the connection. Check the port.";
    if (/ETIMEDOUT|ESOCKET|ECONNECTION|timeout/i.test(code + text)) return "The mail server did not answer in time. Check the name, the port and the security choice.";
    if (/certificate|self.signed|TLS|SSL/i.test(text)) return "The secure connection failed. Check the security choice and the port.";
    if (/EENVELOPE|recipient|sender/i.test(code + text)) return "The mail server refused the sender or a recipient address.";
    return "The email could not be sent.";
  };

  async function test(by) {
    const config = load();
    try {
      const who = whoIs ? whoIs(by) : by, stamp = new Date().toISOString();
      await deliver(config, "[Vodia MCP] Test email", `This is a test email from your Vodia MCP server${publicBase ? ` (${publicBase})` : ""}.\nIf you can read it, alert emails will reach you.\nSent for ${who} at ${stamp}.`,
        renderEmail({ tone: "good", heading: "Test email", lead: "If you can read this, alert emails will reach you.", rows: [["Server", publicBase || "-"], ["Sent for", who], ["Time", stamp]], footer: FOOT }));
      audit("email_test_sent", { actor: by, recipients: config.to.length });
      return { ok: true, sentTo: config.to.length };
    } catch (error) {
      audit("email_test_failed", { actor: by, reason: reasonOf(error) });
      throw error instanceof EmailProblem ? error : new EmailProblem(reasonOf(error));
    }
  }

  // The alert for one audit event, or null when the event is not one people want an email about.
  function describe(event, details = {}) {
    const who = (value) => (whoIs ? whoIs(value) : value) || "someone";
    const where = details.where ? ` (${plain(details.where, 120)})` : "";
    const title = plain(details.title, 120);
    switch (event) {
      case "change_applied_from_page": return { kind: "summary", line: `${details.failed ? "FAILED" : "Done"}: ${title || "a Vodia change"}${where}, approved by ${who(details.actor)}`, subject: `${details.failed ? "Change did not go through" : "Change made"}: ${title || "a Vodia change"}`, text: `${details.failed ? "A change that was approved on the approval page did not go through." : "A change was approved on the approval page and applied."}\n\nChange: ${title || "(no title)"}${where}\nApproved by: ${who(details.actor)}` };
      case "change_done_without_asking": return { kind: "summary", line: `Done without asking: ${title || "a Vodia change"}${where}, by ${plain(details.actor, 80) || "an AI app"}`, subject: `Change made without asking: ${title || "a Vodia change"}`, text: `An AI app made a change without an approval link, because the setup page lets this kind of change run.\n\nChange: ${title || "(no title)"}${where}\nAsked by: ${plain(details.actor, 80) || "an AI app"}` };
      case "permission_timer_ended": return { kind: "timer", card: { tone: "warn", heading: "Timer ran out", lead: `The timer on the "${plain(details.permission, 40)}" switch ran out, so it turned itself off. AI apps can no longer make those changes.`, rows: [["Switch", plain(details.permission, 40)], ["Now", "Off"]] }, subject: `Timer ran out: ${plain(details.permission, 40)} is off`, text: `The timer on the "${plain(details.permission, 40)}" switch ran out, so it turned itself off. AI apps can no longer make those changes.` };
      case "go_ahead_timer_ended": return { kind: "timer", card: { tone: "warn", heading: "Go ahead timer ran out", lead: "AI apps give you an approval link again before they change anything.", rows: [["Setting", "Ask me first"]] }, subject: "Timer ran out: AI apps ask first again", text: "The Go ahead timer ran out. AI apps give you an approval link again before they change anything." };
      case "permission_turned_on": return { kind: "danger", card: { tone: "danger", heading: "Dangerous switch turned on", lead: "AI apps may now make this kind of change. Turn it off on the setup page if this was not you.", rows: [["Switch", plain(details.permission, 40)], ["Turned on by", who(details.actor)], ["Until", details.until ? String(details.until) : "Until you turn it off"]] }, subject: `Switch turned on: ${plain(details.permission, 40)}`, text: `${who(details.actor)} turned on the "${plain(details.permission, 40)}" switch${details.until ? ` until ${details.until}` : ""}. AI apps may now make those changes${details.until ? " until then" : ""}.` };
      case "approval_not_asked_on": return { kind: "danger", card: { tone: "danger", heading: "Approval links stopped", lead: "AI apps now make these changes right away and leave a receipt. Asking comes back when the timer ends or when you turn it back on.", rows: [["Switch", plain(details.permission, 40)], ["Stopped by", who(details.actor)]] }, subject: `Asking stopped: ${plain(details.permission, 40)}`, text: `${who(details.actor)} stopped the approval link for "${plain(details.permission, 40)}" changes. AI apps now make them right away, with a receipt. Asking comes back when the timer ends or when it is turned back on.` };
      // The person may be on a voice call or away from the AI app, where a link in the chat is easy to miss.
      case "change_approval_requested": {
        const link = publicBase && /^[\w-]{6,80}$/.test(String(details.request_id || "")) ? `${publicBase}/approve#${details.request_id}` : "";
        if (!link) return null;
        return { kind: "approval", card: { tone: "warn", heading: "Waiting for your approval", lead: "An AI app asked for this change. Nothing happens until you approve it on the approval page.", rows: [["Change", title || "a Vodia change"], ...(details.where ? [["Where", plain(details.where, 120)]] : []), ["Asked by", plain(details.actor, 80) || "an AI app"]], button: { label: "Open the approval page", url: link } }, subject: `Approve: ${title || "a Vodia change"}${where}`, text: `An AI app asked for this change. Nothing happens until you approve it.\n\nChange: ${title || "(no title)"}${where}\nApprove or say no here: ${link}` };
      }
      case "pbx_trouble": return { kind: "trouble", card: { tone: "danger", heading: plain(details.title, 120) || "PBX trouble", lead: "The MCP server noticed this on its own check of the PBX. Ask your AI app to troubleshoot it.", rows: [["Tenant", plain(details.domain, 120)], ["What", plain(details.detail, 300) || "-"], ["Since", plain(details.since, 40)]] }, subject: `Trouble on ${plain(details.domain, 120)}: ${plain(details.title, 120)}`, text: `${plain(details.title, 120)} on ${plain(details.domain, 120)}.\n${plain(details.detail, 300)}\nSince: ${plain(details.since, 40)}\n\nThe MCP server noticed this on its own check of the PBX. Ask your AI app to troubleshoot it.` };
      case "pbx_briefing": {
        const b = details.briefing, row = (item) => [plain(item.title, 120), plain([item.text, item.domain].filter(Boolean).join(" \u00b7 "), 300) || "-"], rows = [...b.needs.slice(0, 12).map(row), ...b.happened.slice(0, 12).map(row), ...b.ahead.slice(0, 8).map((item) => [`Today: ${plain(item.title, 100)}`, item.at])];
        return { kind: "trouble", card: { tone: b.good ? "good" : "warn", heading: "Morning briefing", lead: `${b.headline}${b.happened.length ? "" : ` Nothing went down in the last ${b.hours} hours.`}`, rows, ...(publicBase ? { button: { label: "Open the briefing", url: `${publicBase}/setup#briefing` } } : {}) }, subject: plain(details.title, 120), text: `${b.headline}\n\n${String(details.detail).split("\n").map((line) => plain(line, 330)).join("\n")}` };
      }
      case "pbx_reminder": return { kind: "trouble", card: { tone: details.good ? "good" : "warn", heading: plain(details.title, 120) || "Reminder", lead: plain(details.detail, 500) || "You asked to be reminded.", rows: details.domain ? [["Tenant", plain(details.domain, 120)]] : [], ...(publicBase ? { button: { label: "Open your reminders", url: `${publicBase}/setup#reminders` } } : {}) }, subject: plain(details.title, 120) || "Reminder", text: `${plain(details.title, 120)}\n\n${plain(details.detail, 500)}` };
      case "pbx_recovered": return { kind: "trouble", card: { tone: "good", heading: plain(details.title, 120) || "Back to normal", lead: "This problem has cleared.", rows: [["Tenant", plain(details.domain, 120)], ["Started", plain(details.since, 40)]] }, subject: `Back to normal on ${plain(details.domain, 120)}: ${plain(details.title, 120)}`, text: `${plain(details.title, 120)} on ${plain(details.domain, 120)}. The problem that started at ${plain(details.since, 40)} has cleared.` };
      default: return null;
    }
  }
  // Changes are not emailed one by one. They are collected and sent once a day.
  const pile = () => { try { return JSON.parse(db.prepare("SELECT value FROM mcp_settings WHERE name='email-digest'").get()?.value || "null") || { items: [], last: "" }; } catch { return { items: [], last: "" }; } };
  const putPile = (value) => db.prepare("INSERT INTO mcp_settings (name,value,changed_at,changed_by) VALUES ('email-digest',?,?,'server') ON CONFLICT(name) DO UPDATE SET value=excluded.value,changed_at=excluded.changed_at").run(JSON.stringify(value), Date.now());
  const day = (date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
  function record(line) { try { const data = pile(); data.items.push({ at: Date.now(), line: plain(line, 300) }); data.items = data.items.slice(-KEEP); putPile(data); } catch {} }
  // Sends the summary when it is the chosen hour, once per day. Returns true when one was sent.
  async function sendSummary(now = new Date(), force = false) {
    const config = load(), data = pile();
    if (!force && (!ready(config) || config.alerts.summary !== true || now.getHours() < config.summaryHour || data.last === day(now))) return false;
    const items = data.items.filter((item) => day(new Date(item.at)) === day(now) || force);
    putPile({ items: [], last: day(now) });
    if (!items.length && !force) return false;
    const lines = items.map((item) => `${new Date(item.at).toTimeString().slice(0, 5)}  ${item.line}`);
    await deliver(config, `[Vodia MCP] Daily summary: ${items.length} change${items.length === 1 ? "" : "s"}`, `Changes made through your AI apps on ${day(now)}:\n\n${lines.join("\n") || "(none)"}${items.length >= KEEP ? "\n\n(Only the most recent entries are kept.)" : ""}\n\nServer: ${publicBase || ""}\n${FOOT}`,
      renderEmail({ tone: items.some((item) => /^FAILED/.test(item.line)) ? "warn" : "info", heading: `Daily summary: ${items.length} change${items.length === 1 ? "" : "s"}`, lead: `Changes made through your AI apps on ${day(now)}.`, list: items.map((item) => ({ time: new Date(item.at).toTimeString().slice(0, 5), text: item.line.replace(/^(FAILED|Done): /, ""), bad: /^FAILED/.test(item.line) })), rows: publicBase ? [["Server", publicBase]] : [], footer: FOOT })).catch((error) => audit("email_alert_failed", { reason: reasonOf(error) }));
    return true;
  }
  const clock = setInterval(() => { sendSummary().catch(() => {}); }, 60_000); clock.unref?.();
  const sent = [];
  // done (optional) hears what happened to this one alert, for the alert log: { outcome, reason }.
  function notify(event, details, done) {
    const tell = (outcome, reason) => { try { done?.({ outcome, reason: reason || null }); } catch {} };
    try {
      const alert = describe(event, details);
      if (!alert) return tell("skipped", "not an alert");
      const config = load();
      if (alert.kind === "summary") { record(alert.line); return; }
      if (!ready(config)) return tell("skipped", "email is not set up on the setup page");
      if (config.alerts[alert.kind] !== true) return tell("skipped", `the "${alert.kind}" email alert is switched off`);
      const cutoff = Date.now() - 3_600_000;
      while (sent.length && sent[0] < cutoff) sent.shift();
      if (sent.length >= MAX_PER_HOUR) return tell("skipped", `more than ${MAX_PER_HOUR} alert emails this hour`);
      sent.push(Date.now());
      const note = `${alert.text}\n\nTime: ${new Date().toISOString()}${publicBase ? `\nServer: ${publicBase}` : ""}\n\nYou are getting this because email alerts are turned on on the Vodia MCP setup page.`;
      deliver(config, `[Vodia MCP] ${alert.subject}`, note, renderEmail({ ...alert.card, rows: [...alert.card.rows, ["Time", new Date().toISOString()], ...(publicBase ? [["Server", publicBase]] : [])], footer: FOOT }))
        .then(() => tell("sent"), (error) => { audit("email_alert_failed", { reason: reasonOf(error) }); tell("failed", reasonOf(error)); });
    } catch (error) { tell("failed", String(error?.message || error).slice(0, 200)); }
  }
  // Mail to one person (not the alert list), for the "forgot password" link. Returns false when the mail server is not set up.
  async function sendTo(address, subject, text, html, attachments) {
    const config = load();
    if (!config.host || !config.fromEmail || !EMAIL.test(String(address))) return false;
    try { await deliver({ ...config, to: [String(address)] }, subject, text, html, attachments); return true; } catch (error) { audit("email_alert_failed", { reason: reasonOf(error), for: "forgot_password" }); return false; }
  }
  return { view, save, test, notify, describe, sendSummary, record, sendTo };
}
