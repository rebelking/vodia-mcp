import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createEmailAlerts } from "../email-v1.js";

// A tiny stand-in mail server that keeps what it is sent.
function fakeSmtp() {
  const mails = [];
  const server = net.createServer((socket) => {
    let data = "", body = false, mail = "";
    socket.write("220 test\r\n");
    socket.on("data", (chunk) => {
      for (const line of chunk.toString().split("\r\n").filter((l, i, a) => i < a.length - 1 || l)) {
        if (body) { if (line === ".") { body = false; mails.push(mail.replace(/=\n/g, "")); mail = ""; socket.write("250 ok\r\n"); } else mail += line + "\n"; continue; }
        if (/^EHLO|^HELO/i.test(line)) socket.write("250 test\r\n");
        else if (/^DATA/i.test(line)) { body = true; socket.write("354 go\r\n"); }
        else if (/^QUIT/i.test(line)) { socket.write("221 bye\r\n"); socket.end(); }
        else socket.write("250 ok\r\n");
      }
    });
  });
  return new Promise((done) => server.listen(0, "127.0.0.1", () => done({ mails, port: server.address().port, close: () => server.close() })));
}
const make = () => {
  const dir = mkdtempSync(join(tmpdir(), "email-")), db = new DatabaseSync(join(dir, "a.db"));
  db.exec("CREATE TABLE mcp_settings (name TEXT PRIMARY KEY, value TEXT, changed_at INTEGER, changed_by TEXT)");
  const events = [];
  return { events, mail: createEmailAlerts({ db, dbPath: join(dir, "a.db"), audit: (event, details) => events.push([event, details]), publicBase: "https://x.example" }) };
};
const settings = (port, more = {}) => ({ host: "127.0.0.1", port, security: "none", fromEmail: "alerts@example.com", to: ["a@example.com", "b@example.com"], ...more });

test("validates and never returns the password", () => {
  const { mail } = make();
  assert.throws(() => mail.save({ ...settings(25), host: "bad host!" }, "u"), /mail server name/);
  assert.throws(() => mail.save({ ...settings(25), to: ["nope"] }, "u"), /not a valid email/);
  assert.throws(() => mail.save({ ...settings(25), summaryHour: 30 }, "u"), /hour/);
  const view = mail.save({ ...settings(25), user: "me", password: "s3cret-pw" }, "u");
  assert.equal(view.hasPassword, true);
  assert.ok(!JSON.stringify(view).includes("s3cret"));
});

test("test email is sent; changes are collected for one daily summary", async () => {
  const smtp = await fakeSmtp(), { mail, events } = make();
  mail.save(settings(smtp.port), "u");
  assert.equal((await mail.test("u")).sentTo, 2);
  assert.equal(smtp.mails.length, 1);
  // Changes are not emailed one by one.
  mail.notify("change_applied_from_page", { actor: "u", title: "Create extension 7100", where: "tenant x" });
  mail.notify("change_done_without_asking", { actor: "ChatGPT", title: "Update queue" });
  await new Promise((wait) => setTimeout(wait, 300));
  assert.equal(smtp.mails.length, 1);
  // Before the chosen hour nothing is sent; after it, one summary.
  assert.equal(await mail.sendSummary(new Date(new Date().setHours(0, 0, 0, 0))), false);
  assert.equal(await mail.sendSummary(new Date(new Date().setHours(23, 0, 0, 0))), true);
  assert.equal(smtp.mails.length, 2);
  assert.match(smtp.mails[1], /Daily summary: 2 changes/);
  assert.match(smtp.mails[1], /Create extension 7100/);
  assert.match(smtp.mails[1], /text\/html/);
  // Only once a day, and never an empty one.
  assert.equal(await mail.sendSummary(new Date(new Date().setHours(23, 30, 0, 0))), false);
  assert.ok(!events.some(([name]) => name === "email_alert_failed"));
  smtp.close();
});

test("dangerous switch alert is sent right away, timer alert is off by default", async () => {
  const smtp = await fakeSmtp(), { mail } = make();
  mail.save(settings(smtp.port), "u");
  mail.notify("permission_timer_ended", { permission: "deletes" });
  mail.notify("permission_turned_on", { actor: "u", permission: "deletes" });
  await new Promise((wait) => setTimeout(wait, 500));
  assert.equal(smtp.mails.length, 1);
  assert.match(smtp.mails[0], /Switch turned on: deletes/);
  smtp.close();
});

test("a wrong server gives a short reason, not the raw error", async () => {
  const { mail } = make();
  mail.save(settings(1), "u");
  await assert.rejects(mail.test("u"), /refused the connection|did not answer/);
});

test("html emails escape what they show", async () => {
  const { renderEmail } = await import("../email-html-v1.js");
  const html = renderEmail({ tone: "danger", heading: "<script>x</script>", rows: [["a", "<img src=x onerror=1>"]], list: [{ time: "1", text: "\"q\" & <b>" }] });
  assert.ok(!html.includes("<script>") && !html.includes("<img") && !html.includes("<b>"));
  assert.match(html, /&lt;script&gt;/);
});

test("a mail to one person goes only to that person, and says false when mail is not set up", async () => {
  const { mail } = make();
  assert.equal(await mail.sendTo("me@example.com", "Hi", "text"), false);
  const smtp = await fakeSmtp(), second = make();
  second.mail.save(settings(smtp.port), "u");
  assert.equal(await second.mail.sendTo("me@example.com", "Reset", "the link"), true);
  assert.equal(smtp.mails.length, 1);
  assert.match(smtp.mails[0], /me@example\.com/);
  assert.ok(!/(?:^|[\s<,])b@example\.com/m.test(smtp.mails[0]));
  assert.equal(await second.mail.sendTo("not an address", "Reset", "x"), false);
  smtp.close();
});

test("a change waiting for approval is emailed right away with a button to the approval page", async () => {
  const smtp = await fakeSmtp(), { mail } = make();
  mail.save(settings(smtp.port), "u");
  mail.notify("change_approval_requested", { actor: "Claude", request_id: "EUA693tnuw_Dl3", title: "Create auto attendant 700", where: "grandmaple.example" });
  mail.notify("change_approval_requested", { actor: "Claude", request_id: "bad id with spaces", title: "x" });
  await new Promise((wait) => setTimeout(wait, 400));
  assert.equal(smtp.mails.length, 1);
  assert.match(smtp.mails[0], /Approve: Create auto attendant 700/);
  assert.match(smtp.mails[0], /https:\/\/x\.example\/approve#EUA693tnuw_Dl3/);
  assert.match(smtp.mails[0], /Open the approval page/);
  smtp.close();
});

test("a bug report can carry a debug report attachment", async () => {
  const smtp = await fakeSmtp(), { mail } = make();
  mail.save(settings(smtp.port), "u");
  assert.equal(await mail.sendTo("dev@example.com", "[Vodia MCP] Bug: x", "text", undefined, [{ filename: "vodia-mcp-debug.json", content: '{"device":{}}', contentType: "application/json" }]), true);
  assert.match(smtp.mails[0], /vodia-mcp-debug\.json/);
  smtp.close();
});
