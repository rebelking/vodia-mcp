import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuthService } from "../auth.js";
import { totpAt, base32Encode, base32Decode } from "../second-factor-v1.js";

const directory = mkdtempSync(join(tmpdir(), "vodia-2fa-"));
const auth = new AuthService({ enabled: true, publicBase: "https://mcp.example.test", dbPath: join(directory, "auth.db"), sessionSecret: "s".repeat(64),
  accessTtl: 3600, refreshTtl: 2592000, codeTtl: 120, sessionTtl: 43200, allowLoopback: true, allowedRedirects: new Set(), legacyEnabled: false, trustProxy: true });
test.after(() => { auth.close(); rmSync(directory, { recursive: true, force: true }); });
const step = () => Math.floor(Date.now() / 30000);
const PASSWORD = "correct horse battery staple";

async function enroll(email) {
  const user = auth.createUser({ email, displayName: email, password: PASSWORD, role: "admin" });
  const started = await auth.secondFactor.start(auth.authenticate(email, PASSWORD));
  const secret = auth.secondFactor.peek(started.ticket).secret;
  const done = auth.finishSecondFactor(started.ticket, totpAt(secret, step()));
  return { user, secret, recovery: done.recoveryCodes, usedStep: step() };
}

test("codes match the RFC 6238 test vector", () => {
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  assert.equal(totpAt(secret, Math.floor(59 / 30)), "287082");
  assert.equal(totpAt(secret, Math.floor(1111111109 / 30)), "081804");
  assert.equal(base32Decode(secret).toString(), "12345678901234567890");
});

test("the QR code holds the issuer, the email and the secret", async () => {
  const user = auth.createUser({ email: "qr@example.com", displayName: "qr", password: PASSWORD });
  const started = await auth.secondFactor.start(user);
  assert.equal(started.enroll, true);
  const uri = new URL(started.setup.uri);
  assert.equal(uri.protocol, "otpauth:"); assert.match(decodeURIComponent(uri.pathname), /Vodia MCP \(mcp\.example\.test\):qr@example\.com/);
  assert.equal(uri.searchParams.get("secret").length, 32);
});

test("a code signs in once, and the same code cannot sign in again", async () => {
  const { user, secret, usedStep } = await enroll("once@example.com");
  const again = await auth.secondFactor.start(auth.authenticate("once@example.com", PASSWORD));
  assert.equal(again.enroll, false);
  assert.throws(() => auth.finishSecondFactor(again.ticket, totpAt(secret, usedStep)), /not right/);
  // To confirm an action while signed in, the same code may be used again.
  assert.equal(auth.secondFactor.check(user.id, totpAt(secret, usedStep), { again: true }), "app");
});

test("5 wrong codes lock the account, even with the right password in between", async () => {
  const { user, secret } = await enroll("lock@example.com");
  for (let i = 0; i < 5; i += 1) {
    const ticket = (await auth.secondFactor.start(auth.authenticate("lock@example.com", PASSWORD))).ticket;
    assert.throws(() => auth.finishSecondFactor(ticket, "000000" === totpAt(secret, step()) ? "111111" : "000000"));
  }
  assert.equal(auth.authenticate("lock@example.com", PASSWORD), null);
  assert.ok(auth.getUser(user.id).locked_until > Date.now() / 1000);
});

test("a ticket stops after 5 wrong codes", async () => {
  auth.createUser({ email: "tries@example.com", displayName: "t", password: PASSWORD });
  const { ticket } = await auth.secondFactor.start(auth.authenticate("tries@example.com", PASSWORD));
  for (let i = 0; i < 4; i += 1) assert.throws(() => auth.finishSecondFactor(ticket, "abc"), /not right/);
  assert.throws(() => auth.finishSecondFactor(ticket, "abc"), /Too many wrong codes/);
  assert.throws(() => auth.finishSecondFactor(ticket, "abc"), /took too long/);
});

test("a recovery code works once, and a reset asks for a new app", async () => {
  const { user, recovery } = await enroll("lost@example.com");
  assert.equal(recovery.length, 10); assert.equal(auth.secondFactor.recoveryLeft(user.id), 10);
  let ticket = (await auth.secondFactor.start(auth.authenticate("lost@example.com", PASSWORD))).ticket;
  assert.equal(auth.finishSecondFactor(ticket, recovery[3].toUpperCase()).method, "recovery");
  ticket = (await auth.secondFactor.start(auth.authenticate("lost@example.com", PASSWORD))).ticket;
  assert.throws(() => auth.finishSecondFactor(ticket, recovery[3]), /not right/);
  assert.equal(auth.secondFactor.recoveryLeft(user.id), 9);
  auth.resetSecondFactor(user.id);
  assert.equal(auth.secondFactor.enrolled(user.id), false); assert.equal(auth.secondFactor.recoveryLeft(user.id), 0);
  assert.equal((await auth.secondFactor.start(auth.authenticate("lost@example.com", PASSWORD))).enroll, true);
});
