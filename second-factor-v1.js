// Second factor for password sign-ins: a 6-digit code from an authenticator app
// (Google Authenticator, Microsoft Authenticator, 1Password, Authy ...), or a one-time recovery code.
// Passkeys, Google and Microsoft sign-in already prove two things, so they do not ask for it.
import { createHmac, randomBytes, randomInt, createHash, timingSafeEqual } from "node:crypto";
import QRCode from "qrcode";

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const STEP = 30, TICKET_TTL = 600, TICKET_TRIES = 5, RECOVERY_COUNT = 10;

export function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
export function base32Decode(text) {
  let bits = 0, value = 0; const out = [];
  for (const ch of String(text).toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    value = (value << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
// RFC 6238 time-based code, SHA-1, 6 digits, 30 seconds (what every authenticator app uses).
export function totpAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac("sha1", base32Decode(secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
const stepNow = (time = Date.now()) => Math.floor(time / 1000 / STEP);
const nowSeconds = () => Math.floor(Date.now() / 1000);
const hash = (text) => createHash("sha256").update(text).digest("hex");
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const cleanRecovery = (text) => String(text || "").toLowerCase().replace(/[^a-z0-9]/g, "");

export class SecondFactor {
  constructor({ db, issuer = "Vodia MCP", clock = () => Date.now() }) {
    this.db = db; this.issuer = issuer; this.clock = clock;
    this.tickets = new Map();
    db.exec(`CREATE TABLE IF NOT EXISTS user_second_factor (user_id TEXT PRIMARY KEY, secret TEXT NOT NULL, last_step INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS user_recovery_codes (code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, used_at INTEGER);
      CREATE INDEX IF NOT EXISTS idx_recovery_user ON user_recovery_codes(user_id);`);
  }

  enrolled(userId) { return Boolean(this.db.prepare("SELECT 1 FROM user_second_factor WHERE user_id=?").get(userId)); }
  recoveryLeft(userId) { return this.db.prepare("SELECT COUNT(*) AS n FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL").get(userId).n; }

  // Checks a code for someone who already has an app. At sign-in each 30-second code works once.
  // To confirm an action, a signed-in person may use the same code again within its 30 seconds.
  check(userId, code, { again = false } = {}) {
    const row = this.db.prepare("SELECT * FROM user_second_factor WHERE user_id=?").get(userId);
    if (!row) return false;
    const typed = String(code || "").replace(/\s+/g, "");
    if (/^\d{6}$/.test(typed)) {
      const current = stepNow(this.clock());
      for (const step of [current - 1, current, current + 1]) {
        if ((again ? step >= row.last_step : step > row.last_step) && same(totpAt(row.secret, step), typed)) {
          this.db.prepare("UPDATE user_second_factor SET last_step=? WHERE user_id=?").run(step, userId);
          return "app";
        }
      }
      return false;
    }
    const clean = cleanRecovery(typed);
    if (clean.length !== 10) return false;
    const used = this.db.prepare("UPDATE user_recovery_codes SET used_at=? WHERE code_hash=? AND user_id=? AND used_at IS NULL").run(nowSeconds(), hash(clean), userId);
    return used.changes ? "recovery" : false;
  }

  newRecoveryCodes(userId) {
    this.db.prepare("DELETE FROM user_recovery_codes WHERE user_id=?").run(userId);
    const letters = "abcdefghjkmnpqrstuvwxyz23456789", codes = [];
    const insert = this.db.prepare("INSERT INTO user_recovery_codes (code_hash,user_id) VALUES (?,?)");
    for (let i = 0; i < RECOVERY_COUNT; i += 1) {
      let raw = ""; for (let j = 0; j < 10; j += 1) raw += letters[randomInt(letters.length)];
      insert.run(hash(raw), userId);
      codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
    }
    return codes;
  }

  remove(userId) {
    this.db.prepare("DELETE FROM user_second_factor WHERE user_id=?").run(userId);
    this.db.prepare("DELETE FROM user_recovery_codes WHERE user_id=?").run(userId);
    for (const [id, t] of this.tickets) if (t.userId === userId) this.tickets.delete(id);
  }

  // After a correct password: a short-lived ticket that only a correct code turns into a sign-in.
  async start(user) {
    for (const [id, t] of this.tickets) if (t.expires < nowSeconds()) this.tickets.delete(id);
    const id = randomBytes(24).toString("base64url");
    const ticket = { userId: user.id, expires: nowSeconds() + TICKET_TTL, tries: 0 };
    if (!this.enrolled(user.id)) {
      ticket.secret = base32Encode(randomBytes(20));
      const uri = `otpauth://totp/${encodeURIComponent(`${this.issuer}:${user.email}`)}?secret=${ticket.secret}&issuer=${encodeURIComponent(this.issuer)}&algorithm=SHA1&digits=6&period=30`;
      ticket.setup = { secret: ticket.secret.replace(/(.{4})/g, "$1 ").trim(), uri, qr: await QRCode.toString(uri, { type: "svg", margin: 1, errorCorrectionLevel: "M" }) };
    }
    this.tickets.set(id, ticket);
    return { ticket: id, enroll: Boolean(ticket.secret), setup: ticket.setup };
  }
  peek(id) {
    const t = this.tickets.get(String(id || ""));
    return t && t.expires >= nowSeconds() ? t : null;
  }

  // Returns { userId, recoveryCodes? } when the code is right; throws a plain message otherwise.
  finish(id, code, onWrong = () => {}) {
    const t = this.peek(id);
    if (!t) throw new Error("This sign-in took too long. Start again with your email and password.");
    let ok = false;
    if (t.secret) {
      const typed = String(code || "").replace(/\s+/g, ""), current = stepNow(this.clock());
      const step = /^\d{6}$/.test(typed) && [current - 1, current, current + 1].find((s) => same(totpAt(t.secret, s), typed));
      if (step !== undefined && step !== false) {
        this.db.prepare("INSERT OR REPLACE INTO user_second_factor (user_id,secret,last_step,created_at) VALUES (?,?,?,?)").run(t.userId, t.secret, step, nowSeconds());
        this.tickets.delete(id);
        return { userId: t.userId, method: "app", recoveryCodes: this.newRecoveryCodes(t.userId) };
      }
    } else ok = this.check(t.userId, code);
    if (ok) { this.tickets.delete(id); return { userId: t.userId, method: ok }; }
    t.tries += 1; onWrong(t.userId);
    if (t.tries >= TICKET_TRIES) { this.tickets.delete(id); throw new Error("Too many wrong codes. Start again with your email and password."); }
    throw new Error(t.secret ? "That code is not right. Check that the clock on your phone is correct, then type the newest code." : "That code is not right. Type the newest code from your authenticator app, or one of your recovery codes.");
  }
}
