// Passkeys, Google and Microsoft sign-in for Vodia MCP. These only sign in people who
// already have an account or a valid invite link; they never create accounts by themselves.
import { createCipheriv, createDecipheriv, createHash, createPublicKey, hkdfSync, randomBytes, timingSafeEqual, verify } from "node:crypto";
import { escapeHtml, page } from "./auth.js";

const now = () => Math.floor(Date.now() / 1000);
const random = () => randomBytes(32).toString("base64url");
const bytes = (value) => Buffer.from(String(value || ""), "base64url");
const sha256 = (value) => createHash("sha256").update(value).digest();
const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const PROVIDERS = {
  google: {
    name: "Google",
    authorize: () => "https://accounts.google.com/o/oauth2/v2/auth",
    token: () => "https://oauth2.googleapis.com/token",
    issuers: () => ["https://accounts.google.com", "accounts.google.com"],
    // Google vouches for an address only if it is Gmail or a managed (Workspace) account.
    who: (claims) => ({ subject: claims.sub, label: claims.email, email: claims.email_verified === true && (claims.hd || /@(gmail|googlemail)\.com$/i.test(claims.email)) ? claims.email : "" }),
  },
  microsoft: {
    name: "Microsoft",
    authorize: (config) => `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/authorize`,
    token: (config) => `https://login.microsoftonline.com/${config.tenantId}/oauth2/v2.0/token`,
    issuers: (config) => [`https://login.microsoftonline.com/${config.tenantId}/v2.0`],
    // One organization only. The name is used for the first match; after that the permanent id is.
    who: (claims, config) => (claims.tid === config.tenantId && claims.oid ? { subject: `${claims.tid}:${claims.oid}`, label: claims.preferred_username, email: claims.preferred_username } : {}),
  },
};

export function installSignIn(app, { auth, audit, route, limit, Problem, signIn, session, me, acceptLink, openLink }) {
  const db = auth.db, base = auth.config.publicBase, origin = new URL(base).origin, rpId = new URL(base).hostname;
  db.exec(`CREATE TABLE IF NOT EXISTS setup_passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL,
      alg INTEGER NOT NULL, counter INTEGER NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER);
    CREATE TABLE IF NOT EXISTS setup_identities (provider TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL, label TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (provider, subject));
    CREATE TABLE IF NOT EXISTS setup_sso (provider TEXT PRIMARY KEY, config TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS setup_device_keys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, public_key TEXT NOT NULL,
      created_at INTEGER NOT NULL, last_used_at INTEGER)`);
  // People who joined with Google or Microsoft have no password of their own.
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE name='setup_no_password'").get()) db.exec(`CREATE TABLE setup_no_password (user_id TEXT PRIMARY KEY);
    INSERT OR IGNORE INTO setup_no_password SELECT i.user_id FROM setup_identities i JOIN users u ON u.id=i.user_id WHERE i.created_at - u.created_at BETWEEN 0 AND 3`);

  // Short-lived, single-use secrets for a sign-in that is under way.
  const pending = new Map();
  function remember(value, seconds) {
    for (const [key, item] of pending) if (item.until < now()) pending.delete(key);
    if (pending.size > 5000) throw new Problem(429, "The server is busy. Try again in a few minutes.");
    const key = random();
    pending.set(key, { ...value, until: now() + seconds });
    return key;
  }
  function take(key) {
    const item = pending.get(String(key));
    pending.delete(String(key));
    return item && item.until >= now() ? item : null;
  }

  // Google and Microsoft settings, encrypted with a key made from SESSION_SECRET.
  const secret = Buffer.from(hkdfSync("sha256", auth.config.sessionSecret, "", "vodia-setup-sso", 32));
  function saveConfig(provider, config) {
    const iv = randomBytes(12), cipher = createCipheriv("aes-256-gcm", secret, iv);
    const data = Buffer.concat([cipher.update(JSON.stringify(config), "utf8"), cipher.final()]);
    db.prepare("INSERT INTO setup_sso (provider,config) VALUES (?,?) ON CONFLICT(provider) DO UPDATE SET config=excluded.config")
      .run(provider, Buffer.concat([iv, cipher.getAuthTag(), data]).toString("base64"));
  }
  function readConfig(provider) {
    const row = db.prepare("SELECT config FROM setup_sso WHERE provider=?").get(provider);
    if (!row) return null;
    try {
      const raw = Buffer.from(row.config, "base64"), cipher = createDecipheriv("aes-256-gcm", secret, raw.subarray(0, 12));
      cipher.setAuthTag(raw.subarray(12, 28));
      return JSON.parse(Buffer.concat([cipher.update(raw.subarray(28)), cipher.final()]).toString("utf8"));
    } catch { return null; }
  }
  const callback = (provider) => `${base}/sso/${provider}/callback`;
  const options = () => ({ google: Boolean(readConfig("google")), microsoft: Boolean(readConfig("microsoft")) });
  // --- Face ID or fingerprint in the phone app ---
  // The phone app keeps a private key in the phone's secure chip that only signs after Face ID or a
  // fingerprint. The server keeps only the public key. A key not used for 90 days stops working.
  const PHONE_KEY_DAYS = 90;
  function liveDeviceKeys(userId) {
    db.prepare("DELETE FROM setup_device_keys WHERE COALESCE(last_used_at, created_at) < ?").run(now() - PHONE_KEY_DAYS * 86400);
    return db.prepare("SELECT * FROM setup_device_keys WHERE user_id=? ORDER BY created_at").all(userId);
  }
  // Checks that the phone signed this exact challenge, and returns the stored key it used.
  function useDeviceKey(body, kind) {
    const started = take(body?.challenge);
    if (!started || started.kind !== kind) throw bad();
    db.prepare("DELETE FROM setup_device_keys WHERE COALESCE(last_used_at, created_at) < ?").run(now() - PHONE_KEY_DAYS * 86400);
    const row = db.prepare("SELECT * FROM setup_device_keys WHERE id=?").get(String(body?.id || ""));
    if (!row) throw new Problem(401, "Face ID isn't set up for this phone any more. Sign in another way, then turn it on again.");
    if (!checkDeviceSignature(row.public_key, body.challenge, body.signature)) throw bad();
    const user = activeUser(row.user_id);
    db.prepare("UPDATE setup_device_keys SET last_used_at=? WHERE id=?").run(now(), row.id);
    return { user, started, row };
  }
  function checkDeviceSignature(publicKey, challenge, signature) {
    try {
      const key = createPublicKey({ key: bytes(publicKey), format: "der", type: "spki" });
      if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails.namedCurve !== "prime256v1") return false;
      return verify("sha256", bytes(challenge), { key, dsaEncoding: "der" }, bytes(signature));
    } catch { return false; }
  }
  const own = (id) => ({
    passkeys: db.prepare("SELECT id,name FROM setup_passkeys WHERE user_id=? ORDER BY created_at").all(id),
    phones: liveDeviceKeys(id).map(({ id: keyId, name }) => ({ id: keyId, name })),
    accounts: Object.fromEntries(db.prepare("SELECT provider,label FROM setup_identities WHERE user_id=?").all(id).map((row) => [row.provider, row.label])),
    options: options(),
  });
  const settings = () => Object.fromEntries(Object.keys(PROVIDERS).map((provider) => {
    const config = readConfig(provider);
    return [provider, { on: Boolean(config), clientId: config?.clientId || "", tenantId: config?.tenantId || "", callback: callback(provider) }];
  }));
  function activeUser(id) {
    const user = auth.getUser(id);
    if (user?.status !== "active") throw new Problem(403, "This account is turned off. Ask your administrator.");
    return user;
  }
  function signedIn(user, method) {
    db.prepare("UPDATE users SET last_login_at=? WHERE id=?").run(now(), user.id);
    audit("setup_signed_in", { actor: `user:${user.id}`, method });
  }

  // --- Passkeys (WebAuthn), including Windows Hello, Touch ID and phones ---
  const ALGS = { "-7": (key) => key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails.namedCurve === "prime256v1", "-8": (key) => key.asymmetricKeyType === "ed25519", "-257": (key) => key.asymmetricKeyType === "rsa" };
  const bad = () => new Problem(400, "That passkey did not work. Try again.");
  function checkPasskey(body, type, kind) {
    const raw = bytes(body?.clientData), data = bytes(body?.authData);
    let client;
    try { client = JSON.parse(raw.toString("utf8")); } catch { throw bad(); }
    const started = take(client?.challenge);
    // Flags: 1 = the person was present, 4 = verified by fingerprint, face or PIN.
    if (!started || started.kind !== kind || client.type !== type || client.origin !== origin || client.crossOrigin === true
      || data.length < 37 || !timingSafeEqual(data.subarray(0, 32), sha256(rpId)) || (data[32] & 5) !== 5) throw bad();
    return { started, raw, data, counter: data.readUInt32BE(33) };
  }
  // Checks a passkey answer against the stored key and returns whose it is.
  function usePasskey(body, kind) {
    const { started, raw, data, counter } = checkPasskey(body, "webauthn.get", kind);
    const row = db.prepare("SELECT * FROM setup_passkeys WHERE id=?").get(String(body?.id || ""));
    if (!row) throw new Problem(401, "This passkey is not linked to an account here. Sign in another way, then add it.");
    const key = createPublicKey({ key: Buffer.from(row.public_key, "base64"), format: "der", type: "spki" });
    let good = false;
    try { good = verify(row.alg === -8 ? null : "sha256", Buffer.concat([data, sha256(raw)]), key, bytes(body?.signature)); } catch { /* treated as a bad signature */ }
    if (!good || ((counter || row.counter) && counter <= row.counter)) throw bad();
    const user = activeUser(row.user_id);
    db.prepare("UPDATE setup_passkeys SET counter=?,last_used_at=? WHERE id=?").run(counter, now(), row.id);
    return { user, started };
  }
  // Asks for a fingerprint, face, PIN or password right now, for this one action. Being signed in is
  // not enough: an AI that controls the browser could click a button, but it cannot do this.
  const hasPassword = (id) => !db.prepare("SELECT 1 FROM setup_no_password WHERE user_id=?").get(id);
  // A password only counts as proof together with a code from the authenticator app.
  const ways = (id) => ({ passkey: own(id).passkeys.length > 0, phone: liveDeviceKeys(id).length > 0, password: hasPassword(id) && auth.secondFactor.enrolled(id) });
  function prove(req, who, purpose) {
    const can = ways(who.user.id), proof = req.body?.proof;
    if (!can.passkey && !can.phone && !can.password) throw new Problem(409, hasPassword(who.user.id) ? "Add a passkey first, or sign out and sign in with your password to set up your authenticator app." : "Add a passkey on the setup page first. It proves that it is really you.");
    if (!proof) throw Object.assign(new Problem(428, "Confirm that it is you."), { reason: "confirm", more: { purpose, ways: can } });
    limit(req, "confirm", 60);
    if (proof.passkey) {
      const { user, started } = usePasskey(proof.passkey, "confirm");
      if (user.id !== who.user.id || started.userId !== who.user.id || started.purpose !== purpose) throw bad();
    } else if (proof.phone) {
      const { user, started } = useDeviceKey(proof.phone, "confirm");
      if (user.id !== who.user.id || started.userId !== who.user.id || started.purpose !== purpose) throw bad();
    } else {
      if (!can.password || !auth.authenticate(who.user.email, proof.password)) throw new Problem(403, "That password is not right. After 5 wrong tries, the account locks for 15 minutes.");
      if (!auth.secondFactor.check(who.user.id, proof.code, { again: true })) {
        auth.noteSecondFactorFailure(who.user.id);
        throw new Problem(403, "That code is not right. Type the newest code from your authenticator app, or a recovery code.");
      }
      auth.unlockUser(who.user.id);
    }
  }
  route("post", "/confirm/options", "user", (req, _res, who) => ({ challenge: remember({ kind: "confirm", userId: who.user.id, purpose: String(req.body?.purpose || "") }, 120), rpId, allow: own(who.user.id).passkeys.map((key) => key.id) }));
  route("post", "/passkeys/options", "user", (req, _res, who) => {
    const keys = own(who.user.id).passkeys, can = ways(who.user.id);
    if (can.passkey || can.password) prove(req, who, "add-passkey");
    else if (who.raw.created_at < now() - 600) throw new Problem(409, "Sign out and sign in again, then add the passkey within 10 minutes.");
    if (keys.length >= 10) throw new Problem(409, "You already have 10 passkeys. Remove one first.");
    return { challenge: remember({ kind: "add", userId: who.user.id }, 300), rpId, userId: Buffer.from(who.user.id).toString("base64url"), email: who.user.email, name: who.user.display_name, exclude: keys.map((key) => key.id) };
  });
  route("post", "/passkeys", "user", (req, _res, who) => {
    const { started, data, counter } = checkPasskey(req.body, "webauthn.create", "add");
    const id = bytes(req.body?.id), alg = Number(req.body?.alg);
    if (started.userId !== who.user.id || !(data[32] & 64) || !id.length || data.length < 55 + id.length || data.readUInt16BE(53) !== id.length || !data.subarray(55, 55 + id.length).equals(id)) throw bad();
    let key;
    try { key = createPublicKey({ key: bytes(req.body?.publicKey), format: "der", type: "spki" }); } catch { throw bad(); }
    if (!ALGS[alg]?.(key)) throw bad();
    const name = String(req.body?.name || "").trim().slice(0, 60) || "Passkey";
    if (db.prepare("SELECT 1 FROM setup_passkeys WHERE id=?").get(id.toString("base64url"))) throw new Problem(409, "This passkey is already added.");
    db.prepare("INSERT INTO setup_passkeys (id,user_id,name,public_key,alg,counter,created_at) VALUES (?,?,?,?,?,?,?)")
      .run(id.toString("base64url"), who.user.id, name, key.export({ format: "der", type: "spki" }).toString("base64"), alg, counter, now());
    audit("setup_passkey_added", { actor: `user:${who.user.id}`, name });
    return { ok: true };
  });
  route("post", "/passkeys/remove", "user", (req, _res, who) => {
    db.prepare("DELETE FROM setup_passkeys WHERE id=? AND user_id=?").run(String(req.body?.id || ""), who.user.id);
    audit("setup_passkey_removed", { actor: `user:${who.user.id}` });
    return { ok: true };
  });
  route("post", "/passkey-login/options", "open", (req) => {
    limit(req, "passkey", 60);
    return { challenge: remember({ kind: "login" }, 300), rpId };
  });
  route("post", "/passkey-login", "open", (req, res) => {
    limit(req, "passkey", 60);
    const { user } = usePasskey(req.body, "login");
    signedIn(user, "passkey");
    return me(user, signIn(req, res, user.id).csrf_token);
  });

  // A phone that wants Face ID first signs a challenge with its new key, proving it really holds it.
  // The key is only saved once the person also proves who they are: by signing in with password and
  // code, by approving the phone from a passkey, or (later) by confirming under My sign-in.
  route("post", "/phone-keys/challenge", "open", (req) => {
    limit(req, "phone-key", 30);
    return { challenge: remember({ kind: "phone-own" }, 300) };
  });
  function checkPhoneKey(body) {
    if (!body) return null;
    const started = take(body.challenge);
    if (!started || started.kind !== "phone-own" || !checkDeviceSignature(body.publicKey, body.challenge, body.signature)) throw bad();
    return { publicKey: String(body.publicKey), name: String(body.name || "").trim().slice(0, 60) || "Phone app" };
  }
  function savePhoneKey(userId, key) {
    if (!key) return null;
    if (liveDeviceKeys(userId).length >= 10) throw new Problem(409, "You already have 10 phones with Face ID. Remove one under My sign-in first.");
    const id = random();
    db.prepare("INSERT INTO setup_device_keys (id,user_id,name,public_key,created_at,last_used_at) VALUES (?,?,?,?,?,?)").run(id, userId, key.name, key.publicKey, now(), now());
    audit("setup_phone_key_added", { actor: `user:${userId}`, name: key.name });
    return { id, days: PHONE_KEY_DAYS };
  }
  // Turning on Face ID later, from a phone that is already signed in. Asks for proof like adding a passkey.
  route("post", "/phone-keys", "user", (req, _res, who) => {
    const can = ways(who.user.id);
    if (can.passkey || can.phone || can.password) prove(req, who, "add-phone-key");
    else if (who.raw.created_at < now() - 600) throw new Problem(409, "Sign out and sign in again, then turn on Face ID within 10 minutes.");
    return savePhoneKey(who.user.id, checkPhoneKey(req.body?.phoneKey));
  });
  route("post", "/phone-keys/remove", "user", (req, _res, who) => {
    db.prepare("DELETE FROM setup_device_keys WHERE id=? AND user_id=?").run(String(req.body?.id || ""), who.user.id);
    audit("setup_phone_key_removed", { actor: `user:${who.user.id}` });
    return { ok: true };
  });
  route("post", "/phone-login/options", "open", (req) => {
    limit(req, "phone-login", 60);
    return { challenge: remember({ kind: "phone-login" }, 120) };
  });
  route("post", "/phone-login", "open", (req, res) => {
    limit(req, "phone-login", 60);
    const { user } = useDeviceKey(req.body, "phone-login");
    signedIn(user, "Face ID in the phone app");
    return me(user, signIn(req, res, user.id).csrf_token);
  });

  // --- Google and Microsoft (OpenID Connect with PKCE) ---
  function returnPath(value) {
    const text = String(value || "/setup");
    try {
      const url = new URL(text, base);
      if (text.startsWith("/") && url.origin === origin && (/^\/setup(?:\/[a-z]+)?$/.test(url.pathname) || url.pathname === "/approve" || url.pathname === "/pcap" || url.pathname === "/authorize")) return url.pathname + url.search;
    } catch { /* falls through */ }
    return "/setup";
  }
  const cookie = (value, age) => `vodia_sso=${value}; Path=/sso; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
  route("post", "/sso/start", "open", (req, res, who) => {
    limit(req, "sso", 60);
    const id = String(req.body?.provider || ""), provider = Object.hasOwn(PROVIDERS, id) && PROVIDERS[id], config = provider && readConfig(id);
    if (!config) throw new Problem(404, "This sign-in option is not set up.");
    if (req.body?.link && !who) throw new Problem(401, "Please sign in.");
    if (req.body?.token && openLink(req.body.token).kind !== "invite") throw new Problem(409, "This link is only for choosing a new password.");
    const verifier = random(), nonce = random(), browser = random();
    const state = remember({ kind: "sso", provider: id, verifier, nonce, browser, back: returnPath(req.body?.back), linkUser: req.body?.link ? who.user.id : null, token: req.body?.token || null }, 600);
    res.setHeader("Set-Cookie", cookie(browser, 600));
    return { url: `${provider.authorize(config)}?${new URLSearchParams({ client_id: config.clientId, response_type: "code", response_mode: "query", redirect_uri: callback(id), scope: "openid email profile", state, nonce, code_challenge: sha256(verifier).toString("base64url"), code_challenge_method: "S256", prompt: "select_account" })}` };
  });
  async function finish(req, res, started, id) {
    const provider = PROVIDERS[id], config = readConfig(id);
    if (req.query.error || !req.query.code) throw new Problem(400, `${provider.name} sign-in was cancelled or not allowed.`);
    if (!config) throw new Problem(404, "This sign-in option is not set up.");
    let reply, data;
    try {
      reply = await fetch(provider.token(config), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, redirect: "error", signal: AbortSignal.timeout(10000),
        body: new URLSearchParams({ grant_type: "authorization_code", code: String(req.query.code), redirect_uri: callback(id), client_id: config.clientId, client_secret: config.clientSecret, code_verifier: started.verifier }) });
      data = await reply.json();
    } catch { throw new Problem(502, `We could not reach ${provider.name}. Try again.`); }
    if (!reply.ok || !data.id_token) {
      console.error(`[vodia-mcp] ${id} sign-in refused:`, String(data.error || reply.status).slice(0, 80));
      throw new Problem(502, data.error === "invalid_client" ? `${provider.name} refused the client ID or secret. An administrator needs to check them on the setup page.` : `${provider.name} refused this sign-in. Try again.`);
    }
    // The token came straight from the provider over TLS, so its claims are checked rather than its signature.
    let claims;
    try { claims = JSON.parse(Buffer.from(data.id_token.split(".")[1], "base64url").toString("utf8")); } catch { claims = {}; }
    if (!provider.issuers(config).includes(claims.iss) || claims.aud !== config.clientId || !(claims.exp > now() - 60) || claims.nonce !== started.nonce) throw new Problem(400, `The answer from ${provider.name} was not valid. Try again.`);
    const { subject, label, email } = provider.who(claims, config);
    if (!subject || !label) throw new Problem(403, `This ${provider.name} account cannot be used here.`);
    const link = (userId) => {
      db.prepare("DELETE FROM setup_identities WHERE provider=? AND user_id=?").run(id, userId);
      db.prepare("INSERT INTO setup_identities (provider,subject,user_id,label,created_at) VALUES (?,?,?,?,?)").run(id, subject, userId, label, now());
      audit("setup_account_linked", { actor: `user:${userId}`, provider: id });
    };
    const known = db.prepare("SELECT user_id FROM setup_identities WHERE provider=? AND subject=?").get(id, subject);
    if (started.linkUser) {
      if (session(req)?.user.id !== started.linkUser) throw new Problem(401, "You were signed out. Sign in and try again.");
      if (known && known.user_id !== started.linkUser) throw new Problem(409, `This ${provider.name} account already belongs to someone else here.`);
      link(started.linkUser);
      return "/setup";
    }
    let user;
    if (started.token) {
      if (known) throw new Problem(409, `This ${provider.name} account is already in use here. Go to the sign-in page instead.`);
      user = acceptLink(started.token, random());
      db.prepare("INSERT OR IGNORE INTO setup_no_password (user_id) VALUES (?)").run(user.id);
      link(user.id);
    } else if (known) user = activeUser(known.user_id);
    else {
      const match = email && auth.listUsers().find((item) => item.email === email.toLowerCase());
      if (!match) throw new Problem(403, `No account here matches ${label}. Sign in with your password first, then connect ${provider.name} on the setup page. New here? Ask for an invite link.`);
      user = activeUser(match.id);
      if (db.prepare("SELECT 1 FROM setup_identities WHERE provider=? AND user_id=?").get(id, user.id)) throw new Problem(403, `Your account is connected to a different ${provider.name} account.`);
      link(user.id);
    }
    signedIn(user, id);
    signIn(req, res, user.id);
    return started.back;
  }
  app.get("/sso/:provider/callback", async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    const id = String(req.params.provider), started = take(req.query.state);
    const browser = /(?:^|;\s*)vodia_sso=([\w-]+)/.exec(req.headers.cookie || "")?.[1];
    let back = "/setup", error;
    try {
      if (!started || started.kind !== "sso" || started.provider !== id || started.browser !== browser) throw new Problem(400, "This sign-in took too long or was opened twice. Try again.");
      back = started.back;
      const next = await finish(req, res, started, id);
      res.append("Set-Cookie", cookie("", 0));
      return res.redirect(302, next);
    } catch (caught) { error = caught; }
    if (!(error instanceof Problem)) console.error("[vodia-mcp] sign-in failed:", error?.message || error);
    res.status(error.status || 500).type("html").send(page("Sign-in problem", `<h1>We couldn't sign you in</h1><p>${escapeHtml(error instanceof Problem ? error.message : "Something went wrong. Try again.")}</p><p><a class="button" href="${escapeHtml(back)}">Go back</a></p>`));
  });
  route("post", "/accounts/remove", "user", (req, _res, who) => {
    db.prepare("DELETE FROM setup_identities WHERE provider=? AND user_id=?").run(String(req.body?.provider || ""), who.user.id);
    return { ok: true };
  });
  route("post", "/sso/settings", "admin", (req, _res, who) => {
    const id = String(req.body?.provider || "");
    if (!Object.hasOwn(PROVIDERS, id)) throw new Problem(404, "Unknown sign-in option.");
    prove(req, who, `sso:${id}`);
    if (req.body?.off) db.prepare("DELETE FROM setup_sso WHERE provider=?").run(id);
    else {
      const clientId = String(req.body?.clientId || "").trim(), tenantId = String(req.body?.tenantId || "").trim().toLowerCase(), old = readConfig(id);
      const clientSecret = String(req.body?.clientSecret || "").trim() || (old?.clientId === clientId ? old.clientSecret : "");
      if (id === "google" && !/^[\w-]+\.apps\.googleusercontent\.com$/.test(clientId)) throw new Problem(422, "The client ID should end in .apps.googleusercontent.com");
      if (id === "microsoft" && (!GUID.test(clientId) || !GUID.test(tenantId))) throw new Problem(422, "Copy the Application (client) ID and the Directory (tenant) ID from the Overview page.");
      if (!clientSecret) throw new Problem(422, "Enter the client secret.");
      if (id === "microsoft" && GUID.test(clientSecret)) throw new Problem(422, "That is the Secret ID. Copy the secret's Value instead.");
      saveConfig(id, { clientId, clientSecret, ...(id === "microsoft" ? { tenantId } : {}) });
    }
    audit("setup_sso_changed", { actor: `user:${who.user.id}`, provider: id, on: !req.body?.off });
    return { ok: true };
  });

  // Extra buttons on the page where Claude asks people to sign in.
  auth.signInOptions = (back) => {
    const on = options(), button = (id, text, hidden) => `<button type="button" class="other" data-signin="${id}"${hidden ? " hidden" : ""}>${text}</button>`;
    return `<div id="signin" data-back="${escapeHtml(back)}"><p class="error" id="signin-error" role="alert" hidden></p>${button("passkey", "Sign in with a passkey", true)}${on.google ? button("google", "Continue with Google") : ""}${on.microsoft ? button("microsoft", "Continue with Microsoft") : ""}</div><script src="/setup-assets/signin.js"></script>`;
  };
  return { own, settings, options, prove, checkPhoneKey, savePhoneKey };
}
