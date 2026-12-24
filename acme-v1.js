// A Let's Encrypt certificate for one tenant, made by this server and put on the PBX.
//
// Does what Vodia's manual certbot script does (doc.vodia.com/docs/manual-certbot), but proves the name with a DNS
// record in the connected Cloudflare domain. So the PBX keeps running, port 80 can stay closed and nothing is
// installed on the PBX. The certificate's private key is made here in memory, sent once to the PBX, and never kept,
// logged or returned.
import { X509Certificate, createHash, createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { covers, parsePem } from "./certs-v1.js";

const LETS_ENCRYPT = "https://acme-v02.api.letsencrypt.org/directory";
const directoryUrl = () => {
  const other = String(process.env.VODIA_MCP_ACME_DIRECTORY || "").trim(); // for tests, on this machine only
  return /^http:\/\/127\.0\.0\.1:\d+\/directory$/.test(other) ? other : LETS_ENCRYPT;
};
const b64 = (value) => Buffer.from(value).toString("base64url");
const wait = (ms) => new Promise((done) => setTimeout(done, ms));

// --- The certificate request (PKCS#10), written by hand so no extra program or package is needed. ---
function der(tag, ...parts) {
  const body = Buffer.concat(parts.map((part) => Buffer.from(part))), size = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n % 256);
  return Buffer.concat([Buffer.from(body.length < 128 ? [tag, body.length] : [tag, 0x80 | size.length, ...size]), body]);
}
const OID = { cn: [0x55, 4, 3], san: [0x55, 0x1d, 0x11], extensions: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 0x0e], sha256Rsa: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b] };
export function makeRequest(name, { publicKey, privateKey }) {
  const san = der(0x30, der(6, OID.san), der(4, der(0x30, der(0x82, Buffer.from(name, "ascii")))));
  // A common name takes 64 characters at most. A longer name is only in the alternative names, which is what counts.
  const subject = name.length <= 64 ? der(0x30, der(0x31, der(0x30, der(6, OID.cn), der(0x0c, Buffer.from(name, "ascii"))))) : der(0x30);
  const info = der(0x30, der(2, [0]), subject, publicKey.export({ type: "spki", format: "der" }), der(0xa0, der(0x30, der(6, OID.extensions), der(0x31, der(0x30, san)))));
  return der(0x30, info, der(0x30, der(6, OID.sha256Rsa), der(5)), der(3, [0], sign("sha256", info, privateKey)));
}

// --- Let's Encrypt (ACME, RFC 8555). The account is only for this one certificate, so no account key is kept. ---
async function connectAcme() {
  const start = directoryUrl(), origin = new URL(start).origin;
  const get = async (url, options = {}) => {
    if (new URL(url).origin !== origin) throw new Error("Let's Encrypt pointed to another server. Stopped.");
    try { return await fetch(url, { redirect: "error", signal: AbortSignal.timeout(20_000), ...options }); }
    catch { throw new Error("Let's Encrypt could not be reached from this server."); }
  };
  const first = await get(start);
  if (!first.ok) throw new Error(`Let's Encrypt answered HTTP ${first.status}. Try again later.`);
  const directory = await first.json();
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const { crv, kty, x, y } = publicKey.export({ format: "jwk" }), jwk = { crv, kty, x, y };
  let nonce = null, account = null;
  async function post(url, payload, again = 2) {
    if (!nonce) nonce = (await get(directory.newNonce, { method: "HEAD" })).headers.get("replay-nonce");
    const head = b64(JSON.stringify({ alg: "ES256", nonce, url, ...(account ? { kid: account } : { jwk }) })), body = payload === "" ? "" : b64(JSON.stringify(payload));
    const signature = sign("sha256", Buffer.from(`${head}.${body}`), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
    const reply = await get(url, { method: "POST", headers: { "content-type": "application/jose+json" }, body: JSON.stringify({ protected: head, payload: body, signature }) });
    nonce = reply.headers.get("replay-nonce");
    const text = await reply.text(); let data = null; try { data = JSON.parse(text); } catch {}
    if (reply.ok) return { data, text, location: reply.headers.get("location") };
    if (/badNonce$/.test(data?.type || "") && again) return post(url, payload, again - 1);
    throw new Error(`Let's Encrypt refused: ${String(data?.detail || `HTTP ${reply.status}`).slice(0, 300)}`);
  }
  account = (await post(directory.newAccount, { termsOfServiceAgreed: true })).location;
  const thumbprint = createHash("sha256").update(JSON.stringify(jwk)).digest("base64url");
  return { directory, post, thumbprint };
}
const whyNot = (thing) => String(thing?.error?.detail || thing?.challenges?.find((row) => row.error)?.error?.detail || "no reason given").slice(0, 300);
async function until(read, ready, what) {
  const step = Number(process.env.VODIA_MCP_ACME_POLL_MS || 3000);
  for (let i = 0; i < 40; i += 1) {
    const now = (await read()).data;
    if (ready.includes(now?.status)) return now;
    if (now?.status === "invalid") throw new Error(`Let's Encrypt could not ${what}: ${whyNot(now)}`);
    await wait(step);
  }
  throw new Error(`Let's Encrypt did not ${what} in time. Try again later.`);
}

// Asks the domain's own name servers, so no resolver goes on remembering "not there yet".
export async function waitForTxt(name, value, zone, timeoutMs = Number(process.env.VODIA_MCP_DNS_PROPAGATION_TIMEOUT_MS || 60_000)) {
  const end = Date.now() + timeoutMs, resolver = new Resolver({ timeout: 3000, tries: 1 });
  const servers = String(process.env.VODIA_MCP_DNS_PROPAGATION_RESOLVERS || "").split(",").map((row) => row.trim()).filter(Boolean);
  try {
    if (!servers.length) { const finder = new Resolver({ timeout: 3000, tries: 1 }); finder.setServers(["1.1.1.1", "8.8.8.8"]); for (const host of (await finder.resolveNs(zone)).slice(0, 2)) servers.push(...(await finder.resolve4(host)).slice(0, 1)); }
    resolver.setServers(servers);
  } catch { await wait(Math.min(timeoutMs, 20_000)); return false; }
  while (Date.now() < end) {
    const rows = await resolver.resolveTxt(name).catch(() => []);
    if (rows.some((row) => row.join("") === value)) return true;
    await wait(2000);
  }
  return false;
}

// putTxt(name, value) makes the record and returns how to take it away again. It is always taken away.
export async function issueCertificate(name, { zone, putTxt }) {
  const acme = await connectAcme();
  const order = await acme.post(acme.directory.newOrder, { identifiers: [{ type: "dns", value: name }] });
  for (const url of order.data.authorizations) {
    const asked = (await acme.post(url, "")).data;
    if (asked.status === "valid") continue;
    const challenge = asked.challenges.find((row) => row.type === "dns-01");
    if (!challenge) throw new Error("Let's Encrypt offers no DNS check for this name.");
    const value = createHash("sha256").update(`${challenge.token}.${acme.thumbprint}`).digest("base64url"), record = `_acme-challenge.${name}`;
    const takeAway = await putTxt(record, value);
    try {
      await waitForTxt(record, value, zone); // Not seen here can also mean this server can't look it up. Let's Encrypt decides.
      await acme.post(challenge.url, {});
      await until(() => acme.post(url, ""), ["valid"], "check the name");
    } finally { await takeAway(); }
  }
  // RSA 2048 works on every PBX version; before version 70 the PBX takes nothing larger, and no other kind.
  const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
  await acme.post(order.data.finalize, { csr: makeRequest(name, keys).toString("base64url") });
  const done = await until(() => acme.post(order.location, ""), ["valid"], "make the certificate");
  const certificate = (await acme.post(done.certificate, "")).text, chain = parsePem(certificate), leaf = chain[0];
  const privateKey = keys.privateKey.export({ type: "pkcs8", format: "pem" });
  if (!(leaf instanceof X509Certificate) || !leaf.checkPrivateKey(createPrivateKey(privateKey)) || !String(leaf.subjectAltName).split(/,\s*/).some((row) => row.startsWith("DNS:") && covers(row.slice(4), name))) throw new Error("The certificate that came back is not for this name and key. Nothing was put on the PBX.");
  if (chain.length < 2) throw new Error("The certificate came back without its intermediate, so phones would not trust it. Nothing was put on the PBX.");
  return { certificate, privateKey, expires: new Date(leaf.validTo).toISOString(), issuer: /CN=([^\n]+)/.exec(leaf.issuer)?.[1] || "Let's Encrypt" };
}
