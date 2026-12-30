// Certificate check for the Vodia PBX: is each tenant's certificate set up and imported correctly?
//
// The PBX's /rest/system/certs list gives id, subject and type, and the PEM when the version includes it (the
// API's own example calls that field "public"). It is found by its content, not its name. Everything else is worked out
// here from the PEM itself (node:crypto X509Certificate), and, when asked, from a live TLS handshake to each
// tenant name, which shows what phones and browsers actually get.
//
// What it catches (also for an uploaded wildcard certificate):
// - the certificate does not cover the tenant name (e.g. *.example.com does not cover a.b.example.com,
//   and does not cover example.com itself)
// - expired, not valid yet, or expiring within the warning days
// - the chain is missing its intermediate, or the certificates were pasted in the wrong order
// - self-signed or Vodia's own certificate where a public one is expected
// - the private key on the PBX does not belong to the certificate (checked here, never returned)
// - key size: PBX versions before 69 take 2048-bit RSA keys only; 3072/4096-bit keys fail there
// - a tenant name with no certificate, and certificates left over from tenants that no longer exist
// Nothing secret is returned: no PEM, no private key, only what is printed on the certificate.
import { X509Certificate, createPrivateKey, createPublicKey } from "node:crypto";
import { rootCertificates, connect } from "node:tls";
import { readFileSync } from "node:fs";
import { Resolver } from "node:dns/promises";

export const WARN_DAYS = 30;
// From this version on the PBX takes 3072 and 4096-bit RSA keys (doc.vodia.com/docs/admin-certs).
export const BIG_KEYS_FROM = 69;
const DAY = 86_400_000;

export function pemBlocks(text) {
  return String(text || "").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
}
export function parsePem(text) {
  const out = [];
  for (const block of pemBlocks(text)) { try { out.push(new X509Certificate(block)); } catch {} }
  return out;
}

const cnOf = (dn) => (/(?:^|\n|,\s*)CN=([^\n,]+)/.exec(String(dn || ""))?.[1] || "").trim();
const orgOf = (dn) => (/(?:^|\n|,\s*)O=([^\n,]+)/.exec(String(dn || ""))?.[1] || "").trim();
export function namesOf(x509) {
  const sans = String(x509.subjectAltName || "").split(/,\s*/).filter((s) => s.startsWith("DNS:")).map((s) => s.slice(4).trim().toLowerCase());
  const cn = cnOf(x509.subject).toLowerCase();
  return sans.length ? sans : cn ? [cn] : [];
}
// A wildcard covers exactly one label: *.example.com covers a.example.com, not example.com or a.b.example.com.
export function covers(pattern, host) {
  const p = String(pattern).toLowerCase(), h = String(host).toLowerCase().replace(/\.$/, "");
  if (p === h) return true;
  if (!p.startsWith("*.")) return false;
  const rest = p.slice(2), dot = h.indexOf(".");
  return dot > 0 && h.slice(dot + 1) === rest;
}
// Why a name is not covered, in plain words, for the commonest wildcard mistakes.
export function whyNotCovered(names, host) {
  const h = host.toLowerCase();
  for (const n of names.filter((n) => n.startsWith("*."))) {
    const base = n.slice(2);
    if (h === base) return `${n} does not cover ${host} itself; the certificate also needs ${base} as a name`;
    if (h.endsWith(`.${base}`)) return `${n} covers only one level; ${host} is two or more levels below ${base}`;
  }
  return `the certificate is for ${names.slice(0, 5).join(", ") || "no name"}${names.length > 5 ? ", ..." : ""}, not ${host}`;
}

export function keyOf(x509) {
  const key = x509.publicKey, type = key.asymmetricKeyType, d = key.asymmetricKeyDetails || {};
  return { type: type === "rsa" || type === "rsa-pss" ? "RSA" : type === "ec" ? "ECDSA" : String(type || "?").toUpperCase(), bits: d.modulusLength || null, curve: d.namedCurve || null };
}

const isSelfSigned = (x) => { try { return x.issuer === x.subject && x.verify(x.publicKey); } catch { return false; } };
const ROOTS = (() => { const list = []; // A company's own CA counts too, given to Node the usual way.
  let own = []; try { if (process.env.NODE_EXTRA_CA_CERTS) own = pemBlocks(readFileSync(process.env.NODE_EXTRA_CA_CERTS, "utf8")); } catch {}
  for (const pem of [...rootCertificates, ...own]) { try { list.push(new X509Certificate(pem)); } catch {} } return list; })();
// Is the last certificate of the chain signed by a root everyone trusts (or a root itself)?
function endsAtRoot(last, extra = []) {
  const roots = extra.length ? [...ROOTS, ...extra] : ROOTS;
  if (roots.some((root) => root.fingerprint256 === last.fingerprint256)) return true;
  return roots.some((root) => { try { return last.checkIssued(root) && last.verify(root.publicKey); } catch { return false; } });
}

// Everything about one PEM bundle: the leaf, the chain, and what is wrong with it.
export function describeBundle(pem, { now = Date.now(), warnDays = WARN_DAYS, pbxMajor = null, extraRoots = [] } = {}) {
  const certs = parsePem(pem);
  if (!certs.length) return { ok: false, problems: ["no readable certificate in it"], warnings: [] };
  // The leaf is the one that is not a CA; normally the first.
  const leaf = certs.find((c) => !c.ca) || certs[0];
  const rest = certs.filter((c) => c !== leaf);
  const problems = [], warnings = [];
  const from = Date.parse(leaf.validFrom), to = Date.parse(leaf.validTo), daysLeft = Math.floor((to - now) / DAY);
  if (to < now) problems.push(`expired on ${new Date(to).toISOString().slice(0, 10)}`);
  else if (from > now) problems.push(`not valid until ${new Date(from).toISOString().slice(0, 10)}`);
  else if (daysLeft <= warnDays) warnings.push(`expires in ${daysLeft} day${daysLeft === 1 ? "" : "s"} (${new Date(to).toISOString().slice(0, 10)})`);
  const self = isSelfSigned(leaf);
  // Walk the chain from the leaf: each one must be signed by the next one given.
  let chain = "complete", at = leaf;
  const order = [leaf];
  for (let guard = 0; guard < 6 && !isSelfSigned(at); guard++) {
    const next = rest.find((c) => !order.includes(c) && (() => { try { return at.checkIssued(c) && at.verify(c.publicKey); } catch { return false; } })());
    if (!next) break;
    order.push(next); at = next;
  }
  if (self) chain = "self-signed";
  else if (!endsAtRoot(at, extraRoots)) { chain = "incomplete"; problems.push(`the chain is incomplete: the intermediate certificate for "${cnOf(at.issuer) || at.issuer}" is missing, so phones and browsers may not trust it`); }
  if (rest.length && order.length - 1 < rest.length) warnings.push(`${rest.length - (order.length - 1)} certificate${rest.length - (order.length - 1) === 1 ? "" : "s"} in the bundle do not belong to this chain`);
  if (certs[0] !== leaf) warnings.push("the certificates are not in the usual order (the server certificate should come first)");
  const key = keyOf(leaf);
  if (pbxMajor !== null && pbxMajor < BIG_KEYS_FROM && key.type === "RSA" && key.bits > 2048) problems.push(`RSA ${key.bits}-bit key: this PBX (version ${pbxMajor}) only takes 2048-bit RSA keys; use a 2048-bit key or upgrade to version ${BIG_KEYS_FROM} or newer`);
  if (pbxMajor !== null && pbxMajor < 70 && key.type === "ECDSA") warnings.push("ECDSA key: check that this PBX version accepts it, older versions expect RSA 2048");
  const names = namesOf(leaf);
  return {
    ok: !problems.length, problems, warnings,
    leaf: { commonName: cnOf(leaf.subject), names, wildcard: names.some((n) => n.startsWith("*.")), issuer: cnOf(leaf.issuer) || orgOf(leaf.issuer), issuerOrg: orgOf(leaf.issuer), validFrom: new Date(from).toISOString(), validTo: new Date(to).toISOString(), daysLeft, key, selfSigned: self, serial: leaf.serialNumber, fingerprint256: leaf.fingerprint256 },
    chain: { status: chain, length: order.length, intermediates: order.slice(1).map((c) => cnOf(c.subject)) },
    _leaf: leaf, _order: order,
  };
}

// Does a private key (kept on the PBX) belong to this certificate? The key is used here only and never returned.
export function keyMatches(leaf, privatePem) {
  if (!privatePem || !/PRIVATE KEY-----/.test(String(privatePem))) return null;
  try {
    const pub = createPublicKey(createPrivateKey(String(privatePem))).export({ type: "spki", format: "der" });
    return Buffer.compare(pub, leaf.publicKey.export({ type: "spki", format: "der" })) === 0;
  } catch { return null; }
}

// The certificate text of one row, whatever the field is called: PEM, or the same data in base64 without the BEGIN line.
const textsOf = (value, depth = 0) => typeof value === "string" ? [value] : value && typeof value === "object" && depth < 3 ? Object.values(value).flatMap((v) => textsOf(v, depth + 1)) : [];
export function certTextOf(row) {
  const texts = textsOf(row).map((t) => t.replace(/\\r/g, "").replace(/\\n/g, "\n"));
  const blocks = [...new Set(texts.flatMap(pemBlocks))];
  if (blocks.length) return blocks.join("\n");
  for (const t of texts) {
    const flat = t.replace(/\s+/g, "");
    if (flat.length < 200 || !/^MII[A-Za-z0-9+/]+=*$/.test(flat)) continue;
    const pem = `-----BEGIN CERTIFICATE-----\n${flat.match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE-----`;
    if (parsePem(pem).length) return pem; // a bare private key does not parse as a certificate
  }
  return "";
}
// The rows of the list: an array, a numbered object, or either of those inside a wrapper such as { certs: [...] }.
export function certRows(list) {
  const isRow = (v) => v && typeof v === "object" && !Array.isArray(v) && ("subject" in v || "type" in v || Boolean(certTextOf(v)));
  const values = Array.isArray(list) ? list : Object.values(list || {});
  const rows = values.filter(isRow);
  if (rows.length) return rows;
  for (const v of values) if (v && typeof v === "object") { const inner = Object.values(v).filter(isRow); if (inner.length) return inner; }
  return [];
}
// What the list looks like, to find out why it could not be read: counts and field names only, never a value.
export function listShape(list) {
  const rows = certRows(list), fields = {};
  for (const row of rows) for (const k of Object.keys(row)) if (/^[A-Za-z_][\w-]{0,30}$/.test(k)) fields[k] = (fields[k] || 0) + 1;
  const types = {};
  for (const row of rows) { const t = /^[a-z]{1,12}$/i.test(String(row.type || "")) ? String(row.type).toLowerCase() : "other"; types[t] = (types[t] || 0) + 1; }
  return { rows: rows.length, withCertificateText: rows.filter((r) => certTextOf(r)).length, fields, types };
}
const hostOf = (subject) => { const s = (cnOf(subject) || String(subject || "")).trim().toLowerCase(); return /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(s) ? s : ""; };

const PRIVATE_FIELDS = ["key", "private_key", "privatekey", "pk", "private"];
const privateOf = (entry) => { for (const f of PRIVATE_FIELDS) if (typeof entry?.[f] === "string" && entry[f].includes("PRIVATE KEY")) return entry[f]; return textsOf(entry).find((t) => /PRIVATE KEY-----/.test(t)) || null; };

// Tenants with their names (name + aliases) from /rest/system/domains.
export function tenantsOf(domains) {
  const rows = Array.isArray(domains) ? domains : Object.values(domains || {});
  return rows.map((d) => ({ name: String(d?.name || d?.domain || "").toLowerCase(), names: [...new Set([d?.name, d?.domain, ...(Array.isArray(d?.alias) ? d.alias : [])].filter(Boolean).map((n) => String(n).toLowerCase()))] })).filter((t) => t.name);
}

// The PBX's certificates that are not CAs it trusts (server, domain and default certificates), described.
export function serverCerts(list, options) {
  return certRows(list).filter((row) => !/^(client|ca|root|trusted)$/i.test(String(row.type || "")))
    .map((row) => {
      const text = certTextOf(row);
      // Listed, but without its text: only the name is known.
      if (!text) return { id: row.id ?? null, type: String(row.type || ""), subject: String(row.subject || ""), listedFor: hostOf(row.subject), problems: [], warnings: [] };
      const d = describeBundle(text, options);
      if (d._leaf) {
        const match = keyMatches(d._leaf, privateOf(row));
        if (match === false) { d.problems.push("the private key on the PBX does not belong to this certificate; import the matching key"); d.ok = false; }
        d.keyMatchesCert = match;
      }
      return { id: row.id ?? null, type: String(row.type || ""), subject: String(row.subject || ""), ...d };
    });
}

// Which certificate the PBX would use for a name: one of type "domain" naming it, else any that covers it, else the default.
export function pickFor(host, certs) {
  const usable = certs.filter((c) => c.leaf);
  const byType = (t) => usable.filter((c) => c.type.toLowerCase() === t);
  return byType("domain").find((c) => c.subject.toLowerCase() === host) || usable.filter((c) => c.type.toLowerCase() !== "default").find((c) => c.leaf.names.some((n) => covers(n, host)))
    || byType("default").find((c) => c.leaf.names.some((n) => covers(n, host)))
    // A wildcard for the same domain that does not quite fit (the bare domain, or two levels down): the likely mistake.
    || usable.find((c) => c.leaf.names.some((n) => n.startsWith("*.") && (host === n.slice(2) || host.endsWith(`.${n.slice(2)}`))))
    || byType("default")[0] || null;
}

const NO_CERT = "no certificate on the PBX for this name";
// What is really served settles it. A good live certificate overrules a list that does not show it, and a name that
// could be checked neither way is "could not check", never "no certificate".
export function applyLive(check, web) {
  const c = check;
  if (web?.reached && web.status === "fail") { c.status = "fail"; c.problems.push(...web.problems.map((p) => `live: ${p}`)); }
  else if (web?.reached) {
    if (c.problems.length === 1 && c.problems[0] === NO_CERT) { c.problems = []; c.warnings.push("the PBX's certificate list has none for this name, yet a valid one is served on port 443; a proxy or load balancer in front may be answering"); c.status = "warn"; }
    if (web.status === "warn") { c.warnings.push(...web.warnings.map((w) => `live: ${w}`)); if (c.status === "ok") c.status = "warn"; }
  } else {
    if (web) c.warnings.push(`live: ${web.problems[0]}`);
    if (c.unverified) c.warnings.push(`could not check: ${c.unverified}`);
    if (c.status === "ok" && (web || c.unverified)) c.status = "warn";
  }
  return c;
}

// One check per tenant name. Returns { host, tenant, status, cert, problems, warnings }.
export function checkTenants(tenants, certs, { only } = {}) {
  const out = [];
  for (const tenant of tenants) {
    if (only && tenant.name !== only.toLowerCase() && !tenant.names.includes(only.toLowerCase())) continue;
    for (const host of tenant.names) {
      const cert = pickFor(host, certs);
      const problems = [], warnings = [];
      // A row for this name without its text beats a default certificate, but not one that covers the name.
      const listed = certs.find((c) => c.listedFor && covers(c.listedFor, host));
      if (listed && !cert?.leaf.names.some((n) => covers(n, host))) {
        out.push({ host, tenant: tenant.name, status: "ok", problems, warnings, cert: { id: listed.id, type: listed.type, listedFor: listed.listedFor }, unverified: "the PBX lists a certificate for this name but not its contents, so its dates, chain and key can only be checked live" });
        continue;
      }
      if (!cert && (!certs.length || certs.some((c) => !c.leaf))) {
        out.push({ host, tenant: tenant.name, status: "ok", problems, warnings, cert: null, unverified: "no certificate for this name could be found in the PBX's list, but the list could not be read in full" });
        continue;
      }
      if (!cert) problems.push(NO_CERT);
      else {
        if (!cert.leaf.names.some((n) => covers(n, host))) problems.push(`the certificate the PBX would use does not cover this name: ${whyNotCovered(cert.leaf.names, host)}`);
        problems.push(...cert.problems); warnings.push(...cert.warnings);
        if (cert.leaf.selfSigned || /vodia/i.test(cert.leaf.issuerOrg || cert.leaf.issuer)) warnings.push(`issued by ${cert.leaf.issuer || "itself"}, not a public CA: phones and browsers will not trust it without extra setup`);
        if (cert.type.toLowerCase() === "default" && !cert.leaf.names.some((n) => covers(n, host))) warnings.push("this name falls back to the PBX's default certificate");
      }
      out.push({ host, tenant: tenant.name, status: problems.length ? "fail" : warnings.length ? "warn" : "ok", problems, warnings, cert: cert ? { id: cert.id, type: cert.type, ...stripLeaf(cert.leaf), chain: cert.chain, keyMatchesCert: cert.keyMatchesCert ?? null } : null });
    }
  }
  return out;
}
const stripLeaf = ({ commonName, names, wildcard, issuer, validTo, daysLeft, key }) => ({ commonName, names: names.slice(0, 20), wildcard, issuer, validTo, daysLeft, key });

// Certificates of type "domain" for names no tenant has any more.
export function leftovers(tenants, certs) {
  const all = [...new Set(tenants.flatMap((t) => t.names))];
  const names = (c) => c.leaf ? c.leaf.names : c.listedFor ? [c.listedFor] : [];
  return certs.filter((c) => c.type.toLowerCase() === "domain" && names(c).length && !names(c).some((n) => all.some((h) => covers(n, h))))
    .map((c) => ({ id: c.id, subject: c.subject, names: names(c).slice(0, 5), validTo: c.leaf?.validTo || null }));
}

// What a client really gets: a TLS handshake with the name as SNI. Only for tenant names from the PBX's own list.
export async function liveCheck(host, port = 443, options = {}) {
  const seen = await handshake(host, port, options);
  if (!seen.noName) return seen;
  // This server can go on remembering "no such name" for up to half an hour after the record was made. Ask public resolvers.
  const address = await (options.lookup || publicAddress)(host).catch(() => null);
  const { noName, ...result } = address ? await handshake(host, port, { ...options, address }) : seen;
  return result;
}
export async function publicAddress(host, servers = ["1.1.1.1", "8.8.8.8"]) {
  for (const server of servers) {
    const resolver = new Resolver({ timeout: 2000, tries: 1 }); resolver.setServers([server]);
    const found = await resolver.resolve4(host).catch(() => []);
    if (found.length) return found[0];
  }
  return null;
}
function handshake(host, port, { timeoutMs = 6000, now = Date.now(), warnDays = WARN_DAYS, address = null } = {}) {
  return new Promise((resolveCheck) => {
    const done = (result) => { try { socket.destroy(); } catch {} resolveCheck({ host, port, ...result }); };
    const socket = connect({ host: address || host, port, servername: host, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const peer = socket.getPeerCertificate(true);
      if (!peer || !peer.raw) return done({ reached: true, status: "fail", problems: ["the server sent no certificate"] });
      const pems = []; const seen = new Set();
      for (let c = peer; c && c.raw && !seen.has(c.fingerprint256); c = c.issuerCertificate) { seen.add(c.fingerprint256); pems.push(`-----BEGIN CERTIFICATE-----\n${c.raw.toString("base64")}\n-----END CERTIFICATE-----`); }
      const d = describeBundle(pems.join("\n"), { now, warnDays });
      const problems = [...d.problems], warnings = [...d.warnings];
      if (!d.leaf.names.some((n) => covers(n, host))) problems.unshift(`serves a certificate that does not cover ${host}: ${whyNotCovered(d.leaf.names, host)}`);
      if (!socket.authorized && socket.authorizationError && !problems.length) problems.push(`not trusted: ${socket.authorizationError}`);
      done({ reached: true, status: problems.length ? "fail" : warnings.length ? "warn" : "ok", trusted: Boolean(socket.authorized), why: socket.authorized ? null : String(socket.authorizationError || ""), protocol: socket.getProtocol?.() || null, served: stripLeaf(d.leaf), chain: d.chain, problems, warnings });
    });
    socket.on("timeout", () => done({ reached: false, status: "fail", problems: [`no answer on port ${port} within ${timeoutMs / 1000} s`] }));
    socket.on("error", (error) => done({ reached: false, ...(error?.code === "ENOTFOUND" ? { noName: true } : {}), status: "fail", problems: [error?.code === "ENOTFOUND" ? `${host} has no DNS record` : `could not connect on port ${port}: ${error?.code || error?.message}`] }));
  });
}

export const majorOf = (version) => { const m = /^(\d+)/.exec(String(version || "")); return m ? Number(m[1]) : null; };

// The signature algorithm of a certificate, read from its DER: SEQUENCE { tbsCertificate, SEQUENCE { OID, ... }, ... }.
const WEAK = { "2a864886f70d010104": "MD5", "2a864886f70d010105": "SHA-1", "2a8648ce3d0401": "SHA-1" };
export function weakSignature(x509) {
  const der = x509.raw;
  const open = (at) => { const first = der[at + 1]; if (first < 128) return { from: at + 2, size: first }; const n = first & 127; return { from: at + 2 + n, size: der.readUIntBE(at + 2, n) }; };
  try {
    const tbs = open(open(0).from), oid = open(open(tbs.from + tbs.size).from);
    return WEAK[der.subarray(oid.from, oid.from + oid.size).toString("hex")] || null;
  } catch { return null; }
}

// What a file is when it is not the PEM certificate the PBX needs.
function notACertificate(text) {
  if (/BEGIN (NEW )?CERTIFICATE REQUEST-----/.test(text)) return "this is a certificate request (CSR), not a certificate; send it to the certificate authority and use the certificate you get back";
  if (/BEGIN PKCS7-----/.test(text)) return "this is a PKCS#7 (P7B) file; convert it first with openssl pkcs7 -print_certs -in file.p7b -out fullchain.pem";
  if (/PRIVATE KEY-----/.test(text)) return "this file holds a private key, not a certificate; the two files may be swapped";
  if (/-----BEGIN CERTIFICATE-----/.test(text)) return "the certificate is cut off: it has a BEGIN CERTIFICATE line but no END CERTIFICATE line";
  if (/[\u0000-\u0008\ufffd]/.test(text) || (/^[A-Za-z0-9+/=\s]+$/.test(text.trim()) && text.trim().length > 200)) return "this looks like a binary (DER or PFX/P12) file; the PBX needs PEM text that starts with -----BEGIN CERTIFICATE-----";
  return "no certificate found: it must be PEM text that starts with -----BEGIN CERTIFICATE-----";
}

const PARTS = [["file", "Certificate file"], ["order", "Order in the file"], ["chain", "Intermediate certificate"], ["dates", "Dates"], ["name", "Tenant name"], ["size", "Key type and size"], ["signature", "Signature"], ["use", "Made for a server"], ["key", "Private key file"], ["password", "No password on the key"], ["match", "Key belongs to the certificate"]];
const SERVER_AUTH = ["1.3.6.1.5.5.7.3.1", "2.5.29.37.0"];
const dayOf = (iso) => String(iso).slice(0, 10);

// A certificate someone wants to import, checked before it goes on the PBX: the PEM bundle as they got it from
// the CA (server certificate plus intermediates) and, if given, the private key. The key is only read here.
// Every part gets its own line in "checks" (ok, warn, fail, or skipped when it could not be looked at), so a person
// sees all that is wrong at once. The rules are those of doc.vodia.com/docs/admin-certs and RFC 5280.
export function checkUpload({ certificate, privateKey, host, pbxMajor = null, warnDays = WARN_DAYS, now = Date.now(), extraRoots = [] }) {
  const seen = Object.fromEntries(PARTS.map(([id]) => [id, { status: "skipped", notes: [] }]));
  const problems = [], warnings = [];
  const ok = (id, note) => { if (seen[id].status === "skipped") seen[id] = { status: "ok", notes: [note] }; };
  const fail = (id, note) => { if (seen[id].status !== "fail") seen[id] = { status: "fail", notes: [] }; seen[id].notes.push(note); problems.push(note); };
  const warn = (id, note) => { warnings.push(note); if (seen[id].status === "fail") return; if (seen[id].status !== "warn") seen[id] = { status: "warn", notes: [] }; seen[id].notes.push(note); };
  const text = String(certificate || "");
  if (/PRIVATE KEY-----/.test(text) && pemBlocks(text).length) {
    if (!privateKey) privateKey = text;
    else fail("file", "the certificate file also holds a private key; take the key out, so it is only in the private key file");
  }
  const blocks = pemBlocks(text), certs = parsePem(text), begins = (text.match(/-----BEGIN CERTIFICATE-----/g) || []).length;
  let d = null, key = null;
  if (!blocks.length) fail("file", notACertificate(text));
  else if (certs.length < Math.max(blocks.length, begins)) fail("file", `${certs.length ? `only ${certs.length} of the ${Math.max(blocks.length, begins)} certificates in the file` : "the certificate"} can be read; the rest is damaged or cut off. Download it again and copy whole BEGIN to END blocks`);
  if (certs.length) {
    ok("file", `${certs.length} certificate${certs.length === 1 ? "" : "s"}, readable PEM`);
    d = describeBundle(certs.map((c) => c.toString()).join("\n"), { now, warnDays, extraRoots });
    const { leaf } = d, own = d._leaf, order = d._order;
    if (own.ca && !leaf.selfSigned) fail("use", "there is no server certificate in the file, only one of a certificate authority; put the certificate for the tenant's name first");
    // Order: the server certificate, then each one that signed the one before. A root may come along; it is not needed.
    const given = certs.filter((c) => order.includes(c) || order.some((o) => o.fingerprint256 === c.fingerprint256)), extra = certs.length - given.length;
    if (certs[0].fingerprint256 !== own.fingerprint256) fail("order", "the certificates are in the wrong order: the server certificate must come first, then the intermediate");
    else if (given.some((c, i) => c.fingerprint256 !== order[i]?.fingerprint256)) fail("order", "the intermediates are in the wrong order or given twice: each certificate must be followed by the one that signed it");
    else ok("order", certs.length === 1 ? "only one certificate in the file" : "server certificate first, then its intermediates");
    if (extra) warn("order", `${extra} certificate${extra === 1 ? " in the file does" : "s in the file do"} not belong to this chain; take ${extra === 1 ? "it" : "them"} out`);
    if (d.chain.status === "self-signed") warn("chain", "self-signed: phones and browsers will not trust it");
    else if (d.chain.status === "incomplete") fail("chain", `${d.problems.find((p) => p.startsWith("the chain is incomplete"))}. Add it below the server certificate (certbot: use fullchain.pem, not cert.pem)`);
    else ok("chain", d.chain.intermediates.length ? `complete: ${d.chain.intermediates.join(", ")}` : "not needed, a trusted root signed it");
    for (const note of d.problems.filter((p) => /^(expired|not valid until)/.test(p))) fail("dates", note);
    for (const c of order.slice(1)) if (Date.parse(c.validTo) < now) fail("dates", `the intermediate "${cnOf(c.subject)}" expired on ${dayOf(new Date(c.validTo).toISOString())}; get the current one from the certificate authority`);
    for (const note of d.warnings.filter((w) => w.startsWith("expires in"))) warn("dates", note);
    ok("dates", `valid until ${dayOf(leaf.validTo)}`);
    if (host && !leaf.names.some((n) => covers(n, host))) fail("name", `it does not cover ${host}: ${whyNotCovered(leaf.names, host)}`);
    if (!/DNS:/.test(own.subjectAltName || "")) warn("name", "the name is only in the old Common Name field, not in Subject Alternative Name; browsers and newer phones will not accept it");
    ok("name", host ? `covers ${host}` : leaf.names.slice(0, 5).join(", "));
    const { type, bits } = leaf.key, onPbx = pbxMajor === null ? "" : ` (version ${pbxMajor})`;
    if (type !== "RSA") fail("size", `it has an ${type} key, and the PBX needs RSA. Make it again with an RSA key; with certbot, add --key-type rsa --rsa-key-size 2048`);
    else if (bits < 2048) fail("size", `RSA ${bits}-bit key: that is too small; use 2048 bits`);
    else if (bits > 4096) fail("size", `RSA ${bits}-bit key: the PBX takes up to 4096 bits`);
    else if (bits > 2048 && pbxMajor !== null && pbxMajor < BIG_KEYS_FROM) fail("size", `RSA ${bits}-bit key: this PBX${onPbx} only takes 2048-bit RSA keys; use a 2048-bit key or upgrade to version ${BIG_KEYS_FROM} or newer`);
    else if (![2048, 3072, 4096].includes(bits)) warn("size", `RSA ${bits}-bit key: Vodia lists 2048, 3072 and 4096 bits, so this size may not work`);
    else if (bits > 2048 && pbxMajor === null) warn("size", `RSA ${bits}-bit key: it needs PBX version ${BIG_KEYS_FROM} or newer, and the version of this PBX could not be read`);
    else ok("size", `RSA ${bits}-bit, fine for this PBX${onPbx}`);
    const weak = order.filter((c) => !isSelfSigned(c)).map((c) => [c, weakSignature(c)]).find(([, w]) => w);
    if (weak) fail("signature", `"${cnOf(weak[0].subject)}" is signed with ${weak[1]}, which phones and browsers no longer accept; have it issued again with SHA-256`);
    else ok("signature", "SHA-256 or an equally strong kind");
    if (own.keyUsage?.length && !own.keyUsage.some((use) => SERVER_AUTH.includes(use))) fail("use", "it was not issued for servers (no Server Authentication in it), for example a client or email certificate");
    else ok("use", "can be used by a server");
  }
  if (privateKey) {
    const k = String(privateKey);
    if (/ENCRYPTED PRIVATE KEY-----|Proc-Type:\s*4,ENCRYPTED/.test(k)) { key = "password-protected"; ok("key", "a private key in PEM"); fail("password", "the private key is protected by a password; the PBX does not accept that. Remove the password first, e.g. openssl pkey -in key.pem -out key-nopass.pem (or openssl rsa for an RSA key)"); }
    else {
      let read = null; try { read = createPrivateKey(k); } catch {}
      if (!read) {
        key = "unreadable";
        fail("key", !/PRIVATE KEY-----/.test(k) && pemBlocks(k).length ? "this file holds a certificate, not a private key; the two files may be swapped"
          : /BEGIN PUBLIC KEY-----/.test(k) ? "this is the public key; the PBX needs the private key"
          : /BEGIN OPENSSH PRIVATE KEY-----/.test(k) ? "this is an SSH key, not the key of a certificate"
          : "the private key could not be read; it must be PEM text starting with -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY-----");
      } else {
        ok("key", "a private key in PEM"); ok("password", "none");
        if (d) {
          if (keyMatches(d._leaf, k)) { key = "matches"; ok("match", "they are a pair"); }
          else { key = "does not match"; fail("match", "the private key does not belong to this certificate (it is for a different certificate or an older request)"); }
        } else key = "not compared";
      }
    }
  } else warn("key", "no private key given, so it was not checked that the key matches and has no password");
  const checks = PARTS.map(([id, label]) => ({ id, label, status: seen[id].status, note: seen[id].notes.join("; ") || "could not be checked yet" }));
  return { status: problems.length ? "fail" : warnings.length ? "warn" : "ok", problems, warnings, checks, privateKey: key, certificate: d ? stripLeaf(d.leaf) : null, chain: d ? d.chain : null };
}
