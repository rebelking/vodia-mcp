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
// - key size: PBX versions before 70 take RSA keys up to 2048 bits only; 3072/4096-bit keys fail there
// - a tenant name with no certificate, and certificates left over from tenants that no longer exist
// Nothing secret is returned: no PEM, no private key, only what is printed on the certificate.
import { X509Certificate, createPrivateKey, createPublicKey } from "node:crypto";
import { rootCertificates, connect } from "node:tls";
import { readFileSync } from "node:fs";
import { Resolver } from "node:dns/promises";

export const WARN_DAYS = 30;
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
  if (pbxMajor !== null && pbxMajor < 70 && key.type === "RSA" && key.bits > 2048) problems.push(`RSA ${key.bits}-bit key: this PBX (version ${pbxMajor}) only takes 2048-bit RSA keys; use a 2048-bit key or upgrade to version 70`);
  if (pbxMajor !== null && pbxMajor < 70 && key.type === "ECDSA") warnings.push("ECDSA key: check that this PBX version accepts it, older versions expect RSA 2048");
  const names = namesOf(leaf);
  return {
    ok: !problems.length, problems, warnings,
    leaf: { commonName: cnOf(leaf.subject), names, wildcard: names.some((n) => n.startsWith("*.")), issuer: cnOf(leaf.issuer) || orgOf(leaf.issuer), issuerOrg: orgOf(leaf.issuer), validFrom: new Date(from).toISOString(), validTo: new Date(to).toISOString(), daysLeft, key, selfSigned: self, serial: leaf.serialNumber, fingerprint256: leaf.fingerprint256 },
    chain: { status: chain, length: order.length, intermediates: order.slice(1).map((c) => cnOf(c.subject)) },
    _leaf: leaf,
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

// A certificate someone wants to import, checked before it goes on the PBX: the PEM bundle as they got it from
// the CA (server certificate plus intermediates) and, if given, the private key. The key is only read here.
// The PBX does not take a private key protected by a password, so that is caught first.
export function checkUpload({ certificate, privateKey, host, pbxMajor = null, warnDays = WARN_DAYS, now = Date.now(), extraRoots = [] }) {
  const problems = [], warnings = [];
  const text = String(certificate || "");
  if (/PRIVATE KEY-----/.test(text) && !privateKey) privateKey = text;
  if (!pemBlocks(text).length) {
    if (/^[A-Za-z0-9+/=\s]+$/.test(text.trim()) && text.trim().length > 200) problems.push("this looks like a binary (DER or PFX/P12) file in base64; the PBX needs PEM text that starts with -----BEGIN CERTIFICATE-----");
    else problems.push("no certificate found: paste the PEM text that starts with -----BEGIN CERTIFICATE-----");
    return { status: "fail", problems, warnings };
  }
  const d = describeBundle(text, { now, warnDays, pbxMajor, extraRoots });
  problems.push(...d.problems); warnings.push(...d.warnings);
  let key = null;
  if (privateKey) {
    const k = String(privateKey);
    if (/ENCRYPTED PRIVATE KEY-----|Proc-Type:\s*4,ENCRYPTED/.test(k)) { key = "password-protected"; problems.push("the private key is protected by a password; the PBX does not accept that. Remove the password first, e.g. openssl pkey -in key.pem -out key-nopass.pem (or openssl rsa for an RSA key)"); }
    else {
      const match = keyMatches(d._leaf, k);
      if (match === null) { key = "unreadable"; problems.push("the private key could not be read; it must be PEM text starting with -----BEGIN PRIVATE KEY----- or -----BEGIN RSA PRIVATE KEY-----"); }
      else if (!match) { key = "does not match"; problems.push("the private key does not belong to this certificate (it is for a different certificate or an older request)"); }
      else key = "matches";
    }
  } else warnings.push("no private key given, so it was not checked that the key matches and has no password");
  if (host && !d.leaf.names.some((n) => covers(n, host))) problems.push(`it does not cover ${host}: ${whyNotCovered(d.leaf.names, host)}`);
  if (d.leaf.selfSigned) warnings.push("self-signed: phones and browsers will not trust it");
  return { status: problems.length ? "fail" : warnings.length ? "warn" : "ok", problems, warnings, privateKey: key, certificate: stripLeaf(d.leaf), chain: d.chain };
}
