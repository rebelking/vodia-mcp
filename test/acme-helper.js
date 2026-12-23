// A pretend Let's Encrypt. It checks every signature and nonce, and has openssl read and sign the request.
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// txt(name) gives the TXT values that are in DNS when the check is asked for.
export function pretendAcme(txt) {
  const dir = mkdtempSync(join(tmpdir(), "vodia-acme-")), ssl = (...args) => execFileSync("openssl", args, { cwd: dir, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/O=Test/CN=Test CA");
  const state = { nonces: new Set(), badNonces: 1, accounts: [], checked: [], csrText: "", status: "pending", order: "pending", cert: "", refuse: "" };
  let n = 0;
  const server = createServer((req, res) => {
    const parts = []; req.on("data", (p) => parts.push(p)); req.on("end", () => {
      const base = `http://127.0.0.1:${server.address().port}`, nonce = `n${n += 1}`; state.nonces.add(nonce); res.setHeader("replay-nonce", nonce);
      const send = (status, data, headers = {}) => { res.writeHead(status, { "content-type": "application/json", ...headers }); res.end(typeof data === "string" ? data : JSON.stringify(data)); };
      if (req.url === "/directory") return send(200, { newNonce: `${base}/nonce`, newAccount: `${base}/account`, newOrder: `${base}/order` });
      if (req.url === "/nonce") return send(200, "");
      const jws = JSON.parse(Buffer.concat(parts)), head = JSON.parse(Buffer.from(jws.protected, "base64url")), payload = jws.payload ? JSON.parse(Buffer.from(jws.payload, "base64url")) : null;
      const jwk = head.jwk || state.accounts[0], fail = (type, detail) => send(400, { type: `urn:ietf:params:acme:error:${type}`, detail });
      if (!state.nonces.delete(head.nonce) || state.badNonces-- > 0) return fail("badNonce", "bad nonce");
      if (head.url !== base + req.url || !verify("sha256", Buffer.from(`${jws.protected}.${jws.payload}`), { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(jws.signature, "base64url"))) return fail("malformed", "bad signature");
      if (req.url === "/account") { if (!payload.termsOfServiceAgreed) return fail("userActionRequired", "terms"); state.accounts = [head.jwk]; return send(201, {}, { location: `${base}/account/1` }); }
      if (head.kid !== `${base}/account/1`) return fail("unauthorized", "no account");
      const order = () => ({ status: state.order, authorizations: [`${base}/auth`], finalize: `${base}/finalize`, ...(state.order === "valid" ? { certificate: `${base}/cert` } : {}) });
      if (req.url === "/order") { if (state.refuse) return fail("rateLimited", state.refuse); state.name = payload.identifiers[0].value; state.status = "pending"; state.order = "pending"; return send(201, order(), { location: `${base}/order/1` }); }
      if (req.url === "/order/1") return send(200, order());
      if (req.url === "/auth") return send(200, { status: state.status, challenges: [{ type: "http-01", url: `${base}/http`, token: "tok" }, { type: "dns-01", url: `${base}/dns`, token: "tok-en_1", ...(state.status === "invalid" ? { error: { detail: "Incorrect TXT record found" } } : {}) }] });
      if (req.url === "/dns") {
        const { crv, kty, x, y } = jwk, thumb = createHash("sha256").update(JSON.stringify({ crv, kty, x, y })).digest("base64url");
        const want = createHash("sha256").update(`tok-en_1.${thumb}`).digest("base64url"); state.checked.push(state.name);
        state.status = txt(`_acme-challenge.${state.name}`).includes(want) ? "valid" : "invalid"; return send(200, {});
      }
      if (req.url === "/finalize") {
        if (state.status !== "valid") return fail("orderNotReady", "not ready");
        writeFileSync(join(dir, "r.der"), Buffer.from(payload.csr, "base64url")); writeFileSync(join(dir, "r.ext"), `subjectAltName=DNS:${state.name}\n`);
        state.csrText = ssl("req", "-inform", "DER", "-in", "r.der", "-noout", "-verify", "-text"); // fails when the request isn't well made
        ssl("x509", "-req", "-inform", "DER", "-in", "r.der", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "20", "-extfile", "r.ext", "-out", "r.pem");
        state.cert = readFileSync(join(dir, "r.pem"), "utf8") + readFileSync(join(dir, "ca.pem"), "utf8"); state.order = "valid"; return send(200, order());
      }
      if (req.url === "/cert") return send(200, state.cert);
      send(404, {});
    });
  });
  return { state, listen: () => new Promise((d) => server.listen(0, "127.0.0.1", d)), url: () => `http://127.0.0.1:${server.address().port}/directory`, close: () => { server.close(); rmSync(dir, { recursive: true, force: true }); } };
}
