// Makes the test certificates fresh each run. No certificate or key is kept in the repo.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export function makeCerts() {
  const dir = mkdtempSync(join(tmpdir(), "vodia-certs-")), at = (name) => join(dir, name);
  const ssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  try {
    writeFileSync(at("ca.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");
    writeFileSync(at("leaf.ext"), "basicConstraints=CA:FALSE\nsubjectAltName=DNS:*.example.com\n");
    ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/O=Test/CN=Test Root", "-addext", "basicConstraints=critical,CA:TRUE");
    ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "int.key", "-out", "int.csr", "-subj", "/O=Test/CN=Test Intermediate");
    ssl("x509", "-req", "-in", "int.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "3000", "-extfile", "ca.ext", "-out", "int.pem");
    ssl("req", "-newkey", "rsa:4096", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=*.example.com");
    ssl("x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial", "-days", "20", "-extfile", "leaf.ext", "-out", "leaf.pem");
    ssl("genrsa", "-out", "other.key", "2048");
    ssl("pkcs8", "-topk8", "-in", "leaf.key", "-out", "leaf-enc.key", "-passout", "pass:test");
    ssl("rsa", "-in", "leaf.key", "-aes256", "-traditional", "-passout", "pass:test", "-out", "leaf-enc-trad.key");
    return Object.fromEntries(["ca.pem", "int.pem", "leaf.pem", "leaf.key", "other.key", "leaf-enc.key", "leaf-enc-trad.key"].map((name) => [name, readFileSync(at(name), "utf8")]));
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
