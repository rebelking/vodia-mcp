import test from "node:test";
import assert from "node:assert/strict";
import { containsRedacted, redactSensitive } from "../redact.js";

const secret = "Zq81-not-a-real-one";
const hides = (value) => { const out = redactSensitive(value); assert.ok(!JSON.stringify(out).includes(secret), JSON.stringify(out)); return out; };

test("secrets inside settings saved as JSON text are hidden, and the text stays valid JSON", () => {
  const { intpub } = hides({ intpub: JSON.stringify({ jitsi: { jitsi_app_id: "app", jitsi_app_secret: secret, jitsi_max_duration: "3600" } }) });
  assert.deepEqual(JSON.parse(intpub).jitsi, { jitsi_app_id: "app", jitsi_app_secret: "[REDACTED]", jitsi_max_duration: "3600" });
  hides({ a: JSON.stringify({ b: JSON.stringify({ password: secret }) }) });
  hides({ a: JSON.stringify(JSON.stringify({ apiKey: secret })) });
  hides([JSON.stringify([{ token: secret }])]);
});

test("secrets in cut-off or embedded JSON are hidden", () => {
  hides({ a: `{"x":1,"jitsi_app_secret":"${secret}","y":` });
  hides({ a: `{"x":1,"client_secret":"${secret}` });
  hides({ a: `log line {"password": "${secret}"} end` });
  hides({ a: `{\\"password\\":\\"${secret}\\",\\"cut` });
});

test("password hashes, SIP login answers and WebRTC passwords are hidden", () => {
  const hash = "ab".repeat(32);
  assert.deepEqual(redactSensitive({ sip_hist: hash, web_hist: hash }), { sip_hist: "[REDACTED]", web_hist: "[REDACTED]" });
  const out = redactSensitive({ packets: `Proxy-Authorization: Digest realm="r",response="${"0f".repeat(16)}",username="u"\r\na=ice-pwd:${secret}\r\na=sendrecv` }).packets;
  assert.ok(out.includes('response="[REDACTED]",username="u"') && out.includes("a=ice-pwd:[REDACTED]\r\na=sendrecv"));
  assert.equal(redactSensitive({ google_voice2text_key: secret }).google_voice2text_key, "[REDACTED]");
});

test("ordinary settings are left exactly as they were", () => {
  const settings = { ui_data: '{ "colorscheme" : "dark" }', skills: '{"jp":"Japanese"}', room_settings: "{}", special_key: "true", key0: "1", name: "Main", hours: "9:00A-5:00P", broken: "{not json", number: "+19785550100", list: "[1,2]", empty: "" };
  assert.deepEqual(redactSensitive(settings), settings);
});

test("hidden values are recognized in a change", () => {
  assert.equal(containsRedacted({ intpub: '{"jitsi_app_secret":"[REDACTED]"}' }), true);
  assert.equal(containsRedacted({ a: "[REDACTED_MAC]" }), true);
  assert.equal(containsRedacted({ display: "Main", list: ["1"] }), false);
});

test("odd text does not slow the server down", () => {
  const started = performance.now();
  for (const text of ["\\".repeat(300_000), '"a":"'.repeat(60_000), '"password":"'.repeat(30_000), "'a':\\".repeat(50_000)]) redactSensitive({ a: text, b: `{"a":"${text}` });
  assert.ok(performance.now() - started < 3000);
});

test("tenant provisioning logins and glued or numbered password names are hidden", () => {
  const out = hides({ prov_user: "admin", prov_pass: secret, prov_pin: secret, provpass: secret, provpass2: secret, email_password2: secret, smtppass: secret });
  assert.equal(out.prov_user, "admin");
  hides({ ip_snmp_community: secret, transcription_private: secret, cloud_provider_private: secret, rootdb_url: `mongodb://u:${secret}@db` });
});

test("empty or switched-off secrets stay visible as not set", () => {
  const settings = { email_pass: false, provpass3: false, sms_password: "", token: false, acme_private: false };
  assert.deepEqual(redactSensitive(settings), settings);
});

test("logins and keys inside links are hidden", () => {
  hides({ push_url: `https://user:${secret}@push.example.com/x` });
  hides({ notification_url: `https://hook.example.com/a?id=1&token=${secret}` });
  hides({ a: `sip:2004:${secret}@pbx.example.com` });
  assert.equal(redactSensitive({ a: "https://hook.example.com/a?id=1" }).a, "https://hook.example.com/a?id=1");
});

test("settings that only look like secrets are left alone", () => {
  const settings = { blf_private_format: "{name}", line_private_format: "x", mb_pinsize: "4", pinlength: 4, bypass: "1", privacy_clip: "id header" };
  assert.deepEqual(redactSensitive(settings), settings);
});

test("API keys inside a voice agent script are hidden, the rest of the script stays readable", () => {
  const key = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0".repeat(3);
  const script = `'use strict'\nvar secret = "${key}"\nvar gemini = "AIza${"x".repeat(35)}"\nheader: [{ name: 'Authorization', value: 'Bearer ' + secret }]\ncall.transfer('5000')`;
  const out = redactSensitive({ content: script }).content;
  assert.doesNotMatch(out, /A1b2C3d4E5f6/);
  assert.doesNotMatch(out, /x{35}/);
  assert.match(out, /call\.transfer\('5000'\)/);
  assert.match(out, /'Bearer ' \+ secret/);
  assert.equal(containsRedacted({ content: out }), true);
});
