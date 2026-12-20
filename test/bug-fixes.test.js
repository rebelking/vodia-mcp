import test from "node:test";
import assert from "node:assert/strict";
import { privacySafeAuditValue, comparable, pickChoice } from "../admin.js";
import { redactSensitive } from "../redact.js";

test("receipts hide contact details by value, and leave switches and policies readable", () => {
  const shown = { ani_policy: "display", email_vm: "true", sip_hist: "true", disable_cell: "true", mb_offer_cell: "true", wakeup_fail_email: "true", company: "Angie", special_key: "9", room: "Lobby" };
  for (const [field, value] of Object.entries(shown)) assert.equal(privacySafeAuditValue(field, value), value, field);
  const hidden = { ani: "6175550100", cell_in: "6175550110", cell_always: "6175550111 6175550112", email_cdr: "reports@angiebakery.example", teams_number: "+16175550125", mb_pin: "1234", password: "x", mac: "001565AABBCC", xmpp_adr: "carlos@angiebakery.example" };
  for (const [field, value] of Object.entries(hidden)) assert.equal(privacySafeAuditValue(field, value), "[REDACTED]", field);
});

test("on/off history switches are not hidden, but stored password hashes still are", () => {
  assert.deepEqual(redactSensitive({ sip_hist: "true", web_hist: "false" }), { sip_hist: "true", web_hist: "false" });
  const hash = "5f4dcc3b5aa765d61d8327deb882cf99";
  assert.deepEqual(redactSensitive({ sip_hist: hash }), { sip_hist: "[REDACTED]" });
});

test("times compare as times, so 07:00 and 7:00 match", () => {
  assert.equal(comparable("07:00"), comparable("7:00"));
  assert.equal(comparable("06:30:00"), comparable("6:30"));
  assert.notEqual(comparable("07:00"), comparable("7:30"));
});

test("a language code does not match inside another language's name", () => {
  const list = { title: "IVR language", empty: "System default", choices: [
    { value: "en", label: "English" }, { value: "cn", label: "Chinese" }, { value: "jp", label: "Japanese" }, { value: "fr", label: "French" } ] };
  assert.match(pickChoice(list, "es").error, /does not exist/);
  assert.equal(pickChoice(list, "fr").value, "fr");
  assert.equal(pickChoice(list, "Jap").value, "jp");
  assert.equal(pickChoice(list, "chinese").value, "cn");
});

test("plans hide phone numbers and emails, keep switches, and keep every field", async () => {
  const { maskContacts } = await import("../admin.js");
  const changes = { cell_in: "6175550120", xmpp_adr: "carlos@angiebakery.example", sip_hist: "true", wakeup: "06:00", room: "Loading Dock", already: "[REDACTED]" };
  assert.deepEqual(maskContacts(changes), { cell_in: "[REDACTED]", xmpp_adr: "[REDACTED]", sip_hist: "true", wakeup: "06:00", room: "Loading Dock", already: "[REDACTED]" });
  const big = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`f${i}`, "x"]));
  assert.equal(Object.keys(maskContacts(big)).length, 200);
  assert.deepEqual(maskContacts([{ ani: "6175550100", n: 5 }]), [{ ani: "[REDACTED]", n: 5 }]);
});

test("extension lists stay readable, phone numbers written with spaces are hidden", () => {
  assert.equal(privacySafeAuditValue("st1_ext", "101 102 103"), "101 102 103");
  assert.equal(privacySafeAuditValue("cell_in", "617 555 0120"), "[REDACTED]");
  assert.equal(privacySafeAuditValue("cell_in", "(617) 555-0120"), "[REDACTED]");
});
