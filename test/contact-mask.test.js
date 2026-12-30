import { test } from "node:test";
import assert from "node:assert/strict";
import { maskContacts } from "../admin.js";

// Directory and account-settings reads run maskContacts so an AI app cannot harvest contact
// details (emails, phone/MAC/device identifiers) from a plain read. Names and dropdown values
// are not contact identifiers and must stay readable so operators can still use the data.

test("contact identifiers in a directory row are masked", () => {
  const row = maskContacts({
    display_name: "Webb",
    first_name: "Sofia",
    email_address: "sofia.webb@testpbx.com",
    epid: "8874349191",
    call_redial: '"2004" <sip:2004@vodiatech.audiomercy.com>',
  });
  assert.equal(row.email_address, "[REDACTED]");
  assert.equal(row.epid, "[REDACTED]");
  assert.equal(row.call_redial, "[REDACTED]");
});

test("names and dropdown values stay readable", () => {
  const row = maskContacts({
    display_name: "Webb",
    first_name: "Sofia",
    dial_plan: "Standard outbound",
    position: "HR",
  });
  assert.equal(row.display_name, "Webb");
  assert.equal(row.first_name, "Sofia");
  assert.equal(row.dial_plan, "Standard outbound");
  assert.equal(row.position, "HR");
});

test("a short extension list is not mistaken for a phone number", () => {
  const row = maskContacts({ pickups: "101 102 103", alias: ["2039"] });
  assert.equal(row.pickups, "101 102 103");
  assert.deepEqual(row.alias, ["2039"]);
});
