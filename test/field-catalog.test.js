import test from "node:test";
import assert from "node:assert/strict";
import { fieldCatalog, findSettingFields } from "../admin.js";

test("people's words find the PBX field name", () => {
  assert.equal(findSettingFields("voicemail pin")[0].field, "mb_pin");
  assert.equal(findSettingFields("sip password")[0].field, "password");
  assert.equal(findSettingFields("queue wait time")[0].field, "wait_time");
  assert.equal(findSettingFields("moderator", "conference").length, 2);
  assert.deepEqual(findSettingFields("zzzz nothing"), []);
});

test("secret fields are marked and tenant fields point at the tenant planner", () => {
  for (const name of ["mb_pin", "password", "passw", "truecnam_password"]) assert.equal(fieldCatalog.fields.find((f) => f.field === name).secret, true, name);
  assert.deepEqual(findSettingFields("truecnam hostname")[0].howToChange, ["plan_update_tenant_settings"]);
  assert.ok(fieldCatalog.fields.every((f) => f.objects.length > 0 && f.label));
});

test("trunk settings are found and the trunk password is secret", () => {
  assert.equal(findSettingFields("trunk registrar")[0].field, "reg_registrar");
  assert.deepEqual(findSettingFields("trunk dtmf")[0].howToChange, ["plan_update_sip_trunk"]);
  assert.equal(fieldCatalog.fields.find((f) => f.field === "auth").secret, true);
});
