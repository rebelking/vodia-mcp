import test from "node:test";
import assert from "node:assert/strict";
import { fieldCatalog, findSettingFields, findSettingsPage } from "../admin.js";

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

test("system and tenant settings are found, with the tool that changes them", () => {
  assert.equal(findSettingFields("reboot phones")[0].field, "reboot_phones");
  assert.equal(findSettingFields("nightly phone reboot")[0].field, "reboot_phones");
  assert.deepEqual(findSettingFields("reboot phones")[0].howToChange, ["plan_update_tenant_settings"]);
  assert.equal(findSettingFields("smtp password")[0].field, "email_pass"); assert.equal(findSettingFields("smtp password")[0].secret, true);
  assert.deepEqual(findSettingFields("log keep", "system")[0], { field: "log_keep", label: "How many log files are kept", objects: ["System settings (whole PBX)"], howToChange: ["plan_update_system_settings"], secret: false, inApiCatalog: findSettingFields("log keep", "system")[0].inApiCatalog });
  assert.equal(findSettingFields("tenant time zone")[0].field, "tz");
  assert.equal(findSettingFields("system time zone")[0].field, "timezone");
  assert.equal(findSettingsPage("system settings").howToChange, "plan_update_system_settings");
  assert.equal(findSettingsPage("domain config").howToChange, "plan_update_tenant_settings");
  assert.equal(findSettingsPage("queue settings"), null);
  // One label never lands on a setting that only shares its name.
  assert.ok(fieldCatalog.fields.filter((f) => f.objects.some((o) => o.type === "system")).every((f) => f.objects.length === 1));
});
