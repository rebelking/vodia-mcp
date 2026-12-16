// Lists PBX setting names that neither the API catalog nor the field catalog knows.
// Usage: node scripts/diff-fields.mjs settings-7103.json settings-7105.json ...
// Each file is the JSON the PBX returned for one object (the whole answer, or just its "data").
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const api = readFileSync(resolve(root, "generated/api-catalog.json"), "utf8");
const known = new Set(JSON.parse(readFileSync(resolve(root, "generated/field-catalog.json"), "utf8")).fields.map((f) => f.field));
const found = new Map();
for (const file of process.argv.slice(2)) {
  const text = readFileSync(file, "utf8");
  const json = JSON.parse(text.slice(text.indexOf("{")));
  for (const key of Object.keys(json.data || json)) {
    if (known.has(key) || api.includes(`"${key}"`)) continue;
    found.set(key, [...(found.get(key) || []), file]);
  }
}
for (const [key, files] of [...found].sort()) console.log(`${key}\t${files.join(", ")}`);
console.log(`${found.size} new settings`);
