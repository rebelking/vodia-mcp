// Builds ui/pbx-overview-app.html: the template with the overview card script and the MCP Apps SDK inlined.
// Needs the SDK and esbuild, which are not runtime dependencies:
//   npm i --no-save @modelcontextprotocol/ext-apps@2 esbuild
//   node scripts/build-overview-card.mjs
import { build } from "esbuild";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = await build({ entryPoints: [join(root, "ui/pbx-overview-app.js")], bundle: true, minify: true, format: "iife", write: false, target: "es2020", nodePaths: (process.env.NODE_PATH || "").split(":").filter(Boolean) });
const script = out.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
const template = await readFile(join(root, "ui/pbx-overview-app.template.html"), "utf8");
if (!template.includes("/*BUNDLE*/")) throw new Error("Template is missing the /*BUNDLE*/ marker.");
await writeFile(join(root, "ui/pbx-overview-app.html"), template.replace("/*BUNDLE*/", () => script));
console.log(`ui/pbx-overview-app.html: ${Math.round((template.length + script.length) / 1024)} KB`);
