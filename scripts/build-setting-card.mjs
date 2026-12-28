// Builds ui/setting-choice-app.html, ui/device-form-app.html and the other form cards: the template with the card script and the MCP Apps SDK inlined.
// Needs the SDK and esbuild, which are not runtime dependencies:
//   npm i --no-save @modelcontextprotocol/ext-apps@2 esbuild
//   node scripts/build-setting-card.mjs
import { build } from "esbuild";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
for (const name of ["setting-choice-app", "device-form-app", "template-parameters-app", "voice-agent-app", "diagnose-app", "pbx-restart-app"]) {
  const out = await build({ entryPoints: [join(root, `ui/${name}.js`)], bundle: true, minify: true, format: "iife", write: false, target: "es2020", nodePaths: (process.env.NODE_PATH || "").split(":").filter(Boolean) });
  const script = out.outputFiles[0].text.replace(/<\/script/gi, "<\\/script");
  const template = await readFile(join(root, `ui/${name}.template.html`), "utf8");
  if (!template.includes("/*BUNDLE*/")) throw new Error("Template is missing the /*BUNDLE*/ marker.");
  await writeFile(join(root, `ui/${name}.html`), template.replace("/*BUNDLE*/", () => script));
  console.log(`ui/${name}.html: ${Math.round((template.length + script.length) / 1024)} KB`);
}
