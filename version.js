export const CONNECTOR_VERSION = "1.2.0";

// Which branch or tag this copy came from and when it was installed. The installer writes build.txt; without it this stays empty.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const readBuild = () => { try { return readFileSync(join(dirname(fileURLToPath(import.meta.url)), "build.txt"), "utf8").trim().replace(/[^A-Za-z0-9._ :+-]/g, "").slice(0, 80); } catch { return ""; } };
export const BUILD = readBuild();
export const BUILD_REF = BUILD.split(" ")[0] || "";
