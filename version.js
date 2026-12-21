export const CONNECTOR_VERSION = "1.3.0";

// Which branch or tag this copy came from and when it was installed. The installer writes build.txt; without it this stays empty.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const readBuild = () => { try { return readFileSync(process.env.VODIA_BUILD_FILE || join(dirname(fileURLToPath(import.meta.url)), "build.txt"), "utf8").trim().replace(/[^A-Za-z0-9._ :+-]/g, "").slice(0, 80); } catch { return ""; } };
export const BUILD = readBuild();
export const BUILD_REF = BUILD.split(" ")[0] || "";
export const BUILD_DATE = BUILD.split(" ")[1] || "";
export const REFRESH_NOTICE = "If you updated this server, refresh or reconnect the connector in your AI app (or start a new chat). Until you do, the app keeps the old tool list.";
