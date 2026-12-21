// Updates from the setup page: see which branches are on GitHub, and install one with a click.
// This service never runs the installer itself. It only leaves a request file; a separate
// root service on this server (vodia-mcp-update) picks it up, runs the installer and writes
// back what happened. Turning that helper off turns this feature off.
import { existsSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const UPDATE_REPO = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(process.env.VODIA_MCP_REPO || "") ? process.env.VODIA_MCP_REPO : "rebelking/vodia-mcp";
// The same rule the helper checks again before it runs anything.
export const SAFE_REF = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/;
// The branch people test on. The Updates page lists only this one, main and the running one unless asked for all.
export const UPDATE_TEST_BRANCH = SAFE_REF.test(process.env.VODIA_MCP_TEST_BRANCH || "") ? process.env.VODIA_MCP_TEST_BRANCH : "setup-updates";
const HELPER = "/etc/systemd/system/vodia-mcp-update.path";
const LOG = "/var/log/vodia-mcp/update.log";

export function createUpdates({ dataDir, fetchImpl = fetch, helperPath = HELPER, logPath = LOG }) {
  const requestFile = join(dataDir, "update-request.json");
  const statusFile = join(dataDir, "update-status.json");
  let cache = null;

  // Branch names from GitHub, cached for a minute (GitHub allows 60 lookups an hour without a key).
  async function branches(fresh = false) {
    if (!fresh && cache && cache.at > Date.now() - 60000) return cache.list;
    const reply = await fetchImpl(`https://api.github.com/repos/${UPDATE_REPO}/branches?per_page=100`, {
      headers: { accept: "application/vnd.github+json", "user-agent": "vodia-mcp-updates" },
      signal: AbortSignal.timeout(10000),
    });
    if (!reply.ok) throw new Error(reply.status === 403 || reply.status === 429 ? "GitHub is asking us to slow down. Try again in a few minutes." : `GitHub did not answer (HTTP ${reply.status}).`);
    const data = await reply.json();
    const list = (Array.isArray(data) ? data : []).map((item) => ({ name: String(item?.name || ""), sha: String(item?.commit?.sha || "").slice(0, 7) }))
      .filter((item) => SAFE_REF.test(item.name))
      .sort((a, b) => (a.name === "main" ? -1 : b.name === "main" ? 1 : a.name.localeCompare(b.name)));
    cache = { at: Date.now(), list };
    return list;
  }
  function checkedAt() {
    return cache?.at || 0;
  }

  const readJson = (file) => { try { return JSON.parse(readFileSync(file, "utf8")); } catch { return null; } };
  function logTail(lines = 40) {
    try {
      const size = statSync(logPath).size, text = readFileSync(logPath, "utf8").slice(Math.max(0, size - 20000));
      return text.split("\n").filter(Boolean).slice(-lines).join("\n");
    } catch { return ""; }
  }

  function status() {
    const pending = readJson(requestFile), last = readJson(statusFile);
    const log = last || pending ? logTail() : "";
    const busy = Boolean(pending) || last?.state === "running";
    return { helper: existsSync(helperPath), pending: pending ? { ref: pending.ref, at: pending.at, by: pending.by } : null, last, log, progress: busy ? updateProgress(log, { waiting: Boolean(pending) }) : null };
  }

  async function request(ref, by) {
    ref = String(ref || "").trim();
    if (!SAFE_REF.test(ref)) throw Object.assign(new Error("That is not a branch name."), { status: 422 });
    if (!existsSync(helperPath)) throw Object.assign(new Error("Updating from this page is not set up on this server yet. Run the installer once from the command line to add it."), { status: 409 });
    const current = status();
    if (current.pending || current.last?.state === "running") throw Object.assign(new Error("An update is already running. Wait for it to finish."), { status: 409 });
    cache = null;
    if (!(await branches()).some((item) => item.name === ref)) throw Object.assign(new Error(`There is no branch called ${ref} on GitHub.`), { status: 404 });
    const temp = `${requestFile}.${process.pid}.tmp`;
    writeFileSync(temp, JSON.stringify({ ref, by, at: new Date().toISOString() }) + "\n", { mode: 0o600 });
    renameSync(temp, requestFile);
    return { ok: true, ref };
  }

  return { branches, status, request, checkedAt };
}

// How far an install has got, for the progress bar on the Updates page. The installer prints
// "[3/6] Get Vodia MCP" as it starts each step; the bar fills to the middle of the step it is in.
export function updateProgress(log, { waiting = false } = {}) {
  if (waiting) return { step: 0, total: 6, label: "Waiting for the server to start the install", percent: 3 };
  const steps = [...String(log || "").matchAll(/^\[(\d+)\/(\d+)\] (.{1,80})$/gm)];
  if (!steps.length) return { step: 0, total: 6, label: "Starting", percent: 5 };
  const [, n, of, label] = steps.at(-1);
  const step = Number(n), total = Math.max(Number(of), step, 1);
  const percent = Math.min(95, Math.max(5, Math.round(((step - 0.5) / total) * 100)));
  return { step, total, label: label.trim(), percent };
}
