// Vodia update card (MCP App). Shows which build the server runs and whether the AI app is behind it.
// Build: node scripts/build-update-card.mjs
import { App } from "@modelcontextprotocol/ext-apps";

const $ = (id) => document.getElementById(id);
const app = new App({ name: "Vodia Update Card", version: "1.0.0" }, {}, { autoResize: true });
const when = (iso) => { try { return new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); } catch { return iso || ""; } };

function theme(context) {
  const mode = context?.theme;
  if (mode === "dark" || mode === "light") document.documentElement.dataset.theme = mode;
}

function render(card) {
  $("empty").hidden = true; $("card").hidden = false;
  $("card").className = `card ${card.state}`;
  $("icon").textContent = card.state === "amber" ? "!" : card.state === "green" ? "\u2713" : "\u2022";
  $("headline").textContent = card.headline;
  $("sub").textContent = card.note || ""; $("sub").hidden = !card.note;
  $("version").textContent = card.version || "";
  $("branch").textContent = card.branch || "unknown";
  $("built").textContent = card.builtAt ? when(card.builtAt) : "unknown";
  $("connected").parentElement.hidden = !card.connectedBuild;
  $("connected").textContent = card.connectedBuild || "";
}

app.ontoolresult = (result) => {
  const sc = result?.structuredContent;
  const card = (sc?.data || sc)?.card;
  if (card?.headline) render(card);
  else { $("card").hidden = true; $("empty").hidden = false; $("empty").textContent = "No update information."; }
};
app.onhostcontextchanged = (context) => theme(context);
app.connect().then(() => theme(app.getHostContext())).catch((error) => { $("empty").textContent = `Could not connect to the app: ${error?.message || error}`; });
