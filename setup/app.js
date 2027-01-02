const main = document.getElementById("main"), top_ = document.getElementById("top");
let csrf = "";

function updateCard(state) {
  const parts = String(state.build || "").split(" "), when = parts[1] ? new Date(parts[1]) : null;
  const ok = when && !isNaN(when), fresh = ok && Date.now() - when.getTime() < 86400000;
  const row = (k, v) => h("div", { style: "display:flex;justify-content:space-between;gap:8px;font-size:14px;margin-top:6px" }, h("span", { className: "muted small" }, k), h("span", {}, v));
  return h("div", { className: "update-card", style: "margin:0 0 20px;background:var(--card);border:1px solid var(--line,#ddd);border-radius:16px;padding:16px" },
    h("div", { style: "background:" + (fresh ? "var(--ok-bg,#e6f4ea)" : "var(--bg,#f4f4f4)") + ";color:" + (fresh ? "var(--ok,#1e6b34)" : "inherit") + ";border-radius:8px;padding:6px 10px;font-size:13px;font-weight:600" }, fresh ? "Server was updated today" : "Server is running"),
    row("Version", state.version || ""), row("Branch", parts[0] || "unknown"), row("Built", ok ? when.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "unknown"),
    h("p", { className: "muted", style: "font-size:14px;margin:10px 0 0" }, "Just updated? Refresh the connector in your AI app, or start a new chat, so it sees the new tools."));
}

function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== "list") el[key] = value;
    else el.setAttribute(key, value);
  }
  el.append(...kids.flat().filter((kid) => kid != null && kid !== false));
  return el;
}
async function api(path, body) {
  window.VodiaSpin?.start();
  const started = performance.now(), method = body === undefined ? "GET" : "POST";
  try { const answer = await apiCall(path, body); window.VodiaDebug?.call(method, path, 200, performance.now() - started); return answer; }
  catch (error) { window.VodiaDebug?.call(method, path, error.status ?? 0, performance.now() - started, error.message); throw error; }
  finally { window.VodiaSpin?.stop(); }
}
async function apiCall(path, body) {
  let reply;
  try {
    reply = await fetch("/setup-api" + path, body === undefined ? { headers: { accept: "application/json" } }
      : { method: "POST", headers: { "content-type": "application/json", "x-setup-csrf": csrf }, body: JSON.stringify(body) });
  } catch { throw Object.assign(new Error("The server did not answer. Wait a few seconds, then try again."), { status: 0 }); }
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(data.error || "The server is restarting. Wait a few seconds, then try again."), { status: reply.status, reason: data.reason, purpose: data.purpose, ways: data.ways, data });
  if (data.csrf) csrf = data.csrf;
  return data;
}
// Inside the Vodia MCP phone app: Face ID through the phone's secure chip, and a Safari or Chrome
// pop-up for passkeys (the app's own web view can't use passkeys for a server's address).
const PhoneApp = (() => {
  const cap = window.Capacitor, native = Boolean(cap?.isNativePlatform?.());
  const plugin = (name) => (native ? cap.Plugins?.[name] || cap.registerPlugin?.(name) : null);
  const key = plugin("DeviceKey"), browser = plugin("Browser"), account = location.host, STORE = "vodia-phone-key";
  const name = /iPhone|iPad/.test(navigator.userAgent) ? "iPhone app" : "Android app";
  const saved = () => { try { return JSON.parse(localStorage.getItem(STORE) || "null"); } catch { return null; } };
  const keep = (value) => { try { if (value) localStorage.setItem(STORE, JSON.stringify(value)); else localStorage.removeItem(STORE); } catch { /* private mode */ } };
  let can;
  async function face() {
    if (!key) return null;
    if (can === undefined) { try { can = await key.available(); } catch { can = { available: false }; } }
    return can.available ? can.name || "Face ID" : null;
  }
  const signWith = async (challenge, reason) => {
    try { return (await key.sign({ account, challenge, reason })).signature; }
    catch (error) {
      if (error?.code === "MISSING") keep(null);
      throw new Error(error?.code === "CANCELLED" ? "Cancelled." : error?.message || "That didn't work. Try again.");
    }
  };
  // Makes a new key and proves the phone holds it. The server saves it only once the person also proves who they are.
  async function newKey() {
    if (!(await face())) return null;
    const { publicKey } = await key.create({ account });
    const { challenge } = await api("/phone-keys/challenge", {});
    return { publicKey, challenge, signature: await signWith(challenge, `Turn on ${await face()} for Vodia MCP`), name };
  }
  const got = (answer) => { if (answer?.phone?.id) keep({ id: answer.phone.id }); return answer; };
  async function signIn() {
    const mine = saved(), { challenge } = await api("/phone-login/options", {});
    try { return await api("/phone-login", { id: mine.id, challenge, signature: await signWith(challenge, "Sign in to Vodia MCP") }); }
    catch (error) { if (error.status === 401) { keep(null); drop(); } throw error; }
  }
  async function confirm(purpose) {
    const { challenge } = await api("/confirm/options", { purpose });
    return { phone: { id: saved().id, challenge, signature: await signWith(challenge, "Confirm it\u2019s you") } };
  }
  const drop = () => (key ? key.remove({ account }).catch(() => {}) : null);
  async function turnOff() { const mine = saved(); keep(null); await drop(); if (mine) await api("/phone-keys/remove", { id: mine.id }).catch(() => {}); }
  // Forgets the key here if the server no longer has it (removed on another device, or unused for 90 days).
  const check = (phones) => { const mine = saved(); if (mine && phones && !phones.some((item) => item.id === mine.id)) { keep(null); drop(); } };
  async function turnOn() { const phoneKey = await newKey(); if (!phoneKey) throw new Error("Set up Face ID or a fingerprint on this phone first."); got(await sure("/phone-keys", { phoneKey })); }
  return { native, face, newKey, turnOn, got, signIn, confirm, turnOff, check, has: () => Boolean(key && saved()), open: (url) => browser.open({ url }), close: () => (browser ? browser.close().catch(() => {}) : null), popup: Boolean(browser) };
})();
let wantFace = true;
// Sends an action. If the server wants proof of who is here, asks for a passkey or password, then sends it again.
async function sure(path, body) {
  try { return await api(path, body); } catch (error) {
    if (error.reason !== "confirm") throw error;
    const { purpose, ways } = error;
    return new Promise((done, failed) => {
      const spot = h("div", { className: "stack" }), box = h("dialog", { "aria-labelledby": "sure-title" });
      let sent = false;
      const send = async (proof) => { const result = await api(path, { ...body, proof }); sent = true; box.close(); done(result); };
      const phone = ways.phone && PhoneApp.has() && h("button", { type: "button", className: "main wide" }, "Use Face ID");
      if (phone) phone.addEventListener("click", () => run(phone, spot, "Waiting for Face ID\u2026", async () => send(await PhoneApp.confirm(purpose))));
      const key = !phone && ways.passkey && VodiaSignIn.supported && !PhoneApp.native && h("button", { type: "button", className: "main wide" }, "Use my passkey");
      if (key) key.addEventListener("click", () => run(key, spot, "Waiting for your passkey\u2026", async () => send(await VodiaSignIn.confirm(purpose, csrf))));
      const password = field("Your Vodia MCP password", { type: "password", autocomplete: "new-password", required: true });
      const code = field("Code from your authenticator app", { autocomplete: "one-time-code", inputMode: "numeric", maxLength: 12, required: true }, "Or one of your recovery codes.");
      const typed = ways.password && form([password.box, code.box], "Confirm", "Checking\u2026", () => send({ password: password.input.value, code: code.input.value }));
      box.append(h("div", { className: "stack" }, h("div", {}, h("h2", { id: "sure-title" }, "Confirm it\u2019s you"), h("p", { className: "muted" }, "This keeps an AI from doing it for you.")), phone || key, spot,
        (phone || key) && typed ? h("details", {}, h("summary", {}, "Use my password"), h("div", { className: "stack" }, typed)) : typed || (!key && note("bad", "This browser can\u2019t use your passkey. Open this page on the device that has it.")),
        h("button", { type: "button", onclick: () => box.close() }, "Cancel")));
      box.addEventListener("close", () => { box.remove(); if (!sent) failed(new Error("Cancelled. Nothing was changed.")); });
      document.body.append(box); box.showModal();
      if (phone) phone.click(); // In the phone app, Face ID comes up by itself.
    });
  }
}
const spinner = () => h("img", { src: "/setup-assets/favicon.svg", alt: "", className: "spin", "aria-hidden": "true" });
const show = (narrow, ...kids) => { document.title = "Vodia MCP"; main.className = narrow ? "narrow" : ""; document.body.className = narrow ? "door" : ""; main.replaceChildren(...kids.flat().filter(Boolean)); };
const title = (text, lead) => [h("h1", {}, text), h("p", { className: "lead" }, lead)];
const note = (kind, ...kids) => h("div", { className: "msg " + kind, role: kind === "bad" ? "alert" : "status" }, ...kids);
let ids = 0;
function field(label, props, hint) {
  const id = "f" + ++ids, input = h("input", { id, ...props });
  return { input, box: h("div", { className: "grow" }, h("label", { htmlFor: id }, label), input, hint && h("div", { className: "hint" }, hint)) };
}
// Runs an action from a form or button, shows its error in place, and blocks double clicks.
async function run(button, spot, busy, work) {
  const before = button.textContent;
  button.disabled = true; button.replaceChildren(spinner(), busy); spot.replaceChildren();
  try { await work(); } catch (error) {
    if (error.status === 401 && csrf && error.message === "Please sign in.") return start();
    spot.replaceChildren(note("bad", error.message), ...(error.reason === "refused" ? [apiHelp()] : []));
  }
  button.disabled = false; button.textContent = before;
}
function form(fields, label, busy, work, extra) {
  const button = h("button", { className: "main", type: "submit" }, label), spot = h("div", { className: "stack" });
  return h("form", { onsubmit: (event) => { event.preventDefault(); run(button, spot, busy, work); } }, ...fields, spot, h("div", { className: "row" }, button, extra));
}
const apiHelp = () => note("note", h("b", {}, "Check these on the PBX: "), "the username and password, including capital letters. ",
  h("b", {}, "API access"), " must be Enabled for this administrator, under Settings, Security. If the account only allows listed addresses, add this server's address too.");
function copyBox(value, label, button) {
  const input = h("input", { readOnly: true, value, "aria-label": label }), copy = h("button", { type: "button" }, button);
  copy.addEventListener("click", async () => {
    input.select();
    try { await navigator.clipboard.writeText(value); } catch { document.execCommand("copy"); }
    copy.textContent = "Copied"; setTimeout(() => { copy.textContent = button; }, 2000);
  });
  return h("div", { className: "row" }, h("div", { className: "grow" }, input), copy);
}
async function signOut() { try { await api("/logout", {}); } catch {} csrf = ""; start(); }
function signedIn(who) {
  top_.replaceChildren(h("span", { className: "muted" }, who.email), h("button", { className: "link", type: "button", onclick: signOut }, "Sign out"));
}
// --- Help: a question mark by a title, with what the part is for in plain words ---
// A page is found by its id and a card by its title. The second value is a page of the guide, only where one really covers it.
// The guide's approvals page still describes the older switches, so AI permissions has no link until that page is rewritten.
const GUIDE = "https://doc.vodia.com/docs/vodia-mcp-";
const HELP = {
  home: ["How your phone system is doing right now, and anything that needs you.", "overview"],
  approvals: ["When an AI app wants to change something, it asks here first. Nothing happens until you say yes.", "approvals#how-a-change-flows"],
  history: ["A list of what was changed, who asked for it and when. Use it to find out why something is different today."],
  find: ["For complaints such as choppy sound or dropped calls. It compares the phone with other phones, shows which part of the path is the likely cause, and how to prove it."],
  "Compared with other phones": ["If only this phone is bad, look at the phone. If every phone at the same location is bad, look at that network. If only the carrier lines are bad, look at the carrier."],
  trends: ["Two graphs over time. One counts the changes made on your phone system. The other shows how calls sounded, from 1 (bad) to 5 (perfect)."],
  "Changes made": ["Every change made on your PBX through this server. Changes made directly on the PBX are not counted."],
  "How calls sounded": ["MOS is a score for how a call sounds, from 1 (bad) to 5 (perfect). Normal office calls score about 4. Under 3.6 people start to complain.", "watch#when-a-call-sounds-bad"],
  briefing: ["One message a day: what needs you, what happened, and what is coming up. It goes where your other alerts go."],
  reminders: ["What you asked your AI app, or this page, to keep track of. When one is due the server looks at the PBX again first, so you hear how it is now."],
  security: ["The server reads the PBX every few seconds and keeps what it blocked for 90 days. The country is where the network is registered, so a VPN or a mobile network can show another place."],
  watch: ["See what stopped working and when it came back. You also choose here what you get a message about.", "watch"],
  calls: ["Every call on your phone system. Open one to see what happened, how it sounded, and the technical log for support."],
  "Steps of the call": ["The call from start to end: who rang, for how long, who picked up and who hung up."],
  "SIP trace": ["The messages the phones and the PBX sent each other to set up and end the call. Support uses them to find out why a call failed."],
  "Event log": ["What the PBX wrote down while it handled this call, line by line."],
  Capture: ["A capture is a copy of everything the phone and the PBX sent each other during a call. Support uses it to find out why a call failed or sounded bad."],
  permissions: ["Decide how much AI apps may do on your phone system: only look, ask you first, or work alone for a while."],
  people: ["Invite your team here. For each person you choose whether they can only look things up or also make changes.", "security#sign-in"],
  apps: ["Connect Claude, ChatGPT or another AI app, so you can ask it about your phone system in your own words.", "ai-apps"],
  schedules: ["A calendar a voice agent can book into, for example a doctor\u2019s. The person marks busy times on a small page of their own and sees nothing else on this server."],
  connections: ["The logins this server uses to reach your PBX and other services. AI apps never see them.", "security#secrets"],
  certificates: ["A certificate lets phones and browsers check that they reached the real PBX, and keeps the connection private. When it runs out, they show warnings or stop connecting."],
  alerts: ["Get an email when something is changed or goes wrong, so you don\u2019t have to keep this page open.", "email-alerts"],
  updates: ["Install a newer version of Vodia MCP. If the install fails, the version you have now keeps running.", "upgrading#from-the-setup-page"],
  signin: ["How you prove it is you, when you sign in and when you approve a change.", "security#sign-in"],
  phone: ["Puts this page on your phone like an app, so you can approve changes when you are away from your desk."],
  feedback: ["Tell the people who make Vodia MCP what is broken or missing."],
  waiting: ["Changes an AI app wants to make. Open one to see exactly what would change, then approve or deny it.", "approvals#how-a-change-flows"],
  may: ["The rule AI apps follow right now. You can change it at any time."],
  recent: ["The last things that were changed on your PBX through this server."],
  outages: ["Phones or trunks that stopped working today, and whether they came back. A trunk is the line that carries calls to and from the outside.", "watch#what-it-looks-for"],
  "Your PBX": ["Your phone system, and the login this server uses to reach it. AI apps never see that login.", "security#secrets"],
  "AWS, Microsoft 365 and Cloudflare": ["Only needed if AI apps should also work with these services, for example to set up a web address for a new tenant. You can skip it."],
  "AI voice agents": ["A voice agent is an AI that answers calls. It needs a key from the company whose AI it uses."],
  "What happened": ["Every time a phone, a trunk or the call quality had a problem, with how long it lasted.", "watch#what-it-looks-for"],
  "Watch list": ["Choose which phones matter most, how fast you hear about a problem and where the message goes.", "watch#how-you-hear-about-it"],
  "Your sign-in": ["A passkey is your fingerprint, face or screen lock used in place of a password. Nobody can guess it or trick you into typing it.", "security#sign-in"],
  "Google and Microsoft sign-in": ["Lets your team sign in with the work account they already have. People still need an invite from you.", "security#sign-in"],
};
// A title with its question mark. title is the text or a heading that was made already.
function titled(tag, title, key, props = {}) {
  const heading = title instanceof Element ? title : h(tag, props, title), [text, guide] = HELP[key] || [];
  if (!text) return heading;
  const id = "help" + ++ids, name = PAGES[key] || (HELP_NAMES[key] ?? key);
  const pop = h("div", { className: "help-pop", id, hidden: true }, h("p", {}, text), guide && h("a", { href: GUIDE + guide, target: "_blank", rel: "noopener noreferrer" }, "Read the guide \u2197", h("span", { className: "sr" }, " (opens in a new tab)")));
  const button = h("button", { type: "button", className: "help", "aria-label": `What is this? ${name}`, "aria-expanded": "false", "aria-describedby": id }, h("span", { "aria-hidden": "true" }, "?"));
  const box = h("span", { className: "help-box" }, button, pop);
  let kept = false;
  const open = (yes) => {
    if (!yes) kept = false;
    if (pop.hidden !== yes) return;
    pop.hidden = !yes; button.setAttribute("aria-expanded", String(yes)); pop.style.left = "0"; pop.classList.remove("above");
    if (!yes) return;
    // Keep it on the screen: move it left at the right edge, and above the title when there is no room under it.
    const place = pop.getBoundingClientRect(), over = place.right - (document.documentElement.clientWidth - 16);
    if (over > 0) pop.style.left = `${-Math.min(over, place.left - 16)}px`;
    const bar = document.querySelector(".tabbar")?.getBoundingClientRect().height || 0;
    if (place.bottom > innerHeight - bar - 8 && button.getBoundingClientRect().top > place.height + 8) pop.classList.add("above");
  };
  // A mouse opens it by pointing, a keyboard by moving to it, a finger by tapping. A click keeps it open until the next one.
  box.addEventListener("pointerenter", (event) => { if (event.pointerType === "mouse") open(true); });
  box.addEventListener("pointerleave", (event) => { if (event.pointerType === "mouse" && !kept) open(false); });
  button.addEventListener("focus", () => { if (button.matches(":focus-visible")) open(true); });
  button.addEventListener("click", () => { if (kept) return open(false); open(true); kept = true; });
  box.addEventListener("focusout", (event) => { if (!box.contains(event.relatedTarget) && !(box.matches(":hover") && !kept)) open(false); });
  box.addEventListener("help-close", () => open(false));
  return h("div", { className: "titled" }, heading, box);
}
const HELP_NAMES = { waiting: "Waiting for you", may: "What AI may do", recent: "Recent changes", outages: "Outages today" };
const closeHelp = (except) => { for (const box of document.querySelectorAll(".help-box")) if (box !== except) box.dispatchEvent(new Event("help-close")); };
document.addEventListener("click", (event) => closeHelp(event.target.closest?.(".help-box")));
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeHelp(); });
function section(badge, kind, name, text, right, ...body) {
  return h("section", { className: "card" }, h("div", { className: "head" }, h("div", { className: "badge " + kind, "aria-hidden": "true" }, badge),
    h("div", { className: "text" }, titled("h2", name, name), h("p", { className: "muted" }, text)), right), ...body);
}
// How to connect each AI app. Everyone uses the same address; the account they approve with decides what they can do.
const APPS = [["claude", "Claude"], ["chatgpt", "ChatGPT"], ["codex", "Codex"], ["grok", "Grok"], ["copilot", "Copilot"]];
const appNames = (who) => APPS.filter(([id]) => who.apps.includes(id)).map(([, name]) => name).join(", ") || "an AI app";
function appSteps(id, who) {
  const say = (text) => h("p", { className: "muted" }, text), address = () => copyBox(who.connectorUrl, "Connector address", "Copy address");
  const approve = (first) => ["Approve", say(`${first} If it asks you to sign in, do it the same way as here, as ${who.email}.`)];
  const steps = {
    claude: [["Copy this address", address()], ["Paste it in Claude", say("Go to Customize, then Connectors. Add a custom connector and paste the address.")], approve("Click Connect, then approve.")],
    chatgpt: [["Copy this address", address()], ["Add it in ChatGPT", say("On a computer, open chatgpt.com/plugins. Click Add, then Add custom MCP server. Name it Vodia, paste the address as the Server URL and choose OAuth.")],
      approve("Click Create as a plugin, install it, then connect and approve.")],
    codex: [["Add Vodia", h("div", { className: "stack" }, say("Open PowerShell on Windows, or Terminal on a Mac, and run this. Don\u2019t paste it into the Codex chat."), copyBox(`codex mcp add vodia --url ${who.connectorUrl}`, "Command that adds Vodia", "Copy"))],
      ["Sign in", h("div", { className: "stack" }, say("If your browser didn\u2019t open by itself, run this in the same window. In the Codex app, you can click Authenticate under Settings, MCP servers instead."), copyBox("codex mcp login vodia", "Command that signs in", "Copy"))], approve("Approve in the browser window, then restart Codex.")],
    grok: [["Copy this address", address()], ["Add it in Grok", say("Open grok.com/connectors. Click New Connector, then Custom, and paste the address. This may need a paid Grok plan.")],
      approve("Click Connect, then approve.")],
    copilot: [["Copy this address", address()], ["Add it in Copilot Studio", say("Open copilotstudio.microsoft.com and open or create an agent. Go to Tools, click Add a tool, then New tool, then Model Context Protocol. Name it Vodia, paste the address as the Server URL, and choose OAuth 2.0 with dynamic discovery.")],
      ["Connect", say(`Click Create, then create a new connection and sign in as ${who.email}. Publish the agent to use it in Microsoft 365 Copilot or Teams.`)]],
  }[id];
  const help = { copilot: "You need Copilot Studio in your Microsoft 365 tenant, and an admin may have to allow custom connectors. Cards show in Microsoft Copilot and in Copilot Studio's test chat, not in Teams; the tools work everywhere.", chatgpt: "On a company ChatGPT account, only an owner or admin may be able to add it. Some personal plans may only look things up.", grok: "On a Grok Business or Enterprise account, a team admin has to add it first." }[id];
  return h("div", { className: "stack" }, h("ol", { className: "steps" }, steps.map(([name, body], index) => h("li", {}, h("div", { className: "badge", "aria-hidden": "true" }, String(index + 1)), h("div", {}, h("h2", {}, name), body)))), help && note("note", h("b", {}, "Can\u2019t add it? "), help));
}
function appPicker(who) {
  const spot = h("div"), buttons = APPS.map(([id, name]) => h("button", { type: "button", onclick: () => pick(id) }, name, who.apps.includes(id) && h("span", { className: "on" }, "Connected")));
  const pick = (id) => { buttons.forEach((button, index) => button.setAttribute("aria-pressed", String(APPS[index][0] === id))); spot.replaceChildren(appSteps(id, who)); };
  pick((APPS.find(([id]) => who.apps.includes(id)) || APPS[0])[0]);
  return h("div", { className: "stack" }, h("div", { className: "apps", role: "group", "aria-label": "Choose your AI app" }, buttons), spot);
}

// Passkey, Google and Microsoft buttons under a sign-in or join form.
function otherWays(options, more, passkey) {
  const spot = h("div", { className: "stack" });
  const way = (label, work) => { const button = h("button", { type: "button", className: "wide" }, label); button.addEventListener("click", () => run(button, spot, label, work)); return button; };
  const ways = [passkey && VodiaSignIn.supported && !PhoneApp.native && way("Sign in with a passkey", async () => { csrf = (await VodiaSignIn.passkey()).csrf; await start(); }),
    options.google && way("Continue with Google", () => VodiaSignIn.go("google", { back: location.pathname + location.search, ...more })), options.microsoft && way("Continue with Microsoft", () => VodiaSignIn.go("microsoft", { back: location.pathname + location.search, ...more }))].filter(Boolean);
  return ways.length ? h("div", { className: "stack" }, h("div", { className: "or" }, "or"), spot, ...ways) : null;
}
// After a right password: scan the QR code once, then type the 6-digit code each time.
function codeStep(started) {
  top_.replaceChildren();
  const enroll = started.enroll, code = field(enroll ? "6-digit code from the app" : "6-digit code or recovery code", { autocomplete: "one-time-code", inputMode: enroll ? "numeric" : "text", maxLength: 12, required: true });
  let qr = null;
  if (enroll) {
    const svg = new DOMParser().parseFromString(started.setup.qr, "image/svg+xml").documentElement;
    svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "QR code for your authenticator app");
    qr = h("div", { className: "qr" }, document.importNode(svg, true));
  }
  show(true, enroll ? title("Add a second step", "Password sign-ins now need a code from an authenticator app, such as Google Authenticator, Microsoft Authenticator or 1Password.")
    : title("Enter your code", "Open your authenticator app and type the 6-digit code for Vodia MCP."),
    h("div", { className: "card stack" },
      enroll && h("ol", { className: "muted" }, h("li", {}, "Open the app and scan this code."), h("li", {}, "Type the 6-digit code it shows.")), qr,
      enroll && h("p", { className: "muted small" }, "Can\u2019t scan? Enter this key: ", h("code", {}, started.setup.secret)),
      form([code.box], enroll ? "Turn on and continue" : "Continue", "Checking\u2026", async () => {
        let done;
        const phoneKey = wantFace && !PhoneApp.has() ? await PhoneApp.newKey().catch(() => null) : null;
        try { done = PhoneApp.got(await api("/login/code", { ticket: started.ticket, code: code.input.value, ...(phoneKey ? { phoneKey } : {}) })); }
        catch (error) { if (/Start again|took too long/.test(error.message)) { history.replaceState(null, "", "/setup"); } throw error; }
        history.replaceState(null, "", location.pathname.startsWith("/join") ? "/setup" : location.pathname + location.search);
        if (done.recoveryCodes) return recoveryPage(done.recoveryCodes);
        await start();
      })),
    h("p", { className: "muted" }, enroll ? "Lost your phone later? Use a recovery code, or ask your administrator to reset your second step." : "Lost your phone? Type one of your recovery codes instead."));
  code.input.focus();
}
function recoveryPage(codes) {
  const done = h("button", { type: "button", className: "main wide" }, "I saved them");
  done.addEventListener("click", () => start());
  show(true, title("Save your recovery codes", "If you lose your phone, each code lets you sign in once. They are only shown now."),
    h("div", { className: "card stack" }, h("pre", { className: "codes" }, codes.join("\n")),
      h("button", { type: "button", className: "wide", onclick: (event) => navigator.clipboard?.writeText(codes.join("\n")).then(() => { event.target.textContent = "Copied"; }) }, "Copy"), done));
}
// Sends a password sign-in, and moves on to the code step when the server asks for it.
async function withCode(work) {
  try { await work(); await start(); } catch (error) { if (error.reason === "code") return codeStep(error.data); throw error; }
}
async function signInPage() {
  top_.replaceChildren();
  const options = await api("/options").catch(() => ({}));
  const face = await PhoneApp.face();
  const email = field("Email", { type: "email", autocomplete: "username", required: true }), password = field("Password", { type: "password", autocomplete: "current-password", required: true });
  const faceSpot = h("div", { className: "stack" }), faceButton = PhoneApp.has() && h("button", { type: "button", className: "main wide" }, `Sign in with ${face}`);
  const faceIn = () => run(faceButton, faceSpot, `Waiting for ${face}\u2026`, async () => { csrf = (await PhoneApp.signIn()).csrf; await start(); });
  if (faceButton) faceButton.addEventListener("click", faceIn);
  const remember = face && !PhoneApp.has() && h("input", { type: "checkbox", id: "want-face", checked: wantFace, onchange: (event) => { wantFace = event.target.checked; } });
  const popup = PhoneApp.popup && h("button", { type: "button", className: "wide", onclick: () => pairPage(true) }, "Sign in with a passkey");
  show(true, title("Sign in", faceButton ? `Use ${face}, or your email and password.` : "Use your Vodia MCP email and password."),
    faceButton && h("div", { className: "card stack" }, faceButton, faceSpot),
    h("div", { className: "card" },
      form([email.box, password.box, remember && h("label", { className: "check" }, remember, ` Use ${face} next time`)], "Sign in", "Signing in\u2026", () => withCode(() => api("/login", { email: email.input.value, password: password.input.value }))),
      popup && h("div", { className: "stack" }, h("div", { className: "or" }, "or"), popup, h("p", { className: "muted small", style: "margin:0" }, "Opens a small browser window where your passkey works.")),
      otherWays(options, {}, true)),
    h("div", { className: "card stack" }, h("b", {}, "Signed in on your computer?"), h("p", { className: "muted", style: "margin:0" }, "Sign this phone in from there, with no password to type."), h("button", { type: "button", onclick: () => pairPage(false) }, "Sign in with my computer")),
    h("p", { className: "muted" }, h("button", { className: "link", type: "button", onclick: forgotPage }, "Forgot your password?")));
  if (faceButton && !signInPage.tried) { signInPage.tried = true; faceIn(); }
  else if (!/iPhone|iPad|Android/.test(navigator.userAgent)) email.input.focus();
}
// This device shows a short code; the person types it on a computer that's signed in. Then this device is signed in too.
// In the phone app, the same code can instead open in a Safari or Chrome pop-up, where the person's passkey works.
async function pairPage(popup) {
  let started;
  try {
    const phoneKey = wantFace && !PhoneApp.has() ? await PhoneApp.newKey().catch(() => null) : null;
    started = await api("/pair/start", phoneKey ? { phoneKey } : {});
  } catch (error) { return show(true, title("Couldn't start", error.message), h("button", { type: "button", onclick: signInPage }, "Back")); }
  const ends = Date.now() + started.seconds * 1000, left = h("p", { className: "muted" });
  let stop = false;
  const back = h("button", { type: "button", onclick: () => { stop = true; PhoneApp.close(); signInPage(); } }, "Back");
  const link = `${location.origin}/setup?pair=${encodeURIComponent(started.code)}`;
  const reopen = popup && h("button", { type: "button", className: "main", onclick: () => PhoneApp.open(link) }, "Open the sign-in window again");
  show(true, popup ? title("Sign in with your passkey", "Sign in in the window that opened, then confirm the code below. This app signs in by itself.")
    : title("Sign in with your computer", "On your computer, open the Vodia MCP setup page, go to My sign-in, choose \u201cSign in a phone\u201d and type this code."),
    h("div", { className: "card stack", style: "text-align:center" }, h("div", { className: "pair-code" }, started.code), h("p", { className: "muted", style: "margin:0" }, spinner(), popup ? "Waiting for your passkey\u2026" : "Waiting for your computer\u2026"), left), reopen, back);
  if (popup) PhoneApp.open(link).catch(() => {});
  while (!stop) {
    const secs = Math.round((ends - Date.now()) / 1000);
    if (secs <= 0) { PhoneApp.close(); return show(true, title("The code ran out", "It works for 5 minutes. Try again."), h("button", { type: "button", className: "main", onclick: () => pairPage(popup) }, "New code"), h("button", { type: "button", onclick: signInPage }, "Back")); }
    left.textContent = `Works for ${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")} more.`;
    await new Promise((wait) => setTimeout(wait, 2000));
    if (stop) return;
    try {
      const answer = await api("/pair/poll", { poll: started.poll });
      if (!answer.waiting) { PhoneApp.got(answer); PhoneApp.close(); addPasskeyHint = !PhoneApp.has(); if (!location.pathname.startsWith("/approve")) history.replaceState(null, "", "/setup#signin"); return start(); }
    } catch (error) { if (error.status === 410) { PhoneApp.close(); return show(true, title("The code ran out", "Try again."), h("button", { type: "button", className: "main", onclick: () => pairPage(popup) }, "New code")); } }
  }
}
// Opened in Safari or Chrome by the phone app: confirm the app's code with a passkey, and the app signs in.
function pairHerePage(code) {
  const spot = h("div", { className: "stack" }), yes = h("button", { type: "button", className: "main wide" }, "Yes, sign in the app");
  yes.addEventListener("click", () => run(yes, spot, "Confirming\u2026", async () => {
    await sure("/pair/approve", { code });
    history.replaceState(null, "", "/setup");
    show(true, title("The app is signed in", "Close this window to go back to the Vodia MCP app."));
  }));
  show(true, title("Sign in the Vodia MCP app?", "Only continue if the app on this phone shows this code."),
    h("div", { className: "card stack", style: "text-align:center" }, h("div", { className: "pair-code" }, code), yes, spot,
      h("button", { type: "button", onclick: () => { history.replaceState(null, "", "/setup"); start(); } }, "No, that's not my code")));
}
let addPasskeyHint = false;
// On a computer that's signed in: type the phone's code to sign that phone in.
function pairPhoneCard() {
  const spot = h("div", { className: "stack" }), code = field("Code shown on the phone", { autocomplete: "off", autocapitalize: "characters", maxLength: 9, placeholder: "ABCD-2345", required: true });
  const body = form([code.box], "Sign in the phone", "Checking\u2026", async () => {
    await sure("/pair/approve", { code: code.input.value });
    code.input.value = "";
    spot.replaceChildren(note("good", "Done. The phone is signed in. On the phone, go to My sign-in and add a passkey, so next time it's just Face ID or your fingerprint."));
  });
  return section("\u260E", "", "Sign in a phone", "On the phone, open the sign-in page and choose \u201cSign in with my computer\u201d. It shows a code; type it here. The code works once, for 5 minutes, and you confirm it with your passkey or password.", null, body, spot);
}
// Asks for a one-time link by email. The answer is always the same, so it never says whether an address has an account.
function forgotPage() {
  const email = field("Email", { type: "email", autocomplete: "username", required: true });
  show(true, title("Forgot your password?", "Enter your email. If it has an account, we send a link that works once for 15 minutes."), h("div", { className: "card" },
    form([email.box], "Email me a link", "Sending\u2026", async () => {
      await api("/forgot", { email: email.input.value });
      show(true, title("Check your email", "If that address has an account and this server can send email, a link is on its way. It works once for 15 minutes. You will still need your authenticator code. If nothing arrives, ask your administrator for a new password link."),
        h("button", { type: "button", className: "main", onclick: signInPage }, "Back to sign in"));
    }, h("button", { type: "button", className: "link", onclick: signInPage }, "Back to sign in"))));
  email.input.focus();
}
function personPage(who) {
  signedIn(who);
  show(false, title(who.apps.length ? "You\u2019re connected" : "Add Vodia to your AI app", who.apps.length ? `Open a new chat in ${appNames(who)} and ask about your phone system.` : "Choose the one you use. You only do this once."),
    h("div", { className: "card" }, appPicker(who)),
    h("div", { className: "card stack" }, h("h2", {}, "Then try asking"), ...["Which phones are offline right now?", "List my extensions.", "Show me today\u2019s missed calls."].map((line) => h("p", {}, line)),
      h("p", { className: "muted" }, "Your account can look things up. To make changes, ask your administrator.")), mySignIn(who));
}
// Each person's own passkeys and connected accounts.
function mySignIn(who) {
  const { passkeys, accounts, options } = who.signIn, spot = h("div", { className: "stack" });
  const act = (label, work, kind = "link") => { const button = h("button", { type: "button", className: kind }, label); button.addEventListener("click", () => run(button, spot, label, work)); return button; };
  const row = (name, state, button) => h("li", {}, h("span", { className: "who" }, name), h("span", { className: "role" }, state), button);
  const agent = navigator.userAgent, device = /iPhone|iPad/.test(agent) ? "iPhone or iPad" : /Android/.test(agent) ? "Android" : /Windows/.test(agent) ? "Windows" : /Mac/.test(agent) ? "Mac" : "This device";
  const phones = who.signIn.phones || [];
  const list = [...passkeys.map((key) => row(key.name, "Passkey", act("Remove", async () => { await api("/passkeys/remove", { id: key.id }); await start(); }))),
    ...phones.map((item) => row(item.name, "Face ID", act("Remove", async () => { await api("/phone-keys/remove", { id: item.id }); PhoneApp.check(phones.filter((other) => other.id !== item.id)); await start(); }))),
    ...[["google", "Google"], ["microsoft", "Microsoft"]].filter(([id]) => options[id] || accounts[id]).map(([id, name]) => row(accounts[id] || name, accounts[id] ? name : "Not connected",
      accounts[id] ? act("Disconnect", async () => { await api("/accounts/remove", { provider: id }); await start(); }) : act(`Connect ${name}`, () => VodiaSignIn.go(id, { link: true, back: location.pathname }))))];
  const inApp = PhoneApp.native && h("span", { className: "row" });
  if (inApp) PhoneApp.face().then((face) => { if (face && !PhoneApp.has()) inApp.append(act(`Turn on ${face}`, async () => { await PhoneApp.turnOn(); await start(); }, "")); });
  return section(passkeys.length || phones.length ? "\u2713" : "+", passkeys.length || phones.length ? "ok" : "", "Your sign-in", PhoneApp.native ? "Face ID or your fingerprint signs you in and approves changes in this app. It stops working on a phone after 90 days without use." : "A passkey lets you sign in with your fingerprint, face or PIN. Windows Hello and Touch ID work too.",
    inApp || VodiaSignIn.supported ? inApp || act("Add a passkey", async () => { await VodiaSignIn.addPasskey(device, csrf, sure); await start(); }, "") : null,
    h("div", { className: "stack" }, spot, list.length ? h("ul", { className: "people" }, list) : null));
}
// Administrators turn on Google and Microsoft for everyone here.
function teamSignIn(sso) {
  const provider = (id, name, steps) => {
    const now = sso[id], clientId = field("Client ID", { value: now.clientId, autocomplete: "off", required: true }), secret = field("Client secret", { type: "password", autocomplete: "new-password", required: !now.on, placeholder: now.on ? "Leave blank to keep the current one" : "" });
    const tenant = id === "microsoft" && field("Directory (tenant) ID", { value: now.tenantId, autocomplete: "off", required: true });
    const save = async () => { await sure("/sso/settings", { provider: id, clientId: clientId.input.value, clientSecret: secret.input.value, tenantId: tenant ? tenant.input.value : "" }); await start(); };
    const off = now.on && h("button", { type: "button", onclick: async () => { await sure("/sso/settings", { provider: id, off: true }); await start(); } }, "Turn off");
    return h("details", {}, h("summary", {}, name, now.on && h("span", { className: "on" }, "On")), h("div", { className: "stack" }, h("ol", {}, steps.map((step) => h("li", {}, step))),
      copyBox(now.callback, `${name} redirect address`, "Copy address"), form([tenant && tenant.box, clientId.box, secret.box].filter(Boolean), now.on ? "Save" : `Turn on ${name}`, "Saving\u2026", save, off)));
  };
  return section("+", "", "Google and Microsoft sign-in", "Optional. Only people you have invited can use them.", null, h("div", {},
    provider("google", "Google", ["In Google Cloud Console, open Google Auth Platform, then Clients, and click Create client.", "Choose Web application. Under Authorized redirect URIs, add the address below.", "Create it, then copy the client ID and client secret here."]),
    provider("microsoft", "Microsoft", ["In the Microsoft Entra admin center, open App registrations and click New registration.", "Choose your own organization only (single tenant). For the redirect URI, choose Web and paste the address below.", "On Overview, copy the tenant ID and client ID here.", "Under Certificates & secrets, add a client secret and copy its Value, not its ID."])));
}
function pbxForm(pbx, cancel) {
  const address = field("PBX address", { type: "url", value: pbx.address || "", placeholder: "https://pbx.example.com", required: true }, "What you type in your browser to open the PBX.");
  const username = field("Administrator username", { value: pbx.username || "", autocomplete: "off", required: true }), password = field("Password", { type: "password", autocomplete: "new-password", required: true });
  return form([address.box, h("div", { className: "row" }, username.box, password.box)], "Test and connect", "Testing\u2026", async () => {
    await api("/pbx", { address: address.input.value, username: username.input.value, password: password.input.value });
    await waitForPbx();
  }, cancel);
}
// The server restarts itself after a new login is saved.
async function waitForPbx() {
  clearTimeout(watch);
  show(false, title("Connecting\u2026", "The PBX accepted the login. The server is restarting, which takes a few seconds."));
  for (let i = 0; i < 30; i++) {
    await new Promise((done) => setTimeout(done, 1500));
    try { const state = await api("/state"); if (!state.pbx.restarting) return setupPage(state); } catch (error) { if (error.status === 401) return start(); }
  }
  show(false, title("This is taking too long", "The login was saved, but the server has not restarted. Restart the vodia-mcp service, then refresh this page."));
}
function peopleList(state, refresh, showLink) {
  const spot = h("div", { className: "stack" });
  const act = (label, path, body, after) => { const button = h("button", { className: "link", type: "button" }, label); button.addEventListener("click", () => run(button, spot, label, async () => { const result = await sure(path, body); await (after ? after(result) : refresh()); })); return button; };
  const rows = state.people.map((person) => {
    const path = `/people/${person.id}`, off = person.status !== "active";
    const role = person.you || person.role === "approver" || off ? h("span", { className: "role" }, off ? "Turned off" : person.role === "admin" ? "Make changes" : person.role === "approver" ? "Approver" : "Look things up")
      : h("select", { "aria-label": `What ${person.email} can do`, onchange: async (event) => { try { await sure(`${path}/access`, { access: event.target.value }); await refresh(); } catch (error) { event.target.value = person.role; spot.replaceChildren(note("bad", error.message)); } } },
        h("option", { value: "viewer", selected: person.role === "viewer" }, "Look things up"), h("option", { value: "admin", selected: person.role === "admin" }, "Make changes"));
    return h("li", {}, h("span", { className: "who" }, person.email + (person.you ? " (you)" : ""), person.secondFactor && h("span", { className: "when" }, "Authenticator app on")), role,
      !off && act("New password link", `${path}/password-link`, {}, showLink), person.secondFactor && act("Reset authenticator", `${path}/second-factor-reset`, {}), !person.you && act(off ? "Turn on" : "Turn off", `${path}/access`, { access: off ? "on" : "off" }));
  });
  const invites = state.invites.map((invite) => h("li", {}, h("span", { className: "who" }, invite.email), h("span", { className: "role" }, "Invited"), act("Cancel invite", `/invites/${invite.id}/cancel`, {})));
  return h("div", { className: "stack" }, spot, h("ul", { className: "people" }, rows, invites));
}
// The page checks the server every 15 seconds, and right after a switch's timer ends, so what it
// shows is what AI apps get. It redraws only when a setting or the waiting list changed, and never
// while someone is typing or an invite link is on screen.
let watch = null, touched = 0;
for (const kind of ["pointerdown", "keydown"]) document.addEventListener(kind, () => { touched = Date.now(); }, true);
function watchSettings(state, link) {
  clearTimeout(watch);
  if (!state.server?.settingsRevision) return;
  const mine = visit;
  const ends = [state.freeMode?.until, state.noAskChangesUntil, ...(state.permissions || []).filter((item) => item.on).flatMap((item) => [item.until, item.noAskUntil])].filter(Boolean).map((until) => until - Date.now() + 1500);
  const check = async () => {
    // A list keeps the focus after a choice, so it only counts as busy for a minute.
    const at = document.activeElement, typing = at?.matches?.("input, textarea") || (at?.matches?.("select") && Date.now() - touched < 60000);
    const busy = document.hidden || link || typing || document.querySelector("dialog[open], button[disabled][aria-busy], .busy, .help-pop:not([hidden])");
    if (!busy) {
      try {
        const next = await api("/state");
        if (mine !== visit || newBuild(next)) return;
        if (next.server?.settingsRevision !== state.server.settingsRevision || next.waiting !== state.waiting || next.changes !== state.changes) {
          // Only these pages show the settings themselves. The others keep what is on them, and only the frame changes.
          if (!pbxSet(state.pbx) || ["home", "permissions"].includes(pageNow())) return openPage();
          paintFrame(next); return watchSettings(next);
        }
      } catch (error) { if (mine !== visit) return; if (error.status === 401) return start(); }
    }
    watch = setTimeout(check, 15000);
  };
  watch = setTimeout(check, Math.max(1000, Math.min(15000, ...ends)));
}
// After an update the open page still runs the old script. When the server's build changes, load the new page.
let loadedBuild = null;
function newBuild(state) {
  if (!state?.build) return false;
  loadedBuild ??= state.build;
  if (state.build === loadedBuild) return false;
  location.reload();
  return true;
}
// --- The menu and the pages ---
// Every page has its own address, so Back, bookmarks and links work. Approvals keeps the address it always had.
// Connections comes first: a reseller starts by connecting the PBX.
const MENU = [["", ["connections", "home", "approvals"]], ["Your PBX", ["watch", "calls", "find", "security", "trends", "certificates"]], ["Notifications", ["alerts", "briefing", "reminders"]], ["AI", ["permissions", "apps", "schedules", "history"]], ["This server", ["people", "updates"]]];
const ACCOUNT = ["signin", "phone", "feedback"];
const PAGES = {
  home: "Home", approvals: "Approvals", history: "Change history", trends: "Trends", watch: "Outages", security: "Security", reminders: "Reminders", briefing: "Morning briefing", calls: "Calls", find: "Find a problem", permissions: "AI permissions", people: "People and sign-in", apps: "AI apps", schedules: "Schedules",
  connections: "Connections", certificates: "Certificates", alerts: "Alerts", updates: "Updates", signin: "My sign-in", phone: "Phone app", feedback: "Send feedback", activity: "Your PBX", more: "More",
};
const urlOf = (id) => ({ home: "/setup", approvals: "/approve" })[id] || `/setup/${id}`;
// Links from before the menu was grouped, such as /setup#watch in a notification, still open the right page.
const OLD_NAMES = { pbx: "connections", voice: "connections", watchlist: "alerts", changes: "permissions", email: "alerts" };
function pageNow() {
  const path = location.pathname.replace(/\/+$/, "");
  if (path === "/approve") return "approvals";
  if (path === "/pcap") return "calls"; // The address in links that AI apps gave out before.
  const old = path === "/setup" ? location.hash.slice(1) : "", asked = old ? OLD_NAMES[old] || old : path.split("/")[2] || "home";
  const id = Object.hasOwn(PAGES, asked) ? asked : "home";
  if (old || asked !== id) history.replaceState(null, "", urlOf(id));
  return id;
}
// A link inside the menu. It opens without loading the site again; with Ctrl or Shift it is a normal link.
function to(id, props, ...kids) {
  const href = props.href || urlOf(id);
  return h("a", { ...props, href, onclick: (event) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (location.pathname + location.search + location.hash !== href) history.pushState(null, "", href);
    openPage({ moved: true });
  } }, ...kids);
}
// Goes up each time a page opens, so an answer that comes late never draws over the page that is open now.
let visit = 0, drawnAt = "";
function newVisit() { clearTimeout(watch); clearTimeout(approvalTimer); return ++visit; }
async function openPage({ moved = false, link = null } = {}) {
  const mine = newVisit(), id = pageNow();
  drawnAt = location.href;
  if (moved) { main.classList.add("busy"); confirmingFree = false; }
  try {
    if (id === "approvals") await approvalPage(mine);
    else if (id === "calls") await callsPage(mine);
    else { const state = await api("/state"); if (mine === visit) setupPage(state, link); }
    if (moved && mine === visit) { scrollTo(0, 0); main.querySelector("h1")?.focus({ preventScroll: true }); }
  } catch (error) { if (mine === visit) pageProblem(error); }
}
function pageProblem(error) {
  if (error.status === 401) return signInPage();
  show(true, title("Something went wrong", error.message), h("button", { type: "button", onclick: start }, "Try again"));
}
// Back, Forward and changed addresses.
const addressChanged = () => { if (location.href !== drawnAt && !location.pathname.startsWith("/join")) start(); };
window.addEventListener("popstate", addressChanged); window.addEventListener("hashchange", addressChanged);

const pageTitle = (text, lead, key) => h("div", { className: "page-head" }, titled("h1", text, key, { tabIndex: -1 }), lead && h("p", { className: "lead" }, lead));
const countBadge = () => h("span", { className: "count", hidden: true });
// The guide on Vodia's own site. It opens in a new tab, so nothing on this page is lost.
const docsLink = () => h("a", { href: "https://doc.vodia.com/docs/vodia-mcp-overview", target: "_blank", rel: "noopener noreferrer", className: "side-link" }, icon("docs"), h("span", {}, "Documentation \u2197", h("span", { className: "sr" }, " (opens in a new tab)")));
// Your email at the top right opens the pages that are about you.
function accountMenu(who) {
  // Inside the Vodia MCP phone app there is also a way back to its server picker.
  const inApp = /VodiaMCPApp/.test(navigator.userAgent), appHome = /iPhone|iPad/.test(navigator.userAgent) ? "capacitor://localhost/?switch" : "https://localhost/?switch";
  const list = h("div", { className: "account-list", id: "account-list", hidden: true }, ...ACCOUNT.map((id) => to(id, { className: "side-link" }, icon(id), h("span", {}, PAGES[id]))),
    inApp && h("a", { href: appHome, className: "side-link" }, icon("connections"), h("span", {}, "Switch server")),
    h("button", { type: "button", className: "side-link", onclick: signOut }, icon("signout"), h("span", {}, "Sign out")));
  const button = h("button", { type: "button", className: "account", "aria-expanded": "false", "aria-controls": "account-list", "aria-label": `Your account, ${who.email}` },
    h("span", { className: "account-letter", "aria-hidden": "true" }, String(who.email || "?")[0].toUpperCase()), h("span", { className: "account-email" }, who.email), icon("down"));
  const open = (yes) => { list.hidden = !yes; button.setAttribute("aria-expanded", String(yes)); };
  button.addEventListener("click", () => open(list.hidden));
  const box = h("div", { className: "account-box" }, button, list);
  box.addEventListener("keydown", (event) => { if (event.key === "Escape" && !list.hidden) { open(false); button.focus(); } });
  box.addEventListener("focusout", (event) => { if (event.relatedTarget && !box.contains(event.relatedTarget)) open(false); });
  top_.replaceChildren(box);
}
document.addEventListener("click", (event) => { const list = document.getElementById("account-list"); if (list && !list.hidden && !event.target.closest(".account-box")) { list.hidden = true; list.previousElementSibling.setAttribute("aria-expanded", "false"); } });
// --- Find a setting ---
// What a person may look for: [name, page, the text to jump to on that page, other words for it]. test/menu.test.js checks
// that every page and every text exists, so an entry can't point at something that was renamed or removed.
const FIND = [
  ["PBX address and login", "connections", "Your PBX", "vodia server url host username password administrator connect"],
  ["AWS, Microsoft 365 and Cloudflare", "connections", "AWS, Microsoft 365 and Cloudflare", "amazon azure teams dns chime office domain integration token"],
  ["OpenAI key for voice agents", "connections", "AI voice agents", "openai gemini grok elevenlabs api key voice agent"],
  ["Approve a change", "approvals", "", "waiting pending request yes no allow deny"],
  ["Send alerts to: phone app or email", "alerts", "Send alerts to", "notification push where destination both"],
  ["How fast alerts come", "alerts", "How fast", "speed delay quick seconds normal"],
  ["Quiet time for alerts", "alerts", "Quiet time", "night mute silence do not disturb hold reboot restart"],
  ["Which phones raise an alert", "alerts", "Alert for", "watch list registration lost offline every only"],
  ["Wait before an alert", "alerts", "Wait before the alert (minutes)", "delay minutes grace"],
  ["Phones that must stay up", "alerts", "Phones that must stay up", "important vip critical watch list"],
  ["Never alert for a phone", "alerts", "Never alert for these", "ignore exclude mute stop"],
  ["Email server for alerts", "alerts", "Mail server", "smtp mail host port starttls from address outgoing"],
  ["Who gets alert emails", "alerts", "Send alerts to", "recipient address mail to"],
  ["Daily email summary", "alerts", "Send the daily summary after (server time)", "changes report time hour"],
  ["Outside check: tell me when this server is down", "alerts", "Outside check", "healthchecks uptime heartbeat monitor dead mcp offline kuma"],
  ["Morning briefing: turn on, time and days", "briefing", "Send it to me", "daily report message schedule good morning"],
  ["What the briefing says now", "briefing", "Right now", "status summary today"],
  ["New reminder", "reminders", "New reminder", "follow up track remind later task"],
  ["Open reminders", "reminders", "Open", "follow up task list"],
  ["Outages: what went down", "watch", "What happened", "phone trunk registration lost offline history dropped"],
  ["Block an IP address", "security", "Blocked by the PBX", "ban deny attacker stranger firewall access list"],
  ["Unblock an IP address", "security", "What happened", "unban allow customer locked out remove block"],
  ["Check an IP address", "security", "Check an address", "who is lookup country location whois reputation"],
  ["AbuseIPDB and DB-IP keys", "security", "Threat check", "threat spamhaus reputation api key geolocation"],
  ["Security alerts", "security", "Alert me about", "attack blocked serious none notification"],
  ["Expected countries", "security", "Expected countries", "abroad foreign geo location country"],
  ["Failed sign-ins before an alert", "security", "Failed sign-ins before an alert", "password guessing tries login brute force"],
  ["Calls: open one and see what happened", "calls", "", "cdr record sip trace recording pcap dropped one way audio"],
  ["Bad sound or dropped calls", "find", "", "quality troubleshoot diagnose jitter packet loss mos voice choppy"],
  ["Call quality over time", "trends", "How calls sounded", "graph chart mos statistics"],
  ["How many changes were made", "trends", "Changes made", "graph chart statistics"],
  ["Check a certificate", "certificates", "", "tls ssl https expired lets encrypt intermediate"],
  ["Put your own certificate on the PBX", "certificates", "Private key", "upload import pem fullchain privkey tls ssl"],
  ["What AI may do", "permissions", "", "ask me first work freely read only allow block mode changes off"],
  ["Sensitive settings, deletes and system changes", "permissions", "Advanced", "switch dangerous tenant system-wide delete permission timer"],
  ["How long a permission lasts", "permissions", "When I allow more, it lasts", "timer minutes hours"],
  ["Connect Claude, ChatGPT or another AI app", "apps", "", "connector address url mcp codex grok copilot"],
  ["Calendars for voice agents", "schedules", "New calendar", "appointment booking hours availability"],
  ["Who changed what", "history", "", "log audit past undo record"],
  ["Invite someone", "people", "Email", "user team add member link admin viewer role"],
  ["Google and Microsoft sign-in", "people", "Google and Microsoft sign-in", "sso single sign on oauth entra client id"],
  ["Update this server", "updates", "", "version install branch github upgrade new"],
  ["My passkeys and password", "signin", "", "face id fingerprint two factor second code account login"],
  ["Phone app and notifications on this phone", "phone", "", "iphone android install push test"],
  ["Ask for a feature or report a bug", "feedback", "", "support help problem idea contact"],
];
// Every word has to begin a word of the name, the page or the other words. A hit in the name comes first.
function findSettings(text) {
  const words = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean); if (!words.length) return [];
  return FIND.map(([name, page, at, more], order) => {
    const first = name.toLowerCase().split(/[^a-z0-9]+/), rest = `${PAGES[page]} ${more}`.toLowerCase().split(/[^a-z0-9]+/); let score = 0;
    for (const word of words) { if (first.some((item) => item.startsWith(word))) score += 2; else if (rest.some((item) => item.startsWith(word))) score += 1; else return null; }
    return { name, page, at, score, order };
  }).filter(Boolean).sort((a, b) => b.score - a.score || a.order - b.order).slice(0, 7);
}
// Goes to the page, waits until the setting is drawn (many cards load first), opens what it is folded in and marks it.
async function jumpTo({ page, at }) {
  history.pushState(null, "", urlOf(page)); await openPage({ moved: true }); if (!at) return;
  const mine = visit;
  for (let i = 0; i < 40 && visit === mine; i += 1) {
    const spot = [...document.querySelectorAll(".pane h2, .pane h3, .pane legend, .pane label, .pane b, .pane summary")].find((el) => el.textContent.trim().startsWith(at));
    if (spot) {
      for (let box = spot.closest("details"); box; box = box.parentElement.closest("details")) box.open = true;
      const box = spot.closest("h2, summary") ? spot.closest(".card") || spot : spot.parentElement;
      box.scrollIntoView({ block: box.offsetHeight > innerHeight * 0.7 ? "start" : "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
      box.classList.add("found"); setTimeout(() => box.classList.remove("found"), 3500);
      (spot.htmlFor && document.getElementById(spot.htmlFor) || box.querySelector("input:not([type=hidden]), select, button"))?.focus({ preventScroll: true }); return;
    }
    await new Promise((done) => setTimeout(done, 125));
  }
}
function finder() {
  const listId = "f" + ++ids, input = h("input", { type: "search", className: "finder-input", placeholder: "Find a setting", autocomplete: "off", spellcheck: false, role: "combobox", "aria-label": "Find a setting", "aria-expanded": "false", "aria-controls": listId, "aria-autocomplete": "list" });
  const list = h("div", { className: "finder-list", id: listId, role: "listbox", "aria-label": "Settings", hidden: true }); let hits = [], at = 0;
  const mark = () => { [...list.querySelectorAll("[role=option]")].forEach((el, index) => el.setAttribute("aria-selected", String(index === at))); if (hits.length) input.setAttribute("aria-activedescendant", `${listId}-${at}`); else input.removeAttribute("aria-activedescendant"); };
  const close = () => { list.hidden = true; input.setAttribute("aria-expanded", "false"); };
  const choose = (hit) => { input.value = ""; close(); input.blur(); jumpTo(hit); };
  const draw = () => {
    hits = findSettings(input.value); at = 0; if (!input.value.trim()) return close();
    list.replaceChildren(...(hits.length ? hits.map((hit, index) => h("div", { className: "finder-hit", role: "option", id: `${listId}-${index}`, onmousedown: (event) => { event.preventDefault(); choose(hit); } }, icon(hit.page), h("span", {}, h("b", {}, hit.name), h("span", { className: "muted small" }, PAGES[hit.page])))) : [h("p", { className: "muted small" }, "Nothing found. Try another word, such as email, block or key.")]));
    list.hidden = false; input.setAttribute("aria-expanded", "true"); mark();
  };
  input.addEventListener("input", draw); input.addEventListener("focus", draw); input.addEventListener("blur", close);
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") { event.preventDefault(); if (hits.length) { at = (at + (event.key === "ArrowDown" ? 1 : -1) + hits.length) % hits.length; mark(); } }
    else if (event.key === "Enter" && hits[at]) { event.preventDefault(); choose(hits[at]); }
    else if (event.key === "Escape") { input.value = ""; close(); }
  });
  return h("div", { className: "finder", role: "search" }, icon("find"), input, h("kbd", { "aria-hidden": "true" }, "/"), list);
}
// "/" or Ctrl+K opens the search, unless someone is typing.
document.addEventListener("keydown", (event) => {
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) || event.target.isContentEditable, box = [...document.querySelectorAll(".finder-input")].find((el) => el.offsetParent);
  if (box && ((event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) || (event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey)))) { event.preventDefault(); box.focus(); }
});
// The frame around every page: the menu on the left, or the bar at the bottom on a phone.
function frame(id, who, ...content) {
  accountMenu(who);
  document.getElementById("version-chip")?.remove();
  document.querySelector(".brand")?.append(h("span", { id: "version-chip", className: "version-chip", title: who.build ? "Installed " + who.build.split(" ")[1] : "" }, "v" + (who.version || "") + ((who.build || "").split(" ")[0] ? " \u00b7 " + who.build.split(" ")[0] : "")));
  const here = (yes) => (yes ? { "aria-current": "page" } : {});
  const side = h("nav", { className: "side", "aria-label": "Main" }, finder(), h("div", { className: "side-scroll" }, ...MENU.map(([name, items]) => h("div", { className: "side-group" }, name && h("div", { className: "side-name" }, name),
    ...items.map((item) => to(item, { className: "side-link", ...here(item === id) }, icon(item), h("span", {}, PAGES[item]), item === "approvals" && countBadge())))), h("div", { className: "side-group" }, docsLink())));
  const tab = id === "home" || id === "approvals" ? id : id === "activity" || MENU[1][1].includes(id) ? "activity" : ACCOUNT.includes(id) ? "" : "more";
  const bar = h("nav", { className: "tabbar", "aria-label": "Main" }, ...["home", "approvals", "activity", "more"].map((item) => to(item, { className: "tab", ...here(item === tab) }, icon(item), h("span", {}, PAGES[item]), item === "approvals" && countBadge())));
  show(false, h("div", { id: "free-slot" }), h("div", { className: "layout" }, side, h("div", { className: "pane" }, ["home", "activity", "more"].includes(id) && h("div", { className: "phone-only" }, finder()), ...content)), bar);
  main.className = "wide"; document.body.className = "app"; document.title = `${PAGES[id]} \u00b7 Vodia MCP`;
  paintFrame(who);
}
// The parts of the frame that can change while a page is open: how many requests wait, and the red bar.
function paintFrame(who) {
  const waiting = Array.isArray(who.waiting) ? who.waiting.length : who.waiting || 0;
  for (const el of document.querySelectorAll(".count")) { el.hidden = !waiting; el.replaceChildren(String(waiting), h("span", { className: "sr" }, " waiting")); }
  const slot = document.getElementById("free-slot");
  if (!slot) return;
  const until = who.freeMode?.on ? String(who.freeMode.until) : "";
  // Drawn again only when it changed, so the button keeps the focus.
  if ((slot.dataset.until || "") === until) return;
  slot.dataset.until = until;
  if (!until) return slot.replaceChildren();
  const spot = h("div", { className: "stack" }), stop = h("button", { type: "button" }, "Stop now");
  stop.addEventListener("click", () => run(stop, spot, "Stopping\u2026", async () => { await sure("/work-freely", { on: false }); await openPage(); }));
  slot.replaceChildren(h("div", { className: "free-bar", role: "status" }, h("span", {}, `AI is working freely until ${whenText(who.freeMode.until)}`), stop), spot);
}
// A page with one card: the card's own text becomes the text under the page's title, so nothing is said twice.
function onePage(id, card) {
  const head = card.querySelector(":scope > .head"), text = head?.querySelector(":scope > .text");
  const lead = text?.querySelector("p")?.textContent;
  text?.remove(); head?.querySelector(":scope > .badge")?.remove();
  if (head && !head.children.length) head.remove();
  return [pageTitle(PAGES[id], lead, id), card];
}
// On a phone, Activity and More are lists of pages.
const listPage = (id, groups) => [pageTitle(PAGES[id]), ...groups.map(([name, items]) => h("div", { className: "list-group" }, groups.length > 1 && name && h("h2", {}, name),
  h("div", { className: "card list-card" }, items.map((item) => to(item, { className: "side-link" }, icon(item), h("span", {}, PAGES[item])))))), id === "more" && h("div", { className: "list-group" }, h("div", { className: "card list-card" }, docsLink()))];
// A login is only saved after it worked. So when the PBX is just out of reach, the menu stays, and Home and Connections say what is wrong.
const pbxSet = (pbx) => pbx.ok || ["unreachable", "other"].includes(pbx.reason);
function setupPage(state, link) {
  if (!link && newBuild(state)) return;
  watchSettings(state, link);
  const { pbx } = state, ready = pbxSet(pbx), refresh = () => openPage(), showLink = (result) => {
    // The link is shown once, on this page. Go back to it if the person opened another page meanwhile.
    if (pageNow() !== "people") history.pushState(null, "", urlOf("people"));
    return openPage({ link: result });
  };
  let pbxCard;
  if (pbx.ok) {
    const host = pbx.address.replace("https://", "");
    const change = h("button", { type: "button", onclick: () => pbxCard.replaceWith(pbxCard = section("1", "now", "Your PBX", "We test the new login before saving it.", null, pbxForm(pbx, h("button", { type: "button", onclick: refresh }, "Cancel")))) }, "Change login");
    pbxCard = section("\u2713", "ok", "Your PBX", `${host} accepted the login.`, change);
  } else pbxCard = section(pbx.reason ? "!" : "1", pbx.reason ? "bad" : "now", "Your PBX", pbx.message || "Use your system administrator login.", null, pbx.reason === "refused" && h("div", { className: "stack" }, apiHelp()), pbxForm(pbx));
  if (!ready) {
    signedIn(state);
    return show(false, title("Set up Vodia MCP", "Three parts, all on this page. Start with your PBX."), pbxCard,
      section("2", "", "Your AI apps", "Claude, ChatGPT, Codex or Grok. Opens when the PBX is connected."),
      h("section", { className: "card stack" }, h("div", {}, h("h2", {}, "What AI may do"), h("p", { className: "muted" }, "You can change this at any time.")), modeChoice(state, refresh)),
      section("3", "", "People", "Invite your team. Opens when the PBX is connected."),
      mySignIn(state), teamSignIn(state.sso),
      h("p", { className: "muted" }, h("a", { href: "/admin-connections/" }, "AWS, Microsoft 365 and Cloudflare settings")));
  }
  const id = pageNow();
  const draw = {
    home: () => homePage(state),
    history: () => onePage(id, historyCard()),
    trends: () => [pageTitle(PAGES[id], "How much was changed, and how calls sounded.", id), trendsCards()],
    find: () => [pageTitle(PAGES[id], "See where bad sound or dropped calls come from, and how to prove it.", id), findCards()],
    watch: () => [pageTitle(PAGES[id], "Phones and trunks that went down, and for how long.", id), outagesCard(), h("p", { className: "muted" }, "Choose which ones you hear about under ", to("alerts", {}, PAGES.alerts), ".")],
    briefing: () => [pageTitle(PAGES[id], "How your PBX is doing, in one message a day.", id), briefingCards()],
    reminders: () => [pageTitle(PAGES[id], "What you are keeping track of, and when you hear about it.", id), reminderCards()],
    security: () => [pageTitle(PAGES[id], "Who is trying to get into your PBX, and where your phones are.", id), securityCards()],
    permissions: () => permissionsPage(state, refresh),
    people: () => peoplePage(state, refresh, showLink, link),
    apps: () => onePage(id, section("", "", "Your AI apps", state.apps.length ? `You connected ${appNames(state)}. You can use more than one.` : "Choose the one you use. You can add more later.", null, h("div", { className: "stack" }, appPicker(state)))),
    connections: () => [pageTitle(PAGES[id], "Your PBX, AWS, Microsoft 365, Cloudflare and AI keys.", id), pbxCard, connectionsCard(), aiKeysCard()],
    schedules: () => [pageTitle(PAGES[id], "Calendars your voice agents can book into.", id), schedulesPage()],
    certificates: () => onePage(id, certificatesCard()),
    alerts: () => [pageTitle(PAGES[id], "What you hear about, how fast, and where it goes.", id), watchListCard(), emailCard(), outsideCard(), h("p", { className: "muted" }, "Alerts about attacks are set under ", to("security", {}, PAGES.security), ".")],
    updates: () => { const [head, card] = onePage(id, updatesCard()); return [head, updateCard(state), card]; },
    phone: () => onePage(id, phoneCard()),
    feedback: () => onePage(id, feedbackCard()),
    signin: () => [pageTitle(PAGES[id], "Your own passkeys and connected accounts.", id), ...(addPasskeyHint && /iPhone|iPad|Android/.test(navigator.userAgent) ? [note("good", PhoneApp.native ? "This phone is signed in. Turn on Face ID below so next time it's just a glance." : "This phone is signed in. Add a passkey below so next time it's just Face ID or your fingerprint.")] : []), mySignIn(state), pairPhoneCard()],
    activity: () => listPage(id, [MENU[1]]),
    more: () => listPage(id, [["", ["connections"]], ...MENU.slice(2)]),
  }[id];
  // Approvals and calls draw themselves; this only happens when the address changed while an answer was on its way.
  if (!draw) return openPage();
  frame(id, state, ...draw());
}
function peoplePage(state, refresh, showLink, link) {
  const email = field("Email", { type: "email", required: true, placeholder: "name@company.com" }), roleId = "r" + ++ids;
  const role = h("select", { id: roleId }, h("option", { value: "viewer" }, "Look things up"), h("option", { value: "admin" }, "Make changes"));
  return [pageTitle(PAGES.people, "Each person gets a link and chooses their own password.", "people"),
    h("section", { className: "card stack" }, note("note", h("b", {}, "Invite your own team only. "), "Everyone here can see every tenant on this PBX."),
      link && note("good", h("p", {}, `Send this link to ${link.email}. It works once, for ${link.days} days, and is only shown now.`)), link && copyBox(link.link, "Link to send", "Copy link"),
      form([h("div", { className: "row" }, email.box, h("div", {}, h("label", { htmlFor: roleId }, "They can"), role))], "Create invite link", "Creating\u2026", async () => showLink(await sure("/invites", { email: email.input.value, role: role.value }))),
      peopleList(state, refresh, showLink)),
    teamSignIn(state.sso)];
}
// --- Schedules: one person's calendar, their private link, and which hours callers can book ---
function schedulesPage() {
  const box = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const draw = (data, made) => {
    const cards = data.schedules.map((item) => {
      const spot = h("div", { className: "stack" }), button = (label, busy, work) => { const el = h("button", { type: "button" }, label); el.addEventListener("click", () => run(el, spot, busy, work)); return el; };
      const link = made?.id === item.id && h("div", { className: "stack" }, note("good", `Send this link to ${item.name} yourself. It opens the calendar on one device, works once, for ${made.days} days, and is only shown now.`), copyBox(made.link, "Private link", "Copy link"));
      const remove = h("button", { type: "button" }, "Remove"); let asked = false;
      remove.addEventListener("click", () => {
        if (!asked) { asked = true; remove.textContent = "Remove it and its appointments"; spot.replaceChildren(note("bad", `${item.upcoming} coming appointment${item.upcoming === 1 ? "" : "s"} will be deleted. A voice agent that uses this calendar can't book any more.`)); return; }
        run(remove, spot, "Removing\u2026", async () => draw(await sure(`/schedules/${item.id}/remove`, {})));
      });
      return h("section", { className: "card stack" }, h("div", {}, h("h2", {}, item.name), h("p", { className: "muted" }, item.tenant)),
        h("p", {}, item.hoursText), h("p", { className: "muted" }, `${item.timezone.replace(/_/g, " ")}. ${item.slotMinutes} minutes each. ${item.upcoming} coming up. ${item.devices ? `Open on ${item.devices} device${item.devices === 1 ? "" : "s"}.` : "Not opened by anyone yet."}`),
        link, spot, h("div", { className: "row" }, button("Make a private link", "Making\u2026", async () => { const answer = await sure(`/schedules/${item.id}/link`, {}); draw(await api("/schedules"), { ...answer, id: item.id }); }),
          item.devices > 0 && button("Sign out all devices", "Signing out\u2026", async () => draw(await api(`/schedules/${item.id}/sign-out`, {}))), remove));
    });
    const name = field("Whose calendar", { required: true, maxLength: 80, placeholder: "Dr. Rivera" }), zone = field("Time zone", { required: true, value: Intl.DateTimeFormat().resolvedOptions().timeZone || "" }, "Such as America/New_York");
    const tenantId = "t" + ++ids, tenant = h("select", { id: tenantId }, data.tenants.map((item) => h("option", { value: item }, item)));
    const opens = field("Opens", { type: "time", required: true, value: "09:00" }), closes = field("Closes", { type: "time", required: true, value: "17:00" }), length = field("Minutes for each appointment", { type: "number", min: 10, max: 240, required: true, value: "30" });
    const days = [["mon", "Mon"], ["tue", "Tue"], ["wed", "Wed"], ["thu", "Thu"], ["fri", "Fri"], ["sat", "Sat"], ["sun", "Sun"]].map(([id, label], index) => { const tick = h("input", { type: "checkbox", checked: index < 5 }); return { id, tick, box: h("label", { className: "check" }, tick, label) }; });
    box.replaceChildren(...cards, h("section", { className: "card stack" }, h("div", {}, h("h2", {}, "New calendar"), h("p", { className: "muted" }, "Start with the same hours every day. The person can change the hours for each day, such as a lunch break, on their own page.")),
      form([h("div", { className: "row" }, name.box, h("div", { className: "grow" }, h("label", { htmlFor: tenantId }, "Tenant"), tenant)), h("div", { className: "row", role: "group", "aria-label": "Open on" }, days.map((day) => day.box)), h("div", { className: "row" }, opens.box, closes.box, length.box, zone.box)], "Create calendar", "Creating\u2026", async () => {
        const hours = Object.fromEntries(days.map((day) => [day.id, day.tick.checked ? [[opens.input.value.slice(0, 5), closes.input.value.slice(0, 5)]] : []]));
        draw(await api("/schedules", { name: name.input.value, tenant: tenant.value, timezone: zone.input.value, hours, slotMinutes: Number(length.input.value) }));
      })),
      note("note", h("b", {}, "Then connect it: "), "ask your AI app, \u201cLet voice agent 800 book appointments for Dr. Rivera.\u201d"));
  };
  api("/schedules").then(draw, (error) => box.replaceChildren(note("bad", error.message)));
  return box;
}
// --- Home ---
// Each card loads by itself, so a slow PBX never holds up the rest. What was seen last is shown while it loads again.
const seen = {};
function homePage(state) {
  const mine = visit, host = state.pbx.address.replace("https://", "");
  const headline = h("h1", { tabIndex: -1 }, "Checking your PBX\u2026"), lead = h("p", { className: "lead" }, host), stats = h("div", { className: "stats" }), problems = h("ul", { className: "attention" });
  const time = (value) => new Date(value).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const drawPbx = (data) => {
    const count = data.attention.length, known = (value) => (value === null || value === undefined || value === "?" ? "\u2013" : String(value));
    headline.textContent = !count ? (data.unread ? "Part of your PBX could not be checked" : "Your PBX is running well") : count === 1 ? "One thing needs your attention" : `${count} things need your attention`;
    lead.textContent = `${host}, version ${data.version}. Checked at ${time(data.at)}.${data.tenants > data.counted ? ` Phones and trunks are counted for the first ${data.counted} of ${data.tenants} tenants.` : ""}${data.unread ? ` ${data.unread} tenant${data.unread === 1 ? "" : "s"} did not answer, so the numbers are not complete.` : ""}${data.watching ? "" : " The PBX watch is off, so outages are not followed."}`;
    const trunks = data.trunksUp === null ? "\u2013" : `${data.trunksUp} of ${data.trunksUp + data.trunksDown}`;
    stats.replaceChildren(...[[known(data.phones), "phones online"], [trunks, "trunks up"], [known(data.calls), "calls now"], [known(data.disk), "disk used"], [data.quality?.mos ? data.quality.mos.toFixed(1) : "\u2013", "call quality today (MOS)"]].map(([value, name]) => h("div", {}, h("div", { className: "stat" }, value), h("div", {}, name))));
    problems.replaceChildren(...data.attention.slice(0, 5).map((item) => h("li", {}, h("b", {}, item.text), item.detail && h("span", {}, item.detail))), ...(count > 5 ? [h("li", {}, `And ${count - 5} more.`)] : []));
  };
  const waves = h("div", { className: "waves", "aria-hidden": "true" });
  waves.innerHTML = '<svg viewBox="0 0 980 90" preserveAspectRatio="none"><path class="w2" d="M0 40C140 0 260 8 420 40S760 70 980 14V90H0Z"/><path class="w3" d="M0 62C160 22 300 34 470 60S800 74 980 42V90H0Z"/><path class="w4" d="M0 80C180 50 330 62 520 78S820 82 980 66V90H0Z"/></svg>';
  const tile = (key, name, button) => { const body = h("div", { className: "stack tight" }, h("p", { className: "muted" }, "Loading\u2026")); return { body, card: h("section", { className: "card tile" }, titled("h2", name, key), body, button) }; };
  const line = (what, more) => h("div", { className: "line" }, h("div", {}, h("b", {}, what)), more && h("div", { className: "muted small" }, more));
  const ask = tile("waiting", state.waiting ? `${state.waiting} request${state.waiting === 1 ? " is" : "s are"} waiting for you` : "Nothing is waiting for you", state.waiting ? to("approvals", { className: "button main" }, "Review requests") : null);
  const may = tile("may", "What AI may do", to("permissions", { className: "button" }, "Change permissions"));
  const recent = tile("recent", "Recent changes", to("history", { className: "button" }, "See all history")), outages = tile("outages", "Outages today", to("watch", { className: "button" }, "See outages"));
  may.body.replaceChildren(line(modeName(state), modeText(state)));
  // The list holds more than things that are down: call quality, and outages whose end was not seen.
  const outageText = (item) => {
    const quality = item.kind === "quality", began = `${quality ? "Poor call quality from" : "Down at"} ${whenText(Date.parse(item.start))}`;
    if (item.how === "open") return `${began}, still ${quality ? "poor" : "down"}`;
    if (item.how === "joined") return `${began}, then part of a bigger outage`;
    if (item.how === "unknown") return `${began}. This server restarted, so the end was not seen`;
    return `${began}, ${quality ? "good again" : "back"} at ${whenText(Date.parse(item.end))}`;
  };
  const load = async (key, path, body, draw) => {
    if (seen[key]) draw(seen[key]);
    try { const data = await api(path); if (mine !== visit) return; seen[key] = data; draw(data); }
    catch (error) { if (mine !== visit) return; if (error.status === 401) return start(); body.replaceChildren(note("bad", error.message)); }
  };
  if (state.waiting) load("waiting", "/approvals", ask.body, (data) => ask.body.replaceChildren(...data.waiting.slice(0, 3).map((item) => line(item.view.title, `${item.view.where ? item.view.where + ". " : ""}Asked by ${item.app || "an AI app"}.`))));
  else ask.body.replaceChildren(h("p", { className: "muted" }, state.changes ? "When an AI app asks for a change, it shows up here." : "AI apps can only look things up, so they can\u2019t ask for changes."));
  load("recent", "/history?group=changes&days=30&limit=3", recent.body, (data) => recent.body.replaceChildren(...(!data.enabled ? [h("p", { className: "muted" }, "History is not turned on.")] : !data.items.length ? [h("p", { className: "muted" }, "No changes lately.")]
    : data.items.map((item) => line((item.failed ? "Failed: " : "") + (item.detail || item.what), [whenText(Date.parse(item.at)), item.askedBy && `asked by ${item.askedBy}`, item.approvedBy && `approved by ${item.approvedBy}`].filter(Boolean).join(", "))))));
  load("outages", "/outages?days=1", outages.body, (data) => outages.body.replaceChildren(...(data.items.length ? data.items.slice(0, 3).map((item) => line([item.name, item.domain].filter(Boolean).join(", "), outageText(item))) : [h("p", { className: "muted" }, data.summary)])));
  const check = async () => {
    if (seen.pbx) drawPbx(seen.pbx);
    for (;;) {
      if (!document.hidden) {
        try { const data = await api("/overview"); if (mine !== visit) return; seen.pbx = data; drawPbx(data); }
        catch (error) {
          if (mine !== visit) return;
          if (error.status === 401) return start();
          delete seen.pbx; headline.textContent = "Your PBX could not be checked"; lead.textContent = `${host}. ${error.message}`; stats.replaceChildren(); problems.replaceChildren(h("li", {}, to("connections", {}, "Check the PBX connection")));
        }
      }
      await new Promise((wait) => setTimeout(wait, 60000));
      if (mine !== visit) return;
    }
  };
  check();
  return [h("section", { className: "card hero" }, titled("h1", headline, "home"), lead, stats, problems, waves), h("div", { className: "tiles" }, ask.card, may.card, recent.card, outages.card)];
}
// Phone notifications: a buzz the moment a change is waiting for approval.
function notificationsBox() {
  const spot = h("div", { className: "stack" }), box = h("div", { className: "card stack" }, h("b", {}, "Notifications"), spot);
  const iphone = /iPhone|iPad/.test(navigator.userAgent), installed = matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
  const b64 = (key) => { const pad = "=".repeat((4 - key.length % 4) % 4), raw = atob((key + pad).replace(/-/g, "+").replace(/_/g, "/")); return Uint8Array.from(raw, (c) => c.charCodeAt(0)); };
  async function paint() {
    if (!supported || (iphone && !installed)) {
      return spot.replaceChildren(h("p", { className: "muted" }, iphone ? "On iPhone, add this page to your home screen first (steps above), open it from there, and come back to this page to turn notifications on." : "This browser can't show notifications. Use Chrome or Safari on your phone."));
    }
    let state; try { state = await api("/push"); } catch (error) { return spot.replaceChildren(note("bad", error.message)); }
    const reg = await navigator.serviceWorker.register("/setup-sw.js", { scope: "/" });
    const sub = await reg.pushManager.getSubscription();
    const on = Boolean(sub) && Notification.permission === "granted";
    const msg = h("div", { className: "stack" });
    const turnOn = h("button", { type: "button", className: "main" }, on ? "Turn on again" : "Turn on notifications");
    turnOn.addEventListener("click", () => run(turnOn, msg, "Asking your phone\u2026", async () => {
      if (await Notification.requestPermission() !== "granted") throw new Error("Notifications are blocked. Allow them for Vodia MCP in your phone's Settings, then try again.");
      const fresh = (await reg.pushManager.getSubscription()) || await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64(state.key) });
      await api("/push/subscribe", { subscription: fresh.toJSON() });
      await paint();
    }));
    const test = on && h("button", { type: "button" }, "Send a test");
    if (test) test.addEventListener("click", () => run(test, msg, "Sending\u2026", async () => { const { sent } = await api("/push/test", {}); msg.replaceChildren(note(sent ? "good" : "bad", sent ? "Sent. It should buzz in a few seconds." : "Nothing was sent. Turn notifications on again.")); }));
    const off = on && h("button", { type: "button" }, "Turn off here");
    if (off) off.addEventListener("click", () => run(off, msg, "Turning off\u2026", async () => { await api("/push/unsubscribe", { endpoint: sub.endpoint }); await sub.unsubscribe(); await paint(); }));
    spot.replaceChildren(
      h("p", { className: "muted" }, on ? "On for this phone. You get a notification the moment a change is waiting for your approval; tap it to open the approval page." : "Get a notification the moment a change is waiting for your approval, even during a voice call. Tap it to open the approval page."),
      h("div", { className: "row" }, turnOn, test, off), msg,
      state.devices > 0 && h("p", { className: "muted", style: "font-size:13px;margin:0" }, `${state.devices} device${state.devices === 1 ? "" : "s"} signed up for your account.`));
  }
  paint().catch((error) => spot.replaceChildren(note("bad", error.message || "Could not set up notifications.")));
  return box;
}
// A certificate someone already has, such as one from certbot: checked here, then sent straight to the PBX.
function certificatesCard() {
  const spot = h("div", { className: "stack" }, h("p", { className: "muted" }, spinner(), "Loading\u2026"));
  const paint = ({ tenants }) => {
    const id = "c" + ++ids, box = h("div", { className: "stack" });
    const tenant = h("select", { id, required: true }, h("option", { value: "" }, "Choose a tenant"), ...tenants.map((name) => h("option", { value: name }, name)));
    const cert = field("Certificate", { type: "file", accept: ".pem,.crt,.cer,.txt" }, "From certbot: fullchain.pem, not cert.pem."), key = field("Private key", { type: "file", accept: ".pem,.key,.txt" }, "From certbot: privkey.pem. Not kept here.");
    const files = async () => {
      if (!tenant.value) throw new Error("Choose a tenant.");
      if (!cert.input.files[0] || !key.input.files[0]) throw new Error("Choose both files.");
      return { domain: tenant.value, certificate: await cert.input.files[0].text(), privateKey: await key.input.files[0].text() };
    };
    const list = (rows) => h("ul", {}, ...rows.map((row) => h("li", {}, row)));
    const MARK = { ok: ["\u2713", "Good"], warn: ["!", "Look at this"], fail: ["\u2715", "Problem"], skipped: ["\u2013", "Not checked"] };
    const lines = (checks) => h("ul", { className: "checks" }, ...checks.map((c) => h("li", { className: c.status }, h("span", { className: "mark", role: "img", "aria-label": MARK[c.status][1] }, MARK[c.status][0]), h("div", {}, h("b", {}, c.label), h("span", {}, c.note)))));
    const found = (seen) => [seen.problems.length ? note("bad", h("b", {}, `Don't use this one yet: ${seen.problems.length} problem${seen.problems.length === 1 ? "" : "s"} to fix.`)) : note("good", `Good for ${seen.domain}${seen.until ? ` until ${new Date(seen.until).toLocaleDateString()}` : ""}${seen.issuer ? `, from ${seen.issuer}` : ""}.`), lines(seen.checks), extras(seen)].filter(Boolean);
    // Warnings that are not about the files, such as a missing DNS record.
    const extras = (seen) => { const rest = seen.warnings.filter((w) => !seen.checks.some((c) => c.note.includes(w))); return rest.length ? note("note", h("b", {}, "Good to know:"), list(rest)) : null; };
    const look = h("button", { type: "button" }, "Check again");
    look.addEventListener("click", () => run(look, box, "Checking\u2026", async () => box.replaceChildren(...found(await api("/certificates/check", await files())))));
    // As soon as the tenant and both files are chosen, they are checked. Nothing is sent to the PBX.
    for (const input of [tenant, cert.input, key.input]) input.addEventListener("change", () => { box.replaceChildren(); if (tenant.value && cert.input.files[0] && key.input.files[0] && !look.disabled) look.click(); });
    spot.replaceChildren(form([h("div", {}, h("label", { htmlFor: id }, "Tenant"), tenant), h("div", { className: "row" }, cert.box, key.box)], "Put it on the PBX", "Sending\u2026", async () => {
      box.replaceChildren();
      const done = await sure("/certificates", await files()); key.input.value = ""; cert.input.value = "";
      box.replaceChildren(note(done.live.good ? "good" : "note", done.live.good ? `Done. https://${done.domain} opens with a valid certificate.` : `The PBX took the certificate, but https://${done.domain} doesn't show it yet: ${done.live.problem}. Look again in a few minutes. The PBX may need a restart.`), ...(done.warnings.length ? [note("note", list(done.warnings))] : []));
    }, look), box);
  };
  api("/certificates").then(paint).catch((error) => spot.replaceChildren(note("bad", error.message)));
  return section("+", "", "Certificates", "Put a certificate you already have on the PBX, for example one made with certbot. The files are checked as soon as you choose them: the intermediate, the order, the dates, the tenant name, the key size for your PBX version, and whether the private key belongs to it. Nothing with a problem is sent.", null,
    h("div", { className: "stack" }, note("note", "Is the tenant's domain in Cloudflare? Then you don't need files. Ask your AI app: \u201cGet a certificate for customer.example.com\u201d."), spot));
}
// AI provider keys for voice agents: typed once here, kept on this server, never shown again or sent to the AI app.
function aiKeysCard() {
  const spot = h("div", { className: "stack" }, h("p", { className: "muted" }, spinner(), "Loading\u2026"));
  // A customer with their own OpenAI account: a key for one tenant, used instead of the shared one.
  const tenantCard = (tenants) => {
    const box = h("div", { className: "stack" });
    const tenant = field("Tenant", { autocomplete: "off", spellcheck: false, placeholder: "customer.example.com" }), key = field("OpenAI API key for this tenant", { type: "password", autocomplete: "off", spellcheck: false, placeholder: "Starts with sk-" });
    const list = tenants.map((row) => {
      const remove = h("button", { type: "button" }, "Remove");
      remove.addEventListener("click", () => run(remove, box, "Removing\u2026", async () => paint(await api("/ai-keys/remove", { provider: row.provider, tenant: row.tenant }))));
      return h("div", { className: "row" }, h("span", {}, `${row.tenant}: ends in ${row.endsWith}`), remove);
    });
    return h("div", { className: "card" }, h("p", { className: "muted" }, "A customer with their own OpenAI account gets their own key. Tenants without one use the shared OpenAI key above."), ...list,
      form([tenant.box, key.box], "Save tenant key", "Saving\u2026", async () => { if (!tenant.input.value.trim()) throw new Error("Type the tenant's name."); const saved = await api("/ai-keys", { provider: "openai", tenant: tenant.input.value, key: key.input.value }); key.input.value = ""; paint(saved); }), box);
  };
  const paint = ({ keys, tenants = [] }) => {
    spot.replaceChildren(...Object.entries(keys).map(([id, info]) => {
      const box = h("div", { className: "stack" });
      const key = field(`${info.label} API key`, { type: "password", autocomplete: "off", spellcheck: false, placeholder: info.saved ? `Saved, ends in ${info.endsWith}. Type a new one to replace it.` : info.hint }, info.saved ? `Saved by ${info.changedBy} on ${new Date(info.changedAt).toLocaleString()}.` : "Not saved yet.");
      const remove = info.saved ? h("button", { type: "button" }, "Remove") : null;
      remove?.addEventListener("click", () => run(remove, box, "Removing\u2026", async () => paint(await api("/ai-keys/remove", { provider: id }))));
      return h("div", { className: "card" }, form([key.box], info.saved ? "Replace key" : "Save key", "Saving\u2026", async () => { const saved = await api("/ai-keys", { provider: id, key: key.input.value }); key.input.value = ""; paint(saved); }, remove), box);
    }), tenantCard(tenants));
  };
  api("/ai-keys").then((data) => paint(data)).catch((error) => spot.replaceChildren(note("bad", error.message)));
  return section("\u{1F399}", "", "AI voice agents", "The AI provider keys your voice agents use. A key is put into an agent's script only when an approved change is sent to the PBX. It is never shown to your AI app, and you can't read it back here.", null,
    note("note", "Build an agent by asking your AI app, for example: \u201cCreate a voice agent for the hotel front desk on grandmaple.\u201d A builder card opens where you fill it in together. For a new customer, first ask \u201cSet up OpenAI on grandmaple\u201d: it shows what is still missing and fixes it step by step."), spot);
}
// The setup page as an app on a phone: scan the code, then add it to the home screen.
function phoneCard() {
  const spot = h("div", { className: "stack" }, h("p", { className: "muted" }, spinner(), "Making the code\u2026"));
  api("/app-qr").then((data) => {
    const svg = new DOMParser().parseFromString(data.qr, "image/svg+xml").documentElement;
    spot.replaceChildren(
      h("div", { className: "qr" }, document.importNode(svg, true)),
      h("p", { className: "muted", style: "text-align:center;margin:0" }, data.link),
      h("div", { className: "row phone-steps" },
        h("div", { className: "card" }, h("b", {}, "iPhone"), h("ol", { className: "muted" }, h("li", {}, "Scan the code with the camera and open it in Safari."), h("li", {}, "Tap Share, the square with the arrow."), h("li", {}, "Tap Add to Home Screen, then Add."))),
        h("div", { className: "card" }, h("b", {}, "Android"), h("ol", { className: "muted" }, h("li", {}, "Scan the code and open it in Chrome."), h("li", {}, "Tap the three-dot menu."), h("li", {}, "Tap Add to Home screen or Install app.")))),
      note("note", "It opens full screen with the red dot ring icon, and you sign in with your passkey as usual. It updates itself whenever this server updates."),
      notificationsBox());
  }).catch((error) => spot.replaceChildren(note("bad", error.message)));
  return section("\u260E", "", "Phone app", "Put Vodia MCP on your phone's home screen. Anyone on your team can scan this code; they still need their own sign-in.", null, spot);
}
// Feature requests and bug reports go by email to the people who build Vodia MCP.
function feedbackCard() {
  const spot = h("div", { className: "stack" }), kindId = "k" + ++ids, detailsId = "d" + ++ids;
  const kind = h("select", { id: kindId }, h("option", { value: "bug" }, "Something is broken"), h("option", { value: "feature" }, "A feature I'd like"));
  const name = field("Title", { required: true, maxLength: 120, placeholder: "For example: the approval card didn't show a link" });
  const details = h("textarea", { id: detailsId, required: true, maxLength: 5000, rows: 7, placeholder: "What you did, what happened and what you expected. Don't paste passwords." });
  // The debug report: what this page did lately and any errors, plus the server's version and state. Never passwords or what you typed elsewhere.
  const attach = h("input", { type: "checkbox", checked: true });
  const attachRow = h("label", { className: "check muted" }, attach, " Attach a debug report (recommended for bugs)");
  const preview = h("pre", { className: "debug-preview" });
  const look = h("details", {}, h("summary", { className: "muted" }, "What's in the debug report?"),
    h("p", { className: "muted" }, "The last pages and server calls on this device (path, status, time), any errors, your browser or phone model, and the server's version and update state. Passwords, keys and what you typed are never included."), preview);
  look.addEventListener("toggle", () => { if (look.open) preview.textContent = JSON.stringify(window.VodiaDebug?.report() || {}, null, 2); });
  kind.addEventListener("change", () => { attach.checked = kind.value === "bug"; });
  const copy = h("button", { type: "button" }, "Copy debug report");
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(JSON.stringify(window.VodiaDebug?.report() || {}, null, 2)); spot.replaceChildren(note("good", "Debug report copied. Paste it into an email or chat.")); }
    catch { spot.replaceChildren(note("bad", "This browser wouldn't copy. Open \u201cWhat's in the debug report?\u201d and copy it from there.")); }
  });
  const github = h("a", { href: "https://github.com/rebelking/vodia-mcp/issues/new", target: "_blank", rel: "noopener" }, "Or open an issue on GitHub \u2197");
  const body = form([h("div", {}, h("label", { htmlFor: kindId }, "This is"), kind), name.box, h("div", {}, h("label", { htmlFor: detailsId }, "Details"), details), attachRow, look], "Send", "Sending\u2026", async () => {
    await api("/feedback", { kind: kind.value, title: name.input.value, details: details.value, ...(attach.checked ? { debug: window.VodiaDebug?.report() } : {}) });
    name.input.value = ""; details.value = "";
    spot.replaceChildren(note("good", attach.checked ? "Sent with the debug report. Thank you." : "Sent. Thank you."));
  }, copy);
  return section("\u2709", "", "Request a feature or report a bug", "It goes by email to the Vodia MCP team, with your email address, this server's address and the version, so they can answer you.", null, body, spot, github);
}
// Updates: pick a branch from GitHub and install it here, so nobody has to copy and paste commands.
function updatesCard() {
  const spot = h("div", { className: "stack" }), body = h("div", { className: "stack" }, h("p", { className: "muted" }, spinner(), "Checking GitHub\u2026"));
  let timer, waiting = null, showAll = false, tabSpinning = false, fresh = false;
  // While an install runs, the tab icon keeps turning and a big ring turns on the page.
  const spinTab = (on) => { if (on === tabSpinning) return; tabSpinning = on; on ? window.VodiaSpin?.start() : window.VodiaSpin?.stop(); };
  // The ring keeps turning and, beside it, a bar shows which installer step is running.
  let lastProgress = null;
  const bar = (progress) => {
    if (!progress) return null;
    const percent = Math.max(0, Math.min(100, Number(progress.percent) || 0));
    const words = progress.step ? `Step ${progress.step} of ${progress.total}: ${progress.label}` : progress.label;
    return h("div", { className: "update-progress" },
      h("div", { className: "update-bar", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(percent), "aria-label": "Update progress" },
        h("div", { className: "update-fill", style: `width:${percent}%` })),
      h("div", { className: "muted update-step" }, `${words} \u00b7 ${percent}%`));
  };
  const installing = (text, progress = null) => {
    if (progress) lastProgress = progress;
    return h("div", { className: "msg note installing" }, h("img", { src: "/setup-assets/favicon.svg", alt: "", className: "spin big", "aria-hidden": "true" }),
      h("div", { className: "grow stack" }, h("span", {}, text), bar(progress)));
  };
  const stop = () => clearTimeout(timer);
  const again = (ms) => { stop(); timer = setTimeout(load, ms); };
  async function load() {
    if (!body.isConnected && waiting === null) return;
    let data;
    try { data = await api(fresh ? "/updates?fresh=1" : "/updates"); fresh = false; }
    catch (error) {
      // While the new version starts, the server does not answer for a few seconds.
      if (waiting) { spinTab(true); body.replaceChildren(installing(`Installing ${waiting}. The server is restarting\u2026`, { step: lastProgress?.total || 6, total: lastProgress?.total || 6, label: "Restarting with the new version", percent: Math.max(lastProgress?.percent || 0, 90) })); return again(3000); }
      return body.replaceChildren(note("bad", error.message));
    }
    const [running = "unknown", when = "", commit = ""] = (data.build || "").split(" ");
    const onGitHub = data.branches.find((b) => b.name === running);
    const newer = Boolean(commit && onGitHub?.sha && onGitHub.sha !== commit);
    const busy = data.pending || data.last?.state === "running";
    // One plain answer to "is this the newest?", and when GitHub was last asked.
    const checked = data.checkedAt ? new Date(data.checkedAt).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) : "";
    const state = !onGitHub ? "gone" : !commit ? "unknown" : newer ? "newer" : "current";
    const words = {
      newer: ["warn", `A newer version of ${running} is on GitHub (${onGitHub?.sha}). Click \u201cUpdate now\u201d.`],
      current: ["good", `You have the newest version of ${running}.`],
      unknown: ["note", `Can't tell whether this is the newest ${running}: it was installed before version tracking. Click \u201cUpdate now\u201d once and it will always know.`],
      gone: ["note", `The branch ${running} is no longer on GitHub. Pick main to stay up to date.`],
    }[state];
    const recheck = h("button", { type: "button", className: "link" }, "Check now");
    recheck.addEventListener("click", () => { fresh = true; stop(); load(); });
    const parts = [h("div", { className: "card stack" },
      h("div", {}, h("b", {}, "Running now: "), `version ${data.version}, branch ${running}${commit ? ` (${commit})` : ""}`),
      when && h("div", { className: "muted" }, "Installed " + new Date(when).toLocaleString()),
      h("div", { className: `msg ${words[0] === "warn" ? "note" : words[0]}` }, words[1]),
      h("div", { className: "muted", style: "font-size:13px" }, checked ? `Checked GitHub at ${checked}. ` : "", recheck))];
    if (!data.helper) parts.push(note("note", h("b", {}, "One more step on the server. "), "Run the installer once from the command line. After that, updates work from this page."));
    if (data.last && data.last.state !== "running") parts.push(note(data.last.state === "done" ? "good" : "bad",
      `${data.last.message}. ${data.last.at ? new Date(data.last.at).toLocaleString() : ""}${data.last.by ? " \u00b7 " + data.last.by : ""}`));
    if (busy) parts.push(installing(`Installing ${data.pending?.ref || data.last?.ref}\u2026 This takes a minute or two. The page keeps checking.`, data.progress));
    if (data.log && (busy || data.last?.state === "failed")) parts.push(h("details", { open: data.last?.state === "failed" }, h("summary", {}, "What the installer is doing"), h("pre", { style: "white-space:pre-wrap;font-size:12px;max-height:280px;overflow:auto" }, data.log)));
    if (data.problem) parts.push(note("bad", data.problem));
    if (data.branches.length) {
      // Short list by default: live, the test branch and what is running. The rest only on request.
      const short = new Set(["main", running, data.testBranch]);
      const label = (b) => b.name + (b.name === running ? (newer ? " (running now \u00b7 newer version ready)" : " (running now)") : b.name === "main" ? " (live)" : b.name === data.testBranch ? " (test)" : "") + (b.sha ? " \u00b7 " + b.sha : "");
      const pick = h("select", { "aria-label": "Branch" });
      const fill = () => { const keep = pick.value || running; pick.replaceChildren(...data.branches.filter((b) => showAll || short.has(b.name)).map((b) => h("option", { value: b.name, selected: b.name === keep }, label(b)))); };
      fill();
      setTimeout(() => install(), 0);
      const more = data.branches.length > data.branches.filter((b) => short.has(b.name)).length && h("label", { className: "muted check", style: "font-size:14px" },
        h("input", { type: "checkbox", checked: showAll, onchange: (event) => { showAll = event.target.checked; fill(); pick.dispatchEvent(new Event("change")); } }), " Show all branches");
      const compare = h("a", { href: `https://github.com/${data.repo}/compare/${encodeURIComponent(running)}...${encodeURIComponent(pick.value)}`, target: "_blank", rel: "noopener" }, "See what\u2019s different \u2197");
      pick.addEventListener("change", () => { compare.href = `https://github.com/${data.repo}/compare/${encodeURIComponent(running)}...${encodeURIComponent(pick.value)}`; });
      const go = h("button", { type: "button", className: "main", disabled: busy || !data.helper }, "Install this branch");
      const install = () => { go.textContent = pick.value !== running ? "Install this branch" : state === "current" ? "Reinstall" : "Update now"; };
      pick.addEventListener("change", install);
      go.addEventListener("click", () => run(go, spot, "Starting\u2026", async () => {
        const ref = pick.value;
        if (!confirm(`Install ${ref} on this server? It restarts for a few seconds. Accounts, settings and the PBX login are kept, and if the install fails the previous version keeps running.`)) return;
        await sure("/updates", { ref });
        waiting = ref; spinTab(true); body.replaceChildren(installing(`Starting the install of ${ref}\u2026`, { step: 0, total: 6, label: "Starting", percent: 3 })); again(1500);
      }));
      const back = running !== "main" && h("button", { type: "button", disabled: busy || !data.helper }, "Go back to main");
      if (back) back.addEventListener("click", () => { pick.value = "main"; go.click(); });
      parts.push(h("div", { className: "row" }, pick, go, back), more, compare);
    }
    body.replaceChildren(...parts);
    if (busy) { waiting = waiting || data.pending?.ref || data.last?.ref; spinTab(true); return again(3000); }
    if (waiting && data.last?.state !== "running") { waiting = null; lastProgress = null; }
    spinTab(false);
    // Keep the answer current while the page is open.
    again(60000);
  }
  // Wait until the card is on the page: the check above stops polling once it is gone.
  setTimeout(load, 0);
  return section("\u21e7", "", "Updates", "Try a branch from GitHub on this server, then go back to main when you\u2019re done. Only administrators can do this, and it asks for your passkey or password.", null, body, spot);
}
// Line icons for the left menu. Fixed strings written here, never page data.
const ICONS = {
  briefing: '<path d="M3 17h18M6 17a6 6 0 0 1 12 0M12 4v4M4.500 9.500l2 1.800M19.500 9.500l-2 1.800M8 21h8"/>',
  reminders: '<circle cx="12" cy="13" r="7.500"/><path d="M12 9v4l2.500 2M4 5l3-2.200M20 5l-3-2.200"/>',
  security: '<path d="M12 3l7 3v5c0 5-3 8.500-7 10-4-1.500-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
  watch: '<path d="M6 9a6 6 0 0 1 12 0c0 6 2.5 7 2.5 7h-17S6 15 6 9"/><path d="M10 20a2.2 2.2 0 0 0 4 0"/>',
  home: '<path d="M3 11l9-8 9 8"/><path d="M5 9.5V21h14V9.5M10 21v-6h4v6"/>',
  permissions: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
  activity: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  more: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  down: '<path d="M6 9l6 6 6-6"/>',
  signout: '<path d="M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9"/>',
  apps: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M17.5 14v7M14 17.5h7"/>',
  schedules: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4M8 14h3M8 17h6"/>',
  certificates: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M7 8h6M7 11h4"/><circle cx="16" cy="14" r="3"/><path d="M14.5 16.5V21l1.5-1 1.5 1v-4.5"/>',
  approvals: '<path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  alerts: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  people: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><circle cx="17" cy="9" r="2.5"/><path d="M17.5 14.5c2.2.3 3.6 2 4 4.5"/>',
  connections: '<path d="M9 7V3M15 7V3M6 7h12v4a6 6 0 0 1-12 0zM12 17v4"/>',
  updates: '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5M3 21v-5h5"/>',
  find: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/><path d="M8 11h1.5l1.5-2.5 1.5 4 1-1.5h1"/>',
  trends: '<path d="M4 4v16h16"/><path d="M8 15l4-5 3 3 5-6"/>',
  docs: '<path d="M12 6c-2-1.500-4.500-2-8-2v14c3.500 0 6 .5 8 2 2-1.500 4.500-2 8-2V4c-3.500 0-6 .5-8 2z"/><path d="M12 6v14"/>',
  feedback: '<path d="M4 5h16v11H9l-5 4z"/><path d="M12 8v3M12 13.5v.01"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10.5 18.5h3"/>',
  signin: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.3"/>',
  calls: '<path d="M6 3h3l2 5-2.5 1.5a11 11 0 0 0 5 5L15 12l5 2v3a3 3 0 0 1-3 3A14 14 0 0 1 3 6a3 3 0 0 1 3-3z"/>',
};
const icon = (name) => { const box = h("span", { className: "side-icon", "aria-hidden": "true" }); box.innerHTML = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ""}</svg>`; return box; };
// Who changed what, newest first. Reads are left out. It comes from this server's own log.
function historyCard() {
  const groups = [["changes", "Changes made"], ["approvals", "Approvals"], ["plans", "Planned"], ["setup", "Settings and people"]];
  const spot = h("div", { className: "stack" }), list = h("div", { className: "stack" });
  let group = "changes", days = 30;
  const find = h("input", { type: "search", placeholder: "Search: a name, extension, tenant\u2026", "aria-label": "Search history" });
  const pick = h("select", { "aria-label": "Show" }, ...groups.map(([id, name]) => h("option", { value: id }, name)));
  const range = h("select", { "aria-label": "How far back" }, ...[[1, "Today"], [7, "7 days"], [30, "30 days"], [365, "A year"]].map(([n, name]) => h("option", { value: n, selected: n === 30 }, name)));
  let timer;
  const load = async () => {
    group = pick.value; days = Number(range.value);
    try {
      const data = await api(`/history?group=${encodeURIComponent(group)}&days=${days}&find=${encodeURIComponent(find.value)}`);
      if (!data.enabled) return list.replaceChildren(note("note", "History is not turned on. Set VODIA_AUDIT_LOG in /etc/vodia-mcp.env, then restart the service."));
      if (!data.items.length) return list.replaceChildren(h("p", { className: "muted" }, "Nothing here for this search."));
      list.replaceChildren(...data.items.map((item) => h("div", { className: "card" },
        h("div", { className: "muted" }, new Date(item.at).toLocaleString(), item.who ? " \u00b7 " + item.who : ""),
        h("div", {}, item.failed ? h("b", {}, "FAILED \u00b7 ") : "", item.what, item.detail ? " \u2014 " + item.detail : ""),
        (item.approvedBy || item.askedBy || item.pbxUser) && h("div", { className: "muted" },
          [item.approvedBy && "Approved by " + item.approvedBy, item.askedBy && "Asked by " + item.askedBy, item.pbxUser && "Made on the PBX as " + item.pbxUser].filter(Boolean).join(" \u00b7 ")))),
        ...(data.items.length >= 500 ? [h("p", { className: "muted" }, "Showing the newest 500. Narrow the search to see more.")] : []));
    } catch (error) { list.replaceChildren(note("bad", error.message)); }
  };
  for (const control of [pick, range]) control.addEventListener("change", load);
  find.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(load, 300); });
  load();
  return section("\u21ba", "", "History", "What was changed, who asked and who approved. Reads are left out. To see what the MCP did on the PBX itself, open the PBX audit log and look for the MCP user.",
    h("div", { className: "row" }, pick, range, h("div", { className: "grow" }, find)), spot, list);
}
// The AWS, Microsoft 365 and Cloudflare keys live on their own page. A person opens it here, for 15 minutes, with a passkey or password.
function connectionsCard() {
  const spot = h("div", { className: "stack" });
  const open = h("button", { type: "button", className: "main" }, "Unlock for 15 minutes");
  open.addEventListener("click", () => run(open, spot, "Unlocking\u2026", async () => { await sure("/connections/unlock", {}); location.href = "/admin-connections/"; }));
  return section("+", "", "AWS, Microsoft 365 and Cloudflare", "These keys are the most sensitive thing on this server. Unlock them with your passkey or password. The page opens for 15 minutes and then locks again. An AI app cannot do this for you.", open, spot);
}
// --- What AI apps may do ---
// Three choices, and under Advanced one level for each kind of change. Allowing less is instant; allowing more asks who is here.
const LEVEL_NAMES = { block: "Blocked", ask: "Ask me first", run: "Don\u2019t ask" };
const whenText = (ms) => new Date(ms).toLocaleString([], new Date(ms).toDateString() === new Date().toDateString() ? { hour: "numeric", minute: "2-digit" } : { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
const modeOf = (state) => (state.freeMode?.on ? "free" : !state.changes ? "look" : "ask");
const kindsOf = (state) => [
  { name: "everyday", title: "Everyday changes", covers: "Accounts, names, buttons, phone numbers and similar.", level: state.noAskChanges ? "run" : "ask", until: state.noAskChanges ? state.noAskChangesUntil : null, allowed: true },
  ...(state.permissions || []).map((item) => ({ ...item, level: !item.on ? "block" : item.noAsk ? "run" : "ask", until: item.on ? item.until : null, allowed: item.allowedByProfile })),
];
const isCustom = (state) => modeOf(state) === "ask" && kindsOf(state).some((kind) => kind.level !== (kind.name === "everyday" ? "ask" : "block"));
const MODE_NAMES = { look: "Look only", ask: "Ask me first", free: "Work freely for a set time" };
const MODE_TEXTS = {
  look: "AI apps can read and answer questions. They can\u2019t change anything.",
  ask: "You approve each everyday change. Sensitive changes and deletes stay blocked until you allow them under Advanced.",
  free: "Every change runs right away for the time you pick, deletes and software updates included. Then it goes back to asking. Only AWS changes still ask.",
};
const modeName = (state) => (modeOf(state) === "free" ? `Working freely until ${whenText(state.freeMode.until)}` : MODE_NAMES[modeOf(state)] + (isCustom(state) ? ", with your own settings" : ""));
function modeText(state) {
  if (modeOf(state) === "free") {
    const missed = (state.permissions || []).filter((item) => !(state.freeMode.covers || []).includes(item.name)).map((item) => item.title);
    return `Every change runs right away. Only AWS changes still ask.${missed.length ? ` Not covered, because the server settings don\u2019t allow it: ${missed.join(", ")}.` : ""}`;
  }
  if (!isCustom(state)) return MODE_TEXTS[modeOf(state)];
  const kinds = kindsOf(state), list = (level) => kinds.filter((kind) => kind.level === level).map((kind) => kind.title).join(", ");
  return [["run", "Runs without asking"], ["ask", "Asks you first"], ["block", "Blocked"]].filter(([level]) => list(level)).map(([level, name]) => `${name}: ${list(level)}.`).join(" ");
}
let confirmingFree = false, freeMinutes = "60", advancedOpen = false, levelMinutes = "60";
function modeChoice(state, refresh) {
  const mode = modeOf(state), spot = h("div", { className: "stack" }), confirm = h("div", {});
  const sensitive = (state.permissions || []).find((item) => item.name === "sensitive");
  const buttons = Object.keys(MODE_NAMES).map((id) => {
    const on = id === mode, name = on ? modeName(state) : MODE_NAMES[id];
    const button = h("button", { type: "button", className: "mode", "aria-pressed": String(on) }, h("span", { className: "mode-dot", "aria-hidden": "true" }), h("span", { className: "mode-text" }, h("b", {}, name), h("span", { className: "muted" }, on ? modeText(state) : MODE_TEXTS[id])));
    button.addEventListener("click", async () => {
      spot.replaceChildren();
      if (id === "free") { if (on) return; confirmingFree = true; drawConfirm(); return confirm.scrollIntoView({ block: "center" }); }
      confirmingFree = false; drawConfirm();
      if (on) return;
      buttons.forEach((other) => { other.disabled = true; });
      try { await sure("/ai-mode", { mode: id }); await refresh(); }
      catch (error) { if (error.status === 401) return start(); spot.replaceChildren(note("bad", error.message)); }
      finally { buttons.forEach((other) => { other.disabled = false; }); }
    });
    return button;
  });
  function drawConfirm() {
    if (!confirmingFree || mode === "free") return confirm.replaceChildren();
    const id = "w" + ++ids, box = h("div", { className: "stack" });
    const timer = h("select", { id, onchange: (event) => { freeMinutes = event.target.value; } }, [["15", "15 minutes"], ["60", "1 hour"], ["240", "4 hours"], ["480", "8 hours"]].map(([value, text]) => h("option", { value, selected: value === freeMinutes }, text)));
    const go = h("button", { type: "button", className: "main" }, "Let AI work freely");
    const allowed = sensitive?.allowedByProfile !== false, missed = (state.permissions || []).filter((item) => !item.allowedByProfile).map((item) => item.title);
    go.disabled = !allowed;
    go.addEventListener("click", () => run(go, box, "Saving\u2026", async () => { await sure("/work-freely", { on: true, minutes: Number(timer.value) }); confirmingFree = false; await refresh(); }));
    confirm.replaceChildren(h("section", { className: "card stack confirm-free" }, h("div", {}, h("h2", {}, "Let AI work freely?"),
      h("p", { className: "muted" }, "Changes, deletes, software updates and reboots will run with no approval links and no cards. A snapshot is taken before accounts are deleted, and everything is in History. Only AWS changes still ask.")),
      !allowed ? note("bad", `The server settings don\u2019t allow this. It needs VODIA_ADMIN_PROFILE=${sensitive.profileNeeded}.`) : missed.length > 0 && note("note", `The server settings don\u2019t allow these, so they stay blocked: ${missed.join(", ")}.`),
      h("div", { className: "row" }, h("div", {}, h("label", { htmlFor: id }, "For how long"), timer), go, h("button", { type: "button", onclick: () => { confirmingFree = false; drawConfirm(); } }, "Cancel")), box));
  }
  drawConfirm();
  return h("div", { className: "stack" }, h("div", { className: "modes", role: "group", "aria-label": "What AI may do" }, buttons), spot, confirm);
}
function permissionsPage(state, refresh) {
  const open = modeOf(state) === "ask", look = modeOf(state) === "look";
  // With Look only, nothing can change whatever each kind was set to before, so every row says Blocked.
  const kinds = kindsOf(state).map((kind) => (look ? { ...kind, level: "block", until: null, changedBy: null } : kind)), everyday = kinds[0], timerId = "t" + ++ids;
  const timer = h("select", { id: timerId, disabled: !open, onchange: (event) => { levelMinutes = event.target.value; } }, [["60", "1 hour"], ["240", "4 hours"], ["1440", "1 day"], ["", "Until I change it"]].map(([value, text]) => h("option", { value, selected: value === levelMinutes }, text)));
  const rows = kinds.map((kind) => {
    const id = `level-${kind.name}`, spot = h("div", { className: "stack" });
    // While everyday changes don't ask, sensitive settings that are allowed don't ask either.
    const follows = kind.name === "sensitive" && everyday.level === "run";
    const choices = kind.name === "everyday" && !look ? ["ask", "run"] : ["block", "ask", "run"];
    const select = h("select", { id, disabled: !open || (!kind.allowed && kind.level === "block") }, choices.map((level) => h("option", { value: level, selected: level === kind.level, disabled: level !== kind.level && ((level !== "block" && !kind.allowed) || (follows && level === "ask")) }, LEVEL_NAMES[level])));
    select.addEventListener("change", async () => {
      const level = select.value;
      select.disabled = true; spot.replaceChildren();
      try { await sure("/permission-level", { name: kind.name, level, ...(timer.value ? { minutes: Number(timer.value) } : {}) }); await refresh(); document.getElementById(id)?.focus({ preventScroll: true }); }
      catch (error) { if (error.status === 401) return start(); select.value = kind.level; select.disabled = false; spot.replaceChildren(note("bad", error.message)); }
    });
    const status = [
      kind.until && kind.level !== "block" && `${kind.name === "everyday" ? "Asks again" : "Blocked again"} ${whenText(kind.until)}.`,
      kind.name !== "everyday" && kind.level === "run" && kind.noAskUntil && kind.noAskUntil !== kind.until && !(kind.until && kind.until < kind.noAskUntil) && `Asks again ${whenText(kind.noAskUntil)}.`,
      kind.changedBy && (kind.changedBy === "server settings" ? kind.level !== "block" && "Set by the server settings." : `Last changed by ${kind.changedBy}${kind.changedAt ? `, ${whenText(kind.changedAt)}` : ""}.`),
      follows && kind.level === "run" && "Follows everyday changes.",
      kind.name === "everyday" && kinds.some((item) => item.name === "sensitive" && item.level === "ask") && "If you choose Don\u2019t ask here, sensitive settings stop asking too.",
      !kind.allowed && `The server settings don\u2019t allow this. It needs VODIA_ADMIN_PROFILE=${kind.profileNeeded}.`,
    ].filter(Boolean).join(" ");
    return h("li", { className: "level" }, h("div", { className: "perm-text" }, h("label", { htmlFor: id }, kind.title), h("p", { className: "muted small" }, kind.covers), status && h("p", { className: "perm-state" + (open && kind.level !== "block" && kind.name !== "everyday" ? " is-on" : "") }, status)), select, spot);
  });
  const spot = h("div", { className: "stack" }), normal = isCustom(state) && h("button", { type: "button" }, "Back to normal");
  if (normal) normal.addEventListener("click", () => run(normal, spot, "Saving\u2026", async () => { await sure("/ai-mode", { mode: "ask" }); await refresh(); }));
  return [pageTitle(PAGES.permissions, "Choose what AI apps may do on your PBX.", "permissions"),
    modeChoice(state, refresh),
    h("details", { className: "card advanced", open: advancedOpen, ontoggle: (event) => { advancedOpen = event.target.open; } },
      h("summary", {}, h("span", {}, h("b", {}, "Advanced"), h("span", { className: "muted small" }, open ? "Set each kind of change separately" : "Choose Ask me first to change these"))),
      h("div", { className: "stack" }, h("div", { className: "level-time" }, h("label", { htmlFor: timerId }, "When I allow more, it lasts"), timer),
        h("ul", { className: "perms levels" }, rows), normal && h("div", { className: "row" }, normal, h("p", { className: "muted small" }, "Everyday changes ask first, everything else is blocked.")), spot)),
    h("p", { className: "muted" }, "Allowing more asks for your passkey or password. Allowing less is instant. Creating a tenant, DNS and AWS changes always ask, except that AI working freely covers tenants and DNS."),
    state.server && h("p", { className: "muted small" }, `Server ${state.server.serverInstance?.id || "?"}, settings revision ${state.server.settingsRevision || "?"}. Asking the AI app for its connector info shows the same two values. If they differ, it is connected to another server or an old copy.`)];
}
// Email alerts: the administrator's own mail server, who gets the emails, and which alerts to send.
// The outside check: a service somewhere else that notices when this server goes quiet.
function outsideCard() {
  const body = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const draw = (o, said) => {
    const spot = h("div", {}), address = field(o.on ? "New address" : "Address of your check", { type: "password", autocomplete: "off", required: true, maxLength: 500, placeholder: "https://hc-ping.com/\u2026" }, "It is tried before it is saved, and never shown again.");
    const test = h("button", { type: "button" }, "Test it: go quiet for 10 minutes"), off = h("button", { type: "button" }, "Turn off");
    test.addEventListener("click", () => run(test, spot, "Starting\u2026", async () => draw(await sure("/outside-check/test", {}), "Started. The service should alert you in about 6 minutes, and tell you it is fine again after 10. Your other alerts keep working.")));
    off.addEventListener("click", () => run(off, spot, "Turning off\u2026", async () => draw(await sure("/outside-check/remove", {}))));
    const state = !o.on ? h("p", {}, h("b", {}, "Off. "), "If this server goes down, all your alerts stop and nobody tells you.")
      : o.held ? note("bad", `No sign of life is sent, because ${o.held}. Your service will alert you.`) : o.problem ? note("bad", `Not getting through: ${o.problem}.`) : o.pausedUntil ? note("note", `Being tested. Quiet until ${whenText(o.pausedUntil)}.`) : note("good", `On. ${o.service} gets a sign of life every minute.${o.lastOk ? ` Last one: ${whenText(o.lastOk)}.` : ""}`);
    const steps = h("ol", {}, h("li", {}, "Make a free account at ", h("a", { href: "https://healthchecks.io", target: "_blank", rel: "noreferrer" }, "Healthchecks.io"), ", or use any service that waits for a regular call."), h("li", {}, "Add a check there. Set Period to 1 minute and Grace Time to 5 minutes."), h("li", {}, "Choose there how it reaches you: email, a phone app, a text message. Use another way than this server's own email."), h("li", {}, "Copy the check's ping address and paste it here."));
    body.replaceChildren(...[said && note("good", said), state, o.on && h("div", { className: "row" }, test, off), spot, !o.on && steps, form([address.box], o.on ? "Change address" : "Turn on", "Trying\u2026", async () => draw(await sure("/outside-check", { address: address.input.value.trim() }), "It works: the service got the first sign of life."))].filter(Boolean));
  };
  api("/outside-check").then((o) => draw(o)).catch((error) => body.replaceChildren(note("bad", error.message)));
  return section("\u25c9", "", "Outside check", "A service somewhere else that tells you when this server itself goes down. Nothing about your PBX is sent to it.", null, body);
}
function emailCard() {
  const body = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const card = section("\u2709", "", "Email alerts", "Get an email when a change is made, a timer runs out, or a dangerous switch is turned on. Use any mail server you have. The password stays on this server.", null, body);
  api("/email").then(({ email }) => draw(email)).catch((error) => body.replaceChildren(note("bad", error.message)));
  function draw(cfg) {
    const spot = h("div", { className: "stack" });
    const host = field("Mail server", { value: cfg.host, placeholder: "smtp.example.com", autocomplete: "off" });
    const port = field("Port", { type: "number", value: String(cfg.port), min: 1, max: 65535 });
    const securityId = "s" + ++ids;
    const security = h("select", { id: securityId }, [["starttls", "STARTTLS (usually port 587)"], ["ssl", "SSL (usually port 465)"], ["none", "None (not secure)"]].map(([value, text]) => h("option", { value, selected: value === cfg.security }, text)));
    const user = field("Username", { value: cfg.user, autocomplete: "off" });
    const password = field("Password", { type: "password", autocomplete: "new-password", placeholder: cfg.hasPassword ? "Saved. Leave blank to keep it." : "" }, "Never shown again after you save it.");
    const fromEmail = field("From email", { type: "email", value: cfg.fromEmail, placeholder: "alerts@your-domain.com" });
    const fromName = field("From name", { value: cfg.fromName });
    const hourId = "h" + ++ids;
    const hour = h("select", { id: hourId }, Array.from({ length: 24 }, (_, value) => h("option", { value, selected: value === cfg.summaryHour }, `${String(value).padStart(2, "0")}:00`)));
    const to = h("textarea", { id: "t" + ++ids, rows: 3, placeholder: "one address per line" }, cfg.to.join("\n"));
    const boxes = Object.entries(cfg.alertNames).map(([name, text]) => { const input = h("input", { type: "checkbox", id: "a" + ++ids, checked: cfg.alerts[name] === true }); return { name, input, row: h("label", { className: "check", htmlFor: input.id }, input, " ", text) }; });
    const values = () => ({ host: host.input.value, port: Number(port.input.value), security: security.value, user: user.input.value, password: password.input.value, fromEmail: fromEmail.input.value, fromName: fromName.input.value, to: to.value, summaryHour: Number(hour.value), alerts: Object.fromEntries(boxes.map((box) => [box.name, box.input.checked])) });
    const saveButton = h("button", { type: "button", className: "main" }, "Save"), testButton = h("button", { type: "button" }, "Send a test email");
    saveButton.addEventListener("click", () => run(saveButton, spot, "Saving\u2026", async () => { const answer = await sure("/email", values()); draw(answer.email); body.prepend(note("good", "Saved.")); }));
    testButton.addEventListener("click", () => run(testButton, spot, "Sending\u2026", async () => { if (!cfg.ready) throw new Error("Not saved yet. Fill in the mail server, the From email and at least one address under Send alerts to, press Save, then try again."); const answer = await api("/email/test", {}); spot.replaceChildren(note("good", `Test email sent to ${answer.sentTo} address${answer.sentTo === 1 ? "" : "es"}. Check the inbox.`)); }));
    body.replaceChildren(
      h("div", { className: "row" }, host.box, port.box, h("div", {}, h("label", { htmlFor: securityId }, "Security"), security)),
      h("div", { className: "row" }, user.box, password.box),
      h("div", { className: "row" }, fromEmail.box, fromName.box),
      h("div", {}, h("label", { htmlFor: to.id }, "Send alerts to"), to, h("div", { className: "hint" }, "Up to 10 addresses.")),
      h("div", { className: "stack" }, h("b", {}, "Send me an email when"), boxes.map((box) => box.row), h("div", {}, h("label", { htmlFor: hourId }, "Send the daily summary after (server time)"), hour)),
      note("note", "Emails say what happened, who did it and when. They never include approval links, passwords or codes. Changes are never emailed one by one, only in the daily summary. At most 10 other emails are sent per hour."),
      h("div", { className: "perm-act" }, saveButton, testButton), spot,
      !cfg.ready && h("p", { className: "muted small" }, "Save the mail server, the From address and at least one recipient to turn alerts on, then send a test."));
  }
  return card;
}
// What happened: a summary of the phones and trunks that went down, then one line for each.
// --- Trends: two graphs with one choice of days, weeks or months above them ---
const svg = (tag, props = {}, ...kids) => { const el = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [key, value] of Object.entries(props)) el.setAttribute(key, value); el.append(...kids); return el; };
// rows: one per day, week or month. value(row) is a number, or null for "no data". Columns count, a line follows a score.
function graph({ rows, value, line, low = 0, high, ticks, limit, name, tip, axis }) {
  const plot = h("div", { className: "plot", tabIndex: 0, role: "img", "aria-label": name }), bubble = h("div", { className: "plot-tip", hidden: true });
  const box = h("div", { className: "plot-box" }, plot, bubble), height = 230, top = 22, bottom = 30, left = 40, right = 14;
  let chosen = -1, wide = 0;
  const y = (v) => top + (height - top - bottom) * (1 - (v - low) / (high - low));
  const band = () => (wide - left - right) / rows.length, x = (i) => left + band() * (i + 0.5);
  const choose = (i) => {
    if (i === chosen) return;
    plot.querySelector(`[data-i="${chosen}"]`)?.classList.remove("is-on"); chosen = i;
    plot.querySelector(`[data-i="${i}"]`)?.classList.add("is-on");
    const cross = plot.querySelector(".plot-cross"); bubble.hidden = i < 0; cross?.setAttribute("visibility", i < 0 ? "hidden" : "visible");
    if (i < 0) return;
    cross?.setAttribute("x1", x(i)); cross?.setAttribute("x2", x(i));
    const [strong, ...more] = tip(rows[i]);
    bubble.replaceChildren(h("b", {}, strong), ...more.filter(Boolean).map((text) => h("div", { className: "muted small" }, text)));
    bubble.style.left = `${Math.max(0, Math.min(wide - bubble.offsetWidth, x(i) - bubble.offsetWidth / 2))}px`;
    bubble.style.top = `${Math.max(0, y(value(rows[i]) ?? low) - bubble.offsetHeight - 14)}px`;
  };
  const draw = () => {
    const room = Math.floor(box.clientWidth);
    if (!room || room === wide) return;
    wide = room; choose(-1);
    const art = svg("svg", { width: wide, height, viewBox: `0 0 ${wide} ${height}`, "aria-hidden": "true" });
    for (const tick of ticks) art.append(svg("line", { class: "plot-grid", x1: left, x2: wide - right, y1: y(tick), y2: y(tick) }), svg("text", { class: "plot-text", x: left - 8, y: y(tick) + 4, "text-anchor": "end" }, String(tick)));
    // Dates from the newest back, as many as fit.
    const step = Math.max(1, Math.ceil(58 / band()));
    rows.forEach((row, i) => { if ((rows.length - 1 - i) % step === 0) art.append(svg("text", { class: "plot-text", x: Math.min(x(i), wide - 24), y: height - 8, "text-anchor": "middle" }, axis(row))); });
    const known = rows.map((row, i) => [i, value(row)]).filter(([, v]) => v !== null);
    if (line) {
      art.append(svg("line", { class: "plot-limit", x1: left, x2: wide - right, y1: y(limit.at), y2: y(limit.at) }), svg("text", { class: "plot-text", x: left + 4, y: y(limit.at) + 16 }, limit.name), svg("line", { class: "plot-cross", y1: top, y2: height - bottom, visibility: "hidden" }));
      // A day without calls is a gap, not a line through it.
      let path = ""; known.forEach(([i, v], n) => { path += `${n && known[n - 1][0] === i - 1 ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`; });
      art.append(svg("path", { class: "plot-line", d: path }), ...known.map(([i, v]) => svg("circle", { class: "plot-dot", "data-i": i, cx: x(i), cy: y(v), r: band() < 14 ? 3.5 : 5 })));
    } else for (const [i, v] of known) if (v > 0) {
      const w = Math.max(2, Math.min(24, band() - 2)), r = Math.min(4, w / 2, height - bottom - y(v)), a = x(i) - w / 2, b = y(v), floor = height - bottom;
      art.append(svg("path", { class: "plot-bar", "data-i": i, d: `M${a} ${floor}V${b + r}Q${a} ${b} ${a + r} ${b}H${a + w - r}Q${a + w} ${b} ${a + w} ${b + r}V${floor}Z` }));
    }
    // One number on the graph: the newest score, or the highest column.
    const mark = line ? known.at(-1) : known.reduce((most, one) => (one[1] > (most?.[1] ?? 0) ? one : most), null);
    if (mark) art.append(svg("text", { class: "plot-text plot-value", x: Math.min(x(mark[0]), wide - 20), y: y(mark[1]) - 10, "text-anchor": "middle" }, line ? mark[1].toFixed(1) : mark[1].toLocaleString()));
    plot.replaceChildren(art);
  };
  plot.addEventListener("pointermove", (event) => { const at = event.clientX - plot.getBoundingClientRect().left - left; choose(Math.max(0, Math.min(rows.length - 1, Math.floor(at / band())))); });
  plot.addEventListener("pointerleave", () => choose(-1)); plot.addEventListener("blur", () => choose(-1));
  plot.addEventListener("focus", () => { if (plot.matches(":focus-visible")) choose(rows.length - 1); });
  plot.addEventListener("keydown", (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (event.key === "Escape") return choose(-1);
    if (!move) return;
    event.preventDefault(); choose(Math.max(0, Math.min(rows.length - 1, (chosen < 0 ? rows.length : chosen) + move)));
  });
  new ResizeObserver(draw).observe(box);
  return box;
}
let trendBy = "day", trendOf = "";
function trendsCards() {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone, spot = h("div", {}, h("p", { className: "muted" }, "Loading\u2026")), NAMES = { day: "Days", week: "Weeks", month: "Months" };
  const buttons = Object.entries(NAMES).map(([id, name]) => h("button", { type: "button", "aria-pressed": String(id === trendBy), onclick: () => { trendBy = id; buttons.forEach((button, i) => button.setAttribute("aria-pressed", String(Object.keys(NAMES)[i] === id))); load(); } }, name));
  const dateOf = (row) => { const [y, m, d] = row.start.split("-").map(Number); return new Date(y, m - 1, d); };
  const short = (row) => dateOf(row).toLocaleDateString([], trendBy === "month" ? { month: "short" } : { month: "short", day: "numeric" });
  const long = (row) => (trendBy === "month" ? dateOf(row).toLocaleDateString([], { month: "long", year: "numeric" }) : (trendBy === "week" ? "Week of " : "") + dateOf(row).toLocaleDateString([], { weekday: trendBy === "day" ? "short" : undefined, month: "short", day: "numeric", year: "numeric" }));
  const many = (n, one) => `${n.toLocaleString()} ${one}${n === 1 ? "" : "s"}`, word = (mos) => (mos >= 4 ? "Good" : mos >= 3.6 ? "Fair" : "Poor");
  const table = (heads, rows) => h("details", {}, h("summary", {}, "Show as a table"), h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map((name) => h("th", { scope: "col" }, name)))), h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((cell) => h("td", {}, cell))))))));
  const pick = h("select", { "aria-label": "Tenant", onchange: () => { trendOf = pick.value; load(); } }, h("option", { value: "" }, "All tenants"));
  let asked = 0;
  async function load() {
    const mine = ++asked; spot.classList.add("is-loading");
    try {
      const data = await api(`/trends?by=${trendBy}&zone=${encodeURIComponent(zone)}&domain=${encodeURIComponent(trendOf)}`);
      if (mine !== asked) return;
      pick.replaceChildren(h("option", { value: "" }, "All tenants"), ...data.domains.map((name) => h("option", { value: name }, name))); pick.value = trendOf;
      const newest = data.rows.at(-1), now = (row) => row === newest && "So far", back = [...data.rows].reverse(), period = { day: "the last 30 days", week: "the last 12 weeks", month: "the last 12 months" }[trendBy];
      const most = Math.max(4, ...data.rows.map((row) => row.changes)), power = 10 ** Math.floor(Math.log10(most / 4)), step = Math.max(1, [1, 2, 5, 10].map((n) => n * power).find((n) => n * 4 >= most)), high = Math.ceil(most / step) * step;
      const sum = data.rows.reduce((all, row) => all + row.changes, 0), scores = data.rows.map((row) => row.mos).filter((mos) => mos !== null), low = Math.max(1, Math.min(3, Math.floor(Math.min(5, ...scores)))), quality = data.quality;
      const stat = (value, name) => h("div", {}, h("div", { className: "stat" }, value), h("div", {}, name));
      const changes = h("section", { className: "card stack" }, titled("h2", "Changes made", "Changes made"));
      if (!data.enabled) changes.append(note("note", "Changes are not being logged. Set VODIA_AUDIT_LOG in /etc/vodia-mcp.env, then restart the service."));
      else changes.append(h("div", { className: "stats" }, stat(data.totals.today.toLocaleString(), "today"), stat(data.totals.week.toLocaleString(), "this week"), stat(data.totals.month.toLocaleString(), "this month")),
        sum ? graph({ rows: data.rows, value: (row) => row.changes, high, ticks: Array.from({ length: Math.round(high / step) + 1 }, (_, i) => i * step), axis: short,
          name: `Changes made in ${period}: ${sum}. The numbers are in the table below.`, tip: (row) => [many(row.changes, "change"), long(row), row.failed > 0 && `${row.failed} more failed`, now(row)] }) : h("p", { className: "muted" }, `No changes in ${period}.`),
        ...(sum ? [table(["When", "Changes", "Failed"], back.map((row) => [long(row), row.changes.toLocaleString(), row.failed.toLocaleString()]))] : []),
        ...(data.firstChange ? [h("p", { className: "muted small" }, `Counted since ${new Date(data.firstChange).toLocaleDateString([], { dateStyle: "medium" })}, the first change in this server\u2019s log. Weeks start on Monday.`)] : []));
      const sound = h("section", { className: "card stack" }, titled("h2", "How calls sounded", "How calls sounded"));
      if (quality.mos !== null) sound.append(h("div", { className: "stats" }, stat(quality.mos.toFixed(1), `average MOS, out of 5: ${word(quality.mos).toLowerCase()}`), stat(quality.calls.toLocaleString(), "calls checked"), stat(quality.bad.toLocaleString(), "sounded bad")),
        graph({ rows: data.rows, value: (row) => row.mos, line: true, low, high: 5, ticks: Array.from({ length: 6 - low }, (_, i) => low + i), limit: { at: 3.6, name: "3.6: people start to complain" }, axis: short,
          name: `Average MOS in ${period}: ${quality.mos.toFixed(1)} out of 5. The numbers are in the table below.`, tip: (row) => (row.mos === null ? ["No calls checked", long(row)] : [`MOS ${row.mos.toFixed(2)}, ${word(row.mos).toLowerCase()}`, long(row), `${many(row.calls, "call")} checked, ${row.bad} sounded bad`, now(row)]) }),
        table(["When", "MOS", "Calls checked", "Sounded bad"], back.filter((row) => row.calls).map((row) => [long(row), row.mos.toFixed(2), row.calls.toLocaleString(), row.bad.toLocaleString()])));
      else sound.append(h("p", { className: "muted" }, quality.since ? `No calls were checked in ${period}.` : "No scores yet. The graph fills up as new calls are made. Older calls are not added."));
      if (!data.watching) sound.append(note("note", "The PBX watch is off, so new calls are not checked. It is set with VODIA_WATCH in /etc/vodia-mcp.env."));
      else sound.append(h("p", { className: "muted small" }, `${quality.since ? `Kept since ${new Date(quality.since).toLocaleDateString([], { dateStyle: "medium" })}. ` : ""}A call counts with its worst side. The PBX must report call quality, and very busy tenants are sampled.`));
      sound.append(h("div", { className: "row" }, to("find", { className: "button", href: findUrl(trendOf) }, "Find a problem"), to("calls", { className: "button", href: trendOf ? callUrl(trendOf) : undefined }, "Look up a call")));
      if (trendOf && data.enabled) changes.append(h("p", { className: "muted small" }, "Changes to the whole PBX are only counted under All tenants."));
      const tenants = !trendOf && data.tenants.length > 1 && h("section", { className: "card stack" }, titled("h2", "Tenants, worst sound first", "How calls sounded"), h("p", { className: "muted" }, `In ${period}. Open one to find the phone or line behind it.`),
        h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Tenant", "Sounded bad", "MOS"].map((name) => h("th", { scope: "col" }, name)))), h("tbody", {}, data.tenants.slice(0, 10).map((row) => h("tr", {}, h("td", {}, to("find", { href: findUrl(row.domain) }, row.domain)), h("td", {}, `${row.bad.toLocaleString()} of ${row.calls.toLocaleString()} calls`), h("td", {}, row.mos.toFixed(1))))))),
        data.tenants.length > 10 && h("p", { className: "muted small" }, "Showing the first 10. Choose any tenant at the top."));
      spot.replaceChildren(...[sound, tenants, changes].filter(Boolean));
    } catch (error) { if (mine !== asked) return; if (error.status === 401) return start(); spot.replaceChildren(note("bad", error.message)); }
    finally { if (mine === asked) spot.classList.remove("is-loading"); }
  }
  load();
  return h("div", {}, h("div", { className: "row trend-tools" }, h("div", {}, pick), h("div", { className: "choice", role: "group", "aria-label": "Show per" }, buttons)), spot);
}
// --- Find a problem: which phone, which part of the path, the proof and the next step ---
const findUrl = (domain, phone, symptom) => "/setup/find" + (domain ? "?" + new URLSearchParams({ domain, ...(phone ? { phone } : {}), ...(symptom ? { symptom } : {}) }) : "");
const WRONG = [["bad_quality", "Bad sound"], ["one_way_audio", "No sound"], ["dropped_calls", "Calls cut off"], ["registration_drops", "Goes offline"], ["other", "Not sure"]];
const PLACES = [["phone", "Phone"], ["customer network", "Customer network"], ["internet", "Internet"], ["pbx", "Vodia PBX"], ["carrier", "Carrier"]];
function findCards() {
  const ask = new URLSearchParams(location.search), wantedTenant = ask.get("domain") || "", wantedPhone = ask.get("phone") || "", wantedWrong = WRONG.some(([id]) => id === ask.get("symptom")) ? ask.get("symptom") : "bad_quality";
  let last = ""; try { last = localStorage.getItem("vodia-tenant") || ""; } catch {}
  const spot = h("div", { className: "stack" }), tenantId = "s" + ++ids, wrongId = "s" + ++ids;
  const pick = h("select", { id: tenantId }), wrong = h("select", { id: wrongId }, WRONG.map(([value, name]) => h("option", { value, selected: value === wantedWrong }, name)));
  const phone = field("Phone (extension)", { value: wantedPhone, placeholder: "Blank: every phone", autocomplete: "off", inputMode: "tel" }), check = h("button", { type: "submit", className: "main" }, "Check");
  const names = (list) => { pick.replaceChildren(...list.map((name) => h("option", { value: name }, name))); pick.value = [wantedTenant, last].find((name) => list.includes(name)) || list[0] || ""; };
  const go = (number, symptom = wrong.value) => { try { localStorage.setItem("vodia-tenant", pick.value); } catch {} history.pushState(null, "", findUrl(pick.value, number, symptom)); return openPage(); };
  const box = h("form", { className: "card stack", onsubmit: (event) => { event.preventDefault(); if (pick.value) go(phone.input.value.trim()); } },
    h("div", { className: "row find-tools" }, h("div", {}, h("label", { htmlFor: tenantId }, "Tenant"), pick), phone.box, h("div", {}, h("label", { htmlFor: wrongId }, "What is wrong"), wrong), h("div", {}, check)));
  const value = (n, unit) => (n === null || n === undefined ? "\u2013" : `${n}${unit}`), when = (s) => whenText(s * 1000);
  const table = (first, rows) => h("div", { className: "scroll" }, h("table", { className: "numbers" }, h("thead", {}, h("tr", {}, [first, "Sounded bad", "MOS", "Lost", "Jitter", "Delay"].map((name) => h("th", { scope: "col" }, name)))),
    h("tbody", {}, rows.map(([name, row]) => h("tr", {}, h("td", {}, name), h("td", {}, row.state === "bad" ? h("b", { className: "is-bad" }, `${row.bad} of ${row.calls}`) : `${row.bad} of ${row.calls}`), h("td", {}, value(row.mos, "")), h("td", {}, value(row.lossPct, "%")), h("td", {}, value(row.jitterMs, " ms")), h("td", {}, value(row.rttMs, " ms")))))));
  const small = h("p", { className: "muted small" }, "Lost, Jitter and Delay are the middle value of all the checked calls. Under 1% lost, 30 ms jitter and 150 ms delay is good.");
  const SURE = { high: "Quite sure", medium: "Likely", low: "A first guess" };
  // The PBX can't tell the building's network from its internet line, so both are marked when the sound points there.
  const path = (place, both) => h("ol", { className: "path", "aria-label": "The way the sound goes" }, PLACES.map(([id, name]) => h("li", { className: id === place || (both && id === "internet") ? "is-here" : "" }, h("span", { className: "path-dot", "aria-hidden": "true" }), h("span", {}, name, id === place ? h("span", { className: "path-note" }, "Look here") : both && id === "internet" && h("span", { className: "path-note" }, "or here")))));
  const proveCard = (steps) => steps?.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "How to prove it"), h("ol", { className: "prove" }, steps.map((step) => h("li", {}, step))));
  const badCalls = (sound, domain) => sound?.calls.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "Calls that sounded bad"), h("ul", { className: "people calls" }, sound.calls.map((one) => h("li", {}, to("calls", { className: "call-link", href: callUrl(domain, one.call) }, h("span", { className: "who" }, `Call ${one.call}`, h("span", { className: "when" }, when(one.at))), h("span", {}, one.why))))));
  const question = (text) => copyButton("Copy a question for your AI app", () => text);
  function drawTenant(data) {
    const link = (row) => h("button", { type: "button", className: "link", onclick: () => go(row.name, "bad_quality") }, row.person ? `${row.person} (${row.name})` : row.name);
    const worst = data.worst;
    return [h("section", { className: "card stack" }, h("div", {}, h("h2", {}, data.headline), h("p", { className: "muted" }, [data.sure !== "none" && `${SURE[data.sure]}.`, `${data.checked} of the latest calls checked, ${data.badCalls} sounded bad.`, data.failed > 0 && `${data.failed} could not be read.`].filter(Boolean).join(" "))), data.where !== "unknown" && path(data.where, data.where === "customer network"),
        h("div", { className: "row" }, worst && h("button", { type: "button", className: "main", onclick: () => go(worst.phone, "bad_quality") }, `Look closer at ${worst.phone}`), question(`Use the Vodia MCP to find out where bad sound comes from on tenant ${data.domain}. Say which phone or line stands out, how sure you are, and walk me through proving it one step at a time.`))),
      data.phones.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "Phones, worst first"), table("Phone", data.phones.slice(0, 25).map((row) => [link(row), row])), data.phones.length > 25 && h("p", { className: "muted small" }, `Showing 25 of ${data.phones.length}.`), small),
      data.trunks.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "Carrier lines"), table("Line", data.trunks.slice(0, 10).map((row) => [row.name, row])))];
  }
  function drawPhone(data) {
    const { sound } = data, proven = sound && sound.where === data.verdict && sound.where !== "unknown", others = data.findings.filter((one) => one.source !== "Compared with the other phones");
    const GROUPS = [["phone", `Phone ${data.extension}`], ["site", "Other phones, same location"], ["elsewhere", "Phones at other locations"], ["carrier", "Carrier lines"]];
    const text = proven || (sound && data.verdict === "unknown" && !others.some((one) => one.weight > 1)) ? sound.headline : data.headline;
    return [h("nav", { "aria-label": "Breadcrumb", className: "crumbs" }, to("find", { href: findUrl(data.domain) }, "\u2039 Every phone")),
      h("section", { className: "card stack" }, h("div", {}, h("h2", {}, text), h("p", { className: "muted" }, [data.confidence !== "none" && `${SURE[data.confidence]}.`, sound?.person && `${sound.person}, extension ${data.extension}.`, sound?.device && `${sound.device}.`].filter(Boolean).join(" "))), data.verdict !== "unknown" && path(data.verdict, proven && data.verdict === "customer network"),
        proven && h("ul", { className: "because" }, sound.because.map((line) => h("li", {}, line))),
        h("div", { className: "row" }, question(`Use the Vodia MCP to diagnose extension ${data.extension} on tenant ${data.domain} (${WRONG.find(([id]) => id === data.symptom)[1].toLowerCase()}). Tell me where the problem most likely is and how sure you are, and walk me through proving it one step at a time. If more proof is needed, ask me whether to capture the next bad call.`),
          data.customerNote && h("button", { type: "button", onclick: () => saveFile(new Blob([data.customerNote], { type: "text/plain" }), `sound-${data.extension}.txt`) }, "Download proof for the customer"))),
      sound?.groups.phone.calls > 0 && h("section", { className: "card stack" }, titled("h2", "Compared with other phones", "Compared with other phones"), table("Calls of", GROUPS.filter(([id]) => sound.groups[id].calls).map(([id, name]) => [name, sound.groups[id]])), small),
      proven && proveCard(sound.steps), badCalls(sound, data.domain),
      others.length > 0 && h("section", { className: "card stack" }, h("h2", {}, proven ? "Also seen" : "What the PBX shows"), others.map((one) => h("details", { open: !proven && one.weight >= 3 }, h("summary", {}, one.headline), h("p", {}, one.fix), h("p", { className: "muted small" }, `${one.source}: ${one.proof}`)))),
      !proven && data.needMore.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "To be sure"), data.needMore.map((line) => h("p", {}, line))),
      h("p", { className: "muted small" }, `Looked at the latest calls${data.sources.includes("registrations") ? ", the registration" : ""}${data.sources.includes("capture") ? " and one capture" : ""}. The measurements are the PBX\u2019s own. They show where the sound gets damaged, not yet the exact cause.`)];
  }
  async function load() {
    const mine = visit;
    if (wantedTenant) { check.disabled = true; spot.replaceChildren(h("p", { className: "muted", role: "status" }, "Comparing the latest calls\u2026 This can take a moment.")); names([wantedTenant]); }
    try {
      const data = await api("/find" + (wantedTenant ? "?" + new URLSearchParams({ domain: wantedTenant, phone: wantedPhone, symptom: wantedWrong }) : ""));
      if (mine !== visit) return;
      names(data.domains);
      spot.replaceChildren(...(!wantedTenant ? [] : data.phones ? drawTenant(data) : drawPhone(data)).filter(Boolean));
    } catch (error) {
      if (mine !== visit) return; if (error.status === 401) return start();
      spot.replaceChildren(note("bad", error.message));
      api("/find").then((data) => mine === visit && names(data.domains)).catch(() => {});
    } finally { check.disabled = false; }
  }
  load();
  return h("div", {}, box, spot);
}
function outagesCard() {
  const list = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const range = h("select", { "aria-label": "How far back" }, ...[[1, "Last 24 hours"], [7, "7 days"], [30, "30 days"], [90, "90 days"]].map(([n, name]) => h("option", { value: n }, name)));
  const show = h("select", { "aria-label": "Show" }, ...[["", "Everything"], ["phone", "Phones"], ["trunk", "Trunks"], ["quality", "Call quality"], ["system", "The PBX itself"]].map(([id, name]) => h("option", { value: id }, name)));
  const KIND = { phone: "Phone", phones: "Phones", trunk: "Trunk", quality: "Call quality", system: "PBX" };
  const long = (m) => m < 60 ? `${m} min` : m < 1440 ? `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ""}` : `${Math.floor(m / 1440)} d${Math.floor((m % 1440) / 60) ? ` ${Math.floor((m % 1440) / 60)} h` : ""}`;
  const result = (item) => item.how === "open" ? h("b", {}, `Still down, ${long(item.minutes)} so far`) : item.how === "joined" ? "Then part of a bigger outage" : item.how === "unknown" ? "Not seen: this server restarted" : `${whenText(Date.parse(item.end))}, after ${long(item.minutes)}`;
  let data = null;
  const draw = () => {
    const rows = data.items.filter((item) => !show.value || item.kind === show.value || (show.value === "phone" && item.kind === "phones"));
    list.replaceChildren(note(data.counts.openNow ? "bad" : "good", data.summary),
      rows.length ? h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["What", "Went down", "Came back"].map((name) => h("th", { scope: "col" }, name)))),
        h("tbody", {}, rows.slice(0, 200).map((item) => h("tr", {}, h("td", {}, h("div", {}, h("b", {}, KIND[item.kind] || "Trouble"), " ", item.name), h("div", { className: "muted small" }, item.domain, item.kind !== "phone" && item.detail ? ` \u00b7 ${item.detail}` : "")), h("td", {}, whenText(Date.parse(item.start))), h("td", {}, result(item))))))) : h("p", { className: "muted" }, "Nothing to list here."),
      ...(rows.length > 200 ? [h("p", { className: "muted small" }, "Showing the newest 200.")] : []));
  };
  const load = async () => { try { data = await api(`/outages?days=${range.value}`); draw(); } catch (error) { list.replaceChildren(note("bad", error.message)); } };
  range.addEventListener("change", load); show.addEventListener("change", () => data && draw());
  load();
  return section("\u21ba", "", "What happened", "Phones that lost their registration, trunks that went down and call quality problems, newest first.", null, h("div", { className: "stack" }, h("div", { className: "row" }, h("div", {}, range), h("div", {}, show)), list));
}
// Security: blocked addresses, devices in unexpected countries, sign-ins after many failures, and the alert settings.
// The morning briefing: what it says now, and when it goes out.
function briefingCards() {
  const show = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026")), setup = h("div", { className: "stack" });
  const line = (item) => h("p", {}, h("b", {}, item.title), (item.text || item.domain) && h("span", { className: "muted" }, ` ${[item.text, item.domain].filter(Boolean).join(" \u00b7 ")}`));
  const draw = (b) => show.replaceChildren(note(b.good ? "good" : "bad", b.headline), ...b.needs.map(line),
    h("p", { className: "muted small" }, `Last ${b.hours} hours`), ...(b.happened.length ? b.happened.map(line) : [h("p", {}, "Nothing went down.")]),
    ...(b.ahead.length ? [h("p", { className: "muted small" }, "Coming up"), ...b.ahead.map((item) => h("p", {}, h("b", {}, item.title), h("span", { className: "muted" }, ` ${whenText(item.at)}`)))] : []),
    ...(b.missing.length ? [note("bad", `Could not read ${b.missing.join(" and ")}.`)] : []));
  const load = async () => {
    try {
      const { settings, now } = await api("/briefing"); draw(now);
      const mine = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC", dayId = "b" + ++ids, onId = "b" + ++ids, spot = h("div", {}), tries = h("div", {});
      const on = h("input", { type: "checkbox", id: onId, checked: settings.zone ? settings.on : true }), time = field("Time", { type: "time", required: true, value: settings.time }), zone = field("Time zone", { required: true, maxLength: 60, autocomplete: "off", value: settings.zone || mine });
      const days = h("select", { id: dayId }, [["all", "Every day"], ["weekdays", "Monday to Friday"]].map(([value, name]) => h("option", { value, selected: value === settings.days }, name)));
      const test = h("button", { type: "button" }, "Send one now"); test.addEventListener("click", () => run(test, tries, "Sending\u2026", async () => { draw(await api("/briefing/send", {})); tries.replaceChildren(note("good", "Sent. Check your phone.")); }));
      setup.replaceChildren((settings.on ? (text) => note("good", text) : (text) => h("p", { className: "muted" }, text))(settings.on ? `On. ${settings.days === "weekdays" ? "Monday to Friday" : "Every day"} at ${settings.time}, ${settings.zone}.${settings.lastAt ? ` Last sent ${whenText(settings.lastAt)}.` : ""}` : "Off. Choose a time and save to turn it on."),
        form([h("label", { className: "check", htmlFor: onId }, on, " Send me a briefing"), time.box, zone.box, h("div", {}, h("label", { htmlFor: dayId }, "Days"), days), spot], "Save", "Saving\u2026", async () => { await api("/briefing", { on: on.checked, time: time.input.value, zone: zone.input.value.trim(), days: days.value }); await load(); }), h("div", { className: "row" }, test), tries);
    } catch (error) { show.replaceChildren(note("bad", error.message)); }
  };
  load();
  return h("div", {}, section("\u2600", "", "Right now", "What the briefing would say. You can also ask your AI app: \u201cBrief me.\u201d", null, show), section("\u23f0", "", "Send it to me", "On Mondays, a Monday to Friday briefing covers the whole weekend.", null, setup));
}
// Reminders: what someone asked to keep track of, here or in the AI app.
function reminderCards() {
  const list = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026")), past = h("div", { className: "stack" });
  const about = (item) => h("div", { className: "stack" }, h("p", {}, h("b", {}, item.title), item.state === "due" && h("span", { className: "threat high remind" }, "Waiting for you")),
    item.last && h("p", {}, `${item.last.text} `, h("span", { className: "muted small" }, `Checked ${whenText(item.last.at)}`)), item.note && h("p", { className: "muted" }, item.note),
    h("p", { className: "muted small" }, [item.state === "due" ? `Was due ${whenText(item.due)}` : `Next ${whenText(item.due)}`, item.everyHours && `every ${item.everyHours} h`, item.untilOk && "closes when it is solved", item.check && `checks ${{ phone: "extension", trunk: "trunk", address: "address" }[item.check.kind]} ${item.check.target}${item.check.domain ? ` on ${item.check.domain}` : ""}`, `set by ${item.by}`].filter(Boolean).join(" \u00b7 ")));
  const draw = (view) => {
    list.replaceChildren(...(view.open.length ? view.open.map((item) => {
      const spot = h("div", {}), act = (name, body) => { const button = h("button", { type: "button" }, name); button.addEventListener("click", () => run(button, spot, "Saving\u2026", async () => draw(await api("/reminders/change", { id: item.id, ...body }).then(() => api("/reminders"))))); return button; };
      return h("div", { className: "card stack" }, about(item), h("div", { className: "row" }, act("Done", { action: "done" }), act("In an hour", { action: "move", minutes: 60 }), act("Tomorrow", { action: "move", minutes: 1440 }), act("Delete", { action: "delete" })), spot);
    }) : [h("p", { className: "muted" }, "Nothing open. Tell your AI app: \u201cRemind me tomorrow at 9 to check extension 2039.\u201d")]));
    past.replaceChildren(...(view.closed.length ? view.closed.map((item) => h("p", {}, h("b", {}, item.title), h("span", { className: "muted small" }, ` ${item.state === "done" ? "Done" : "Deleted"} ${whenText(item.closedAt)}, ${item.closedBy || ""}`))) : [h("p", { className: "muted" }, "Nothing yet.")]));
  };
  const load = () => api("/reminders").then(draw).catch((error) => list.replaceChildren(note("bad", error.message)));
  const text = field("What about", { required: true, maxLength: 100, placeholder: "Extension 2039 keeps dropping", autocomplete: "off" }), more = field("Note", { maxLength: 400, autocomplete: "off" }, "Optional. What you found so far, or what to do next.");
  const at = field("When", { type: "datetime-local", required: true }), spot = h("div", {}), ids1 = "r" + ++ids, ids2 = "r" + ++ids;
  const kind = h("select", { id: ids1 }, [["", "Nothing, only remind me"], ["phone", "An extension"], ["trunk", "A trunk"], ["address", "An IP address"]].map(([value, name]) => h("option", { value }, name)));
  const target = field("Which one", { maxLength: 120, autocomplete: "off" }), tenant = field("Tenant", { maxLength: 253, placeholder: "acme.example.com", autocomplete: "off" }), again = h("select", { id: ids2 }, [["", "Once"], ["1", "Every hour"], ["24", "Every day"], ["168", "Every week"]].map(([value, name]) => h("option", { value }, name)));
  const solved = h("input", { type: "checkbox", id: "r" + ++ids }), solvedRow = h("label", { className: "check", htmlFor: solved.id }, solved, " Close it by itself once it is back");
  const fit = () => { target.box.hidden = !kind.value; tenant.box.hidden = !["phone", "trunk"].includes(kind.value); solvedRow.hidden = tenant.box.hidden; }; kind.addEventListener("change", fit); fit();
  const make = form([text.box, at.box, h("div", {}, h("label", { htmlFor: ids1 }, "Look at the PBX again for"), kind), target.box, tenant.box, h("div", {}, h("label", { htmlFor: ids2 }, "Repeat"), again), solvedRow, more.box, spot], "Set reminder", "Saving\u2026", async () => {
    await api("/reminders", { title: text.input.value, note: more.input.value, at: new Date(at.input.value).toISOString(), everyHours: Number(again.value) || null, untilOk: !solvedRow.hidden && solved.checked, check: kind.value ? { kind: kind.value, target: target.input.value.trim(), domain: tenant.input.value.trim() } : null });
    text.input.value = more.input.value = ""; spot.replaceChildren(note("good", "Set.")); await load();
  });
  load();
  return h("div", {}, section("\u23f0", "", "Open", "They go where your other alerts go: see Alerts.", null, list), section("+", "", "New reminder", "Or just ask your AI app.", null, make), section("\u2713", "", "Closed", "Kept for 90 days.", null, past));
}
function securityCards() {
  const list = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026")), found = h("div", { className: "stack" }), keySpot = h("div", { className: "stack" }), options = h("div", { className: "stack" });
  const range = h("select", { "aria-label": "How far back" }, ...[[24, "Last 24 hours"], [168, "7 days"], [720, "30 days"], [2160, "90 days"]].map(([n, name]) => h("option", { value: n }, name)));
  const elsewhere = (row) => row.threat?.country && row.countryName && row.threat.country !== row.countryName;
  const where = (row) => h("div", {}, elsewhere(row) ? `Servers in ${row.threat.country}` : row.countryName, elsewhere(row) && h("div", { className: "small" }, `Registered in ${row.countryName}`), row.network && h("div", { className: "muted small" }, row.network));
  const table = (heads, rows) => h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, heads.map((name) => h("th", { scope: "col" }, name)))), h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((cell) => h("td", {}, cell)))))));
  const threat = (row) => row.threat?.level && h("div", { className: "small" }, h("span", { className: `threat ${row.threat.level}` }, `Threat: ${row.threat.level}`), row.threat.why.length > 0 && ` ${row.threat.why.join(", ")}`);
  const profile = (at) => at.threat && h("div", { className: "stack" }, threat(at), ...[["Registered to", at.threat.owner], ["Range", at.threat.range], ["Complaints to", at.threat.abuseContact], ["Name", at.threat.hostname], ["Kind of network", at.threat.usage], ["Servers in", elsewhere(at) && `${at.threat.country}, according to AbuseIPDB. The network is registered in ${at.countryName}`], ["Last reported", at.threat.lastReported && new Date(at.threat.lastReported).toLocaleString()], ["Asked", at.threat.sources.join(", ")]].filter(([, text]) => text).map(([name, text]) => h("p", {}, h("b", {}, `${name}: `), text)));
  // Block a stranger, or take a block off. The server checks on the PBX that nobody here uses the address.
  const act = (ip, name, path, busy, said) => { const spot = h("div", {}), button = h("button", { type: "button", "aria-label": `${name} ${ip}` }, name); button.addEventListener("click", () => run(button, spot, busy, async () => { await sure(path, { ip }); spot.replaceChildren(note("good", said)); button.hidden = true; setTimeout(load, 6000); })); return h("div", {}, button, spot); };
  const blockIt = (ip) => act(ip, "Block", "/security/block", "Blocking\u2026", "Blocked until you take it off.");
  const draw = (data) => {
    const byHand = data.setByHand.filter((row) => !row.allow), done = new Set(byHand.map((row) => row.ip)), canBlock = (row) => done.has(row.ip) ? h("span", { className: "muted small" }, "Blocked by hand") : !row.knownAs && !row.ip.includes(":") && blockIt(row.ip);
    const urgent = data.totals.customersBlocked || data.totals.devicesAbroad || data.totals.signIns;
    list.replaceChildren(...[note(urgent ? "bad" : "good", data.summary),
      data.watch.lastError && note("bad", `The PBX could not be read: ${data.watch.lastError}`),
      !data.location.ready && note("note", data.location.error || "Countries show up once the location files are downloaded. This takes a few minutes the first time."),
      byHand.length > 0 && h("h3", {}, "Blocked by hand"),
      byHand.length > 0 && table(["Address", "From", "Note", ""], byHand.map((row) => [h("b", { className: "ip" }, row.mask < 32 ? `${row.ip}/${row.mask}` : row.ip), where(row), row.comment || "", row.mask >= 32 && !row.ip.includes(":") && act(row.ip, "Unblock", "/security/unblock", "Unblocking\u2026", "No longer blocked.")])),
      data.addresses.length > 0 && h("h3", {}, "Blocked by the PBX"),
      data.addresses.length > 0 && table(["Address", "From", "Traffic", "Times", "Last", "Block for good"], data.addresses.map((row) => [h("div", {}, h("b", { className: "ip" }, row.ip), row.knownAs && h("div", { className: "inuse small" }, `In use: ${row.knownAs}`), threat(row)), where(row), h("div", {}, row.traffic.join(", "), h("div", { className: "muted small" }, row.reasons.join("; "))), String(row.times), whenText(row.last), canBlock(row)])),
      data.devicesAbroad.length > 0 && h("h3", {}, "Signed in from an unexpected country"),
      data.devicesAbroad.length > 0 && table(["Extension", "From", "Device", "Provisioned here"], data.devicesAbroad.map((row) => [h("div", {}, h("b", {}, row.user), h("div", { className: "muted small" }, row.domain)), where(row), h("div", {}, row.ua || "Unknown", h("div", { className: "muted small" }, `${row.ip} over ${row.transport}`)), row.provisioned ? "Yes" : "No"])),
      data.signIns.length > 0 && h("h3", {}, "Web sign-ins to look at"),
      data.signIns.length > 0 && table(["Account", "From", "Why", "When"], data.signIns.map((row) => [row.account, h("div", {}, row.ip, where(row)), h("div", {}, row.why, row.own && h("div", { className: "muted small" }, "From an address your phones or access list use")), whenText(row.at)])),
      data.connections.addresses.length > 0 && h("h3", {}, "Most connections"),
      data.connections.addresses.length > 0 && h("p", { className: "muted small" }, `Every address that connected, blocked or not. The PBX's own record, ${data.connections.from} to ${data.connections.to}, PBX time.`),
      data.connections.addresses.length > 0 && table(["Address", "From", "Connections", "Last", "Block for good"], data.connections.addresses.map((row) => [h("div", {}, h("b", { className: "ip" }, row.ip), row.knownAs && h("div", { className: "muted small" }, `In use: ${row.knownAs}`), threat(row)), where(row), h("div", {}, String(row.connections), h("div", { className: "muted small" }, `at most ${row.busiest} at a time`)), row.last, canBlock(row)])),
      h("p", { className: "muted small" }, h("a", { href: "https://db-ip.com", target: "_blank", rel: "noopener" }, "IP Geolocation by DB-IP"), data.location.date ? `, ${data.location.date}` : "")].filter(Boolean));
    if (!options.childNodes.length) drawOptions(data.settings);
  };
  const load = async () => { try { draw(await api(`/security?hours=${range.value}`)); } catch (error) { list.replaceChildren(note("bad", error.message)); } };
  range.addEventListener("change", load);
  const ip = field("IP address", { required: true, placeholder: "203.0.113.7", autocomplete: "off" });
  const check = form([ip.box], "Check address", "Checking\u2026", async () => {
    const at = await api("/security/address?" + new URLSearchParams({ ip: ip.input.value.trim() })), now = at.blockedNow[0];
    found.replaceChildren(note(now ? "bad" : "good", h("p", {}, h("b", {}, at.ip), " ", [at.countryName, at.network].filter(Boolean).join(", ")), h("p", {}, at.knownAs ? `Used by ${at.knownAs}.` : "Nobody signed in to this PBX uses it now."), h("p", {}, now ? `Blocked now: ${now.reason}, ${now.secondsLeft} seconds left.` : at.blocks ? `Not blocked now. Blocked ${at.blocks.times} time${at.blocks.times === 1 ? "" : "s"} before.` : "Never blocked."), profile(at)), ...(at.knownAs || at.private || at.ip.includes(":") || at.setByHand.some((row) => !row.allow) ? [] : [blockIt(at.ip)]));
  });
  function drawOptions(settings) {
    const spot = h("div", { className: "stack" }), radio = (value, text) => { const input = h("input", { type: "radio", name: "sec-alerts", id: "r" + ++ids, checked: settings.alerts === value }); return { input, value, row: h("label", { className: "check", htmlFor: input.id }, input, text) }; };
    const choices = [radio("all", "Every new address the PBX blocks, and everything below"), radio("serious", "Only serious ones: a customer is blocked, an attack keeps going, a phone or sign-in from another country"), radio("off", "None. The report is still kept")];
    const countries = field("Expected countries", { value: settings.countries.join(", "), placeholder: settings.expected.slice(0, 6).join(", ") || "US, CA, DO", autocomplete: "off" }, "Two-letter codes. Leave empty to use each tenant's country code from the PBX.");
    const failures = field("Failed sign-ins before an alert", { type: "number", min: 1, max: 1000, value: String(settings.failures) });
    options.replaceChildren(form([h("fieldset", { className: "stack" }, h("legend", {}, "Alert me about"), choices.map((choice) => choice.row)), countries.box, failures.box, spot], "Save", "Saving\u2026", async () => {
      await sure("/security/settings", { alerts: choices.find((choice) => choice.input.checked)?.value || "all", countries: countries.input.value, failures: Number(failures.input.value) });
      spot.replaceChildren(note("good", "Saved.")); load();
    }));
  }
  load();
  const paintKey = (all) => {
    const card = (source, help) => {
      const at = all.keys[source], box = h("div", { className: "stack" }), key = field(`${at.label} key`, { type: "password", autocomplete: "off", spellcheck: false, placeholder: at.on ? `Saved, ends in ${at.endsWith}. Type a new one to replace it.` : `Paste the key from your ${at.label} account` }, at.on ? `Saved by ${at.savedBy} on ${new Date(at.savedAt).toLocaleString()}. ${at.today} of at most ${at.perDay} lookups used today.` : "Not saved yet. The key is checked when you save it.");
      const remove = at.on ? h("button", { type: "button" }, "Remove") : null;
      remove?.addEventListener("click", () => run(remove, box, "Removing\u2026", async () => paintKey(await sure("/security/threat/remove", { source }))));
      return h("div", { className: "card stack" }, help, at.problem && note("bad", at.problem), form([key.box], at.on ? "Replace key" : "Save key", "Checking\u2026", async () => { const next = await sure("/security/threat", { source, key: key.input.value }); key.input.value = ""; paintKey(next); setTimeout(load, 6000); }, remove), box);
    };
    const link = (href, text) => h("a", { href, target: "_blank", rel: "noopener" }, text);
    keySpot.replaceChildren(h("p", { className: "muted" }, all.on ? `Always asked, no key needed: the IP registry (owner and where to complain), the address's own name, and Spamhaus DROP (criminal networks${all.spamhaus ? `, list of ${all.spamhaus}` : ", list not downloaded yet"}).` : "Lookups are turned off on this server."),
      card("abuseipdb", h("p", {}, h("b", {}, "Recommended, free. "), "How many people reported an address, for what, and when last. Make a free account at ", link("https://www.abuseipdb.com/api", "AbuseIPDB"), " and create an API key there.")),
      card("dbip", h("p", {}, h("b", {}, "Optional, paid. "), "Better at finding VPNs and proxies. Needs the Extended plan of ", link("https://db-ip.com/api/extended", "DB-IP"), ".")));
  };
  api("/security/threat").then(paintKey).catch((error) => keySpot.replaceChildren(note("bad", error.message)));
  return h("div", {}, section("\u26e8", "", "What happened", "Addresses the PBX blocked, devices in other countries and sign-ins to look at.", null, h("div", { className: "stack" }, h("div", { className: "row" }, h("div", {}, range)), list)),
    section("?", "", "Check an address", "Who it is, what others reported it for, and whether one of your phones or trunks uses it. A stranger is looked up now.", null, check, found),
    section("!", "", "Threat check", "This server looks up strangers that were blocked or keep connecting, and puts it in the report and the alert. Only strangers are looked up, never your phones, trunks or people.", null, keySpot),
    section("\u2699", "", "Alerts", "They go where your phone and trunk alerts go: see Alerts.", null, options));
}
// Watch list: which phones raise an alert and how long a phone may be gone before it does.
function watchListCard() {
  const body = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const card = section("\u260E", "", "Watch list", "The server checks the PBX and alerts you when a phone loses its registration or a trunk goes down. Choose where alerts go, which phones count and how long a phone may be gone first.", null, body);
  let phones = 0;
  api("/watch-list").then((answer) => { phones = answer.phones || 0; draw(answer.watchList); }).catch((error) => body.replaceChildren(note("bad", error.message)));
  function draw(list) {
    const spot = h("div", { className: "stack" });
    const radio = (value, text) => { const input = h("input", { type: "radio", name: "wl-phones", id: "r" + ++ids, checked: list.phones === value }); return { input, value, row: h("label", { className: "check", htmlFor: input.id }, input, " ", text) }; };
    const choices = [radio("all", "Every phone that was registered and is gone"), radio("listed", "Only the phones on the list below")];
    const sendRadio = (value, text) => { const input = h("input", { type: "radio", name: "wl-send", id: "r" + ++ids, checked: (list.sendTo || "phone") === value }); return { input, value, row: h("label", { className: "check", htmlFor: input.id }, input, " ", text) }; };
    const sends = [sendRadio("phone", "Phone app"), sendRadio("email", "Email"), sendRadio("both", "Phone app and email")];
    const speedRadio = (value, text) => { const input = h("input", { type: "radio", name: "wl-speed", id: "r" + ++ids, checked: (list.speed || "normal") === value }); return { input, value, row: h("label", { className: "check", htmlFor: input.id }, input, " ", text) }; };
    const speeds = [speedRadio("normal", "Normal: 1 to 2 minutes"), speedRadio("fast", "Fast: 10 to 40 seconds")];
    const zone = list.quiet?.zone || Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
    const quietOn = h("input", { type: "checkbox", id: "r" + ++ids, checked: Boolean(list.quiet) });
    const quietFrom = field("From", { type: "time", value: list.quiet?.from || "23:55" }), quietTo = field("To", { type: "time", value: list.quiet?.to || "00:10" });
    const quietTimes = h("div", { className: "row", hidden: !quietOn.checked }, quietFrom.box, quietTo.box);
    quietOn.addEventListener("change", () => { quietTimes.hidden = !quietOn.checked; });
    const phoneNote = phones ? note("good", `Notifications are on for ${phones} phone${phones === 1 ? "" : "s"} signed in as you.`) : note("bad", "No phone has notifications on yet. Open the Phone app page on your phone, turn on notifications, and send a test.");
    const wait = field("Wait before the alert (minutes)", { type: "number", min: 0, max: 1440, value: String(list.wait) }, "0 means as soon as the speed above allows. Each minute here is added time to come back, for example after a restart. A phone that goes off every night can wait longer, so you are only told when it stays down.");
    const take = () => { list.sendTo = sends.find((choice) => choice.input.checked)?.value || "phone"; list.phones = choices.find((choice) => choice.input.checked)?.value || "all"; list.wait = Number(wait.input.value) || 0; list.speed = speeds.find((choice) => choice.input.checked)?.value || "normal"; list.quiet = quietOn.checked ? { from: quietFrom.input.value, to: quietTo.input.value, zone } : null; };
    // One list with a form under it to add a phone. withWait: the list can give a phone its own wait.
    const listBox = (key, title, hint, withWait) => {
      const tenant = field("Tenant", { placeholder: "name.example.com, or * for all", autocomplete: "off" });
      const ext = field("Extension", { placeholder: "2039", autocomplete: "off" });
      const own = withWait && field("Own wait (minutes)", { type: "number", min: 0, max: 1440, placeholder: "optional" });
      const add = h("button", { type: "button" }, "Add");
      add.addEventListener("click", () => { take(); const row = { domain: tenant.input.value.trim(), extension: ext.input.value.trim() }; if (own && own.input.value !== "") row.wait = Number(own.input.value); if (!row.domain || !row.extension) return spot.replaceChildren(note("bad", "Enter the tenant and the extension.")); list[key] = [...list[key], row]; draw(list); });
      const rows = list[key].map((row, index) => { const out = h("button", { type: "button", className: "small" }, "Remove"); out.addEventListener("click", () => { take(); list[key] = list[key].filter((_, at) => at !== index); draw(list); }); return h("li", { className: "row" }, h("span", { className: "grow" }, `Extension ${row.extension} on ${row.domain === "*" ? "every tenant" : row.domain}${row.wait !== undefined ? `, waits ${row.wait} min` : ""}`), out); });
      return h("div", { className: "stack" }, h("b", {}, title), h("div", { className: "hint" }, hint), rows.length ? h("ul", { className: "perms" }, rows) : h("p", { className: "muted small" }, "None yet."), h("div", { className: "row" }, tenant.box, ext.box, ...(own ? [own.box] : []), h("div", {}, add)));
    };
    const save = h("button", { type: "button", className: "main" }, "Save");
    save.addEventListener("click", () => run(save, spot, "Saving\u2026", async () => { take(); const answer = await sure("/watch-list", { sendTo: list.sendTo, speed: list.speed, quiet: list.quiet, phones: list.phones, wait: list.wait, listed: list.listed, ignored: list.ignored }); draw(answer.watchList); body.prepend(note("good", "Saved. The next check uses it.")); }));
    body.replaceChildren(
      h("div", { className: "stack" }, h("b", {}, "Send alerts to"), sends.map((choice) => choice.row), phoneNote),
      h("div", { className: "stack" }, h("b", {}, "How fast"), speeds.map((choice) => choice.row), h("div", { className: "hint" }, "Counted from when the PBX loses the phone. Fast reads the PBX twice as often, and also reports phones that are only restarting. Trunks take about a minute on Fast.")),
      h("div", { className: "stack" }, h("b", {}, "Quiet time"), h("label", { className: "check", htmlFor: quietOn.id }, quietOn, " ", "Hold phone and trunk alerts at a set time every day"), quietTimes, h("div", { className: "hint" }, `For a nightly restart. What is still down when it ends is reported then. Times are ${zone.replace(/_/g, " ")}.`)),
      h("div", { className: "stack" }, h("b", {}, "Alert for"), choices.map((choice) => choice.row)),
      h("div", { className: "row" }, wait.box),
      listBox("listed", "Phones that must stay up", "The phones you care about most. Each can have its own wait.", true),
      listBox("ignored", "Never alert for these", "Phones that come and go on their own, such as one that is switched off every night.", false),
      note("note", "Saving asks for your passkey or password, because it can switch alerts off for a phone. AI apps can read this list but cannot change it. The phone list does not change trunk and call quality alerts, but they go to the same place."),
      h("div", { className: "perm-act" }, save), spot,
      h("p", { className: "muted small" }, list.summary));
  }
  return card;
}
// Where a person approves or denies what an AI app asked for.
let approvalTimer = 0;
async function approvalPage(mine) {
  clearTimeout(approvalTimer);
  const first = location.hash.slice(1);
  const data = await api("/approvals" + (first ? "?id=" + encodeURIComponent(first) : ""));
  if (!data.admin || mine !== visit) return;
  let decided = false;
  const again = () => { approvalTimer = setTimeout(async () => {
    if (document.querySelector("dialog[open]") || main.querySelector("button:disabled")) return again();
    try {
      const next = await api("/approvals");
      if (mine !== visit || decided) return;
      if (next.changes !== data.changes || next.waiting.map((item) => item.id).join() !== data.waiting.map((item) => item.id).join()) return await approvalPage(mine);
      paintFrame(next);
    } catch (error) { if (mine !== visit) return; if (error.status === 401) return start(); }
    again();
  }, 3000); };
  const done = async (yes, item, applying) => {
    if (mine !== visit) return;
    decided = true; clearTimeout(approvalTimer);
    history.replaceState(null, "", "/approve"); drawnAt = location.href;
    const rest = { ...data, waiting: data.waiting.filter((other) => other.id !== item.id) };
    const back = () => to("approvals", { className: "button" }, "See other requests"), tell = (head, text, ...more) => { if (mine === visit) frame("approvals", rest, pageTitle(head, text), ...more, back()); };
    if (!yes) return tell("Denied", "Nothing was changed.");
    if (!applying) return tell("Approved", `Go back to ${item.app || "your AI app"} and say \u201cI approved it\u201d. The approval works once, for the next 5 minutes.`);
    tell("Approved. Applying it now\u2026", "You don\u2019t need to go back to your AI app. It will read the result by itself.");
    // Wait for the change to finish, then show what happened.
    for (let tries = 0; tries < 60; tries++) {
      await new Promise((wait) => setTimeout(wait, 1500));
      if (mine !== visit) return;
      let next; try { next = await api("/approvals?id=" + encodeURIComponent(item.id)); } catch (error) { if (error.status === 401) return start(); continue; }
      rest.waiting = next.waiting; rest.freeMode = next.freeMode;
      if (next.state === "done") return tell(next.failed ? "It did not go through" : "Done", next.failed ? "Nothing may have changed. Check the details below before trying again." : "The change was applied. Your AI app will report the same result.", ...(next.result ? [h("pre", { className: "scroll" }, next.result)] : []));
      if (next.state === "gone") break;
    }
    tell("Still working, or finished", `Ask ${item.app || "your AI app"} for the result, or check the PBX.`);
  };
  const list = data.waiting.sort((a, b) => (b.id === first) - (a.id === first));
  const old = { approved: "This was already approved.", denied: "This was already denied. Nothing was changed.", expired: "This request has expired. Nothing was changed.", gone: "This request is finished or has expired." }[data.state];
  frame("approvals", data, pageTitle(PAGES.approvals, list.length ? "Only approve what you asked for yourself." : null, "approvals"),
    old && first && note("note", old), list.map((item) => requestCard(item, done)),
    !list.length && h("section", { className: "card stack" }, h("div", {}, h("h2", {}, "Nothing to approve"), h("p", { className: "muted" }, data.changes ? "When an AI app asks for a change, it shows up here." : "AI apps can only look things up, so they can\u2019t ask for changes.")), !data.changes && h("div", {}, to("permissions", { className: "button" }, "Change permissions"))));
  again();
}
const NAMES = { cfa: "Forward all calls to", cfb: "Forward to when busy", ani: "Outgoing caller ID", e911: "Emergency number" };
function requestCard(item, done) {
  const { view } = item, spot = h("div", { className: "stack" }), hidden = (text) => text === "[REDACTED]" ? "(hidden)" : text === "" ? "(empty)" : text;
  const decide = (yes) => async () => { const answer = await sure("/approvals/decide", { id: item.id, seal: item.seal, yes }); done(yes, item, Boolean(answer?.applying)); };
  const approve = h("button", { type: "button", className: "main" }, "Approve"), deny = h("button", { type: "button" }, "Deny");
  approve.addEventListener("click", () => run(approve, spot, "Confirming\u2026", decide(true)));
  deny.addEventListener("click", () => run(deny, spot, "Denying\u2026", decide(false)));
  const minutes = Math.max(1, Math.round((item.until - Date.now() / 1000) / 60));
  return h("section", { className: "card stack" }, h("div", {}, h("h2", {}, view.title), h("p", { className: "muted" }, view.where)),
    view.careful && note("warn", h("b", {}, "Check this one carefully. "), "It can affect calls, logins, cost or service."),
    view.about && h("p", {}, view.about),
    view.rows.length ? h("div", { className: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Setting"), view.rows.some((row) => "before" in row) && h("th", {}, "Now"), h("th", {}, "New"))),
      h("tbody", {}, view.rows.map((row) => h("tr", {}, h("td", {}, NAMES[row.name] ? `${NAMES[row.name]} (${row.name})` : row.name, " ", row.careful && h("span", { className: "flag" }, "Check")), view.rows.some((other) => "before" in other) && h("td", {}, "before" in row ? hidden(row.before) : "\u2013"), h("td", {}, h("b", {}, hidden(row.after)))))))) : null,
    view.allowedBy?.length > 0 && h("p", { className: "muted small allowed" }, "Allowed by: ", view.allowedBy.flatMap((sw, i) => [i ? ", " : "", h("b", {}, sw.title), sw.on ? ` (turned on by ${sw.by}${sw.until ? `, until ${whenText(sw.until)}` : ""})` : " (now off, so this can\u2019t run)"])),
    view.reason && h("p", { className: "muted" }, `The AI\u2019s reason, in its own words: \u201c${view.reason}\u201d`),
    h("p", { className: "muted" }, `Asked by ${item.app || "an AI app"}, signed in as ${item.who}. Expires in about ${minutes} minute${minutes === 1 ? "" : "s"}.`),
    spot, h("div", { className: "row" }, approve, deny));
}
// --- Calls: every call of a tenant, and one call with everything the PBX wrote down about it ---
const callUrl = (domain, call) => "/setup/calls?" + new URLSearchParams({ domain, ...(call ? { call } : {}) });
const lasted = (s) => { const n = Math.round(s); return n < 60 ? `${n} s` : n < 3600 ? `${Math.floor(n / 60)} min${n % 60 ? ` ${n % 60} s` : ""}` : `${Math.floor(n / 3600)} h${Math.floor((n % 3600) / 60) ? ` ${Math.floor((n % 3600) / 60)} min` : ""}`; };
const clockOf = (s) => new Date(s * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" });
const nameOf = (who) => who.name || who.number || "Unknown";
function saveFile(content, name) {
  const url = URL.createObjectURL(content), link = h("a", { href: url, download: name });
  document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 60000);
}
function copyButton(label, value) {
  const button = h("button", { type: "button" }, label);
  button.addEventListener("click", async () => { try { await navigator.clipboard.writeText(value()); button.textContent = "Copied"; } catch { button.textContent = "Could not copy"; } setTimeout(() => { button.textContent = label; }, 2000); });
  return button;
}
async function callsPage(mine) {
  const ask = new URLSearchParams(location.search), wanted = ask.get("call") || "";
  let last = ""; try { last = localStorage.getItem("vodia-tenant") || ""; } catch {}
  const load = (domain, page) => api("/calls?" + new URLSearchParams({ domain, page }));
  const around = api("/approvals"); around.catch(() => {});
  // Keeps the menu's badge and the red bar right while this page is open.
  const keep = () => { watch = setTimeout(async () => {
    if (!document.hidden) { const next = await api("/approvals").catch((error) => error); if (mine !== visit) return; if (next.status === 401) return start(); if (next.waiting) paintFrame(next); }
    keep();
  }, 15000); };
  let data;
  try {
    if (wanted) data = await api("/calls/one?" + new URLSearchParams({ domain: ask.get("domain") || last, call: wanted }));
    else try { data = await load(ask.get("domain") || last, 1); } catch (error) { if (error.status !== 404 || !last || ask.get("domain")) throw error; data = await load("", 1); }
  } catch (error) {
    // The PBX did not answer: say so inside the page, so the menu stays.
    if (error.status === 401) throw error;
    const who = await around;
    if (mine !== visit) return;
    frame("calls", who, pageTitle(PAGES.calls, null, "calls"), h("section", { className: "card stack" }, note("bad", error.message),
      h("div", { className: "row" }, h("button", { type: "button", onclick: () => openPage({ moved: true }) }, "Try again"), wanted && to("calls", { className: "button", href: callUrl(ask.get("domain") || "") }, "All calls"))));
    return keep();
  }
  const who = await around;
  if (!data.admin || mine !== visit) return;
  frame("calls", who, ...(wanted ? oneCall(data) : callList(data, load)));
  keep();
}
function callList(data, load) {
  const choose = async (domain) => { try { localStorage.setItem("vodia-tenant", domain); } catch {} history.replaceState(null, "", callUrl(domain)); await openPage(); };
  const pick = h("select", { "aria-label": "Tenant", onchange: (event) => choose(event.target.value) }, data.domains.map((name) => h("option", { value: name, selected: name === data.domain }, name)));
  const show = h("select", { "aria-label": "Show" }, ...[["", "All calls"], ["missed", "Not answered"], ["pcap", "With a capture"]].map(([id, name]) => h("option", { value: id }, name)));
  const find = h("input", { type: "search", placeholder: "Search: a name, number or trunk\u2026", "aria-label": "Search calls" });
  const list = h("ul", { className: "people calls" }), none = h("p", { className: "muted" }), spot = h("div", { className: "stack" }), older = h("button", { type: "button", hidden: !data.more }, "Look further back");
  const person = (text) => { const found = /^"?([^"<]*?)"?\s*<sips?:([^@>;]+)/.exec(text); if (!found) return text || "Unknown"; const [, name, number] = found; return !name || name === number || number.startsWith("+") ? name || number : `${name} (${number})`; };
  // The PBX often gives only the number of who was called. The name is known when that number called someone too.
  const names = new Map(), label = (text) => { const shown = person(text); return names.has(shown) ? `${names.get(shown)} (${shown})` : shown; };
  const draw = () => {
    const words = find.value.trim().toLowerCase();
    for (const { from } of data.calls) { const [, name, number] = /^"?([^"<]*?)"?\s*<sips?:([^@>;]+)/.exec(from) || []; if (name && name !== number && !number.startsWith("+")) names.set(number, name); }
    const rows = data.calls.filter((call) => (!show.value || (show.value === "pcap" ? call.pcap : !call.answered)) && (!words || `${label(call.from)} ${label(call.to)} ${call.trunks.join(" ")} ${call.id}`.toLowerCase().includes(words)));
    list.replaceChildren(...rows.map((call) => h("li", {}, to("calls", { className: "call-link", href: callUrl(data.domain, call.id) },
      h("span", { className: "who" }, `${label(call.from)} \u2192 ${label(call.to)}`, h("span", { className: "when" }, [whenText(call.start * 1000), call.trunks.length && `through ${call.trunks.join(", ")}`, call.pcap && "has a capture"].filter(Boolean).join(" \u00b7 "))),
      h("span", { className: call.answered ? "" : "muted" }, call.answered ? lasted(call.talked) : "Not answered")))));
    none.textContent = rows.length ? (rows.length < data.calls.length ? `${rows.length} of the last ${data.read} calls.` : "") : data.read ? `None of the last ${data.read} calls fit.${show.value === "pcap" ? " Turn on PCAP recording for the extension or trunk in the PBX, then make a call." : ""}` : "No calls yet.";
    none.hidden = !none.textContent;
  };
  older.addEventListener("click", () => run(older, spot, "Looking\u2026", async () => { const next = await load(data.domain, data.page + 1); data = { ...next, read: data.read + next.read, calls: [...data.calls, ...next.calls] }; older.hidden = !next.more; draw(); }));
  show.addEventListener("change", draw); find.addEventListener("input", draw); draw();
  return [pageTitle(PAGES.calls, "Open a call to see what happened and how it sounded.", "calls"),
    h("section", { className: "card stack" }, h("div", { className: "row call-tools" }, h("div", {}, pick), h("div", {}, show), h("div", { className: "grow" }, find)), list, none, spot, h("div", { className: "row" }, older))];
}
// What a SIP message says, in plain words.
function sipWords(message) {
  const code = Number((/^SIP\/2\.0 (\d{3})/.exec(message.line) || [])[1]), method = message.line.split(" ")[0];
  if (!code) return { INVITE: "Starts or changes the call", ACK: "Got the answer", BYE: "Hangs up", CANCEL: "Stops ringing", PRACK: "Got the ringing", UPDATE: "Changes call details", REFER: "Transfers the call", INFO: "Sends extra information", OPTIONS: "Checks the connection", NOTIFY: "Sends a status" }[method] || "";
  if (code >= 300) return { 401: "Asks for the password", 407: "Asks for the password", 404: "Number not found", 408: "No answer in time", 480: "Not available", 486: "Busy", 487: "Stopped before the answer", 488: "No sound format in common", 403: "Refused", 603: "Declined" }[code] || (code < 400 ? "Try another address" : "Failed");
  return code === 180 ? "Ringing" : code === 183 ? "Sends sound before the answer" : code < 200 ? "Working on it" : { INVITE: "Answered", BYE: "Hang-up confirmed" }[message.method] || "OK";
}
function oneCall({ call, domain, id, pcap }) {
  const from = nameOf(call.from), to_ = nameOf(call.to), day = new Date(call.start * 1000).toLocaleString([], { weekday: "long", month: "long", day: "numeric", hour: "numeric", minute: "2-digit" });
  const word = (mos) => (mos >= 4 ? "good" : mos >= 3.6 ? "fair" : "poor"), full = (who) => (who.name && who.number ? `${who.name} (${who.number})` : nameOf(who));
  const legName = (leg) => full(leg), offset = (at) => { const s = Math.max(0, at); return `${String(Math.floor(s / 60)).padStart(2, "0")}:${(s % 60).toFixed(3).padStart(6, "0")}`; };
  const summary = call.answered ? `Answered after ${lasted(call.waited)}. They talked for ${lasted(call.talked)}.` : `Not answered. It ended after ${lasted(call.waited)}.`;
  const sound = call.mos ? ` The sound was ${call.bad ? "poor" : word(call.mos)} (MOS ${call.mos.toFixed(1)} out of 5).` : "";
  // Overview: the steps, then each phone.
  const step = (at, title, ...more) => h("li", {}, h("span", { className: "step-time" }, at ? clockOf(at) : ""), h("div", {}, h("b", {}, title), ...more.filter(Boolean).map((line) => h("div", { className: "muted" }, line))));
  const steps = h("ol", { className: "timeline" }, step(call.start, `${from} starts the call`, `to ${full(call.to)}`), ...call.steps.map((one) => {
    const who = one.name || one.number || "The PBX", parts = [one.menu >= 1 && `In a menu for ${lasted(one.menu)}`, one.wait >= 1 && `Waited ${lasted(one.wait)}`, one.ring >= 1 && `Rang ${lasted(one.ring)}`, one.talk && `Talked ${lasted(one.talk)}`, one.hold >= 1 && `On hold ${lasted(one.hold)}`].filter(Boolean);
    // The caller's own step only says something when it took time.
    return one.caller ? parts.length && step(one.at, `${who}\u2019s side`, ...parts) : step(one.at, `${who}${one.name && one.number ? ` (${one.number})` : ""}`, ...(parts.length ? parts : ["Less than a second"]));
  }).filter(Boolean), call.end && step(call.end, call.hungUp ? `${call.hungUp} hangs up` : "The call ends"));
  const facts = (rows) => h("dl", { className: "facts" }, rows.filter(([, value]) => value !== null && value !== undefined && value !== "").map(([name, value]) => h("div", {}, h("dt", {}, name), h("dd", {}, value))));
  const phones = call.legs.map((leg) => { const q = leg.quality; return h("section", { className: "card stack" }, h("div", { className: "row leg-head" }, h("h2", {}, legName(leg)), h("span", { className: "muted" }, q?.mos ? `MOS ${q.mos.toFixed(1)}, ${q.bad ? "poor" : word(q.mos)}` : "No quality report")),
    q?.bad && note("bad", `This side sounded bad: ${q.why.join(", ")}.`),
    facts([["Phone or carrier", leg.device], ["Talked", leg.talked ? lasted(leg.talked) : "Not answered"], ["Sound format", leg.codec], ["Lost sound", q && q.lossPct !== null ? `${q.lossPct}%` : ""], ["Uneven sound (jitter)", q && q.jitterMs !== null ? `${q.jitterMs} ms` : ""], ["Delay, there and back", q && q.rttMs !== null ? `${q.rttMs} ms` : ""], ["Packets received", leg.packets?.toLocaleString()], ["Signaling address", leg.address], ["Sound address", leg.media], ["Call-ID", leg.callId]]), leg.number && h("div", {}, to("find", { className: "button", href: findUrl(domain, leg.number) }, "Compare with other phones"))); });
  const recordings = call.recordings.length > 0 && h("section", { className: "card stack" }, h("h2", {}, "Recordings"), h("p", { className: "muted" }, "Listen to them on the PBX, which keeps track of who played them."),
    h("ul", { className: "people" }, call.recordings.map((one) => h("li", {}, h("span", { className: "who" }, one.of || "Recording", h("span", { className: "when" }, [one.at && clockOf(one.at), one.file].filter(Boolean).join(" \u00b7 ")))))));
  const overview = [h("section", { className: "card stack" }, titled("h2", "What happened", "Steps of the call"), steps), ...phones, recordings].filter(Boolean);
  // SIP trace: one line per message. Open a line for its full text.
  const messageText = (m) => `${offset(m.at - call.start)}  ${m.from} -> ${m.to}  ${legName(call.legs[m.leg])}\n${m.raw}\n`;
  const tool = (placeholder, options, all) => [h("select", { "aria-label": all }, h("option", { value: "" }, all), options.map(([value, name]) => h("option", { value }, name))), h("input", { type: "search", placeholder, "aria-label": placeholder })];
  const [side, sipFind] = tool("Search in the messages\u2026", call.legs.map((leg, i) => [String(i), legName(leg)]), "Both sides"), sipList = h("div", { className: "sip" });
  let shownSip = [];
  const drawSip = () => {
    const words = sipFind.value.trim().toLowerCase();
    shownSip = call.messages.filter((m) => (!side.value || m.leg === Number(side.value)) && (!words || m.raw.toLowerCase().includes(words)));
    sipList.replaceChildren(...(shownSip.length ? shownSip.map((m) => { const name = nameOf(call.legs[m.leg]); return h("details", {}, h("summary", {}, h("span", { className: "mono muted" }, offset(m.at - call.start)), h("span", { className: "sip-who" }, m.sent === null ? name : m.sent ? `PBX \u2192 ${name}` : `${name} \u2192 PBX`), h("b", {}, m.line.replace(/^SIP\/2\.0 /, "").replace(/ sips?:.*$/, "")), h("span", { className: "muted" }, m.line.endsWith(sipWords(m)) ? "" : sipWords(m))), h("pre", {}, `${m.from} \u2192 ${m.to}\n\n${m.raw}`)); }) : [h("p", { className: "muted" }, call.messages.length ? "No message fits." : "The PBX kept no SIP messages for this call.")]));
  };
  side.addEventListener("change", drawSip); sipFind.addEventListener("input", drawSip); drawSip();
  const sip = [h("section", { className: "card stack" }, titled("h2", "SIP trace", "SIP trace"), call.messages.length > 0 && h("div", { className: "row call-tools" }, h("div", {}, side), h("div", { className: "grow" }, sipFind), copyButton("Copy", () => shownSip.map(messageText).join("\n"))), sipList)];
  // Event log: the line that repeats all through a recording is folded away.
  const kinds = [...new Set(call.events.map((line) => line.kind).filter(Boolean))].sort(), [kind, logFind] = tool("Search in the log\u2026", kinds.map((name) => [name, name]), "All types"), repeats = call.events.filter((line) => line.repeat).length;
  const every = h("input", { type: "checkbox" }), logList = h("div", {});
  let shownLog = [];
  const drawLog = () => {
    const words = logFind.value.trim().toLowerCase();
    shownLog = call.events.filter((line) => (every.checked || !line.repeat) && (!kind.value || line.kind === kind.value) && (!words || line.text.toLowerCase().includes(words)));
    logList.replaceChildren(shownLog.length ? h("div", { className: "scroll" }, h("table", { className: "log" }, h("thead", {}, h("tr", {}, ["Time", "Event", "Type", "Level"].map((name) => h("th", { scope: "col" }, name)))), h("tbody", {}, shownLog.map((line) => h("tr", {}, h("td", { className: "mono" }, offset(line.at)), h("td", {}, line.text), h("td", {}, line.kind), h("td", {}, line.level ?? "")))))) : h("p", { className: "muted" }, call.events.length ? "No line fits." : "The PBX kept no log for this call."));
  };
  for (const control of [kind, every]) control.addEventListener("change", drawLog); logFind.addEventListener("input", drawLog); drawLog();
  const logText = (line) => `${offset(line.at)}  ${line.kind.padEnd(6)} ${line.level ?? ""}  ${line.text}`;
  const log = [h("section", { className: "card stack" }, titled("h2", "Event log", "Event log"), call.events.length > 0 && h("div", { className: "row call-tools" }, h("div", {}, kind), h("div", { className: "grow" }, logFind), copyButton("Copy", () => shownLog.map(logText).join("\n"))),
    repeats > 0 && h("label", { className: "check" }, every, ` Also show ${repeats.toLocaleString()} lines that only repeat`), logList)];
  // The tabs.
  const TABS = [["Overview", overview], ["SIP trace", sip], ["Event log", log]], panel = h("div", { role: "tabpanel", id: "call-panel", tabIndex: -1 });
  const open = (n, focus) => { tabs.forEach((tab, i) => { tab.setAttribute("aria-selected", String(i === n)); tab.tabIndex = i === n ? 0 : -1; }); panel.setAttribute("aria-label", TABS[n][0]); panel.replaceChildren(...TABS[n][1]); if (focus) tabs[n].focus(); };
  const tabs = TABS.map(([name], i) => h("button", { type: "button", role: "tab", "aria-controls": "call-panel", onclick: () => open(i), onkeydown: (event) => { const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key]; if (move) { event.preventDefault(); open((i + move + TABS.length) % TABS.length, true); } } }, name));
  open(0);
  // What leaves the page: a question for the AI app, a report, the capture.
  const report = () => [`Call ${id} on ${domain}`, `${full(call.from)} to ${full(call.to)}`, day, summary + sound, call.hungUp ? `${call.hungUp} hung up.` : "", "", ...call.legs.flatMap((leg) => [`${legName(leg)}: ${leg.device || "unknown device"}, ${leg.address}, ${leg.codec || "no sound format"}, talked ${lasted(leg.talked)}`, leg.quality ? `  MOS ${leg.quality.mos ?? "none"}, lost ${leg.quality.lossPct ?? "?"}%, jitter ${leg.quality.jitterMs ?? "?"} ms, delay ${leg.quality.rttMs ?? "?"} ms` : "  No quality report"]), "", "SIP TRACE", "", ...call.messages.map(messageText), "EVENT LOG", "", ...call.events.filter((line) => !line.repeat).map(logText), repeats ? `(${repeats} repeated lines left out)` : ""].join("\n");
  const spot = h("div", { className: "stack" }), capture = pcap && h("button", { type: "button" }, "Download capture");
  if (capture) capture.addEventListener("click", () => run(capture, spot, "Downloading\u2026", async () => {
    const reply = await fetch("/setup-api/captures/file?" + new URLSearchParams({ domain, call: id })).catch(() => { throw new Error("The server did not answer. Try again."); });
    if (!reply.ok) throw Object.assign(new Error((await reply.json().catch(() => ({}))).error || "The file could not be downloaded. Try again."), { status: reply.status });
    saveFile(await reply.blob(), `call-${id}.pcap`); spot.replaceChildren(note("good", "Saved. Open it with Wireshark. It can include the sound of the call."));
  }));
  return [h("nav", { "aria-label": "Breadcrumb", className: "crumbs" }, to("calls", { href: callUrl(domain) }, "\u2039 All calls")),
    pageTitle(`${from} \u2192 ${to_}`, `${day}. ${summary}${sound}`),
    h("div", { className: "row call-actions" }, copyButton("Copy a question for your AI app", () => `Use the Vodia MCP to look at call ${id} on tenant ${domain} (${from} to ${to_}, ${day}). Tell me in plain words what happened, whether anything went wrong, and what to do about it.`),
      h("button", { type: "button", onclick: () => saveFile(new Blob([report()], { type: "text/plain" }), `call-${id}.txt`) }, "Download report"), capture), spot,
    call.cut && note("note", "This call has a very long log. Only the first part is shown."),
    h("div", { className: "tabs", role: "tablist", "aria-label": "Parts of this call" }, tabs), panel,
    h("p", { className: "muted small" }, "Passwords, encryption keys and pressed keys are hidden. Phone numbers and addresses are not, so share a report only with people who need it.")];
}
async function joinPage(token) {
  top_.replaceChildren();
  let invite;
  try { invite = await api("/join/check", { token }); } catch (error) { return show(true, title("This link doesn\u2019t work", error.message), h("a", { className: "button", href: "/setup" }, "Go to sign in")); }
  const options = await api("/options").catch(() => ({}));
  const join = invite.kind === "invite", password = field(join ? "Choose a password" : "New password", { type: "password", autocomplete: "new-password", minLength: 12, required: true }, "At least 12 characters.");
  show(true, title(invite.owner ? "Welcome to Vodia MCP" : join ? "Join Vodia MCP" : "Choose a new password", join ? invite.owner ? "Create the first administrator account. Next you connect your PBX." : `${invite.from} invited you to use your phone system through Claude, ChatGPT, Codex or Grok.` : "You will need to reconnect your AI apps afterwards."),
    h("div", { className: "card" }, form([h("div", {}, h("div", { className: "muted" }, "Your email"), h("div", {}, invite.email)), password.box], join ? "Create my account" : "Save password", "Saving\u2026", async () => {
      try { await api("/join/accept", { token, password: password.input.value }); }
      catch (error) { if (error.reason !== "code") throw error; history.replaceState(null, "", "/setup"); return codeStep(error.data); }
      history.replaceState(null, "", "/setup"); await start();
    }), join && otherWays(options, { token }, false)));
  password.input.focus();
}
async function start() {
  const mine = newVisit();
  drawnAt = location.href;
  const token = location.pathname.startsWith("/join") ? location.hash.slice(1) : "";
  if (token) return joinPage(token);
  const pair = location.pathname === "/setup" ? new URLSearchParams(location.search).get("pair") : null;
  try {
    const who = await api("/me");
    if (mine !== visit) return;
    PhoneApp.check(who.signIn?.phones);
    if (pair && /^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(pair)) return pairHerePage(pair);
    if (who.admin) await openPage(); else personPage(who);
  } catch (error) { if (mine === visit) pageProblem(error); }
}
start();
