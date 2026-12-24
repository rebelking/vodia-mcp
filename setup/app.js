const main = document.getElementById("main"), top_ = document.getElementById("top");
let csrf = "";

function updateCard(state) {
  const parts = String(state.build || "").split(" "), when = parts[1] ? new Date(parts[1]) : null;
  const ok = when && !isNaN(when), fresh = ok && Date.now() - when.getTime() < 86400000;
  const row = (k, v) => h("div", { style: "display:flex;justify-content:space-between;gap:8px;font-size:12px;margin-top:4px" }, h("span", { className: "muted", style: "font-size:12px" }, k), h("span", {}, v));
  return h("div", { className: "update-card", style: "margin:14px 0 0;border:1px solid var(--line,#ddd);border-radius:12px;padding:10px 12px" },
    h("div", { style: "background:" + (fresh ? "var(--ok-bg,#e6f4ea)" : "var(--bg,#f4f4f4)") + ";color:" + (fresh ? "var(--ok,#1e6b34)" : "inherit") + ";border-radius:8px;padding:6px 10px;font-size:13px;font-weight:600" }, fresh ? "Server was updated today" : "Server is running"),
    row("Version", state.version || ""), row("Branch", parts[0] || "unknown"), row("Built", ok ? when.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "unknown"),
    h("p", { className: "muted", style: "font-size:12px;margin:8px 0 0" }, "Just updated? Refresh the connector in your AI app, or start a new chat, so it sees the new tools."));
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
const show = (narrow, ...kids) => { main.className = narrow ? "narrow" : ""; document.body.className = narrow ? "door" : ""; main.replaceChildren(...kids.flat().filter(Boolean)); };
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
function signedIn(who) {
  top_.replaceChildren(h("span", { className: "muted" }, who.email), h("button", { className: "link", type: "button", onclick: async () => { try { await api("/logout", {}); } catch {} csrf = ""; start(); } }, "Sign out"));
}
function section(badge, kind, name, text, right, ...body) {
  return h("section", { className: "card" }, h("div", { className: "head" }, h("div", { className: "badge " + kind, "aria-hidden": "true" }, badge),
    h("div", { className: "text" }, h("h2", {}, name), h("p", { className: "muted" }, text)), right), ...body);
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
      accounts[id] ? act("Disconnect", async () => { await api("/accounts/remove", { provider: id }); await start(); }) : act(`Connect ${name}`, () => VodiaSignIn.go(id, { link: true }))))];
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
let watch = null;
function watchSettings(state, link) {
  clearTimeout(watch);
  if (!state.server?.settingsRevision) return;
  const ends = (state.permissions || []).filter((item) => item.on && item.until).map((item) => item.until - Date.now() + 1500);
  const check = async () => {
    const busy = document.hidden || link || document.activeElement?.matches?.("input, select, textarea") || document.querySelector("button[disabled][aria-busy], .busy");
    if (!busy) {
      try {
        const next = await api("/state");
        if (newBuild(next)) return;
        if (next.server?.settingsRevision !== state.server.settingsRevision || next.waiting !== state.waiting || next.changes !== state.changes) return setupPage(next);
      } catch {}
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
function setupPage(state, link) {
  if (!link && newBuild(state)) return;
  signedIn(state);
  watchSettings(state, link);
  const { pbx } = state, ready = pbx.ok, refresh = async () => setupPage(await api("/state"));
  const showLink = async (result) => setupPage(await api("/state"), result);
  let pbxCard;
  if (ready) {
    const host = pbx.address.replace("https://", "");
    const change = h("button", { type: "button", onclick: () => pbxCard.replaceWith(pbxCard = section("1", "now", "Your PBX", "We test the new login before saving it.", null, pbxForm(pbx, h("button", { type: "button", onclick: refresh }, "Cancel")))) }, "Change login");
    pbxCard = section("\u2713", "ok", "Your PBX", `${host} accepted the login.`, change);
  } else pbxCard = section(pbx.reason ? "!" : "1", pbx.reason ? "bad" : "now", "Your PBX", pbx.message || "Use your system administrator login.", null, pbx.reason === "refused" && h("div", { className: "stack" }, apiHelp()), pbxForm(pbx));
  const email = field("Email", { type: "email", required: true, placeholder: "name@company.com" }), roleId = "r" + ++ids;
  const role = h("select", { id: roleId }, h("option", { value: "viewer" }, "Look things up"), h("option", { value: "admin" }, "Make changes"));
  const people = [note("note", h("b", {}, "Invite your own team only. "), "Everyone here can see every tenant on this PBX."),
    link && note("good", h("p", {}, `Send this link to ${link.email}. It works once, for ${link.days} days, and is only shown now.`)), link && copyBox(link.link, "Link to send", "Copy link"),
    form([h("div", { className: "row" }, email.box, h("div", {}, h("label", { htmlFor: roleId }, "They can"), role))], "Create invite link", "Creating\u2026", async () => showLink(await sure("/invites", { email: email.input.value, role: role.value }))),
    peopleList(state, refresh, showLink)];
  const heading = title(ready ? (state.apps.length ? "Everything is connected" : "Your PBX is connected") : "Set up Vodia MCP", ready ? "Pick a part on the left." : "Three parts, all on this page. Start with your PBX.");
  if (!ready) {
    return show(false, heading, pbxCard,
      section("2", "", "Your AI apps", "Claude, ChatGPT, Codex or Grok. Opens when the PBX is connected."),
      workFreely(state, refresh),
      changesCard(state, refresh),
      section("3", "", "People", "Invite your team. Opens when the PBX is connected."),
      mySignIn(state), teamSignIn(state.sso),
      h("p", { className: "muted" }, h("a", { href: "/admin-connections/" }, "AWS, Microsoft 365 and Cloudflare settings")));
  }
  // Once the PBX is connected the page has a left menu: one part of the settings at a time.
  const pages = [
    ["pbx", "Your PBX", () => [pbxCard]],
    ["apps", "AI apps", () => [section(state.apps.length ? "\u2713" : "2", state.apps.length ? "ok" : "now", "Your AI apps", state.apps.length ? `You connected ${appNames(state)}. You can use more than one.` : "Choose the one you use. You can add more later.", null, h("div", { className: "stack" }, appPicker(state)))]],
    ["changes", "Changes and approvals", () => [workFreely(state, refresh), changesCard(state, refresh), state.changes && permissionsCard(state, refresh)]],
    ["history", "History", () => [historyCard()]],
    ["email", "Email alerts", () => [emailCard()]],
    ["watch", "Watch list", () => [outagesCard(), watchListCard()]],
    ["people", "People", () => [section("3", "", "People", "Each person gets a link and chooses their own password.", null, h("div", { className: "stack" }, people))]],
    ["connections", "AWS, Microsoft, Cloudflare", () => [connectionsCard()]],
    ...(state.admin ? [["updates", "Updates", () => [updatesCard()]]] : []),
    ...(state.admin ? [["voice", "AI voice agents", () => [aiKeysCard()]]] : []),
    ...(state.admin ? [["certificates", "Certificates", () => [certificatesCard()]]] : []),
    ["phone", "Phone app", () => [phoneCard()]],
    ["feedback", "Request a feature or report a bug", () => [feedbackCard()]],
    ["signin", "My sign-in", () => [...(addPasskeyHint && /iPhone|iPad|Android/.test(navigator.userAgent) ? [note("good", PhoneApp.native ? "This phone is signed in. Turn on Face ID below so next time it's just a glance." : "This phone is signed in. Add a passkey below so next time it's just Face ID or your fingerprint.")] : []), mySignIn(state), pairPhoneCard(), teamSignIn(state.sso)]],
  ];
  const wanted = link ? "people" : location.hash.slice(1);
  const current = pages.find(([id]) => id === wanted) || pages[0];
  const open = (id) => async (event) => { event.preventDefault(); history.replaceState(null, "", "#" + id); setupPage(await api("/state")); };
  const entries = pages.map(([id, name]) => h("a", { href: "#" + id, className: "side-link", ...(id === current[0] ? { "aria-current": "page" } : {}), onclick: open(id) }, icon(id), h("span", {}, name)));
  // Inside the Vodia MCP phone app, a way back to its server picker.
  const inApp = /VodiaMCPApp/.test(navigator.userAgent), appHome = /iPhone|iPad/.test(navigator.userAgent) ? "capacitor://localhost/?switch" : "https://localhost/?switch";
  const outside = [["/pcap", "Call captures", "captures"], ...(inApp ? [[appHome, "Switch server", "connections"]] : [])].map(([href, name, pic]) => h("a", { href, className: "side-link" }, icon(pic), h("span", {}, name + " \u2197")));
  // The version sits at the top, next to the name.
  document.getElementById("version-chip")?.remove();
  document.querySelector(".brand")?.append(h("span", { id: "version-chip", className: "version-chip", title: state.build ? "Installed " + state.build.split(" ")[1] : "" }, "v" + (state.version || "") + ((state.build || "").split(" ")[0] ? " \u00b7 " + state.build.split(" ")[0] : "")));
  show(false, heading, h("div", { className: "layout" }, h("nav", { className: "side", "aria-label": "Settings" }, entries, h("hr", {}), outside, updateCard(state)), h("div", { className: "pane" }, current[2]())));
  main.className = "wide";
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
    const found = (seen) => [seen.problems.length ? note("bad", h("b", {}, "Don't use this one yet."), list(seen.problems)) : note("good", `Good for ${seen.domain}${seen.until ? ` until ${new Date(seen.until).toLocaleDateString()}` : ""}${seen.issuer ? `, from ${seen.issuer}` : ""}.`), seen.warnings.length && note("note", h("b", {}, "Good to know:"), list(seen.warnings))].filter(Boolean);
    const look = h("button", { type: "button" }, "Only check");
    look.addEventListener("click", () => run(look, box, "Checking\u2026", async () => box.replaceChildren(...found(await api("/certificates/check", await files())))));
    spot.replaceChildren(form([h("div", {}, h("label", { htmlFor: id }, "Tenant"), tenant), h("div", { className: "row" }, cert.box, key.box)], "Put it on the PBX", "Sending\u2026", async () => {
      box.replaceChildren();
      const done = await sure("/certificates", await files()); key.input.value = ""; cert.input.value = "";
      box.replaceChildren(note(done.live.good ? "good" : "note", done.live.good ? `Done. https://${done.domain} opens with a valid certificate.` : `The PBX took the certificate, but https://${done.domain} doesn't show it yet: ${done.live.problem}. Look again in a few minutes. The PBX may need a restart.`), ...(done.warnings.length ? [note("note", list(done.warnings))] : []));
    }, look), box);
  };
  api("/certificates").then(paint).catch((error) => spot.replaceChildren(note("bad", error.message)));
  return section("+", "", "Certificates", "Put a certificate you already have on the PBX, for example one made with certbot. The files are checked first: the right tenant, not expired, complete, and a key that belongs to it.", null,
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
  watch: '<path d="M6 9a6 6 0 0 1 12 0c0 6 2.5 7 2.5 7h-17S6 15 6 9"/><path d="M10 20a2.2 2.2 0 0 0 4 0"/>',
  pbx: '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 7h8M8 11h8M8 15h3"/><circle cx="16" cy="16" r="1.2"/>',
  apps: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M17.5 14v7M14 17.5h7"/>',
  certificates: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M7 8h6M7 11h4"/><circle cx="16" cy="14" r="3"/><path d="M14.5 16.5V21l1.5-1 1.5 1v-4.5"/>',
  changes: '<path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/>',
  people: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><circle cx="17" cy="9" r="2.5"/><path d="M17.5 14.5c2.2.3 3.6 2 4 4.5"/>',
  connections: '<path d="M7 18a4 4 0 0 1-.6-8 6 6 0 0 1 11.5-1.5A4.5 4.5 0 0 1 17.5 18z"/><path d="M12 11v5M9.5 13.5L12 11l2.5 2.5"/>',
  updates: '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16"/><path d="M3 12a9 9 0 0 1 15.5-6.2L21 8"/><path d="M21 3v5h-5M3 21v-5h5"/>',
  feedback: '<path d="M4 5h16v11H9l-5 4z"/><path d="M12 8v3M12 13.5v.01"/>',
  phone: '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10.5 18.5h3"/>',
  signin: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.3"/>',
  captures: '<path d="M3 12h3l2-6 4 12 3-9 2 3h4"/>',
  voice: '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3M9 21h6"/>',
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
// The switch that lets AI apps ask for changes, and the way to the requests.
// The one button most people need: let AI apps work without approval links for a while.
function workFreely(state, refresh) {
  const spot = h("div", { className: "stack" }), id = "w" + ++ids;
  const free = state.freeMode?.on;
  const timer = h("select", { id }, [[15, "15 minutes"], [60, "1 hour"], [240, "4 hours"], [480, "8 hours"]].map(([value, text]) => h("option", { value, selected: value === 60 }, `For ${text}`)));
  const go = h("button", { type: "button", className: "main" }, "Let AI work freely"), stop = h("button", { type: "button" }, "Turn off now");
  go.addEventListener("click", () => run(go, spot, "Saving\u2026", async () => { await sure("/work-freely", { on: true, minutes: Number(timer.value) }); await refresh(); }));
  stop.addEventListener("click", () => run(stop, spot, "Saving\u2026", async () => { await sure("/work-freely", { on: false }); await refresh(); }));
  const until = state.freeMode?.until ? ` until ${whenText(state.freeMode.until)}` : "";
  const names = { sensitive: "sensitive settings", deletes: "deletes", bigdeletes: "tenant deletes", system: "system and software updates" };
  const missing = Object.keys(names).filter((name) => free && !(state.freeMode.covers || []).includes(name)).map((name) => names[name]);
  return section(free ? "!" : "\u25B6", free ? "now" : "", free ? `AI is working freely${until}` : "Let AI work freely",
    free ? "Every change runs right away: no approval links and no cards, deletes and software updates included. A snapshot is taken before each delete, and everything is in History." + (missing.length ? ` Not covered by this server's settings: ${missing.join(", ")}.` : "") + " Only AWS changes still ask."
      : "One button for everything: everyday and sensitive changes, deletes, tenants, DNS, software updates and reboots run with no approval links and no cards for the time you pick. It turns itself off when the time is up. Updating or restarting this server doesn\u2019t change that.",
    free ? stop : h("div", { className: "perm-act" }, h("label", { htmlFor: id, className: "sr" }, "How long"), timer, go), spot);
}
function changesCard(state, refresh) {
  const spot = h("div", { className: "stack" }), on = state.changes;
  const flip = h("button", { type: "button" }, on ? "Turn off" : "Turn on");
  flip.addEventListener("click", () => run(flip, spot, "Saving\u2026", async () => { await sure("/changes", { on: !on }); await refresh(); }));
  return section(on ? "\u2713" : "\u2013", on ? "ok" : "", on ? "Changes are on" : "Changes are off", on ? (state.noAskChanges ? "AI apps can make everyday changes right away. Risky ones follow the switches below." : "AI apps can ask for a change. Nothing happens until you approve it.") : "AI apps can only look things up. Nobody\u2019s AI can change the PBX.", flip,
    h("div", { className: "stack" }, spot, on && h("p", { className: "muted small" }, "Everyday changes: creating accounts, names, buttons, DIDs and similar. Sensitive changes: call forwarding, trunks, dial plans, tenant settings and greetings."), on && goAheadChoice(state, spot, refresh),
      on && sensitiveRow(state, refresh),
      on && h("a", { className: "button" + (state.waiting ? " main" : ""), href: "/approve" }, state.waiting ? `${state.waiting} waiting for you` : "See requests")));
}
// One choice for everyday and sensitive changes: ask me first, or go ahead for a set time.
const GO_TIMERS = { 60: "1 hour", 1440: "1 day", 10080: "1 week" };
function goAheadChoice(state, spot, refresh) {
  const going = state.noAskChanges, id = "g" + ++ids;
  const timer = h("select", { id }, Object.entries(GO_TIMERS).map(([value, text]) => h("option", { value, selected: value === "60" }, `For ${text}`)), h("option", { value: "" }, "Until I turn it off"));
  const button = h("button", { type: "button", className: going ? "" : "main" }, going ? "Back to asking me" : "Let AI apps go ahead");
  button.addEventListener("click", () => run(button, spot, "Saving\u2026", async () => {
    await sure("/go-ahead", going ? { on: false } : { on: true, ...(timer.value ? { minutes: Number(timer.value) } : {}) });
    await refresh();
  }));
  return h("div", { className: "stack goahead" },
    h("div", { className: "perm-title" }, h("span", { className: "dot", "aria-hidden": "true" }), going ? "Go ahead" : "Ask me first"),
    h("p", { className: "muted" }, going
      ? `AI apps make these changes right away. Each one is logged, and you get a receipt of what changed. ${state.noAskChangesUntil ? `This lasts until ${whenText(state.noAskChangesUntil)}, then it asks again.` : "This stays on until you turn it off."}`
      : "AI apps show a card, and nothing happens until you approve it on the approval page."),
    h("div", { className: "perm-act" }, !going && h("div", {}, h("label", { htmlFor: id, className: "sr" }, "How long"), timer), button),
    !going && h("p", { className: "muted small" }, "Going ahead asks for your passkey or password once. It never covers the dangerous changes below."));
}
// Sensitive changes keep their own on/off, so forwarding and trunks stay blocked until you allow them.
function sensitiveRow(state, refresh) {
  const item = (state.permissions || []).find((one) => one.name === "sensitive");
  return item && h("div", { className: "stack" }, h("ul", { className: "perms" }, permRow(item, refresh, false)),
    h("p", { className: "muted small" }, item.on ? (item.noAsk ? "Go ahead covers these too, until the same time." : "These still ask you first.") : "These are blocked until you turn this on. Turning it on asks for your passkey or password."));
}
// "Ask me each time" for one kind of change. Off means the AI app does it without a link.
function askChoice(name, noAsk, spot, refresh) {
  const id = "a" + ++ids, box = h("input", { type: "checkbox", id, checked: !noAsk });
  box.addEventListener("change", () => run(box, spot, "Saving\u2026", async () => {
    try { await sure("/no-ask", { name, noAsk: !box.checked }); } catch (error) { box.checked = !box.checked; throw error; }
    await refresh();
  }));
  return h("div", { className: "ask" }, box, h("label", { htmlFor: id }, "Ask me on the approval page before each change",
    h("span", { className: "muted small" }, noAsk ? "Off: AI apps do these changes right away, without a link. Each one is still logged." : "Uncheck to let AI apps do these without asking. Needs your passkey or password.")));
}
// What AI apps may do: one switch per kind of risky change, with an optional timer.
const TIMER_NAMES = { 15: "15 minutes", 60: "1 hour", 240: "4 hours", 1440: "1 day" };
const whenText = (ms) => new Date(ms).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
function permRow(item, refresh, withAsk = true) {
    const spot = h("div", { className: "stack" }), id = "p" + ++ids;
    // One hour is the starting choice, so a switch does not stay on by accident. "Until I turn it off" is last.
    const timer = h("select", { id }, Object.entries(TIMER_NAMES).map(([value, text]) => h("option", { value, selected: value === "60" }, `For ${text}`)), h("option", { value: "" }, "Until I turn it off"));
    const flip = h("button", { type: "button", className: item.on ? "" : "main" }, item.on ? "Turn off" : "Turn on");
    flip.disabled = !item.on && !item.allowedByProfile;
    flip.addEventListener("click", () => run(flip, spot, "Saving\u2026", async () => {
      await sure("/permissions", item.on ? { name: item.name, on: false } : { name: item.name, on: true, ...(timer.value ? { minutes: Number(timer.value) } : {}) });
      await refresh();
    }));
    const status = item.on
      ? `On${item.until ? `, turns off ${whenText(item.until)}` : ""}. ${item.changedBy === "server settings" ? "Set by the server settings" : `Turned on by ${item.changedBy}${item.changedAt ? `, ${whenText(item.changedAt)}` : ""}`}.`
      : `Off${item.changedAt && item.changedBy !== "server settings" ? `. Turned off by ${item.changedBy}, ${whenText(item.changedAt)}` : ""}.`;
    return h("li", { className: "perm" + (item.on ? " is-on" : "") },
      h("div", { className: "perm-text" }, h("div", { className: "perm-title" }, h("span", { className: "dot", "aria-hidden": "true" }), item.title), h("p", { className: "muted" }, item.covers),
        h("p", { className: "perm-state" }, status),
        !item.allowedByProfile && h("p", { className: "muted small" }, `The server settings don\u2019t allow this. It needs VODIA_ADMIN_PROFILE=${item.profileNeeded}.`)),
      h("div", { className: "perm-act" }, !item.on && item.allowedByProfile && h("div", {}, h("label", { htmlFor: id, className: "sr" }, "How long"), timer), flip),
      withAsk && item.on && askChoice(item.name, item.noAsk, spot, refresh), spot);
  }
// One password for all three dangerous switches, with one short timer shared by them.
function allThree(state, refresh) {
  const danger = (state.permissions || []).filter((item) => item.name !== "sensitive"), spot = h("div", { className: "stack" }), id = "p" + ++ids;
  const anyOn = danger.some((item) => item.on), allowed = danger.every((item) => item.allowedByProfile);
  const timer = h("select", { id }, [[15, "15 minutes"], [60, "1 hour"], [240, "4 hours"]].map(([value, text]) => h("option", { value, selected: value === 60 }, `For ${text}`)));
  const on = h("button", { type: "button", className: "main" }, "Turn on all three"), off = h("button", { type: "button" }, "Turn all off");
  on.disabled = !allowed;
  on.addEventListener("click", () => run(on, spot, "Saving\u2026", async () => { await sure("/permissions-all", { on: true, minutes: Number(timer.value) }); await refresh(); }));
  off.addEventListener("click", () => run(off, spot, "Saving\u2026", async () => { await sure("/permissions-all", { on: false }); await refresh(); }));
  // The "Ask me on the approval page" boxes, all three together. Asking is the safe side, so it is instant.
  const allOn = danger.every((item) => item.on), askCount = danger.filter((item) => item.on && !item.noAsk).length;
  const askTimer = h("select", { id: id + "a" }, [[15, "15 minutes"], [60, "1 hour"], [120, "2 hours"], [240, "4 hours"]].map(([value, text]) => h("option", { value, selected: value === 60 }, `For ${text}`)));
  const askAll = h("button", { type: "button" }, "Ask me on all three"), stopAsk = h("button", { type: "button", className: "main" }, "Stop asking on all three");
  askAll.disabled = !danger.some((item) => item.on && item.noAsk); stopAsk.disabled = !allOn || askCount === 0;
  askAll.addEventListener("click", () => run(askAll, spot, "Saving\u2026", async () => { await sure("/no-ask-all", { noAsk: false }); await refresh(); }));
  stopAsk.addEventListener("click", () => run(stopAsk, spot, "Saving\u2026", async () => { await sure("/no-ask-all", { noAsk: true, minutes: Number(askTimer.value) }); await refresh(); }));
  const askText = !allOn ? "Turn all three on first to change how they ask." : askCount === 3 ? "Right now every delete and system change shows you an approval card." : askCount === 0 ? `Right now none of them ask you. They run right away and give you a receipt${danger[0].noAskUntil ? `. Asking comes back ${whenText(danger[0].noAskUntil)}` : ""}.` : `Right now ${askCount} of 3 ask you first.`;
  return h("div", { className: "stack" }, h("p", { className: "muted" }, "Doing a big clean-up? One password turns on all three, for the same short time."),
    h("div", { className: "perm-act" }, h("label", { htmlFor: id, className: "sr" }, "How long"), timer, on, anyOn && off),
    h("p", { className: "muted" }, h("b", {}, "Ask me on the approval page before each change. "), askText),
    h("div", { className: "perm-act" }, h("label", { htmlFor: id + "a", className: "sr" }, "How long to stop asking"), askTimer, stopAsk, askAll), spot);
}
// Email alerts: the administrator's own mail server, who gets the emails, and which alerts to send.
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
function outagesCard() {
  const list = h("div", { className: "stack" }, h("p", { className: "muted" }, "Loading\u2026"));
  const range = h("select", { "aria-label": "How far back" }, ...[[1, "Last 24 hours"], [7, "7 days"], [30, "30 days"], [90, "90 days"]].map(([n, name]) => h("option", { value: n }, name)));
  const show = h("select", { "aria-label": "Show" }, ...[["", "Everything"], ["phone", "Phones"], ["trunk", "Trunks"], ["quality", "Call quality"]].map(([id, name]) => h("option", { value: id }, name)));
  const KIND = { phone: "Phone", phones: "Phones", trunk: "Trunk", quality: "Call quality" };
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
function permissionsCard(state, refresh) {
  const rows = (state.permissions || []).filter((item) => item.name !== "sensitive").map((item) => permRow(item, refresh));
  return section("\u26BF", "", "Dangerous changes", "Deleting things and system-wide changes are always off until you turn one on. Each has its own switch and timer, and you choose whether you\u2019re asked before each change.", null,
    allThree(state, refresh),
    h("ul", { className: "perms" }, rows),
    note("note", h("b", {}, "Turning a switch on asks for your passkey or password. "), "Turning it off is instant. Use a timer for a one-off job, so the switch doesn\u2019t stay on by accident."),
    state.server && h("p", { className: "muted small" }, `Server ${state.server.serverInstance?.id || "?"}, settings revision ${state.server.settingsRevision || "?"}. Asking the AI app for its connector info shows the same two values. If they differ, it is connected to another server or an old copy.`));
}
// Where a person approves or denies what an AI app asked for.
let approvalTimer = 0;
async function approvalPage() {
  clearTimeout(approvalTimer);
  const first = location.hash.slice(1);
  const data = await api("/approvals" + (first ? "?id=" + encodeURIComponent(first) : ""));
  if (!data.admin) return;
  signedIn(data);
  const again = () => { approvalTimer = setTimeout(async () => { if (document.querySelector("dialog[open]") || main.querySelector("button:disabled")) return again(); try { const next = await api("/approvals"); if (next.changes !== data.changes || next.waiting.map((item) => item.id).join() !== data.waiting.map((item) => item.id).join()) return approvalPage(); } catch (error) { if (error.status === 401) return start(); } again(); }, 3000); };
  const done = async (yes, item, applying) => {
    history.replaceState(null, "", "/approve"); clearTimeout(approvalTimer);
    const back = h("a", { className: "button", href: "/approve" }, "See other requests");
    if (!yes) return show(true, title("Denied", "Nothing was changed."), back);
    if (!applying) return show(true, title("Approved", `Go back to ${item.app || "your AI app"} and say \u201cI approved it\u201d. The approval works once, for the next 5 minutes.`), back);
    show(true, title("Approved. Applying it now\u2026", "You don\u2019t need to go back to your AI app. It will read the result by itself."), back);
    // Wait for the change to finish, then show what happened.
    for (let tries = 0; tries < 60; tries++) {
      await new Promise((wait) => setTimeout(wait, 1500));
      let next; try { next = await api("/approvals?id=" + encodeURIComponent(item.id)); } catch (error) { if (error.status === 401) return start(); continue; }
      if (next.state === "done") return show(true, title(next.failed ? "It did not go through" : "Done", next.failed ? "Nothing may have changed. Check the details below before trying again." : "The change was applied. Your AI app will report the same result."), next.result && h("pre", { className: "scroll" }, next.result), back);
      if (next.state === "gone") break;
    }
    show(true, title("Still working, or finished", `Ask ${item.app || "your AI app"} for the result, or check the PBX.`), back);
  };
  const list = data.waiting.sort((a, b) => (b.id === first) - (a.id === first));
  const old = { approved: "This was already approved.", denied: "This was already denied. Nothing was changed.", expired: "This request has expired. Nothing was changed.", gone: "This request is finished or has expired." }[data.state];
  show(false, title(list.length ? "Approve this change?" : "Nothing to approve", !data.changes ? "Changes are turned off. AI apps can only look things up." : list.length ? "Only approve what you asked for yourself." : old || "When an AI app asks for a change, it shows up here."),
    list.length > 0 && old && first && note("note", old), list.map((item) => requestCard(item, done)), h("p", { className: "muted" }, h("a", { href: "/setup" }, "Back to setup")));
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
// Lists the calls that have a capture, and saves the chosen file on this computer.
async function capturePage() {
  const ask = new URLSearchParams(location.search), wanted = ask.get("call") || "";
  let last = ""; try { last = localStorage.getItem("vodia-tenant") || ""; } catch {}
  let data;
  const load = (domain, page) => api("/captures?" + new URLSearchParams({ domain, page }));
  try { data = await load(ask.get("domain") || last, 1); } catch (error) { if (error.status !== 404 || !last || ask.get("domain")) throw error; data = await load("", 1); }
  if (!data.admin) return;
  signedIn(data);
  const person = (text) => { const found = /^"?([^"<]*?)"?\s*<sips?:([^@>;]+)/.exec(text); if (!found) return text || "Unknown"; const [, name, number] = found; return !name || name === number || number.startsWith("+") ? name || number : `${name} (${number})`; };
  const save = async (call) => {
    const reply = await fetch("/setup-api/captures/file?" + new URLSearchParams({ domain: data.domain, call })).catch(() => { throw new Error("The server did not answer. Try again."); });
    if (!reply.ok) throw Object.assign(new Error((await reply.json().catch(() => ({}))).error || "The file could not be downloaded. Try again."), { status: reply.status });
    const url = URL.createObjectURL(await reply.blob()), link = h("a", { href: url, download: `call-${call.replace(/[^\w.-]+/g, "_")}.pcap` });
    document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 60000);
  };
  const button = (call, main) => { const spot = h("div", { className: "stack" }), el = h("button", { type: "button", className: main ? "main" : "" }, "Download"); el.addEventListener("click", () => run(el, spot, "Downloading\u2026", async () => { await save(call); spot.replaceChildren(note("good", "Saved. Open it with Wireshark.")); })); return [el, spot]; };
  const choose = async (domain) => { try { localStorage.setItem("vodia-tenant", domain); } catch {} history.replaceState(null, "", "/pcap?" + new URLSearchParams({ domain })); await start(); };
  const id = "t" + ++ids, pick = h("select", { id, onchange: (event) => choose(event.target.value) }, data.domains.map((name) => h("option", { value: name, selected: name === data.domain }, name)));
  const rows = (calls) => calls.map((call) => { const [el, spot] = button(call.id); const long = Math.max(0, Math.round(call.end - call.start));
    return h("li", {}, h("span", { className: "who" }, `${person(call.from)} \u2192 ${person(call.to)}`, h("span", { className: "when" }, `${new Date(call.start * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })} \u00b7 ${call.answered ? (long < 60 ? `${long} seconds` : `${Math.floor(long / 60)} min ${long % 60} s`) : "not answered"} \u00b7 call ${call.id}`)), el, spot); });
  const list = h("ul", { className: "people calls" }, rows(data.calls)), none = h("p", { className: "muted" });
  const count = () => { none.textContent = list.children.length ? "" : `None of the last ${data.read} calls has a capture. Turn on PCAP recording for the extension or trunk in the PBX, then make a call.`; none.hidden = Boolean(list.children.length); };
  const spot = h("div", { className: "stack" }), older = h("button", { type: "button", hidden: !data.more }, "Look further back");
  older.addEventListener("click", () => run(older, spot, "Looking\u2026", async () => { const next = await load(data.domain, data.page + 1); data = { ...next, read: data.read + next.read }; list.append(...rows(next.calls)); older.hidden = !next.more; count(); }));
  count();
  const [first, firstSpot] = wanted ? button(wanted, true) : [];
  show(false, title("Download a call capture", "A PCAP file for Wireshark. It goes straight from this server to your computer, not through an AI app."),
    wanted && h("section", { className: "card stack" }, h("h2", {}, `Call ${wanted}`), h("p", { className: "muted" }, data.domain), h("div", { className: "row" }, first), firstSpot),
    h("section", { className: "card stack" }, h("div", {}, h("label", { htmlFor: id }, "Tenant"), pick), h("h2", {}, "Calls with a capture"), list, none, spot, h("div", { className: "row" }, older),
      note("note", "A capture can include the sound of the call and phone numbers. Share it only with people who need it.")),
    h("p", { className: "muted" }, h("a", { href: "/setup" }, "Back to setup")));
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
  clearTimeout(approvalTimer);
  const token = location.pathname.startsWith("/join") ? location.hash.slice(1) : "";
  if (token) return joinPage(token);
  const pair = location.pathname === "/setup" ? new URLSearchParams(location.search).get("pair") : null;
  try { const who = await api("/me"); PhoneApp.check(who.signIn?.phones); if (pair && /^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(pair)) return pairHerePage(pair); if (who.admin && location.pathname.startsWith("/approve")) await approvalPage(); else if (who.admin && location.pathname.startsWith("/pcap")) await capturePage(); else if (who.admin) setupPage(await api("/state")); else personPage(who); }
  catch (error) { if (error.status === 401) signInPage(); else show(true, title("Something went wrong", error.message), h("button", { type: "button", onclick: start }, "Try again")); }
}
window.addEventListener("hashchange", () => { if (location.pathname.startsWith("/approve") && location.hash) start(); });
start();
