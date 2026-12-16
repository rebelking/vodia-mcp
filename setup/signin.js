// Shared by the setup page and the page where Claude asks people to sign in.
window.VodiaSignIn = (() => {
  const toText = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const toBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (char) => char.charCodeAt(0));
  async function post(path, body, csrf = "") {
    let reply;
    try { reply = await fetch("/setup-api" + path, { method: "POST", headers: { "content-type": "application/json", "x-setup-csrf": csrf }, body: JSON.stringify(body) }); }
    catch { throw new Error("The server did not answer. Wait a few seconds, then try again."); }
    const data = await reply.json().catch(() => ({}));
    if (!reply.ok) throw Object.assign(new Error(data.error || "Something went wrong. Try again."), { reason: data.reason, purpose: data.purpose, ways: data.ways });
    return data;
  }
  const supported = Boolean(window.PublicKeyCredential && navigator.credentials && window.AuthenticatorAttestationResponse?.prototype.getPublicKey);
  async function ask(work) {
    try { return await work(); } catch (error) {
      if (error.name === "InvalidStateError") throw new Error("This device already has a passkey for your account.");
      throw new Error("No passkey was used. Try again, or use another way.");
    }
  }
  async function passkey() {
    const start = await post("/passkey-login/options", {});
    const key = await ask(() => navigator.credentials.get({ publicKey: { challenge: toBytes(start.challenge), rpId: start.rpId, userVerification: "required", timeout: 120000 } }));
    return post("/passkey-login", { id: key.id, clientData: toText(key.response.clientDataJSON), authData: toText(key.response.authenticatorData), signature: toText(key.response.signature) });
  }
  // Proves who is here, right now, for one action only.
  async function confirm(purpose, csrf) {
    const start = await post("/confirm/options", { purpose }, csrf);
    const key = await ask(() => navigator.credentials.get({ publicKey: { challenge: toBytes(start.challenge), rpId: start.rpId, allowCredentials: start.allow.map((id) => ({ type: "public-key", id: toBytes(id) })), userVerification: "required", timeout: 120000 } }));
    return { passkey: { id: key.id, clientData: toText(key.response.clientDataJSON), authData: toText(key.response.authenticatorData), signature: toText(key.response.signature) } };
  }
  async function addPasskey(name, csrf, sure) {
    const start = await sure("/passkeys/options", {});
    const key = await ask(() => navigator.credentials.create({ publicKey: {
      challenge: toBytes(start.challenge), rp: { id: start.rpId, name: "Vodia MCP" }, user: { id: toBytes(start.userId), name: start.email, displayName: start.name },
      pubKeyCredParams: [-7, -8, -257].map((alg) => ({ type: "public-key", alg })), excludeCredentials: start.exclude.map((id) => ({ type: "public-key", id: toBytes(id) })),
      authenticatorSelection: { residentKey: "required", userVerification: "required" }, attestation: "none", timeout: 120000 } }));
    const { response } = key;
    return post("/passkeys", { id: key.id, name, clientData: toText(response.clientDataJSON), authData: toText(response.getAuthenticatorData()), publicKey: toText(response.getPublicKey()), alg: response.getPublicKeyAlgorithm() }, csrf);
  }
  async function go(provider, more = {}) { location.assign((await post("/sso/start", { provider, ...more })).url); }

  const box = document.getElementById("signin");
  if (box) {
    const problem = document.getElementById("signin-error");
    for (const button of box.querySelectorAll("[data-signin]")) {
      if (button.dataset.signin === "passkey") { if (!supported) continue; button.hidden = false; }
      button.addEventListener("click", async () => {
        button.disabled = true; problem.hidden = true;
        try { if (button.dataset.signin === "passkey") { await passkey(); location.assign(box.dataset.back); } else await go(button.dataset.signin, { back: box.dataset.back }); }
        catch (error) { problem.textContent = error.message; problem.hidden = false; button.disabled = false; }
      });
    }
  }
  return { supported, passkey, addPasskey, confirm, go };
})();
