// Test helper: signs in with a password and the authenticator-app code, like a person would.
import { totpAt } from "../second-factor-v1.js";

const secrets = new Map(), used = new Map();
const step = () => Math.floor(Date.now() / 30000);
// The newest code this person has not used to sign in yet.
function nextCode(email) {
  const last = used.get(email) ?? -1, s = Math.max(step(), last + 1);
  used.set(email, s);
  return totpAt(secrets.get(email), s);
}
export const code = (email = "owner@example.com") => totpAt(secrets.get(email), Math.max(step(), used.get(email) ?? 0));
export const proof = (password, email = "owner@example.com") => ({ password, code: code(email) });
export async function signInWithCode(web, body, ...more) {
  const first = await web("/login", body, ...more);
  if (first.reason !== "code") return first;
  const email = String(body.email).toLowerCase();
  if (first.setup) secrets.set(email, new URL(first.setup.uri).searchParams.get("secret"));
  return web("/login/code", { ticket: first.ticket, code: nextCode(email) }, ...more);
}
export async function finishWithCode(web, first, email, ...more) {
  if (first.setup) secrets.set(email, new URL(first.setup.uri).searchParams.get("secret"));
  return web("/login/code", { ticket: first.ticket, code: nextCode(email) }, ...more);
}
