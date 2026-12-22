// The settings files the PBX sent to a phone (Device Management, the eye icon): /rest/domain/{domain}/generated
// ?mac=<MAC>&id=<n>. They hold the phone's web, SIP and provisioning passwords, so the text is cleaned here, where
// the answer comes in, before any tool can see it. When in doubt a value is hidden.

const HIDDEN = "[hidden]";
const SECRET = /(?<!by)pass(?!through|ive)|secret|\bpwd|[_.-]pwd|[_.-]pin\b|\bpin\b|auth[_.-]?key|private[_.-]?key|token|credential|hash/i;
// Grandstream's older files only number their settings: web, account, LDAP and provisioning passwords.
const NUMBERED = new Set(["P2", "P34", "P196", "P404", "P406", "P504", "P604", "P1704", "P1804", "P1361", "P8023", "P50604", "P50704", "P50804", "P50904", "P51004", "P51104"]);
// Looks like a made-up password: one word of 8 or more characters with letters and digits, not an address, a MAC or a plain name.
function looksSecret(value, mac) {
  const text = String(value).trim();
  if (!/^[^\s<>]{8,}$/.test(text) || !/[a-z]/i.test(text) || !/\d/.test(text)) return false;
  if (/[/\\]|\.[a-z]{2,}|^[a-z]+[\d+_-]{1,4}$|^AES|^\d+x\d+$/i.test(text)) return false;
  const bare = text.replace(/[^0-9a-f]/gi, "").toUpperCase();
  return !(mac && bare === mac && /^[0-9a-f:.-]+$/i.test(text));
}

export function cleanPhoneFile(text, mac = "") {
  const id = String(mac).replace(/[^0-9a-f]/gi, "").toUpperCase();
  const hide = (name, value) => (value.trim() && (SECRET.test(name) || NUMBERED.has(name.trim().toUpperCase()) || looksSecret(value, id)) ? HIDDEN : value);
  let out = String(text);
  // <tag name="setting">value</tag>, <setting idx="1">value</setting>
  out = out.replace(/<([\w.:-]+)((?:\s[^<>]*)?)>([^<>]+)(<\/\1\s*>)/g, (_all, tag, attributes, value, end) => `<${tag}${attributes}>${hide(`${tag} ${attributes}`, value)}${end}`);
  // setting="value" (Polycom, Cisco). name="..." says which setting it is, so it stays.
  out = out.replace(/([\w.:-]+)(\s*=\s*)"([^"<>]*)"/g, (all, name, equals, value) => (/^(?:name|idx|perm|version|encoding)$/i.test(name) ? all : `${name}${equals}"${hide(name, value)}"`));
  // setting = value, setting: value, a line at a time (Yealink, Fanvil, older Grandstream)
  out = out.replace(/^([ \t]*[\w.\[\]{}-]+(?:[ \t]+[\w.-]+){0,4}[ \t]*[=:][ \t]*)([^\r\n"<>]+)$/gm, (_all, name, value) => `${name}${hide(name.replace(/[=:\s]+$/, "").trim(), value)}`);
  // user:password@host in an address
  return out.replace(/(\/\/[^\s/:@<>"]+:)[^\s/@<>"]+@/g, `$1${HIDDEN}@`);
}

// Only the lines around a word, with where they are, for a long file.
export function linesAround(text, find, around = 5) {
  const lines = String(text).split(/\r?\n/), want = String(find).toLowerCase(), keep = new Set();
  lines.forEach((line, at) => { if (line.toLowerCase().includes(want)) for (let n = Math.max(0, at - around); n <= Math.min(lines.length - 1, at + around); n += 1) keep.add(n); });
  const out = []; let last = -2;
  for (const at of [...keep].sort((a, b) => a - b)) { if (at !== last + 1 && out.length) out.push("..."); out.push(lines[at]); last = at; }
  return { text: out.join("\n"), hits: lines.filter((line) => line.toLowerCase().includes(want)).length };
}
