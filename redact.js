// Hides passwords, keys and tokens in everything the PBX returns, before it reaches an AI app.

const SENSITIVE_KEY = /(?:^|_)(?:pass(?:word|phrase|wd)?\d*|pwd|secret|token|credential|authorization|auth|session|cookie|pin|psk|private_key|api_key|apikey|access_key|secret_key|shared_key|signing_key|encryption_key|voice2text_key|client_secret|oauth|jwt|csrf|community)(?:$|_)/i;
// Passwords whose name is glued to a prefix, such as provpass2 or smtppass
const GLUED_PASSWORD = /^[a-z]{2,12}(?:pass(?:word|wd)?|pwd)\d*$/;
// Words that end in "pass" but are not passwords
const NOT_PASSWORD = /^(?:bypass|compass|overpass|underpass|trespass|surpass|encompass)\d*$/;
// Settings that can hold a login inside a link
// Private halves of provider logins, such as transcription_private (not display formats like blf_private_format)
const PRIVATE_VALUE = /(?:^|_)private$/;
const CREDENTIAL_URL_KEY = /^(?:rootdb_url|backup_server|tunnel_server)$/;
// Stored password hashes
const PASSWORD_HISTORY = /^(?:sip_hist|web_hist)$/;
const MAX_JSON_TEXT = 2_000_000;

function normalizeKey(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-z0-9]+/gi, "_")
    .toLowerCase();
}

export function isSensitiveKey(key) {
  const normalized = normalizeKey(key);
  return SENSITIVE_KEY.test(normalized) || PASSWORD_HISTORY.test(normalized) ||
    PRIVATE_VALUE.test(normalized) || CREDENTIAL_URL_KEY.test(normalized) ||
    (GLUED_PASSWORD.test(normalized) && !NOT_PASSWORD.test(normalized));
}

// An empty or switched-off secret holds nothing, so the AI may see whether it is set
function hasNoSecret(value) {
  return value === "" || value === false || value === null || value === undefined;
}

// "key":"value" pairs in text that is not complete JSON, such as a cut-off or embedded setting
function redactPairs(text) {
  return text.replace(/(\\{0,8}["'])([A-Za-z0-9_.-]{2,64})\1(\s*:\s*)(\\{0,8}["'])((?:(?!\4)[\s\S])+)(?:\4|$)/g, (match, _open, key, colon, quote) =>
    isSensitiveKey(key) ? `${_open}${key}${_open}${colon}${quote}[REDACTED]${quote}` : match);
}

function redactString(value, depth, context) {
  const trimmed = value.trim();
  // Some settings are JSON saved as text: look inside, and keep them valid JSON
  if (/^[[{"]/.test(trimmed) && trimmed.length <= MAX_JSON_TEXT) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && (typeof parsed === "object" || typeof parsed === "string")) {
        const before = JSON.stringify(parsed), after = JSON.stringify(redactSensitive(parsed, depth + 1, context));
        return before === after ? value : after;
      }
    } catch {}
  }
  // A SIP trace: hide its login lines, so the rest of the call can still be read. Whatever else looks like a login hides all of it, as below.
  if (/\bSIP\/2\.0\b/.test(value)) value = value.replace(/^((?:Proxy-|WWW-)?Authenticat(?:e|ion)|(?:Proxy-)?Authorization)[ \t]*:.*(?:\r?\n[ \t]+.*)*/gim, "$1: [REDACTED]");
  if (/-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\b(?:Basic|Bearer|Digest)\s+[A-Za-z0-9+/=_:.-]{8,}/i.test(value)) {
    return "[REDACTED]";
  }
  if (/^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(trimmed)) return "[REDACTED_MAC]";
  const ip = trimmed.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ip) {
    const [, a, b] = ip.map(Number);
    if (a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) {
      return "[REDACTED_PRIVATE_IP]";
    }
  }
  return redactPairs(value)
    // Audio encryption keys in SDP
    .replace(/\binline:[A-Za-z0-9+/=]{16,}/g, "inline:[REDACTED]")
    .replace(/\ba=ice-pwd:[^\s\\]+/g, "a=ice-pwd:[REDACTED]")
    // Digest answer in a SIP login, which can be used to guess the password
    .replace(/\bresponse="[0-9a-f]{32,}"/gi, 'response="[REDACTED]"')
    // Password inside a link: https://user:secret@host or sip:user:secret@host
    .replace(/\b([a-z][a-z0-9+.-]{1,15}:(?:\/\/)?[^\s:@\/"'<>]+):[^\s@\/"'<>]+@/gi, "$1:[REDACTED]@")
    // Secrets in a link's query string
    .replace(/([?&;](?:password|passwd|pass|pwd|pin|token|access_token|refresh_token|id_token|secret|client_secret|api_key|apikey|key|auth|signature|sig|session|sid)=)[^&;#\s"'<>]+/gi, "$1[REDACTED]")
    // Cloud API keys written into text, such as a voice agent script (OpenAI, Anthropic, xAI, Google, ElevenLabs, GitHub, AWS)
    .replace(/\bsk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g, "sk-[REDACTED]")
    .replace(/\bxai-[A-Za-z0-9_-]{20,}/g, "xai-[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{30,}/g, "AIza[REDACTED]")
    .replace(/\bsk_[A-Za-z0-9]{30,}/g, "sk_[REDACTED]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{30,}/g, "gh_[REDACTED]")
    .replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "AKIA[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_TOKEN]")
    // A secret assigned in code: var secret = "...", apiKey: '...', token = "..."
    .replace(/((?:secret|api_?key|apikey|access_?key|auth_?token|token|password|passwd)["']?\s*[:=]\s*["'])(?!\[REDACTED)[^"'\n]{8,}(["'])/gi, "$1[REDACTED]$2");
}

export function redactSensitive(value, depth = 0, context = {}) {
  if (depth > 30) return "[MAX_DEPTH]";
  if (typeof value === "string") return redactString(value, depth, context);
  if (Array.isArray(value)) return value.map((item) => redactSensitive(item, depth + 1, context));
  if (!value || typeof value !== "object") return value;

  const output = {};
  for (const [key, item] of Object.entries(value)) {
    const normalized = normalizeKey(key);
    const operationSensitive =
      /^(?:mac|macs|mac_address|mac_addresses|license_key|licensekey)$/.test(normalized) ||
      (context.operationId === "get_rest_system_license" && /^(?:key|serial|license_key)$/.test(normalized));
    // sip_hist and web_hist hold password hashes on some pages but are on/off switches on extensions
    const historySwitch = PASSWORD_HISTORY.test(normalized) && /^(?:true|false|on|off|yes|no|[01])$/i.test(String(item).trim());
    output[key] = (isSensitiveKey(key) || operationSensitive) && !hasNoSecret(item) && !historySwitch
      ? "[REDACTED]"
      : redactSensitive(item, depth + 1, context);
  }
  return output;
}

// A hidden value sent back in a change would overwrite the real one
export function containsRedacted(value) {
  return /\[REDACTED(?:_[A-Z_]+|-[A-Z]+)?\]/.test(JSON.stringify(value ?? null));
}
