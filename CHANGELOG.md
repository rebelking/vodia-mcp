# Version history

## 1.0.3

- Account batches work again: applying a batch of new accounts and setting changes no longer fails with "Unknown Vodia read operation"
- Account batches now get the same safety checks as a single change: the tenant lock, the administrator write policy, and refusing hidden "[REDACTED]" values

## 1.0.2

Security update. Please update soon.

- Passwords and keys inside packed settings are now hidden, including the video meeting (Jitsi) app secret in the tenant and extension settings
- Saved password hashes, SIP login answers and WebRTC connection passwords are hidden
- A change that contains a hidden value is refused, so a real password can't be overwritten with "[REDACTED]"

## 1.0.1

- SIP traces now work: the messages in a saved PCAP are read correctly
- Call details, SIP traces and dropped-call checks accept a Call-ID as well as the PBX record number
- Audio encryption keys are hidden in call details and SIP traces

## 1.0.0

First public release.

- One-command installer, with automatic HTTPS
- One setup page: PBX login, AI apps, people, and sign-in with a password, passkey, Google or Microsoft
- Works with Claude, ChatGPT, Codex and Grok at one address
- All 299 calls in the Vodia REST API 70.3 documentation, with deletes and system-wide changes off
- `vodia-mcp` command for status, updates, backups and setup links
