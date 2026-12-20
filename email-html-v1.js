// HTML for alert emails: one simple card, a coloured band and a round icon, all inline styles and no images,
// so it looks the same in Gmail, Outlook and phones. Every value is escaped. Never holds links or secrets.
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export const TONES = {
  info: { band: "#1f6feb", soft: "#e8f0fe", icon: "&#9993;" },
  good: { band: "#1a7f37", soft: "#e6f4ea", icon: "&#10003;" },
  warn: { band: "#b7791f", soft: "#fdf3dc", icon: "&#9201;" },
  danger: { band: "#c62828", soft: "#fdeaea", icon: "&#9888;" },
};
// tone, heading, lead, rows [[label, value]], list [{time, text, bad}], footer
export function renderEmail({ tone = "info", heading, lead, rows = [], list = [], footer = "", button = null }) {
  const t = TONES[tone] || TONES.info;
  const rowHtml = rows.map(([label, value]) => `<tr><td style="padding:8px 0;color:#5f6b7a;font-size:14px;width:120px;vertical-align:top">${esc(label)}</td><td style="padding:8px 0;color:#1b2430;font-size:14px;font-weight:600">${esc(value)}</td></tr>`).join("");
  const listHtml = list.map((item) => `<tr><td style="padding:10px 0;border-top:1px solid #e6e9ee;font-size:13px;color:#5f6b7a;width:56px;vertical-align:top">${esc(item.time)}</td><td style="padding:10px 0;border-top:1px solid #e6e9ee;font-size:14px;color:${item.bad ? "#c62828" : "#1b2430"}">${item.bad ? "&#10007; " : "&#10003; "}${esc(item.text)}</td></tr>`).join("");
  return `<!doctype html><html><body style="margin:0;padding:24px 12px;background:#f3f5f8;font-family:Segoe UI,Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e1e5ea">
<tr><td style="background:${t.band};padding:6px"></td></tr>
<tr><td style="padding:28px 28px 8px">
<table role="presentation" cellpadding="0" cellspacing="0"><tr>
<td style="width:48px;height:48px;border-radius:24px;background:${t.soft};color:${t.band};font-size:24px;line-height:48px;text-align:center" width="48">${t.icon}</td>
<td style="padding-left:14px"><div style="font-size:12px;letter-spacing:1px;color:#5f6b7a;text-transform:uppercase">Vodia MCP</div><div style="font-size:20px;font-weight:700;color:#1b2430">${esc(heading)}</div></td></tr></table>
${lead ? `<p style="margin:18px 0 6px;font-size:15px;line-height:1.5;color:#2d3846">${esc(lead)}</p>` : ""}</td></tr>
${rowHtml ? `<tr><td style="padding:4px 28px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${rowHtml}</table></td></tr>` : ""}
${button && /^https:\/\//.test(button.url) ? `<tr><td style="padding:8px 28px 20px"><a href="${esc(button.url)}" style="display:inline-block;background:#d71920;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:12px 22px;border-radius:10px">${esc(button.label)}</a><div style="margin-top:10px;font-size:12px;color:#7a8696;word-break:break-all">${esc(button.url)}</div></td></tr>` : ""}
${listHtml ? `<tr><td style="padding:4px 28px 12px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">${listHtml}</table></td></tr>` : ""}
<tr><td style="padding:16px 28px 24px;background:#fafbfc;border-top:1px solid #e6e9ee;font-size:12px;line-height:1.5;color:#7a8696">${esc(footer)}</td></tr>
</table></td></tr></table></body></html>`;
}
