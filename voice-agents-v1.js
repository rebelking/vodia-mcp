// Voice agent builder: Vodia's voice agent templates, company starting points, and the script writer.
// A Vodia voice agent is an "ivrnode" account. Its AI part is the JavaScript file ivrnode.js on that account.
// Scripts made here keep the shape of Vodia's "AI Assistant" template (OpenAI Realtime over SIP), with every
// choice the admin makes kept in one settings block at the top, so the agent can be opened and edited again.

export const KEY_PLACEHOLDER = "__VODIA_MCP_AI_KEY__";
const SETTINGS_START = "// --- Agent settings (made with Vodia MCP; edit them with the voice agent builder) ---";
const SETTINGS_END = "// --- End of agent settings ---";

// The same choices, in the same groups, as the PBX's "new voice agent" picker.
export const VOICE_AGENT_TEMPLATES = [
  { id: "ai-voice-agent", group: "AI agents", name: "AI Voice Agent", text: "AI assistant on OpenAI, Google Gemini or xAI Grok that answers calls, transfers callers, collects details and ends calls", ready: true, providers: ["openai"] },
  { id: "address-book-transfer", group: "Route by caller", name: "Smart Address Book Transfer", text: "Automatic call routing based on caller ID lookup in internal address book", ready: false },
  { id: "webhook-routing", group: "Route by caller", name: "Webhook Smart Routing", text: "Automatic caller ID routing via external webhook with dynamic address book updates", ready: false },
  { id: "vip-routing", group: "Route by caller", name: "VIP & Repeat Caller Routing", text: "Priority routing for VIP contacts and repeat callers based on address book and CDR history", ready: false },
  { id: "pin-verification", group: "Verify callers", name: "Caller ID & PIN Verification", text: "Verify customer PIN against caller ID with webhook integration for secure authentication", ready: false },
  { id: "banking-verification", group: "Verify callers", name: "Customer Verification (Banking)", text: "Multi-factor authentication with DTMF collection, OpenAI voice interaction, and OTP verification", ready: false },
  { id: "customer-lookup", group: "Look up and notify", name: "Customer Lookup & Webhook", text: "Collect customer number via DTMF, send to external webhook, and handle response with TTS and SMS", ready: false },
  { id: "email-webhook", group: "Look up and notify", name: "Email & Webhook Integration", text: "Collect customer number via DTMF, send to webhook, and email details or transfer based on response", ready: false },
  { id: "keypad", group: "Start from scratch", name: "Keypad input (DTMF)", text: "Plays a greeting, collects digits and routes them by match lists or a webhook. No script.", ready: false },
  { id: "custom", group: "Start from scratch", name: "Custom script", text: "An empty JavaScript script you write yourself.", ready: false },
];

// OpenAI Realtime voices.
export const OPENAI_VOICES = ["marin", "cedar", "alloy", "ash", "ballad", "coral", "echo", "sage", "shimmer", "verse"];
export const OPENAI_MODELS = ["gpt-realtime-2.1", "gpt-realtime-2.1-mini"];
// OpenAI turns these off (gpt-realtime and gpt-realtime-mini on January 20, 2027; gpt-realtime-2 on June 1, 2027).
const RETIRED_MODELS = { "gpt-realtime": "gpt-realtime-2.1", "gpt-realtime-2025-08-28": "gpt-realtime-2.1", "gpt-realtime-mini": "gpt-realtime-2.1-mini", "gpt-realtime-mini-2025-10-06": "gpt-realtime-2.1-mini", "gpt-realtime-mini-2025-12-15": "gpt-realtime-2.1-mini", "gpt-realtime-2": "gpt-realtime-2.1" };
// The replacement for a model OpenAI is turning off, or "" when the model is fine or not known.
export const replacementModel = (model) => RETIRED_MODELS[String(model || "")] || "";
// A call OpenAI does not pick up is dropped after about 15 seconds (seen on a real PBX), so a person has to get it before that.
export const LONGEST_WAIT = 12;

const SHARED_RULES = "Keep every answer short and natural for a phone call: one or two sentences, no lists, no web links. Never make up prices, availability or policies you were not given; offer to transfer instead. If the caller asks for a person or a department, transfer them. Before ending a call, say a short goodbye.";

// Starting points by kind of business. The admin edits everything afterwards.
export const COMPANY_PRESETS = [
  { id: "hotel", name: "Hotel", greeting: "Thank you for calling {company}. How can I help you today?",
    instructions: "You are the virtual receptionist for {company}, a hotel. Help guests and callers with general questions, wake-up call requests, room service and housekeeping requests, and directions. Take the room number and the guest's name for any request. For reservations, billing or anything you cannot handle, transfer the caller.",
    transfers: ["Front desk", "Reservations", "Room service", "Housekeeping", "Concierge"], details: ["name", "room number", "request"] },
  { id: "restaurant", name: "Restaurant or pizza shop", greeting: "Thanks for calling {company}! Are you calling to place an order?",
    instructions: "You are the phone host for {company}, a restaurant. Take pickup and delivery orders: ask for each item, size and quantity, read the order back, and take the caller's name, phone number and, for delivery, the address. Suggest a drink or a side once per order. For complaints, catering or anything unusual, transfer to the manager.",
    transfers: ["Manager", "Kitchen", "Catering"], details: ["name", "phone number", "order", "pickup or delivery", "address"] },
  { id: "medical-office", name: "Medical or dental office", greeting: "Thank you for calling {company}. How may I help you?",
    instructions: "You are the receptionist for {company}, a medical or dental office. Help callers request an appointment by taking their name, date of birth, phone number, reason for the visit and preferred times; the staff will confirm the time. Give no medical advice. If the caller describes an emergency, tell them to hang up and call emergency services. Transfer billing, insurance and prescription questions.",
    transfers: ["Front desk", "Billing", "Nurse line"], details: ["name", "date of birth", "phone number", "reason for visit", "preferred times"] },
  { id: "auto-repair", name: "Auto repair shop", greeting: "Thanks for calling {company}. What can we do for your vehicle today?",
    instructions: "You are the service desk assistant for {company}, an auto repair shop. Take service requests: the caller's name, phone number, vehicle year, make and model, and what is wrong. Callers asking about a car already in the shop should be transferred to the service advisor. Do not quote repair prices.",
    transfers: ["Service advisor", "Parts", "Manager"], details: ["name", "phone number", "vehicle", "problem"] },
  { id: "law-office", name: "Law office", greeting: "Thank you for calling {company}. How can I direct your call?",
    instructions: "You are the receptionist for {company}, a law office. Take messages and new client inquiries: name, phone number, the kind of legal matter in a few words, and how they heard about the firm. Give no legal advice. Transfer existing clients to the person they ask for.",
    transfers: ["Reception", "Intake", "Billing"], details: ["name", "phone number", "matter", "referral source"] },
  { id: "salon", name: "Salon or barbershop", greeting: "Hi, thanks for calling {company}! Would you like to book an appointment?",
    instructions: "You are the booking assistant for {company}, a salon. Take appointment requests: the caller's name, phone number, the service they want, any stylist they prefer and the days and times that work; the staff will confirm. Transfer anything else.",
    transfers: ["Front desk", "Manager"], details: ["name", "phone number", "service", "stylist", "preferred times"] },
  { id: "office", name: "General office", greeting: "Thank you for calling {company}. How can I help?",
    instructions: "You are the virtual receptionist for {company}. Answer general questions about the company that you were given, take messages with the caller's name, phone number and reason for calling, and transfer callers to the right person or department.",
    transfers: ["Reception", "Sales", "Support"], details: ["name", "phone number", "reason for calling"] },
];

export function presetFor(id, company) {
  const preset = COMPANY_PRESETS.find((item) => item.id === id) || COMPANY_PRESETS.find((item) => item.id === "office");
  const fill = (text) => text.replaceAll("{company}", company || "our company");
  return { ...preset, greeting: fill(preset.greeting), instructions: `${fill(preset.instructions)} ${SHARED_RULES}` };
}

// Checks and tidies what the admin chose. Throws an Error with a plain message when something is wrong.
export function normalizeAgentConfig(input = {}) {
  const text = (value, max) => String(value ?? "").replace(/[\p{Cc}\p{Cf}]/gu, (c) => (c === "\n" ? "\n" : " ")).trim().slice(0, max);
  const provider = input.provider || "openai";
  if (provider !== "openai") throw new Error("Only OpenAI agents can be built so far. Gemini and Grok come next.");
  const name = text(input.name, 80) || "Voice agent";
  const greeting = text(input.greeting, 600);
  const instructions = text(input.instructions, 12_000);
  if (!greeting) throw new Error("Write the greeting the agent says when it answers.");
  if (!instructions) throw new Error("Write the agent's instructions: what the business does and what the agent should handle.");
  const model = OPENAI_MODELS.includes(input.model) ? input.model : replacementModel(input.model) || OPENAI_MODELS[0];
  const voice = OPENAI_VOICES.includes(input.voice) ? input.voice : "marin";
  const transfers = [];
  for (const item of input.transfers || []) {
    const label = text(item?.name, 60), number = text(item?.number, 32);
    if (!label && !number) continue;
    if (!label) throw new Error(`Give a name for transfer destination ${number}, for example "Front desk".`);
    if (!/^[\w*#+.@-]{1,32}$/.test(number)) throw new Error(`Choose the extension that "${label}" transfers to.`);
    if (transfers.some((row) => row.name.toLowerCase() === label.toLowerCase())) throw new Error(`"${label}" is listed twice.`);
    transfers.push({ name: label, number });
  }
  if (transfers.length > 30) throw new Error("Use at most 30 transfer destinations.");
  const fallback = text(input.fallback, 32);
  if (fallback && !/^[\w*#+.@-]{1,32}$/.test(fallback)) throw new Error("The fallback destination should be an extension number.");
  const fallbackSeconds = Math.max(5, Math.min(Number(input.fallback_seconds ?? input.fallbackSeconds ?? 10) || 10, LONGEST_WAIT));
  const details = [...new Set((input.details || []).map((item) => text(item, 40)).filter(Boolean))].slice(0, 15);
  const webhook = text(input.webhook, 500);
  if (webhook && !/^https:\/\/[^\s"'<>]+$/.test(webhook)) throw new Error("The webhook must be an https:// address.");
  const endCall = input.end_call ?? input.endCall ?? true;
  const dial = text(input.dial, 40) || "openai";
  if (!/^[\w.+-]{1,40}$/.test(dial)) throw new Error("The OpenAI dial name should be letters and numbers, like openai.");
  return { template: "ai-voice-agent", provider, name, company: text(input.company, 80), companyType: text(input.company_type ?? input.companyType, 40), greeting, instructions, model, voice, transfers, fallback, fallbackSeconds, details, webhook, endCall: Boolean(endCall), dial };
}

// Everything the AI is told, made from the admin's choices.
export function agentInstructions(config) {
  const parts = [config.instructions];
  if (config.transfers.length) {
    parts.push(`You can transfer the caller to: ${config.transfers.map((row) => row.name).join(", ")}. When the caller asks for one of these, or asks for a person, department or to be connected, call the function transfer_call with the destination's name exactly as listed. If the caller gives an extension number, use the number.${config.fallback ? " If nothing in the list fits, use the name \"fallback\"." : ""} Tell the caller you are transferring them before you call the function.`);
  }
  if (config.details.length) parts.push(`Collect these details when they are relevant: ${config.details.join(", ")}. Save them with the function save_caller_details as soon as you have them.`);
  if (config.endCall) parts.push("When the caller is done and has said goodbye, say a short goodbye, then call the function end_call.");
  return parts.join("\n\n");
}

// The ivrnode.js script. The key stays a placeholder until the approved change is sent to the PBX.
export function buildAgentScript(input) {
  const config = normalizeAgentConfig(input);
  const settings = {
    name: config.name, company: config.company, companyType: config.companyType, model: config.model, voice: config.voice,
    greeting: config.greeting, instructions: config.instructions, transfers: config.transfers, fallback: config.fallback,
    fallbackSeconds: config.fallbackSeconds, details: config.details, webhook: config.webhook, endCall: config.endCall, dial: config.dial,
  };
  const tools = [];
  if (config.transfers.length || config.fallback) tools.push({ type: "function", name: "transfer_call", description: "Transfers the caller to a person or department", parameters: { type: "object", properties: { destination: { type: "string", description: "The destination's name from the list, or an extension number the caller gave" } }, required: ["destination"] } });
  if (config.details.length) tools.push({ type: "function", name: "save_caller_details", description: "Saves details the caller gave", parameters: { type: "object", properties: Object.fromEntries(config.details.map((name) => [name.replace(/[^\w]+/g, "_").toLowerCase(), { type: "string", description: name }])), required: [] } });
  if (config.endCall) tools.push({ type: "function", name: "end_call", description: "Hangs up after the goodbye", parameters: { type: "object", properties: {}, required: [] } });
  const script = `// ${config.name}: OpenAI integration through SIP
// Made with the Vodia MCP voice agent builder from the AI Assistant template
'use strict'

var secret = "${KEY_PLACEHOLDER}"

${SETTINGS_START}
var agent = ${JSON.stringify(settings, null, 2)}
${SETTINGS_END}

var instructions = ${JSON.stringify(agentInstructions(config))}
var tools = ${JSON.stringify(tools, null, 2)}
var details = {}
var finished = false
var accepted = false // the call was taken once; OpenAI can send the same message again
var opened = false   // the AI is connected
var spoke = false    // the AI finished at least one answer
var handed = false   // the caller was passed on or the call was ended

// When the AI cannot take the call, say why in the log and hand the caller to a person.
function handOver(reason) {
  if (handed) return
  console.log('Voice agent problem: ' + reason)
  if (!agent.fallback) return
  handed = true
  clearTimeout(timer)
  sendDetails('fallback: ' + reason)
  call.transfer(agent.fallback)
}

// OpenAI drops a call that is not picked up after about 15 seconds, so this has to be sooner.
var timer = setTimeout(function() {
  handOver('OpenAI did not pick up in ' + agent.fallbackSeconds + ' seconds (webhook, project or key)')
}, agent.fallbackSeconds * 1000)

function destinationFor(name) {
  var wanted = String(name || '').trim().toLowerCase()
  for (var i = 0; i < agent.transfers.length; i++) {
    if (agent.transfers[i].name.toLowerCase() == wanted) return agent.transfers[i].number
  }
  if (/^[0-9*#+]{2,32}$/.test(wanted)) return wanted
  return agent.fallback
}

function sendDetails(outcome) {
  if (!agent.webhook || finished) return
  finished = true
  system.http({
    method: 'POST',
    url: agent.webhook,
    header: [{ name: 'Content-Type', value: 'application/json' }],
    body: JSON.stringify({ agent: agent.name, callid: call.callid, outcome: outcome, details: details }),
    callback: function(code) { console.log('Webhook answered ' + code) }
  })
}

call.http(onhttp)
function onhttp(args) {
  var body = {}
  try { body = JSON.parse(args.body) } catch (e) { return }
  if (body.type == 'realtime.call.incoming') {
    if (accepted || handed) return
    accepted = true
    console.log('OpenAI webhook received')
    var callid = body.data.call_id
    system.http({
      method: 'POST',
      url: 'https://api.openai.com/v1/realtime/calls/' + callid + '/accept',
      header: [
        { name: 'Authorization', value: 'Bearer ' + secret, secret: true },
        { name: 'Content-Type', value: 'application/json' }
      ],
      body: JSON.stringify({
        type: 'realtime',
        model: agent.model,
        instructions: instructions,
        audio: { output: { voice: agent.voice } }
      }),
      callback: function(code, response, headers) {
        console.log('OpenAI accept answered ' + code)
        if (Number(code) >= 400) return handOver('OpenAI refused the call, ' + code + ' ' + String(response || '').slice(0, 300))
        connected(code, response, headers, callid)
      }
    })
  }
}

function reply(ws, callId, output) {
  ws.send(JSON.stringify({ type: 'conversation.item.create', item: { type: 'function_call_output', call_id: callId, output: JSON.stringify(output) } }))
  setTimeout(function() { ws.send(JSON.stringify({ type: 'response.create' })) }, 100)
}

function connected(code, response, headers, callid) {
  var ws = new Websocket('wss://api.openai.com/v1/realtime?call_id=' + callid)
  ws.header([
    { name: 'Authorization', value: 'Bearer ' + secret, secret: true },
    { name: 'User-Agent', value: 'Vodia-PBX' }
  ])

  ws.on('open', function() {
    opened = true
    clearTimeout(timer)
    ws.send(JSON.stringify({ type: 'session.update', session: { type: 'realtime', instructions: instructions, tools: tools, tool_choice: 'auto' } }))
    ws.send(JSON.stringify({ type: 'response.create', response: { instructions: 'Greet the caller with: ' + agent.greeting } }))
  })
  ws.on('close', function() { 
    console.log('Websocket closed')
    if (!opened) return handOver('the connection to OpenAI could not be opened')
    sendDetails('closed')
  })

  ws.on('message', function(message) {
    var evt = {}
    try { evt = JSON.parse(message) } catch (e) { return }
    if (evt.type === 'error') console.log('OpenAI error: ' + JSON.stringify(evt.error || {}).slice(0, 300))
    if (evt.type === 'response.done' && evt.response) {
      if (evt.response.status === 'completed') spoke = true
      // No credit left shows up here: OpenAI connects, then every answer fails.
      if (evt.response.status === 'failed') {
        var why = JSON.stringify(evt.response.status_details || {}).slice(0, 300)
        if (spoke) console.log('OpenAI answer failed: ' + why)
        else handOver('OpenAI could not answer, ' + why)
      }
    }
    if (evt.type !== 'response.output_item.done' || !evt.item || evt.item.type !== 'function_call') return
    var args = {}
    try { args = JSON.parse(evt.item.arguments || '{}') } catch (e) {}
    if (evt.item.name === 'transfer_call') {
      var number = destinationFor(args.destination)
      if (!number) return reply(ws, evt.item.call_id, { transferred: false, reason: 'There is no such destination. Ask the caller where to transfer them.' })
      if (handed) return
      handed = true
      console.log('Transfer to ' + number)
      sendDetails('transferred to ' + number)
      call.transfer(number)
    } else if (evt.item.name === 'save_caller_details') {
      for (var key in args) details[key] = args[key]
      reply(ws, evt.item.call_id, { saved: true })
    } else if (evt.item.name === 'end_call') {
      if (handed) return
      handed = true
      sendDetails('ended')
      setTimeout(function() { call.hangup() }, 4000)
    }
  })

  ws.connect()
}

call.dial(agent.dial)
`;
  return { script, config };
}

// Reads the settings back out of a script this builder made. Older scripts get a best guess.
export function readAgentScript(content) {
  const text = String(content || "");
  const start = text.indexOf(SETTINGS_START), end = text.indexOf(SETTINGS_END);
  if (start >= 0 && end > start) {
    const block = text.slice(start + SETTINGS_START.length, end).replace(/^\s*var agent\s*=\s*/, "").trim();
    try { return { madeByBuilder: true, settings: JSON.parse(block) }; } catch {}
  }
  const guess = {};
  const greeting = /initial\s*:\s*\{\s*en\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(text);
  if (greeting) guess.greeting = JSON.parse(`"${greeting[1]}"`);
  const model = /model\s*:\s*["'](gpt-[\w.-]+)["']/.exec(text);
  if (model) guess.model = model[1];
  const instructions = /"instructions"\s*:\s*"((?:[^"\\]|\\.)*)"/.exec(text);
  if (instructions) { try { guess.instructions = JSON.parse(`"${instructions[1]}"`); } catch {} }
  const map = /map of words to numbers:\s*\{([^}]*)\}/.exec(guess.instructions || "");
  if (map) guess.transfers = map[1].split(",").map((pair) => pair.split(":").map((part) => part.trim())).filter((pair) => pair.length === 2 && pair[0] && pair[1]).map(([name, number]) => ({ name, number }));
  const fallback = /call\.transfer\(['"]([^'"]+)['"]\)\s*\n?\s*\}\s*,\s*(\d+)\)/.exec(text);
  if (fallback) { guess.fallback = fallback[1]; guess.fallbackSeconds = Math.round(Number(fallback[2]) / 1000); }
  const dial = /call\.dial\(['"]([^'"]+)['"]\)/.exec(text);
  if (dial) guess.dial = dial[1];
  guess.provider = /api\.openai\.com/.test(text) ? "openai" : /generativelanguage\.googleapis\.com/.test(text) ? "gemini" : /api\.x\.ai/.test(text) ? "grok" : /elevenlabs/i.test(text) ? "elevenlabs" : null;
  return { madeByBuilder: false, settings: guess };
}

// Finds an API key written into another agent's script, so a new agent can reuse it without anyone seeing it.
export function keyInScript(content) {
  const text = String(content || "");
  return (/var\s+(?:secret|apiKey|api_key)\s*=\s*["']([^"'\n]{20,})["']/.exec(text) || [])[1] || null;
}
