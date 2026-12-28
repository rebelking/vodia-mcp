// Tests a voice agent without a phone, OpenAI or the PBX.
// testAgentCalls: plays whole calls against a pretend PBX, OpenAI and clock. It only ever runs scripts that
//   buildAgentScript has just made from settings: node:vm is not a sandbox, so a script read from a PBX is never run here.
// checkAgentScript: reads any script and points out known mistakes, without running it.
import vm from "node:vm";
import { buildAgentScript, replacementModel, OPENAI_VOICES } from "./voice-agents-v1.js";

const OUTSIDE = "9011442079460000";

export function playCall(script, opt = {}) {
  let now = 0, seq = 0, timers = [], handler = null, talking = false;
  const r = { transfers: [], hangup: null, http: [], logs: [], sent: [], outputs: {}, tools: [], refusals: 0, error: null, employee: null, sockets: 0 };
  const add = (fn, ms) => { timers.push({ id: ++seq, at: now + (Number(ms) || 0), fn }); return seq; };
  const hub = {}, emit = (evt) => { if (hub.message && !hub.closed) hub.message(JSON.stringify(evt)); };
  const over = () => r.hangup !== null || r.transfers.some((row) => typeof row.to === "string");
  // OpenAI makes an answer in 1.5 seconds and the caller hears all of it after 3.
  const answer = () => {
    talking = true; emit({ type: "response.created" });
    add(() => { talking = false; emit({ type: "response.done", response: opt.noCredit ? { status: "failed", status_details: { error: { code: "insufficient_quota" } } } : { status: "completed" } }); }, 1500);
    add(() => { r.heard = now / 1000; emit({ type: "output_audio_buffer.stopped" }); }, 3000);
  };
  const useTool = ([at, name, args]) => add(() => {
    const id = `${name}#${++seq}`; r.outputs[name] ??= null; talking = true; emit({ type: "response.created" });
    add(() => {
      emit({ type: "response.output_item.done", item: { type: "function_call", name, call_id: id, arguments: JSON.stringify(args) } });
      add(() => { talking = false; emit({ type: "response.done", response: { status: "completed" } }); }, 100);
    }, 200);
  }, at);
  class Websocket {
    constructor() { r.sockets += 1; }
    header() {} on(name, fn) { hub[name] = fn; }
    connect() { add(() => { hub.open(); (opt.tools || []).forEach(useTool); if (opt.talks) chat(); if (opt.dropAt) add(() => { hub.closed = true; hub.close(); }, opt.dropAt); }, 300); }
    close() { if (hub.closed) return; hub.closed = true; add(() => hub.close(), 10); }
    send(raw) {
      if (hub.closed) return;
      const message = JSON.parse(raw); r.sent.push(message);
      if (message.type === "session.update") r.tools = message.session.tools || [];
      if (message.item?.type === "function_call_output") r.outputs[message.item.call_id.split("#")[0]] = JSON.parse(message.item.output);
      if (message.type === "response.create") { if (talking) { r.refusals += 1; add(() => emit({ type: "error", error: { code: "conversation_already_has_active_response" } }), 20); } else answer(); }
    }
  }
  // A caller who keeps talking: says something every opt.talks seconds and gets an answer.
  const chat = () => add(() => { if (!talking && !hub.closed) { emit({ type: "input_audio_buffer.speech_started" }); add(answer, 1000); } chat(); }, opt.talks * 1000);
  const call = {
    callid: "test", extension: "800", lang: opt.lang, ivraction: opt.ivraction,
    http(fn) { handler = fn; }, hangup() { r.hangup ??= now / 1000; }, control(args) { r.cancelled = args.action === "cancel"; }, say() {},
    transfer(to) { r.transfers.push({ at: now / 1000, to }); },
    dial(to) {
      if (typeof to === "object") { r.employee = to; if (opt.employee) add(() => handler({ body: JSON.stringify({ type: "att_transfer", result: String(opt.employee === "accept") }) }), 4000); return "leg"; }
      if (!opt.noAnswer) for (const at of [700, 750]) add(() => handler({ body: JSON.stringify({ type: "realtime.call.incoming", data: { call_id: "rtc_test" } }) }), at);
    },
  };
  if (opt.before70) delete call.control;
  const system = { http(request) {
    if (/\/accept$/.test(request.url)) { r.accepts = (r.accepts || 0) + 1; r.accept = JSON.parse(request.body); add(() => request.callback(opt.accept || 200, "{}"), 300); return; }
    if (/\/schedule-agent\//.test(request.url)) {
      const path = request.url.split("/").at(-1); (r.calendar ||= []).push({ path, body: JSON.parse(request.body), key: request.header.find((row) => row.name === "Authorization")?.value });
      if (opt.calendar !== "silent") add(() => request.callback(opt.calendar === "down" ? 500 : 200, JSON.stringify(opt.calendar === "taken" && path === "book" ? { ok: false, error: "not_open", openings: [{ id: "2030-01-07T10:00", say: "Monday at 10" }] } : path === "book" ? { ok: true, booked: "Monday at 9" } : { ok: true, openings: [{ id: "2030-01-07T09:00", say: "Monday at 9" }] })), 400);
      return;
    }
    r.http.push(JSON.parse(request.body)); add(() => request.callback(200, "{}"), 400);
  } };
  const world = vm.createContext({ call, system, Websocket, tables: { cobjs: { get: () => "<sip:+15555550100@test>" } }, setTimeout: add, clearTimeout: (id) => { timers = timers.filter((row) => row.id !== id); }, console: { log: (text) => r.logs.push(String(text)) } });
  try {
    vm.runInContext(script, world, { timeout: 2000 });
    while (timers.length && !over()) {
      timers.sort((a, b) => a.at - b.at || a.id - b.id);
      const next = timers.shift();
      if (next.at > (opt.seconds || 60) * 1000) break;
      now = next.at; next.fn();
    }
  } catch (error) { r.error = error.message; }
  return r;
}

// Every call an agent with these settings has to survive. Returns [{ name, ok, detail }].
export function testAgentCalls(input) {
  const { script, config } = buildAgentScript(input), out = [];
  const add = (name, ok, detail) => out.push({ name, ok: Boolean(ok), detail });
  const person = (r) => r.transfers.find((row) => typeof row.to === "string");
  const saved = (name, r) => { const got = person(r); add(name, got && got.at <= 13, got ? `the caller reaches ${got.to} after ${Math.round(got.at)} s` : config.fallback ? "the caller is never passed on" : "the caller is hung up on, because no fallback is set"); };
  const first = playCall(script, { seconds: 20 });
  add("It answers", !first.error && first.sockets === 1 && first.accepts === 1, first.error || `it answers with ${config.model}`);
  saved("OpenAI doesn't pick up", playCall(script, { noAnswer: true }));
  saved("OpenAI refuses the call (bad key)", playCall(script, { accept: 401 }));
  saved("No OpenAI credit left", playCall(script, { noCredit: true }));
  saved("OpenAI drops out in the middle", playCall(script, { dropAt: 5000 }));
  const long = playCall(script, { seconds: 900, talks: 20 });
  add("A long call isn't cut off", !long.transfers.length && long.hangup === null, "still talking after 15 minutes");
  const endless = playCall(script, { seconds: 1800, talks: 20 }), end = person(endless)?.at ?? endless.hangup;
  add("A call that never ends", end > 1190 && end < 1230, person(endless) ? `goes to ${person(endless).to} after 20 minutes` : "ends politely after 20 minutes");
  const silent = playCall(script, { seconds: 300 });
  add("Nobody is talking", !silent.transfers.length && (config.endCall ? silent.hangup > 50 && silent.hangup < 90 : silent.hangup === null), config.endCall ? `it asks once, then hangs up after ${Math.round(silent.hangup)} s` : "it asks once and keeps waiting");
  let refusals = 0;
  const use = (name, args, opt = {}) => { const r = playCall(opt.script || script, { ...opt, tools: [[5000, name, args]] }); refusals += r.refusals; return r; };
  if (config.transfers.length) {
    const row = config.transfers[0];
    if (config.transferMode === "direct") {
      const r = use("transfer_call", { destination: row.name });
      add("A transfer", person(r)?.to === row.number && person(r).at >= (r.heard || 0), `the caller hears the sentence first, then goes to ${row.number}`);
    } else {
      const yes = use("transfer_call", { destination: row.name, reason: "Test" }, { employee: "accept" });
      add("The employee takes the call", yes.employee?.dest === row.number && !yes.transfers.some((t) => t.to.action === "resume"), `${row.number} is asked first, then connected`);
      const no = use("transfer_call", { destination: row.name, reason: "Test" }, { employee: "reject" });
      add("The employee says no", no.transfers.some((t) => t.to.action === "resume"), "the caller comes back to the assistant");
      const silent = use("transfer_call", { destination: row.name, reason: "Test" });
      add("The employee doesn't answer", silent.cancelled && silent.transfers.some((t) => t.to.action === "resume"), "the ringing stops and the caller comes back");
      const old = use("transfer_call", { destination: row.name }, { before70: true });
      add("A PBX older than version 70", person(old)?.to === row.number, "the caller is transferred directly, never left on hold");
      for (const [tool, action] of [["call_accept", "accept"], ["call_reject", "reject"]]) add(`The employee's side: ${action}`, use(tool, {}, { ivraction: "Test caller" }).transfers.some((t) => t.to.action === action), "ok");
    }
    const outside = use("transfer_call", { destination: OUTSIDE });
    add("A caller asks for an outside number", !outside.employee && !person(outside), "refused");
  }
  if (config.details.length) {
    const key = config.details[0].replace(/[^\w]+/g, "_").toLowerCase(), r = playCall(script, { tools: [[5000, "save_caller_details", { [key]: "PRIVATE" }], [12000, "end_call", {}]] });
    add("Details are kept private", !r.logs.some((line) => line.includes("PRIVATE")), "not written to the PBX log");
    if (config.webhook) add("Details reach the webhook", r.http.length === 1 && r.http[0].details[key] === "PRIVATE", "sent once, when the call ends");
  }
  if (config.schedule) {
    const look = use("find_open_times", { date: "2030-01-07" });
    add("Looking up open times", look.calendar?.[0]?.path === "openings" && look.outputs.find_open_times?.openings?.length === 1, "the caller is offered only what the calendar returns");
    const who = { slot: "2030-01-07T09:00", name: "PRIVATE", phone: "5555550100" }, done = use("book_time", who), taken = use("book_time", who, { calendar: "taken" });
    add("Booking a time", done.outputs.book_time?.ok === true && done.calendar?.length === 1 && !done.logs.some((line) => line.includes("PRIVATE")), "booked once, and the name is not written to the PBX log");
    add("Somebody else just took the time", taken.outputs.book_time?.ok === false && taken.sent.some((m) => /not booked/i.test(m.response?.instructions || "")), "not booked; other times are offered");
    const lost = ["down", "silent"].map((calendar) => use("book_time", who, { calendar }));
    add("The calendar doesn't answer", lost.every((r) => r.outputs.book_time?.error === "calendar_unavailable" && !r.error), "the caller is told nothing was booked");
  }
  const offTopic = (count) => playCall(script, { seconds: 45, tools: Array.from({ length: count }, (_, i) => [5000 + i * 10000, "off_topic", {}]) });
  const twice = offTopic(2), three = offTopic(3);
  refusals += twice.refusals + three.refusals;
  add("Questions that have nothing to do with the business", twice.hangup === null && !twice.transfers.length && !three.transfers.length && (config.endCall ? three.hangup !== null && three.hangup >= three.heard : three.hangup === null), config.endCall ? "not answered; the third in a row ends the call politely" : "not answered");
  if (config.endCall) { const r = use("end_call", {}); add("Saying goodbye", r.hangup !== null && r.hangup >= (r.heard || 0), "hangs up after the caller heard it"); }
  if (config.greetingEs) add("A Spanish caller", playCall(script, { lang: "sp", seconds: 5 }).sent.some((m) => m.response?.instructions?.includes(JSON.stringify(config.greetingEs))), "greeted in Spanish when the PBX language is Spanish");
  add("The AI never talks over itself", refusals === 0, refusals ? `${refusals} answers were refused` : "one answer at a time");
  return out;
}

// Known mistakes in any script, by line. The script is only compiled, never run, and none of it is repeated here.
export function checkAgentScript(content) {
  const text = String(content || ""), lines = text.split("\n"), out = [];
  const at = (re) => { const i = lines.findIndex((line) => !/^\s*\/\//.test(line) && re.test(line)); return i < 0 ? 0 : i + 1; };
  const add = (level, message, line) => out.push({ level, message, ...(line ? { line } : {}) });
  const code = lines.filter((line) => !/^\s*\/\//.test(line)).join("\n");
  if (!code.trim()) return out;
  try { new vm.Script(text); } catch { add("error", "The script has a syntax error, so the agent can't run."); }
  if (at(/^\s*```/)) add("error", "Markdown lines (```) were pasted into the script.", at(/^\s*```/));
  const model = /["'](gpt-[\w.-]*realtime[\w.-]*)["']/.exec(code)?.[1];
  if (model && (replacementModel(model) || /^gpt-4o/.test(model))) add("error", `OpenAI is turning off ${model}. Use ${replacementModel(model) || "gpt-realtime-2.1"}.`, at(new RegExp(`["']${model.replaceAll(".", "\\.")}["']`)));
  if (/api\.openai\.com/.test(code)) {
    if (!/(<|>|>=|<=|[!=]==?)\s*\d{3}\b/.test(code)) add("error", "It doesn't check whether OpenAI accepted the call, so a bad key leaves the caller in silence.", at(/\/accept/));
    if (!/["']error["']/.test(code)) add("warning", "Errors from OpenAI are ignored, so nothing in the log explains a failure.");
    if (!/response\.done/.test(code)) add("warning", "It doesn't wait for the AI to finish before asking it to speak again, so some answers are refused.", at(/response\.create/));
    const voice = /["'](fable|onyx|nova)["']/.exec(code)?.[1];
    if (voice && !OPENAI_VOICES.includes(voice)) add("error", `${voice} is not a voice the Realtime models have.`, at(/["'](fable|onyx|nova)["']/));
  }
  if (/call\.transfer\(\s*(args\.)?destination\s*\)/.test(code) || /return wanted\b/.test(code)) add("error", "A caller can ask to be sent to any number, including international ones. Allow only listed destinations.", at(/call\.transfer\(\s*(args\.)?destination\s*\)|return wanted\b/));
  if (/console\.log\([^\n]*(JSON\.stringify\((args|payload|functionArgs|body)\)|arguments)/.test(code)) add("warning", "What callers say is written to the PBX log.", at(/console\.log\([^\n]*(JSON\.stringify\((args|payload|functionArgs|body)\)|arguments)/));
  if (/DEMO ONLY|demo_fallback|allowDemo\w*\s*=\s*true/.test(code)) add("warning", "It can read made-up demo data to real callers.", at(/allowDemo\w*\s*=\s*true|demo_fallback/));
  return out;
}
