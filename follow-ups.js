// Follow-up questions after an account change.
//
// Some PBX settings only make sense together with others: hunt group step
// extensions need a ring time, a queue wait limit needs somewhere for callers
// to go. Nothing here blocks a change. It looks at what the account will hold
// once the change is applied and lists what is still open, so the assistant
// can ask the administrator instead of leaving it half set up.
//
// Each rule says which account type it covers, which fields make it relevant,
// and returns the questions to ask. Add a rule to cover another setup.

const filled = (value) => value !== undefined && value !== null && String(value).trim() !== "";

// What kind of account this is, from the settings the PBX returns
// (or the type it is being created as).
export function accountKind(current = {}, type = "") {
  const t = String(type || "").toLowerCase();
  if (t === "hunts" || t === "huntgroup") return "huntgroup";
  if (t === "acds" || t === "queue") return "queue";
  if (t === "orbits" || t === "orbit") return "orbit";
  if (current && typeof current === "object") {
    if (Object.hasOwn(current, "st1_ext")) return "huntgroup";
    if (Object.hasOwn(current, "wait_time") || Object.hasOwn(current, "wait_dest")) return "queue";
  }
  return null;
}

const HUNT_STEP_FIELDS = /^st[1-4]_(ext|dur|miss)$|^algo$/;

const rules = [
  {
    kind: "huntgroup",
    touches: (changes) => Object.keys(changes).some((k) => HUNT_STEP_FIELDS.test(k)),
    ask(after, changes) {
      const questions = [];
      for (const n of [1, 2, 3]) {
        if (filled(after[`st${n}_ext`]) && !filled(after[`st${n}_dur`])) {
          questions.push({ field: `st${n}_dur`, question: `Step ${n} rings ${after[`st${n}_ext`]}. How many seconds should it ring before moving on?` });
        }
      }
      if (Object.hasOwn(after, "algo") && !filled(after.algo) && Object.keys(changes).some((k) => /^st[1-4]_ext$/.test(k))) {
        questions.push({ field: "algo", question: "Should the extensions in each step ring all at once, or one by one?" });
      }
      const lastStep = [1, 2, 3].filter((n) => filled(after[`st${n}_ext`])).pop() || 0;
      for (const n of [2, 3]) {
        if (n > lastStep && !filled(after[`st${n}_ext`]) && filled(after[`st${n - 1}_ext`])) {
          questions.push({ field: `st${n}_ext`, question: `Do you want a step ${n}? If so, which extensions, and for how many seconds?` });
        }
      }
      if (lastStep && !filled(after.st4_ext)) {
        questions.push({ field: "st4_ext", question: "Do you want a final stage, for example a voicemail box or another number, if nobody answers?" });
      }
      return questions;
    },
  },
  {
    kind: "queue",
    touches: (changes) => ["wait_time", "wait_dest", "maxcall", "max_call_action", "max_call_dest"].some((k) => Object.hasOwn(changes, k)),
    ask(after) {
      const questions = [];
      if (filled(after.wait_time) && !filled(after.wait_dest)) questions.push({ field: "wait_dest", question: `Callers wait up to ${after.wait_time} seconds. Where should they go after that?` });
      if (filled(after.wait_dest) && !filled(after.wait_time)) questions.push({ field: "wait_time", question: `Callers go to ${after.wait_dest} after the wait limit. How many seconds should that limit be?` });
      if (filled(after.maxcall) && !filled(after.max_call_dest)) questions.push({ field: "max_call_dest", question: `The queue takes up to ${after.maxcall} waiting calls. Where should calls go when it is full?` });
      return questions;
    },
  },
];

// The questions to ask after this change, or [] when nothing is open.
// current: the account's settings now (may be empty for a new account).
// changes: the fields being set. type: the account type, when known.
export function followUpQuestions({ current = {}, changes = {}, type = "" } = {}) {
  const base = current && typeof current === "object" ? current : {};
  const kind = accountKind(base, type);
  if (!kind || !changes || typeof changes !== "object") return [];
  const after = { ...base, ...changes };
  const seen = new Set();
  const out = [];
  for (const rule of rules) {
    if (rule.kind !== kind || !rule.touches(changes)) continue;
    for (const q of rule.ask(after, changes)) {
      if (seen.has(q.field)) continue;
      seen.add(q.field);
      out.push(q);
    }
  }
  return out;
}

// One line for the tool's answer, telling the assistant to ask.
export function followUpText(questions, account) {
  if (!questions?.length) return "";
  const who = account ? ` for ${account}` : "";
  return ` STILL OPEN${who} — the change is fine as planned, but once it is applied ask the administrator, in plain words, unless they already said: ${questions.map((q) => q.question).join(" ")}`;
}
