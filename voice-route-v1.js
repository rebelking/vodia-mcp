// Can a voice agent reach OpenAI? The agent's script dials a name ("openai"). That call goes through the
// tenant's dial plan, so it only works when an OpenAI trunk is on, a rule sends that name to it, and no
// earlier rule (such as a catch-all "*" to the normal carrier) takes the call first.
// Everything here is worked out from what was read; nothing is changed. Each problem carries the plan call that fixes it.

const isOff = (value) => String(value ?? "") === "true";
const isOpenAiTrunk = (trunk) => /(^|[.@:/])openai\.com\b/i.test(`${trunk?.registrar || ""} ${trunk?.proxy || ""}`);
const pref = (rule) => { const n = Number(rule?.preference); return Number.isFinite(n) && String(rule?.preference ?? "").trim() !== "" ? n : Infinity; };

// Whether a dial plan pattern takes this name. Only plain names and * are understood; anything else is left alone.
export function patternTakes(pattern, name) {
  const text = String(pattern ?? "").trim().toLowerCase(), want = String(name).toLowerCase();
  if (!text || !/^[\w*+.-]+$/.test(text)) return false;
  return new RegExp(`^${text.split("*").map((part) => part.replace(/[.+\-]/g, "\\$&")).join(".*")}$`).test(want);
}

// trunks: the tenant's trunk list. plan: { id, name, data } with the dial plan the agent uses, or null.
// assigned: false when neither the agent nor the tenant's default names a dial plan. A plan that nobody uses routes
// nothing, however right its rules are; plan is then the one to assign, if that is clear. plans: every dial plan there is.
export function checkOpenAiRoute({ domain, dial = "openai", trunks, plan, assigned = true, plans = null }) {
  const problems = [], list = (Array.isArray(trunks) ? trunks : []).filter(isOpenAiTrunk);
  if (!Array.isArray(trunks)) return { status: "unknown", dial, problems, summary: "The trunks could not be read, so it is not known whether this agent can reach OpenAI." };
  const planName = plan ? `dial plan "${plan.name}"` : "the dial plan";
  const rules = Array.isArray(plan?.data?.dps) ? plan.data.dps : null;
  const active = (rules || []).filter((rule) => !isOff(rule.dis)).sort((a, b) => pref(a) - pref(b));
  const toOpenAi = active.filter((rule) => patternTakes(rule.pattern, dial) && list.some((trunk) => String(trunk.id) === String(rule.trunk)));
  // The rule written for this name counts most; a catch-all to OpenAI also works.
  const rule = toOpenAi.find((row) => String(row.pattern).trim().toLowerCase() === dial.toLowerCase()) || toOpenAi[0] || null;
  const trunk = list.find((row) => String(row.id) === String(rule?.trunk)) || list.find((row) => !isOff(row.disabled)) || list[0] || null;

  if (!trunk) {
    problems.push({ code: "no-trunk", text: "There is no OpenAI trunk on this tenant.", fixLabel: "Add the OpenAI trunk", ask: "The OpenAI project ID (starts with proj_) is needed for the trunk.", fix: { tool: "plan_create_predefined_trunk", arguments: { domain, provider: "OpenAI" } } });
  } else if (isOff(trunk.disabled)) {
    problems.push({ code: "trunk-off", text: `The OpenAI trunk "${trunk.name}" is turned off.`, fixLabel: "Turn on the OpenAI trunk", fix: { tool: "plan_set_sip_trunk_enabled", arguments: { domain, trunk_id: String(trunk.id), enabled: true, reason: `Voice agents need the OpenAI trunk ${trunk.name}` } } });
  }
  if (!assigned && Array.isArray(plans) && !plan) {
    const names = plans.map((row) => `"${row.name}"`).join(", ");
    problems.push(plans.length ? { code: "not-assigned", text: `This tenant has no default dial plan, and more than one to choose from: ${names}. Pick one as "Default dial plan" in the tenant's General Settings.` }
      : { code: "no-plan", text: "This tenant has no dial plan.", fixLabel: "Create a dial plan", fix: { tool: "plan_create_dial_plan", arguments: { domain, name: "Default", reason: `Voice agents need a dial plan that sends "${dial}" to OpenAI` } } });
  }
  if (!rules) return { status: problems.length ? "problem" : "unknown", dial, trunk: trunk && { id: String(trunk.id), name: trunk.name }, problems, summary: problems.length ? problems.map((row) => row.text).join(" ") : "The dial plan this agent uses could not be read, so it is not known whether it can reach OpenAI." };

  const save = (dps) => ({ tool: "plan_update_dial_plan", arguments: { domain, dialplan_id: String(plan.id), changes: { ...plan.data, dps }, reason: `Send "${dial}" to the OpenAI trunk first, so voice agents reach OpenAI. Other rules stay as they are.` } });
  // A place before every rule that would take the call. Others only move when there is no room before them.
  const placed = (lowest) => lowest === Infinity ? { at: 10, shift: 0 } : lowest > 1 ? { at: Math.max(1, Math.floor(lowest / 2)), shift: 0 } : { at: 5, shift: 10 - Math.min(lowest, 0) };
  const shifted = (row, by) => by && pref(row) !== Infinity ? { ...row, preference: String(pref(row) + by) } : row;
  const taking = active.filter((row) => row !== rule && patternTakes(row.pattern, dial) && !list.some((item) => String(item.id) === String(row.trunk)));

  if (trunk && !rule) {
    const { at, shift } = placed(taking.length ? pref(taking[0]) : Infinity);
    const off = rules.find((row) => isOff(row.dis) && String(row.pattern).trim().toLowerCase() === dial.toLowerCase() && String(row.trunk) === String(trunk.id));
    const dps = off ? rules.map((row) => row === off ? { ...row, dis: "false", preference: String(at) } : shifted(row, shift))
      : [{ preference: String(at), trunk: String(trunk.id), pattern: dial, replacement: "", cmc: "", sf: "", dis: "false" }, ...rules.map((row) => shifted(row, shift))];
    problems.push({ code: off ? "rule-off" : "no-rule", text: off ? `The rule in ${planName} that sends "${dial}" to OpenAI is turned off.` : `No rule in ${planName} sends "${dial}" to the OpenAI trunk.`, fixLabel: off ? "Turn on the dial plan rule" : "Add the dial plan rule", fix: save(dps) });
  } else if (rule) {
    // Same preference counts too: which of the two goes first is then not certain.
    const first = taking.find((row) => pref(row) <= pref(rule));
    if (first) {
      const { at, shift } = placed(pref(first));
      const other = trunks.find((row) => String(row.id) === String(first.trunk));
      problems.push({ code: "rule-order", text: `In ${planName}, the rule "${first.pattern}"${other ? ` to ${other.name}` : ""} (preference ${first.preference}) comes before the "${rule.pattern}" rule to OpenAI (preference ${rule.preference}), so it takes the call.`, fixLabel: "Move the OpenAI rule first", fix: save(rules.map((row) => row === rule ? { ...row, preference: String(at) } : shifted(row, shift))) });
    }
  }
  if (!assigned) {
    // As the default it also counts for every account without a plan of its own, so say so when it can dial out.
    const others = active.some((row) => !list.some((item) => String(item.id) === String(row.trunk)));
    problems.push({ code: "not-assigned", text: `The dial plan "${plan.name}" is not in use: the tenant's default dial plan is None, so "${dial}" goes nowhere.${others ? " As the default, its other rules also count for every account without its own dial plan." : ""}`, fixLabel: "Make it the default dial plan", fix: { tool: "plan_update_tenant_settings", arguments: { domain, changes: { default_dialplan: String(plan.id) }, reason: `Make "${plan.name}" the default dial plan, so voice agents reach OpenAI` } } });
  }
  const status = problems.length ? "problem" : "ok";
  return { status, dial, trunk: trunk && { id: String(trunk.id), name: trunk.name }, dialPlan: { id: String(plan.id), name: plan.name }, problems, summary: status === "ok" ? `The way to OpenAI is right: "${dial}" goes to the OpenAI trunk "${trunk.name}" through ${planName}.` : problems.map((row) => row.text).join(" ") };
}

// The same for the AI app: what is wrong and the exact call that fixes each part.
export function routeText(route) {
  if (!route || route.status === "ok") return "";
  if (route.status === "unknown") return ` ${route.summary}`;
  return ` THIS AGENT CAN'T REACH OPENAI YET: ${route.summary} Tell the person and offer to fix it (${route.problems.map((row) => row.fix ? `${row.fixLabel}: ${row.fix.tool}` : "ask the person to choose the dial plan").join("; ")}). The exact arguments are in openaiRoute.problems[].fix. Fix one at a time, then call check_voice_agent_route again.`;
}
