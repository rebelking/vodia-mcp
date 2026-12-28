// The page one person uses to say when they are busy. It knows one calendar and nothing else about the PBX.
const main = document.getElementById("main"), said = document.getElementById("said");
let data = null, day = 0, problem = "";
const DAYS = [["mon", "Monday"], ["tue", "Tuesday"], ["wed", "Wednesday"], ["thu", "Thursday"], ["fri", "Friday"], ["sat", "Saturday"], ["sun", "Sunday"]];
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) { if (key.startsWith("on")) el.addEventListener(key.slice(2), value); else if (key in el) el[key] = value; else el.setAttribute(key, value); }
  el.append(...kids.flat().filter((kid) => kid !== null && kid !== undefined && kid !== false));
  return el;
}
async function api(path, body) {
  let reply;
  try { reply = await fetch("/schedule-api" + path, body ? { method: "POST", headers: { "content-type": "application/json", "x-schedule-csrf": data?.csrf || "" }, body: JSON.stringify(body) } : {}); }
  catch { throw new Error("No connection. Check your internet and try again."); }
  const answer = await reply.json().catch(() => ({}));
  if (!reply.ok) throw Object.assign(new Error(answer.error || "Something went wrong. Try again."), { status: reply.status });
  return answer;
}
async function act(path, body, words) {
  for (const button of main.querySelectorAll("button")) button.disabled = true;
  try { data = await api(path, { ...body, from: data.from }); problem = ""; said.textContent = words; }
  catch (error) { if (error.status === 401) return closed(error.message); problem = error.message; }
  draw();
}
const move = async (from, pick) => { try { data = await api(`/week?from=${from}`); day = pick; problem = ""; } catch (error) { if (error.status === 401) return closed(error.message); problem = error.message; } draw(); };
const plus = (date, count) => new Date(Date.parse(date + "T12:00:00Z") + count * 86400000).toISOString().slice(0, 10);
const closed = (text) => main.replaceChildren(h("h1", {}, "My schedule"), h("p", { className: "bad", role: "alert" }, text));

function time(slot) {
  if (slot.booking) {
    const b = slot.booking, sure = h("div", { className: "row", hidden: true }, h("span", {}, "Nobody is told automatically. Call them first."), h("button", { type: "button", className: "main", onclick: () => act("/cancel", { id: b.id }, "Appointment cancelled") }, "Yes, cancel it"));
    return h("li", { className: "booked" + (slot.past ? " past" : "") }, h("div", { className: "row" }, h("b", {}, `${slot.label}, ${b.name}`), !slot.past && h("button", { type: "button", className: "quiet", onclick: () => { sure.hidden = !sure.hidden; } }, "Cancel appointment")),
      h("a", { href: "tel:" + b.phone.replace(/[^\d+]/g, "") }, b.phone), b.reason && h("span", {}, b.reason), sure);
  }
  const busy = slot.state === "busy";
  return h("li", {}, h("button", { type: "button", id: "t" + slot.id, className: `slot ${slot.state}${slot.past ? " past" : ""}`, disabled: slot.past, "aria-pressed": String(busy), onclick: () => act("/busy", { id: slot.id, busy: !busy }, `${slot.label} is ${busy ? "open" : "busy"}`) },
    h("span", {}, slot.label), h("span", {}, slot.past ? "Past" : busy ? "Busy" : "Open")));
}
function hoursForm() {
  const sets = DAYS.map(([id, name]) => {
    const list = h("div"), set = h("fieldset", {}, h("legend", {}, name), list);
    const range = (from, till) => { const row = h("div", { className: "range" }, h("input", { type: "time", value: from, required: true, "aria-label": `${name}, from` }), h("span", {}, "to"), h("input", { type: "time", value: till, required: true, "aria-label": `${name}, until` }), h("button", { type: "button", "aria-label": `Remove these hours on ${name}`, onclick: () => row.remove() }, "Remove")); list.append(row); };
    data.hours[id].forEach(([from, till]) => range(from, till));
    set.append(h("button", { type: "button", onclick: () => range("09:00", "12:00") }, "Add hours"));
    return { id, list, set };
  });
  return h("details", { className: "card" }, h("summary", {}, "Business hours"), h("p", { className: "muted" }, "Callers are only offered times inside these hours. No hours means closed."),
    h("form", { onsubmit: (event) => { event.preventDefault(); act("/hours", { hours: Object.fromEntries(sets.map((row) => [row.id, [...row.list.children].map((line) => [...line.querySelectorAll("input")].map((input) => input.value.slice(0, 5)))])) }, "Business hours saved"); } }, sets.map((row) => row.set), h("button", { className: "main" }, "Save hours")));
}
function draw() {
  const focus = document.activeElement?.id, today = data.days[day], free = today.times.filter((slot) => !slot.past && slot.state !== "booked"), allBusy = free.length > 0 && free.every((slot) => slot.state === "busy");
  main.replaceChildren(
    h("div", { className: "top" }, h("div", {}, h("h1", {}, data.name), h("p", { className: "muted" }, `Tap a time to change it. Times are in ${data.timezone.replace(/_/g, " ")}.`)), h("button", { type: "button", className: "quiet", onclick: async () => { try { await api("/sign-out", {}); } catch {} closed("You are signed out on this device. Ask for a new link to come back."); } }, "Sign out")),
    h("div", { className: "nav" }, h("button", { type: "button", disabled: data.from <= data.today, onclick: () => move(plus(data.from, -7) < data.today ? data.today : plus(data.from, -7), 0) }, "Earlier"), h("button", { type: "button", onclick: () => move(plus(data.from, 7), 0) }, "Later")),
    h("div", { className: "days", role: "group", "aria-label": "Choose a day" }, data.days.map((item, index) => {
      const at = new Date(item.date + "T12:00:00Z"), booked = item.times.filter((slot) => slot.booking).length;
      return h("button", { type: "button", id: "d" + item.date, "aria-pressed": String(index === day), "aria-label": `${item.label}, ${booked} booked`, onclick: () => { day = index; problem = ""; draw(); } }, at.toLocaleDateString([], { weekday: "short", timeZone: "UTC" }), h("b", {}, String(at.getUTCDate())), h("i", {}, !item.times.length ? "Closed" : booked ? `${booked} booked` : "\u00a0"));
    })),
    problem && h("p", { className: "bad", role: "alert" }, problem),
    h("div", { className: "row head" }, h("h2", {}, today.label), free.length > 0 && h("button", { type: "button", id: "whole", onclick: () => act("/day", { date: today.date, busy: !allBusy }, allBusy ? "The day is open" : "The day is busy") }, allBusy ? "Open the whole day again" : "Mark the whole day busy")),
    today.times.length ? h("ul", {}, today.times.map(time)) : h("p", {}, "Closed. There are no business hours on this day."),
    hoursForm());
  if (focus) document.getElementById(focus)?.focus({ preventScroll: true });
}
async function start() {
  const token = location.hash.slice(1);
  if (token) {
    history.replaceState(null, "", "/schedule");
    // One tap uses the link up, so a preview in a message app can't.
    const spot = h("div");
    const go = h("button", { type: "button", className: "main", onclick: async () => { go.disabled = true; try { await api("/open", { token }); await load(); } catch (error) { go.disabled = false; spot.replaceChildren(h("p", { className: "bad", role: "alert" }, error.message)); } } }, "Open my schedule");
    return main.replaceChildren(h("h1", {}, "My schedule"), h("p", {}, "This device stays signed in for 90 days. Use your own phone or computer."), spot, h("p", {}, go));
  }
  await load();
}
async function load() { try { data = await api("/week"); day = 0; draw(); } catch (error) { closed(error.message); } }
// Someone may have booked by phone while this page was in the background.
document.addEventListener("visibilitychange", () => { if (!document.hidden && data && !main.querySelector("details[open]")) move(data.from, day); });
start();
