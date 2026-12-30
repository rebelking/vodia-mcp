// Phone template parameters: the PBX's "Template Parameter" page, for one extension or a whole tenant.
// A "General" parameter is a block of lines that goes into the phone's settings file as it is. These helpers
// add, change or remove single lines and leave every other line alone.

const LINE = /^(\s*)([^\s#=<;][^=<]*?)\s*=\s*(.*?)\s*$/;
export const PARAMETER_KEY = /^[A-Za-z0-9][A-Za-z0-9_.$%{}\[\]-]{0,199}$/;
export const isXml = (value) => /^\s*</.test(String(value || ""));

export const paramRow = (row) => ({
  name: String(row?.name ?? ""), display: String(row?.display || row?.name || ""), vendor: String(row?.vendor || "Other"),
  block: row?.textarea === true, set: row?.override === true, value: String(row?.value ?? ""), inherited: String(row?.default ?? ""),
});

export function findParameter(rows, wanted) {
  const text = String(wanted || "").trim().toLowerCase();
  const exact = rows.filter((row) => row.name.toLowerCase() === text);
  const hits = exact.length ? exact : rows.filter((row) => row.display.toLowerCase() === text);
  if (hits.length === 1) return hits[0];
  if (hits.length > 1) throw new Error(`"${wanted}" fits more than one parameter: ${hits.map((row) => row.name).join(", ")}. Use one of these names.`);
  const near = rows.filter((row) => `${row.name} ${row.display}`.toLowerCase().includes(text)).slice(0, 8);
  throw new Error(`The PBX has no template parameter "${wanted}".${near.length ? ` Close ones: ${near.map((row) => row.name).join(", ")}.` : ""} A new phone setting is not a parameter of its own: add it as a line to the vendor's General parameter, for example yealink-general.`);
}

// What a phone gets now: the value set at this level, or else the one it takes over from the level above.
export const effective = (row) => (row.set ? row.value : row.inherited);

export function mergeLines(current, changes) {
  const text = String(current || "").replace(/\r\n?/g, "\n");
  if (isXml(text)) throw new Error("This parameter holds XML, not lines like name = value. Read it first and send the complete new text as value.");
  let lines = text === "" ? [] : text.replace(/\n+$/, "").split("\n");
  const rows = [];
  for (const { key, value } of changes) {
    if (!PARAMETER_KEY.test(key)) throw new Error(`"${key}" is not a valid setting name.`);
    if (value !== null && /[\r\n]/.test(value)) throw new Error(`The value of ${key} must be one line.`);
    const at = lines.flatMap((line, index) => (LINE.exec(line)?.[2] === key ? [index] : []));
    const before = at.length ? LINE.exec(lines[at.at(-1)])[3] : null;
    if (value === null) { if (!at.length) throw new Error(`${key} is not in this parameter, so there is nothing to remove.`); lines = lines.filter((_, index) => !at.includes(index)); }
    else if (at.length) { lines[at.at(-1)] = `${key} = ${value}`; lines = lines.filter((_, index) => !at.slice(0, -1).includes(index)); }
    else lines.push(`${key} = ${value}`);
    rows.push({ key, before, after: value });
  }
  return { value: lines.join("\n"), rows };
}
