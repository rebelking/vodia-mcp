// Shared word search for the API catalog and the settings lookup.
// People say "settings" where the PBX says "config", and "tenant" where the API says "domain".
const SAME = [["setting", "config"], ["tenant", "domain"]];
const GENERIC = /^(?:settings?|config|configs|configuration|configurations)$/;

export const isGenericWord = (word) => GENERIC.test(word);
export const wordsOf = (query) => String(query || "").toLowerCase().split(/\s+/).filter(Boolean);
// Every spelling a word stands for: "settings" also finds "config" and "configuration".
export function spellings(word) {
  const w = String(word).toLowerCase();
  for (const group of SAME) if (group.some((stem) => new RegExp(`^${stem}(?:s|uration|urations)?$`).test(w))) return group;
  return [w];
}

// Operations that match every word, best first: words that are a whole part of the path count most,
// so "system settings" puts /rest/system/config ahead of everything that only mentions settings.
export function searchOperations(operations, query) {
  const words = wordsOf(query);
  if (!words.length) return operations;
  const rows = [];
  operations.forEach((op, order) => {
    const text = `${op.operationId} ${op.path} ${op.summary} ${(op.tags || []).join(" ")}`.toLowerCase();
    if (!words.every((word) => spellings(word).some((s) => text.includes(s)))) return;
    const parts = String(op.path).toLowerCase().split("/").filter(Boolean);
    const score = words.reduce((sum, word) => sum + (spellings(word).some((s) => parts.includes(s) || parts.includes(`${s}s`)) ? 1 : 0), 0);
    rows.push({ op, order, score, extra: parts.length });
  });
  return rows.sort((a, b) => b.score - a.score || (a.score ? a.extra - b.extra : 0) || a.order - b.order).map((row) => row.op);
}
