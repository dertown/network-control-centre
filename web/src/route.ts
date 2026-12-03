// Small helpers for the hash route (#/page?key=value) and for view preferences kept in
// localStorage, shared by every page so each doesn't parse them its own way.

/** hashParams is the query part of the hash route: #/dns?tab=zones → tab=zones. */
export function hashParams(): URLSearchParams {
  const h = window.location.hash;
  const i = h.indexOf("?");
  return new URLSearchParams(i >= 0 ? h.slice(i + 1) : "");
}

/** hashParam is one value from the hash route's query, or null. */
export const hashParam = (key: string): string | null => hashParams().get(key);

/** loadPref reads a saved choice, falling back to def if it is missing, unknown or storage is blocked. */
export function loadPref<T extends string>(key: string, ok: readonly T[], def: T): T {
  try { const v = localStorage.getItem(key) as T; return ok.includes(v) ? v : def; } catch { return def; }
}

/** savePref stores a choice; a blocked localStorage is ignored. */
export function savePref(key: string, v: string) {
  try { localStorage.setItem(key, v); } catch { /* storage blocked */ }
}
