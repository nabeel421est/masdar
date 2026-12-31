// Username accounts get a fixed internal address so people can keep signing in with a name.
export const SYNTH_DOMAIN = "users.masdar.local";
export function synthEmail(username: string) {
  const b = new TextEncoder().encode(username.normalize("NFC").trim().toLowerCase());
  return "u" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("") + "@" + SYNTH_DOMAIN;
}
export const USERNAME = /^[\p{L}\p{N}._-]{2,40}$/u;

// Permission model (keep in sync with index.html PSECT/ROLE_DEF and private.role_default).
export const ALLOWED: Record<string, string[]> = {"sales":["view","add","edit","delete"],"issues":["view","add","edit","delete"],"salesReturns":["view","add","edit","delete"],"purchases":["view","add","edit","delete"],"purchaseReturns":["view","add","edit","delete"],"receipts":["view","add","edit","delete"],"payments":["view","add","edit","delete"],"customers":["view","add","edit","delete"],"suppliers":["view","add","edit","delete"],"statement":["view"],"items":["view","add","edit","delete"],"stockCount":["view","add","edit","delete"],"receiving":["view","receive"],"prices":["view"],"dailyClose":["view"],"reports":["view"],"audit":["view"],"settings":["edit"],"backup":["export","import"],"users":["manage"]};
export const ROLE_DEF: Record<string, Record<string, string[]>> = { admin: {"sales":["view","add","edit","delete"],"issues":["view","add","edit","delete"],"salesReturns":["view","add","edit","delete"],"purchases":["view","add","edit","delete"],"purchaseReturns":["view","add","edit","delete"],"receipts":["view","add","edit","delete"],"payments":["view","add","edit","delete"],"customers":["view","add","edit","delete"],"suppliers":["view","add","edit","delete"],"statement":["view"],"items":["view","add","edit","delete"],"stockCount":["view","add","edit","delete"],"receiving":["view","receive"],"prices":["view"],"dailyClose":["view"],"reports":["view"],"audit":["view"],"settings":["edit"],"backup":["export","import"],"users":["manage"]}, staff: {"sales":["view","add","edit"],"issues":["view","add","edit"],"salesReturns":["view","add","edit"],"receipts":["view","add","edit"],"customers":["view","add","edit"],"statement":["view"],"items":["view","add"],"receiving":["view","receive"],"dailyClose":["view"]} };
export function effective(role: string, perms: Record<string, string[]> | null): Record<string, string[]> {
  if (role === "owner") return ALLOWED;
  return perms ?? ROLE_DEF[role] ?? {};
}
export function cleanPerms(p: unknown): Record<string, string[]> | null | "bad" {
  if (p === null || p === undefined) return null;
  if (typeof p !== "object" || Array.isArray(p)) return "bad";
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(p as Record<string, unknown>)) {
    if (!ALLOWED[k] || !Array.isArray(v)) return "bad";
    const acts = [...new Set(v.map(String))];
    if (acts.some((a) => !ALLOWED[k].includes(a))) return "bad";
    if (acts.length) out[k] = acts;
  }
  return out;
}
