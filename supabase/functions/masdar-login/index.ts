// masdar-login: moves an old app user (username + password kept in settings) to a real account,
// once, on their first sign-in. The old password is checked here on the server, then the old
// hash is removed from the data. Nothing is returned except ok / an error code.
import { createClient } from "npm:@supabase/supabase-js@2.121.0";
import { synthEmail, USERNAME } from "./shared.ts";

const URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ORIGINS = (Deno.env.get("MASDAR_ORIGINS") ?? "https://nabeel421est.github.io").split(",").map((s) => s.trim());

function cors(req: Request) {
  const o = req.headers.get("origin") ?? "";
  return { "Access-Control-Allow-Origin": ORIGINS.includes(o) ? o : ORIGINS[0], "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin" };
}
const out = (req: Request, status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { ...cors(req), "Content-Type": "application/json" } });
const fail = (req: Request, status: number, code: string) => out(req, status, { error: code });
const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
function same(a: string, b: string) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function verify(p: string, stored: string) {
  if (stored.startsWith("pbkdf2$")) {
    const [, it, sa, hv] = stored.split("$"); const iter = +it; if (!(iter >= 100000) || iter > 5_000_000) return false;
    const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(p), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(sa), iterations: iter }, k, 256);
    return same(b64(new Uint8Array(bits)), hv);
  }
  return same(hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("ias::" + p))), stored);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(req) });
  if (req.method !== "POST") return fail(req, 405, "method");
  const origin = req.headers.get("origin");
  if (origin && !ORIGINS.includes(origin)) return fail(req, 403, "forbidden");
  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return fail(req, 400, "bad_request"); }
  const username = String(b.username ?? "").normalize("NFC").trim().toLowerCase();
  const password = String(b.password ?? "");
  if (!USERNAME.test(username) || !password || password.length > 200) return fail(req, 401, "invalid");

  const admin = createClient(URL, SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });
  // 10 tries per 15 minutes per username and per address, shared by every function instance
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";
  const now = Date.now();
  for (const key of ["login:u:" + username, "login:ip:" + ip]) {
    const { data: n, error: re } = await admin.rpc("masdar_rate_hit", { p_key: key, p_window_seconds: 900 });
    if (re) return fail(req, 503, "failed");
    if ((n as number) >= 10) return fail(req, 429, "rate_limited");
  }
  const { data: st } = await admin.from("masdar_docs").select("data").eq("col", "settings").eq("id", "main").maybeSingle();
  const users: Array<Record<string, string>> = (st?.data?.users ?? []) as Array<Record<string, string>>;
  const old = users.find((x) => String(x.u ?? "").normalize("NFC").toLowerCase() === username);
  if (!old || !old.h || !(await verify(password, String(old.h)))) return fail(req, 401, "invalid");

  const email = synthEmail(username);
  const role = ["owner", "admin", "staff"].includes(old.role) ? old.role : "staff";
  const { data: byEmail } = await admin.from("masdar_members").select("email").eq("email", email).maybeSingle();
  const { data: byName } = await admin.from("masdar_members").select("email").eq("username", username).maybeSingle();
  if (byEmail || byName) return fail(req, 409, "exists");

  const { data: cu, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true, user_metadata: { name: old.name ?? username } });
  if (error || !cu.user) return fail(req, 400, /password/i.test(error?.message ?? "") ? "weak_password" : "failed");
  const { error: ie } = await admin.from("masdar_members").insert({ email, username, user_id: cu.user.id, name: old.name ?? username, role, active: true });
  if (ie) { await admin.auth.admin.deleteUser(cu.user.id); return fail(req, 400, "failed"); }

  // remove the old entry (and its hash) from the shared settings
  const next = { ...(st!.data as Record<string, unknown>), users: users.filter((x) => x !== old) };
  await admin.from("masdar_docs").update({ data: next, updated_at: new Date().toISOString() }).eq("col", "settings").eq("id", "main");
  const id = "u" + now.toString(36) + crypto.randomUUID().replace(/-/g, "").slice(0, 8);
  await admin.from("masdar_docs").insert({ col: "logs", id, data: { id, ts: now, user: username, userName: old.name ?? username, action: "create", col: "users", recId: username, ref: username, amount: 0, kind: "", info: { migrated: true, role } } });
  return out(req, 200, { ok: true });
});
