// masdar-users: the only way to create, change or remove Masdar accounts.
// Runs with the service role inside Supabase; the key never reaches the browser.
import { createClient } from "npm:@supabase/supabase-js@2.121.0";
import { synthEmail, USERNAME, effective, cleanPerms } from "./shared.ts";

const URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ORIGINS = (Deno.env.get("MASDAR_ORIGINS") ?? "https://nabeel421est.github.io").split(",").map((s) => s.trim());
const ROLES = ["owner", "admin", "staff"] as const;
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const hits = new Map<string, number[]>();

function cors(req: Request) {
  const o = req.headers.get("origin") ?? "";
  return {
    "Access-Control-Allow-Origin": ORIGINS.includes(o) ? o : ORIGINS[0],
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
const out = (req: Request, status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors(req), "Content-Type": "application/json" } });
const fail = (req: Request, status: number, code: string) => out(req, status, { error: code });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(req) });
  if (req.method !== "POST") return fail(req, 405, "method");
  const origin = req.headers.get("origin");
  if (origin && !ORIGINS.includes(origin)) return fail(req, 403, "forbidden");

  const admin = createClient(URL, SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  const { data: who } = await admin.auth.getUser(token);
  if (!who?.user) return fail(req, 401, "forbidden");

  // 20 changes per minute per caller
  const now = Date.now(), list = (hits.get(who.user.id) ?? []).filter((t) => now - t < 60_000);
  if (list.length >= 20) return fail(req, 429, "rate_limited");
  list.push(now); hits.set(who.user.id, list);

  const { data: me } = await admin.from("masdar_members").select("email,role,active,perms").eq("user_id", who.user.id).maybeSingle();
  if (!me || !me.active) return fail(req, 403, "forbidden");
  const mine = effective(me.role, me.perms);
  if (!(mine.users ?? []).includes("manage")) return fail(req, 403, "forbidden");

  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return fail(req, 400, "bad_request"); }
  const action = String(b.action ?? "");
  const ident = String(b.email ?? "").normalize("NFC").trim().toLowerCase();
  let email = ident, username: string | null = null;
  if (!ident.includes("@")) {
    if (!USERNAME.test(ident)) return fail(req, 400, "bad_email");
    username = ident; email = synthEmail(ident);
  } else if (!EMAIL.test(email) || email.length > 254) return fail(req, 400, "bad_email");
  const name = b.name === undefined ? undefined : String(b.name).trim().slice(0, 80);
  const role = b.role === undefined ? undefined : String(b.role);
  const password = b.password === undefined ? undefined : String(b.password);
  const active = b.active === undefined ? undefined : !!b.active;
  const perms = b.perms === undefined ? undefined : cleanPerms(b.perms);
  if (perms === "bad") return fail(req, 400, "bad_perms");
  if (role !== undefined && !ROLES.includes(role as typeof ROLES[number])) return fail(req, 400, "bad_role");
  if (password !== undefined && (password.length < 8 || password.length > 72)) return fail(req, 400, "weak_password");
  const isOwner = me.role === "owner";
  if (!isOwner && role !== undefined && role !== "staff") return fail(req, 403, "forbidden");
  // a non-owner can only hand out permissions they hold themselves
  if (!isOwner && perms) for (const [k, acts] of Object.entries(perms)) if (acts.some((a) => !(mine[k] ?? []).includes(a))) return fail(req, 403, "forbidden");

  const { data: target } = await admin.from("masdar_members").select("email,user_id,role,active").eq("email", email).maybeSingle();
  const self = target?.user_id === who.user.id;
  if (target && !isOwner && target.role !== "staff") return fail(req, 403, "forbidden");

  const ownersLeft = async () => {
    const { count } = await admin.from("masdar_members").select("email", { count: "exact", head: true })
      .eq("role", "owner").eq("active", true).neq("email", email);
    return count ?? 0;
  };
  const log = async (act: string, rec: Record<string, unknown>) => {
    const id = "u" + now.toString(36) + crypto.randomUUID().replace(/-/g, "").slice(0, 8);
    await admin.from("masdar_docs").insert({ col: "logs", id, data: { id, ts: now, user: me.email, userName: me.email, action: act, col: "users", recId: username ?? email, ref: username ?? email, amount: 0, kind: "", info: rec } });
  };

  if (action === "create") {
    if (target) return fail(req, 409, "exists");
    if (!password) return fail(req, 400, "weak_password");
    let uid: string | undefined;
    const { data: cu, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true, user_metadata: { name } });
    if (error) {
      if (!/already|registered|exists/i.test(error.message)) return fail(req, 400, /password/i.test(error.message) ? "weak_password" : "failed");
      for (let page = 1; page <= 20 && !uid; page++) {
        const { data: lu } = await admin.auth.admin.listUsers({ page, perPage: 200 });
        uid = lu?.users.find((u) => (u.email ?? "").toLowerCase() === email)?.id;
        if (!lu || lu.users.length < 200) break;
      }
      if (!uid) return fail(req, 400, "failed");
      const { error: pe } = await admin.auth.admin.updateUserById(uid, { password, email_confirm: true, ban_duration: "none" });
      if (pe) return fail(req, 400, /password/i.test(pe.message) ? "weak_password" : "failed");
    } else uid = cu.user?.id;
    const { error: ie } = await admin.from("masdar_members").insert({ email, username, user_id: uid, name: name ?? null, role: role ?? "staff", active: true, perms: (role ?? "staff") === "owner" ? null : (perms ?? null) });
    if (ie) return fail(req, 400, "failed");
    await log("create", { email, name, role: role ?? "staff", perms: perms ?? null });
    return out(req, 200, { ok: true });
  }

  if (!target) return fail(req, 404, "not_found");

  if (action === "update") {
    if (self && ((role !== undefined && role !== target.role) || active === false || perms !== undefined)) return fail(req, 403, "self");
    if (target.role === "owner" && ((role !== undefined && role !== "owner") || active === false) && (await ownersLeft()) < 1) return fail(req, 400, "last_owner");
    if (password !== undefined || active !== undefined) {
      if (!target.user_id) return fail(req, 400, "failed");
      const patch: Record<string, unknown> = {};
      if (password !== undefined) patch.password = password;
      if (active !== undefined) patch.ban_duration = active ? "none" : "876000h";
      const { error } = await admin.auth.admin.updateUserById(target.user_id, patch);
      if (error) return fail(req, 400, /password/i.test(error.message) ? "weak_password" : "failed");
    }
    const row: Record<string, unknown> = {};
    if (name !== undefined) row.name = name;
    if (role !== undefined) row.role = role;
    if (active !== undefined) row.active = active;
    if (perms !== undefined) row.perms = (role ?? target.role) === "owner" ? null : perms;
    if (Object.keys(row).length) {
      const { error } = await admin.from("masdar_members").update(row).eq("email", email);
      if (error) return fail(req, 400, "failed");
    }
    await log("update", { email, ...row, passwordChanged: password !== undefined });
    return out(req, 200, { ok: true });
  }

  if (action === "delete") {
    if (self) return fail(req, 403, "self");
    if (target.role === "owner" && (await ownersLeft()) < 1) return fail(req, 400, "last_owner");
    const { error } = await admin.from("masdar_members").delete().eq("email", email);
    if (error) return fail(req, 400, "failed");
    if (target.user_id) await admin.auth.admin.deleteUser(target.user_id);
    await log("delete", { email, role: target.role });
    return out(req, 200, { ok: true });
  }

  return fail(req, 400, "bad_request");
});
