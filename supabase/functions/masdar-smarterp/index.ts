// masdar-smarterp: sends Masdar purchase invoices to SmartERP.
// SmartERP's API has no "add purchase" (and the API feature is off for this account), so the
// tool works through SmartERP's own pages, signed in as a dedicated user: supplier and product
// search, "Add Purchase by CSV", the purchases list (to confirm and avoid duplicates) and
// "Add payment". The official API v3 is only used, when available, to add missing items/suppliers.
// Credentials come only from Edge Function secrets: SMARTERP_COMPANY, SMARTERP_USERNAME, SMARTERP_PASSWORD.
import { createClient } from "npm:@supabase/supabase-js@2.121.0";

const SB_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const BASE = (Deno.env.get("SMARTERP_BASE") ?? "https://smarterp.top").replace(/\/+$/, "");
const CO = Deno.env.get("SMARTERP_COMPANY") ?? "";
const USER = Deno.env.get("SMARTERP_USERNAME") ?? "";
const PASS = Deno.env.get("SMARTERP_PASSWORD") ?? "";
const ORIGINS = (Deno.env.get("MASDAR_ORIGINS") ?? "https://nabeel421est.github.io").split(",").map((s) => s.trim());
const UA = "Mozilla/5.0 (Masdar-SmartERP-Sync)";

class Fail extends Error {
  constructor(public code: string, public detail = "", public retry = true, public stopRun = false) { super(code + (detail ? ": " + detail : "")); }
}
// deno-lint-ignore no-explicit-any
type J = any;

function cors(req: Request) {
  const o = req.headers.get("origin") ?? "";
  return { "Access-Control-Allow-Origin": ORIGINS.includes(o) ? o : ORIGINS[0], "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-masdar-cron", "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin" };
}
const out = (req: Request, status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { ...cors(req), "Content-Type": "application/json" } });

// ---------- helpers ----------
const r3 = (n: number) => Math.round((+n || 0) * 1000) / 1000;
const norm = (s: unknown) => String(s ?? "").normalize("NFC").replace(/\s+/g, " ").trim().toLowerCase();
function findKey(o: J, keys: string[]): string {
  if (!o || typeof o !== "object") return "";
  for (const k of keys) if (typeof o[k] === "string" && o[k]) return o[k];
  for (const v of Object.values(o)) { const f = findKey(v, keys); if (f) return f; }
  return "";
}
function findArrays(o: J, acc: J[][] = []): J[][] {
  if (Array.isArray(o)) { if (o.length && typeof o[0] === "object") acc.push(o); o.forEach((x) => findArrays(x, acc)); }
  else if (o && typeof o === "object") Object.values(o).forEach((v) => findArrays(v, acc));
  return acc;
}
const rows = (j: J): J[] => findArrays(j).flat();
const pick = (o: J, ...ks: string[]) => { for (const k of ks) if (o && o[k] !== undefined && o[k] !== null && o[k] !== "") return o[k]; return undefined; };
const textOf = (html: string) => html.replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
function alertText(html: string) {
  const m = html.match(/class="[^"]*alert-(danger|warning)[^"]*"[^>]*>([\s\S]{0,600}?)<\/div>/i);
  return m ? textOf(m[2]).replace(/^×\s*/, "").slice(0, 300) : "";
}
function csvCell(v: unknown) { const s = String(v ?? ""); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }

// Masdar's own rules (same as index.html lineRate/lineTax/docTotals/payParts)
function lineRate(d: J, l: J) { if (d.taxOn === false || l.taxable === false) return 0; return (l.taxRate !== undefined && l.taxRate !== null && l.taxRate !== "") ? (+l.taxRate || 0) : (+d.taxRate || 0); }
function lineNet(d: J, l: J) { const gross = (+l.qty || 0) * (+l.price || 0); const r = lineRate(d, l) / 100; return r && l.taxIncl ? gross / (1 + r) : gross; }
function totals(d: J) {
  let net = 0, tax = 0;
  for (const l of d.lines ?? []) { const n = lineNet(d, l); net += n; tax += n * lineRate(d, l) / 100; }
  const disc = +d.discount || 0, base = Math.max(net - disc, 0); tax = net > 0 ? tax * base / net : 0;
  const total = r3(base + tax), paid = r3(+d.paid || 0);
  return { net: r3(net), disc: r3(disc), tax: r3(tax), total, paid, rem: r3(total - paid) };
}
function payParts(d: J) {
  const T = totals(d); const m = d.payMethod || (T.rem > 0.0005 ? "credit" : "cash");
  const P: Record<string, number> = { cash: 0, benefit: 0, transfer: 0, credit: 0 };
  if (m === "multi") { const sp = d.split || {}; for (const k of ["cash", "benefit", "transfer"]) P[k] = r3(+sp[k] || 0); P.credit = r3(Math.max(0, T.total - P.cash - P.benefit - P.transfer)); }
  else if (m === "credit") { P.cash = T.paid; P.credit = T.rem; } else { P[m] = T.paid; P.credit = T.rem; }
  return P;
}
function erpDate(d: J) {
  const t = Number(d.createdAt) || Date.now();
  const local = new Date(t + 3 * 3600_000); // Bahrain time
  const hh = String(local.getUTCHours()).padStart(2, "0"), mm = String(local.getUTCMinutes()).padStart(2, "0");
  const [y, mo, da] = String(d.date || local.toISOString().slice(0, 10)).split("-");
  return `${da}/${mo}/${y} ${hh}:${mm}`;
}

// ---------- SmartERP client ----------
class Erp {
  token = ""; jar = new Map<string, string>(); webReady = false;
  async apiLogin() {
    const r = await fetch(BASE + "/api/v3/user/login", { method: "POST", headers: { "app-lang": "english", "User-Agent": UA },
      body: new URLSearchParams({ login_company: CO, username: USER, password: PASS, app_type: "desktop", app_version: "1.0.0" }) });
    const j = await r.json().catch(() => null);
    const tok = findKey(j, ["access_token", "token", "accessToken"]);
    if (!tok) throw new Fail("api_login", textOf(String(j?.message ?? r.status)), false, true);
    this.token = tok;
  }
  async api(method: "GET" | "POST", path: string, params?: Record<string, unknown>, again = true): Promise<J> {
    if (!this.token) await this.apiLogin();
    let url = BASE + "/api/v3/" + path;
    const headers: Record<string, string> = { "Authorization": "access_token " + this.token, "app-lang": "english", "User-Agent": UA };
    const init: RequestInit = { method, headers };
    if (method === "GET" && params) url += "?" + new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)]));
    else if (params) { headers["Content-Type"] = "application/json"; init.body = JSON.stringify(params); }
    const r = await fetch(url, init); const t = await r.text(); let j: J;
    try { j = JSON.parse(t); } catch { throw new Fail("api_bad_response", path + " " + r.status); }
    if (again && (j?.no_login || (j?.success === false && /token|login/i.test(String(j?.message ?? ""))))) { this.token = ""; return this.api(method, path, params, false); }
    return j;
  }
  cookie() { return [...this.jar].map(([k, v]) => k + "=" + v).join("; "); }
  async web(path: string, init: RequestInit = {}) {
    let url = path.startsWith("http") ? path : BASE + path; let opts = init;
    for (let hop = 0; hop < 6; hop++) {
      const r = await fetch(url, { ...opts, redirect: "manual", headers: { ...(opts.headers as Record<string, string> ?? {}), "Cookie": this.cookie(), "User-Agent": UA } });
      for (const c of r.headers.getSetCookie()) { const kv = c.split(";")[0]; const i = kv.indexOf("="); if (i > 0) this.jar.set(kv.slice(0, i).trim(), kv.slice(i + 1)); }
      const loc = r.headers.get("location");
      if (r.status >= 300 && r.status < 400 && loc) { url = new URL(loc, url).toString(); opts = {}; await r.body?.cancel(); continue; }
      return { status: r.status, url, html: await r.text() };
    }
    throw new Fail("web_redirects");
  }
  async webLogin() {
    if (this.webReady) return;
    await this.web("/login");
    const p = await this.web("/auth/login", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ci_csrf_token: "", company: CO, identity: USER, password: PASS, remember: "1", lat: "", lang: "" }) });
    if (/id="form_login"/.test(p.html)) {
      if (/captcha/i.test(p.html)) throw new Fail("captcha", "", false, true);
      throw new Fail("web_login", alertText(p.html), false, true);
    }
    this.webReady = true;
  }
  async form(path: string) {
    await this.webLogin();
    const g = await this.web(path);
    if (/id="form_login"/.test(g.html)) { this.webReady = false; await this.webLogin(); return (await this.web(path)).html; }
    return g.html;
  }
}

// ---------- SmartERP lookups (through its own pages) ----------
async function webJson(erp: Erp, path: string, init: RequestInit = {}) {
  await erp.webLogin();
  const r = await erp.web(path, { ...init, headers: { ...(init.headers as Record<string, string> ?? {}), "X-Requested-With": "XMLHttpRequest" } });
  try { return JSON.parse(r.html); } catch { if (/id="form_login"/.test(r.html)) { erp.webReady = false; } throw new Fail("web_bad_response", path.split("?")[0]); }
}
async function findPurchase(erp: Erp, ref: string) {
  const list = "/purchases/getPurchasesNew/all?ajax=1";
  const head = await webJson(erp, list, { method: "POST", body: new URLSearchParams({ sEcho: "1", iDisplayStart: "0", iDisplayLength: "1" }) });
  const total = +head.iTotalDisplayRecords || +head.iTotalRecords || 0;
  const page = await webJson(erp, list, { method: "POST", body: new URLSearchParams({ sEcho: "2", iDisplayStart: String(Math.max(0, total - 300)), iDisplayLength: "300" }) });
  const hit = (page.aaData ?? []).find((r: J) => Array.isArray(r) && String(r[3] ?? "").trim() === ref);
  if (!hit) return null;
  return { id: String(hit[0]), total: +hit[18], paid: +hit[19] };
}
const supName = (t: string) => String(t ?? "").replace(/\s*\((المورد|Supplier|الشركة|Company)\)\s*$/i, "");
async function searchSuppliers(erp: Erp, q: string) {
  const j = await webJson(erp, "/suppliers/suggestions?term=" + encodeURIComponent(q) + "&limit=20");
  return (j.results ?? []).filter((x: J) => x.id).map((x: J) => ({ id: String(x.id), name: supName(x.text) }));
}
async function supplierFor(erp: Erp, sb: J, cfg: J, maps: Record<string, string>, d: J) {
  const key = "supplier:" + (d.partyId || "__none__");
  if (maps[key]) return maps[key];
  const name = String(d.partyName || "").trim();
  if (!d.partyId || !name) return "";
  let id = (await searchSuppliers(erp, name)).find((s: J) => norm(s.name) === norm(name))?.id ?? "";
  if (!id && cfg.create_missing_suppliers) {
    const sup = (await sb.from("masdar_docs").select("data").eq("col", "suppliers").eq("id", d.partyId).maybeSingle()).data?.data ?? {};
    try { await erp.api("POST", "supplier/add", { name, company: name, phone: sup.phone ?? "", address: sup.address ?? "", email: "", city: "" }); }
    catch (e) { if (e instanceof Fail && e.code === "api_login") throw new Fail("create_needs_api", "", false); throw e; }
    id = (await searchSuppliers(erp, name)).find((s: J) => norm(s.name) === norm(name))?.id ?? "";
  }
  if (id) { maps[key] = id; await sb.rpc("masdar_smarterp_svc", { p_action: "set_map", p_args: { kind: "supplier", local_id: d.partyId, remote_id: id, remote_name: name } }); }
  return id;
}
async function findProduct(erp: Erp, cfg: J, code: string) {
  const j = await webJson(erp, "/purchases/suggestions?term=" + encodeURIComponent(code) + "&warehouse_id=" + (cfg.warehouse_id ?? 1) + "&supplier_id=");
  return (Array.isArray(j) ? j : []).find((p: J) => p && p.row && String(p.row.code ?? "") === code) ?? null;
}
async function productCode(erp: Erp, sb: J, cfg: J, maps: Record<string, string>, items: Map<string, J>, l: J) {
  const it = items.get(l.itemId) ?? {};
  const key = "item:" + (l.itemId || l.code);
  if (maps[key]) return maps[key];
  const code = String(it.code ?? l.code ?? "").trim();
  if (!code) return "";
  let hit = await findProduct(erp, cfg, code);
  if (!hit && cfg.create_missing_items) {
    try { await erp.api("POST", "products/add", { name: it.name ?? l.name, code, price: +(it.price ?? 0) || +(l.price ?? 0), cost: +(it.cost ?? 0) || +(l.price ?? 0) }); }
    catch (e) { if (e instanceof Fail && e.code === "api_login") throw new Fail("create_needs_api", "", false); throw e; }
    hit = await findProduct(erp, cfg, code);
  }
  if (!hit) return "";
  maps[key] = code;
  await sb.rpc("masdar_smarterp_svc", { p_action: "set_map", p_args: { kind: "item", local_id: l.itemId || l.code, remote_id: code, remote_name: String(hit.label ?? "").slice(0, 120) } });
  return code;
}

// ---------- one purchase ----------
async function sendPurchase(erp: Erp, sb: J, cfg: J, maps: Record<string, string>, items: Map<string, J>, job: J) {
  const d = job.doc;
  if (!d) return { status: "review", error: "missing_in_masdar" };
  const ref = String(cfg.ref_prefix ?? "MSD-") + (d.no ?? job.doc_id);
  const T = totals(d);
  let remote = await findPurchase(erp, ref);

  if (!remote) {
    const supplier = await supplierFor(erp, sb, cfg, maps, d);
    if (!supplier) return { status: "review", error: "supplier_not_linked:" + (d.partyName || "-") };
    const lines: string[][] = []; const missing: string[] = [];
    for (const l of d.lines ?? []) {
      const qty = (+l.qty || 0) * (+l.factor || 1); if (!qty) continue;
      const code = await productCode(erp, sb, cfg, maps, items, l);
      if (!code) { missing.push(String(l.name ?? l.code ?? "?")); continue; }
      const rate = lineRate(d, l);
      const taxName = (cfg.tax_names ?? {})[String(rate)];
      if (taxName === undefined) return { status: "review", error: "tax_rate_not_linked:" + rate };
      lines.push([code, "", String(Math.round(lineNet(d, l) / qty * 1e6) / 1e6), String(Math.round(qty * 1e6) / 1e6), "", taxName, "", ""]);
    }
    if (missing.length) return { status: "review", error: "items_not_found:" + missing.slice(0, 8).join("، ") };
    if (!lines.length) return { status: "review", error: "no_lines" };
    const csv = "Product Code,Unit Code,Net Unit Cost,Quantity,Product Variant,Tax Rate Name,Discount,Expiry\n" + lines.map((r) => r.map(csvCell).join(",")).join("\n") + "\n";

    const page = await erp.form("/purchases/purchase_by_csv");
    if (!/name="add_pruchase"/.test(page) || !/name="userfile"/.test(page)) throw new Fail("csv_page_changed", "", false, true);
    const csrf = (page.match(/name="ci_csrf_token"\s+value="([^"]*)"/) ?? [])[1] ?? "";
    const fd = new FormData();
    const f: Record<string, string> = {
      ci_csrf_token: csrf, date: erpDate(d), reference_no: ref, warehouse: String(cfg.warehouse_id ?? 1),
      supplier: supplier, supplier_id: supplier, currency: String(cfg.currency ?? "BHD"), bill_currency_rate: "1",
      status: String(cfg.status ?? "received"), purchase_type: String(cfg.purchase_type ?? "purchases"), tax_method: "1",
      due_days: "0", due_date: String(d.date ?? ""), cost_center: "", total_items: String(lines.length), is_tax_exempt: "0",
      discount: T.disc ? String(T.disc) : "", discount_type: "0", shipping: "0", shipping_bearer: "0",
      note: `Masdar #${d.no ?? ""}${d.notes ? " — " + String(d.notes).slice(0, 200) : ""}`, add_pruchase: "Submit",
    };
    for (const [k, v] of Object.entries(f)) fd.append(k, v);
    fd.append("userfile", new Blob([csv], { type: "text/csv" }), "masdar-" + (d.no ?? job.doc_id) + ".csv");
    const res = await erp.web("/purchases/purchase_by_csv", { method: "POST", body: fd });
    const errText = alertText(res.html);
    for (let i = 0; i < 4 && !remote; i++) { if (i) await new Promise((r) => setTimeout(r, 1200)); remote = await findPurchase(erp, ref); }
    if (!remote) return { status: "error", error: "not_created" + (errText ? ":" + errText : ""), retry_in: 300 };
  }

  // payments for the paid part (cash / Benefit / transfer)
  const P = payParts(d); const want = r3(P.cash + P.benefit + P.transfer);
  if (want > 0.0005 && !(remote.paid >= want - 0.0005)) {
    let n = 0;
    for (const k of ["cash", "benefit", "transfer"]) {
      const amt = P[k]; if (amt <= 0.0005) continue; n++;
      const method = (cfg.pay_methods ?? {})[k];
      if (!method) return { status: "review", error: "pay_method_not_linked:" + k, remote_id: remote.id, remote_ref: ref };
      const pform = await erp.form("/purchases/add_payment/" + remote.id);
      if (!/name="amount-paid"/.test(pform)) break; // already fully paid in SmartERP
      const pcsrf = (pform.match(/name="ci_csrf_token"\s+value="([^"]*)"/) ?? [])[1] ?? "";
      const pf = new FormData();
      for (const [kk, v] of Object.entries({ ci_csrf_token: pcsrf, date: erpDate(d), reference_no: ref + "-P" + n, purchase_id: remote.id, "amount-paid": amt.toFixed(3), paid_by: String(method), note: "Masdar " + k, add_payment: "Add Payment" })) pf.append(kk, v);
      await erp.web("/purchases/add_payment/" + remote.id, { method: "POST", body: pf, headers: { "X-Requested-With": "XMLHttpRequest" } });
    }
    remote = (await findPurchase(erp, ref)) ?? remote;
  }
  const notes: string[] = [];
  if (isFinite(remote.total) && Math.abs(remote.total - T.total) > 0.011) notes.push(`total_differs:${remote.total}≠${T.total}`);
  if (want > 0.0005 && isFinite(remote.paid) && Math.abs(remote.paid - want) > 0.011) notes.push(`paid_differs:${remote.paid}≠${want}`);
  return { status: notes.length ? "review" : "sent", error: notes.join(" ") || null, remote_id: remote.id, remote_ref: ref, sent_hash: job.doc_hash };
}

// ---------- entry ----------
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(req) });
  if (req.method !== "POST") return out(req, 405, { error: "method" });
  const sb = createClient(SB_URL, SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });
  let body: J = {}; try { body = await req.json(); } catch { /* empty */ }
  const action = String(body.action ?? "run");

  // who is calling: the scheduler (vault token) or a member allowed to edit company settings
  const cronTok = req.headers.get("x-masdar-cron");
  let allowed = false;
  if (cronTok) allowed = !!(await sb.rpc("masdar_smarterp_svc", { p_action: "check_token", p_args: { token: cronTok } })).data?.ok;
  else {
    const auth = req.headers.get("authorization") ?? "";
    const user = createClient(SB_URL, Deno.env.get("SUPABASE_ANON_KEY") ?? SERVICE, { global: { headers: { Authorization: auth } }, auth: { persistSession: false } });
    const { data: who } = await sb.auth.getUser(auth.replace(/^Bearer\s+/i, ""));
    if (who?.user) { const { error } = await user.rpc("masdar_smarterp", { p_action: "overview", p_args: {} }); allowed = !error; }
  }
  if (!allowed) return out(req, 403, { error: "forbidden" });
  if (!CO || !USER || !PASS) return out(req, 200, { error: "secrets_missing" });

  const erp = new Erp();
  try {
    if (action === "test") {
      const res: J = { web: false, csv: false, list: false, api: false };
      await erp.webLogin(); res.web = true;
      const page = await erp.form("/purchases/purchase_by_csv"); res.csv = /name="add_pruchase"/.test(page) && /name="userfile"/.test(page);
      const head = await webJson(erp, "/purchases/getPurchasesNew/all?ajax=1", { method: "POST", body: new URLSearchParams({ sEcho: "1", iDisplayStart: "0", iDisplayLength: "1" }) });
      res.list = Array.isArray(head.aaData); res.purchases = +head.iTotalDisplayRecords || 0;
      try { await erp.apiLogin(); res.api = true; } catch { res.api = false; }
      return out(req, 200, res);
    }
    if (action === "suppliers") return out(req, 200, { rows: await searchSuppliers(erp, String(body.q ?? "").trim() || "a") });
    if (action === "products") {
      const j = await webJson(erp, "/purchases/suggestions?term=" + encodeURIComponent(String(body.q ?? "")) + "&warehouse_id=1&supplier_id=");
      return out(req, 200, { rows: (Array.isArray(j) ? j : []).filter((p: J) => p && p.row).map((p: J) => ({ id: String(p.item_id ?? p.id), code: String(p.row.code ?? ""), name: String(p.label ?? "") })) });
    }
    // run
    const cfg = (await sb.rpc("masdar_smarterp_svc", { p_action: "config", p_args: {} })).data ?? {};
    if (!cfg.enabled) return out(req, 200, { ok: true, disabled: true });
    const jobs: J[] = (await sb.rpc("masdar_smarterp_svc", { p_action: "claim", p_args: { n: 5 } })).data ?? [];
    if (!jobs.length) return out(req, 200, { ok: true, done: 0 });
    const maps: Record<string, string> = (await sb.rpc("masdar_smarterp_svc", { p_action: "maps", p_args: {} })).data ?? {};
    const items = new Map<string, J>(((await sb.from("masdar_docs").select("id,data").eq("col", "items")).data ?? []).map((r: J) => [r.id, r.data]));
    const started = Date.now(); const results: J[] = []; let runError: string | null = null;
    for (const job of jobs) {
      if (Date.now() - started > 45_000 || runError) { await sb.rpc("masdar_smarterp_svc", { p_action: "finish", p_args: { id: job.id, status: "pending", error: runError, retry_in: 120 } }); continue; }
      try {
        const r = await sendPurchase(erp, sb, cfg, maps, items, job);
        await sb.rpc("masdar_smarterp_svc", { p_action: "finish", p_args: { id: job.id, ...r } });
        results.push({ id: job.id, status: r.status });
      } catch (e) {
        const f = e instanceof Fail ? e : new Fail("network", String((e as Error)?.message ?? e).slice(0, 200));
        if (f.stopRun) runError = f.message;
        await sb.rpc("masdar_smarterp_svc", { p_action: "finish", p_args: { id: job.id, status: "error", error: f.message, retry_in: f.retry ? Math.min(3600, 60 * 2 ** Math.min(job.attempts, 6)) : 1800 } });
        results.push({ id: job.id, status: "error" });
      }
    }
    await sb.rpc("masdar_smarterp_svc", { p_action: "run_status", p_args: { error: runError } });
    return out(req, 200, { ok: true, results });
  } catch (e) {
    const f = e instanceof Fail ? e : new Fail("network", String((e as Error)?.message ?? e).slice(0, 200));
    if (action === "run") await sb.rpc("masdar_smarterp_svc", { p_action: "run_status", p_args: { error: f.message } });
    return out(req, 200, { error: f.code, detail: f.detail });
  }
});
