// v2 parity: today's docs/dashboard.js (from origin/main) and the rewritten one, run in a Node vm with a recording DOM and a
// fake Supabase, must draw the same page and make the same server calls for the same random (made-up) data.
//   node tests/test_parity_dashboard.js
const fs = require("fs"), path = require("path"), vm = require("vm"), cp = require("child_process");
const root = path.join(__dirname, "..");
const NEW = fs.readFileSync(path.join(root, "docs", "dashboard.js"), "utf8");
const OLD = cp.execFileSync("git", ["show", (process.env.EG_PARITY_BASE || "origin/main") + ":docs/dashboard.js"], { cwd: root }).toString();

let seed = 1;
const rnd = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
const pick = (a) => a[Math.floor(rnd() * a.length)];
const some = (n, f) => Array.from({ length: Math.floor(rnd() * n) }, f);
const NOW = Date.parse("2026-11-16T18:00:00Z");
const at = (minAgo) => new Date(NOW - minAgo * 60000).toISOString();
const text = () => pick(["", "Zen", "a<b>&\"x", "vpn 1.2.3.4", "YouTube", null]);
const REASON = ["phone-dark: silent for 168s", "jada-phone-dark: silent for 200s", "jada-phone-site: x.com", "phone-bypass: vpn:one", "net-bypass: server 1.2.3.4",
  "net-site: a<b>", "drm: y", "tamper: log edited", "tamper", "extension: new one", "vm: installed", "text: — words here", "text", "signal: red — q", "signal", "nudenet: x", "clear -> clip-yellow z", "browsing", "phone", "", null];

function world() {
  const flags = some(14, () => ({ verdict: pick(["flagged", "alert", "clear", "other"]), flagged_at: at(Math.floor(rnd() * 60)), reason: pick(REASON), app: pick(["Zen", "iPhone", "Jada iPhone", null]),
    url: pick([null, "x.com/<a>"]), window_title: pick([null, "T&t"]), grade: pick([null, "Likely", "Possible", "Borderline", "Odd"]), is_nudity: rnd() < .5, image_path: pick([null, "a.jpg", "b.jpg.enc", "c_alert.jpg.enc"]) }))
    .sort((a, b) => b.flagged_at.localeCompare(a.flagged_at));
  const apps = some(6, () => ({ bundle_id: pick(["com.a", "com.<b>", "com.c"]), app_name: text(), app_version: pick([null, "1.2"]), present: rnd() < .7, first_seen_at: pick([null, at(1), at(50), at(600), at(9000)]), status: pick(["pending", "denied", "approved"]) }));
  const inc = some(4, () => ({ kind: pick(["monitor_silent", "phone_unreachable", "g11_drift", "zzz"]), started_at: at(pick([5, 200, 9000])), ended_at: pick([null, at(1)]), detail: text() }));
  const ov = { supervised: pick([true, false, null]), block_ok: pick([true, false, null]), block_count: 3, block_detail: text(), last_snapshot_at: pick([null, at(3)]), baseline_closed: rnd() < .7 };
  const titles = some(4, (_, i) => ({ id: "t" + i + Math.floor(rnd() * 999), received_at: at(pick([1, 30, 90])), object_name: "o", ciphertext: "aGk=" }));
  return { flags, apps, inc, ov, titles, attest: pick([null, { state: pick(["ok", "outdated", "drift", "no_manifest", "?"]) }]), fail: pick(["", "", "eg_mdm_overview", "mdm_apps", "mdm_incidents", "eg_mdm_attest_status", "onn_titles", "flags"]),
    device: pick([null, { fingerprint: "f", pem: "p", keyId: [1] }]), q: pick(["", "", "zen", "phone short", "nomatch"]), decideError: rnd() < .3, confirm: rnd() < .8 };
}

function el(tag, id) {
  const e = { tag, id, kids: [], on: {}, dataset: {}, style: {}, className: "", textContent: "", innerHTML: "", value: "", cls: new Set(), disabled: false,
    append: (...k) => e.kids.push(...k), replaceChildren: (...k) => { e.kids = k; e.innerHTML = ""; }, replaceWith: (x) => { e.replaced = x; },
    addEventListener: (n, f) => { e.on[n] = f; }, querySelectorAll: () => [], select() {} };
  e.classList = { add: (c) => e.cls.add(c), remove: (c) => e.cls.delete(c), contains: (c) => e.cls.has(c), toggle: (c, on) => (on === undefined ? !e.cls.has(c) : on) ? e.cls.add(c) : e.cls.delete(c) };
  return e;
}
const dump = (e) => typeof e !== "object" ? e : [e.tag, e.id, e.className, String(e.textContent), e.innerHTML, e.value, [...e.cls].sort(), e.disabled, e.dataset, e.replaced ? dump(e.replaced) : 0, e.kids.map(dump)];
const tick = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setImmediate(r)); };

async function run(code, w) {
  const els = {}, calls = [], doc = {}, get = (id) => els[id] || (els[id] = el("#", id));
  const res = (name, data) => w.fail === name ? { data: null, error: { message: "no " + name } } : { data, error: null };
  const table = { flags: w.flags, mdm_apps: w.apps, mdm_incidents: w.inc, onn_titles: w.titles };
  const chain = (t) => { const o = { then: (ok, no) => Promise.resolve(res(t, table[t])).then(ok, no) };
    for (const m of ["select", "order", "limit"]) o[m] = (...a) => { calls.push([t, m, a]); return o; }; return o; };
  const RealDate = Date;
  class D extends RealDate { constructor(...a) { super(...(a.length ? a : [NOW])); } static now() { return NOW; } }
  const ctx = { Date: D, URL: { createObjectURL: () => "blob:x", revokeObjectURL: (u) => calls.push(["revoke", u]) }, Blob, atob, Uint8Array, setTimeout, clearTimeout,
    setInterval: (f, ms) => { calls.push(["interval", ms]); return 1; }, clearInterval() {}, console: { log() {}, error: (...a) => calls.push(["err", a.map(String)]) },
    alert: (m) => calls.push(["alert", m]), confirm: (m) => { calls.push(["confirm", m]); return w.confirm; }, fetch: async () => ({ ok: true, arrayBuffer: async () => new ArrayBuffer(4) }),
    history: { replaceState: (...a) => calls.push(["history", a[2]]) }, location: { origin: "https://x.test", pathname: "/", reload: () => calls.push(["reload"]) },
    navigator: { clipboard: { writeText: async (t) => calls.push(["copy", t]) } }, window: { open: (...a) => calls.push(["open", a]) } };
  ctx.document = { getElementById: get, querySelectorAll: () => [], addEventListener: (n, f) => { doc[n] = f; }, createElement: (t) => el(t), body: { dataset: {} }, execCommand() {} };
  ctx.window.crypto = ctx.crypto = { subtle: {} }; ctx.window.indexedDB = ctx.indexedDB = {};
  ctx.window.EGViewer = ctx.EGViewer = { loadDevice: async () => w.device, nameMatchesFlag: (p) => !p.includes("alert"), enroll: async () => ({ fingerprint: "n", pem: "q" }), removeDevice: async () => calls.push(["removeDevice"]),
    decryptFrame: async () => new Uint8Array(1), decryptTitle: async (c, d, n) => { if (n !== "o") throw 0; return { title: "<show>", at: NOW - 60000 }; } };
  ctx.supabase = { createClient: (...a) => (calls.push(["client", a]), { from: chain, rpc: async (n, p) => { calls.push(["rpc", n, p]); return n === "eg_mdm_decide" ? { error: w.decideError ? { message: "denied" } : null } : res(n, n === "eg_mdm_overview" ? w.ov : w.attest); },
    auth: { getSession: async () => ({ data: { session: { user: { email: "p@x.test" } } } }), onAuthStateChange() {}, signInWithOtp: async (o) => (calls.push(["otp", o]), { error: w.decideError ? { message: "Signups not allowed" } : null }), signOut: async () => calls.push(["out"]) },
    storage: { from: () => ({ createSignedUrls: async (p) => (calls.push(["urls", p]), { data: p.map((x) => ({ path: x, signedUrl: "https://s/" + x })) }), createSignedUrl: async (p) => (calls.push(["url", p]), { data: { signedUrl: "u" } }) }) } }) };
  vm.createContext(ctx);
  get("q").value = w.q;
  vm.runInContext(code + "\n;globalThis.__x = { load, loadApps, loadTitles, renderFeed, renderViewKey, showFrame, sendLink, signOut, flt, setView, setTab };", ctx);
  await tick();
  return { x: ctx.__x, els, calls, doc, ctx, get };
}

async function story(code, w) {
  const r = await run(code, w), snaps = [], snap = (n) => snaps.push([n, Object.keys(r.els).sort().map((k) => dump(r.els[k])), r.ctx.document.body.dataset, JSON.stringify(r.calls)]);
  const press = async (b) => { if (r.doc.click) await r.doc.click({ target: { closest: () => b } }); await tick(); };
  snap("boot");
  await r.x.load(); await tick(); snap("reload");
  await press(null); await press({ dataset: { b: "com.a", n: pick(["A", ""]), d: pick(["approve", "deny", "revoke"]) } }); snap("decide");
  for (const p of ["b.jpg.enc", "c_alert.jpg.enc"]) { const card = el("div"); card.dataset = { path: p, flag: "f" }; await r.x.showFrame(card); snaps.push(dump(card)); }
  const all = (e) => [e, ...e.kids.filter((k) => typeof k === "object").flatMap(all)];
  for (const id of ["vkSetup", "vkCopy", "vkRemove"]) { const b = all(r.get("viewkey")).find((e) => e.id === id); if (b) { await b.on.click(); await tick(); snap(id); } }
  r.get("email").value = pick(["", " a@b.test "]); await r.x.sendLink(); snap("link");
  r.x.flt("red"); r.x.setView("apps"); r.x.setTab("navApps", false); await r.x.signOut(); snap("out");
  return JSON.stringify(snaps);
}

(async () => {
  const N = Number(process.env.N || 1500);
  let drawn = 0;
  const seen = {};
  const MUST = ['card red', 'card yellow', 'card green', 'short outage', 'thumb-enc', 'https://s/a.jpg', 'Awaiting your decision', 'Approved list', 'Denied', 'Monitoring gaps', '<show>', 'Block list', 'Waiting for the first'];
  for (let i = 0; i < N; i++) {
    seed = i + 7;
    for (let k = 0; k < 6; k++) rnd();   // warm up: a small seed makes the first values near zero
    const w = world(), mark = seed;
    const a = await story(OLD, w);
    seed = mark;
    const b = await story(NEW, w);
    if (a !== b) { let k = 0; while (a[k] === b[k]) k++; console.log("FAILED world " + i + "\n old: " + a.slice(k - 200, k + 160) + "\n new: " + b.slice(k - 200, k + 160)); process.exit(1); }
    drawn += a.split("<section class=").length - 1;
    for (const m of MUST) if (a.includes(m)) seen[m] = (seen[m] || 0) + 1;
  }
  const missing = MUST.filter((m) => !seen[m]);
  if (missing.length) { console.log('FAILED: never drawn: ' + missing.join(' | ')); process.exit(1); }
  console.log(`PASSED: dashboard parity over ${N} random worlds; worlds reaching each part: ${JSON.stringify(seen)}`);
})();
