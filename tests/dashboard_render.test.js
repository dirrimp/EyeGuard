// Runs the REAL docs/dashboard.js in a Node vm with a stub DOM and a fake Supabase client, calls load(), and checks the
// feed actually renders. (An earlier release had `isEnc` defined inside load() but used in card(): every flag card threw a
// ReferenceError and the partners saw counts but an EMPTY feed. String checks did not catch it; running the code does.)
//   node tests/dashboard_render.test.js
const fs = require("fs"), path = require("path"), vm = require("vm");
const code = fs.readFileSync(path.join(__dirname, "..", "docs", "dashboard.js"), "utf8");
let fails = 0;
const check = (n, ok, d = "") => { console.log(`  [${ok ? "ok  " : "FAIL"}] ${n}${!ok && d ? " -- " + d : ""}`); if (!ok) fails++; };

function run(rows, { device = null, query = "" } = {}) {
  const els = {}, errors = [];
  const el = (id) => els[id] || (els[id] = { id, innerHTML: "", textContent: "", value: "", dataset: {}, style: {}, className: "",
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, addEventListener() {}, append() {}, replaceChildren() {},
    querySelectorAll: () => [], disabled: false });
  const chain = (data) => { const o = { select: () => o, order: () => o, limit: () => o, eq: () => o, in: () => o, then: (r) => r({ data }) }; return o; };
  const ctx = {
    console: { log() {}, error: (...a) => errors.push(a.map(String).join(" ")) }, setInterval() {}, clearInterval() {}, URL, Blob, alert() {}, confirm: () => true,
    history: { replaceState() {} }, location: { origin: "https://x.test", pathname: "/", reload() {} }, navigator: {}, fetch() {},
    window: {}, document: { getElementById: el, querySelectorAll: () => [], addEventListener() {}, body: { dataset: {} }, createElement: () => el("tmp") },
    supabase: { createClient: () => ({
      auth: { getSession: async () => ({ data: { session: null } }), onAuthStateChange() {}, signInWithOtp: async () => ({}), signOut: async () => ({}) },
      from: (t) => chain(t === "flags" ? rows : []),
      rpc: async () => ({ data: null }),
      storage: { from: () => ({ createSignedUrls: async () => ({ data: [] }), createSignedUrl: async () => ({ data: null, error: "x" }) }) } }) },
  };
  ctx.window.document = ctx.document; ctx.window.crypto = {}; ctx.window.indexedDB = {};
  vm.createContext(ctx); vm.runInContext(code + "\n;globalThis.__load = load; globalThis.__setDevice = (d) => { device = d; };", ctx);
  if (device) ctx.__setDevice(device);
  if (query) el("q").value = query;
  return ctx.__load().then(() => ({ feed: els.feed ? els.feed.innerHTML : "", errors, els }));
}
const enc = "2026-11-16T18-00-00.123456+00-00_alert_d1.jpg.enc";
const rows = [
  { verdict: "flagged", flagged_at: "2026-11-16T18:00:05+00:00", reason: "nudenet: x", app: "Zen", grade: "Likely", is_nudity: true, image_path: enc.replace("alert", "flagged") },
  { verdict: "alert", flagged_at: "2026-11-16T18:00:00.123456+00:00", reason: "clear -> clip-yellow x", app: "Zen", grade: "Possible", image_path: enc },
  { verdict: "alert", flagged_at: "2026-11-16T17:00:00+00:00", reason: "clear -> clip-yellow y", app: "Zen", grade: "Possible", image_path: "plain.jpg" },
  { verdict: "clear", flagged_at: "2026-11-16T17:55:00+00:00", reason: "browsing", app: "Zen" },
  { verdict: "flagged", flagged_at: "2026-11-16T17:50:00+00:00", reason: "net-bypass: known VPN server contacted 1.2.3.4 from Mac", app: "Network" },
];
(async () => {
  const a = await run(rows);
  check("load() renders the feed (not empty) with red, yellow and green cards", /class="card red"/.test(a.feed) && /class="card yellow"/.test(a.feed) && /class="card green"/.test(a.feed), a.feed.slice(0, 80));
  check("no script errors while rendering", a.errors.length === 0, a.errors.join(" | ").slice(0, 200));
  check("an encrypted frame shows the lock card with its path and flag time for later decryption", /class="thumb-enc" data-path="[^"]*\.jpg\.enc" data-flag="2026-11-16T18:00:00\.123456\+00:00"/.test(a.feed));
  check("a non-encrypted image still renders as an <img> only when it has a signed URL (none here: no broken <img>)", !/<img class="thumb" src="undefined"/.test(a.feed));
  const netCard = a.feed.split('<div class="card ').find((c) => /known VPN server/.test(c)) || "";
  check("a router network flag shows what it is, labelled Network, with no image wording", /known VPN server contacted 1\.2\.3\.4/.test(netCard) && />Network</.test(netCard) && !/image saved|encrypted/i.test(netCard), netCard.slice(0, 160));
  check("the counts are filled in", a.els.cRed.textContent === 2 && a.els.cYellow.textContent === 2 && a.els.cGreen.textContent === 1);
  const b = await run(rows, { device: { privateKey: {}, keyId: new Uint8Array(8), fingerprint: "x", pem: "p" } });
  check("with a device key enrolled the placeholder says it is decrypting", /Decrypting on this device/.test(b.feed) && b.errors.length === 0, b.errors.join("|").slice(0, 160));
  const c = await run([]);
  check("an empty list shows the empty state, no errors", /NO ACTIVITY YET/.test(c.feed) && c.errors.length === 0);
  // --- search ---
  const n = (r) => (r.feed.match(/<div class="card /g) || []).length;
  const s1 = await run(rows, { query: "ZEN" });
  check("search is case-insensitive and matches the app name", n(s1) === 4 && !/known VPN server/.test(s1.feed), String(n(s1)));
  const s2 = await run(rows, { query: "vpn 1.2.3.4" });
  check("every word must match (two words, one card)", n(s2) === 1 && /known VPN server/.test(s2.feed), String(n(s2)));
  const s3 = await run(rows, { query: "clip-yellow x" });
  check("it searches the raw reason as well as the shown text", n(s3) === 1, String(n(s3)));
  const s4 = await run(rows, { query: "zzzz-no-such-thing" });
  check("no match shows NOTHING MATCHES and the count line", /NOTHING MATCHES/.test(s4.feed) && /^0 of 5 entries match/.test(s4.els.qcount.textContent), s4.els.qcount.textContent);
  const s5 = await run(rows, { query: "  " });
  check("blank search shows everything", n(s5) === 5 && s5.els.qcount.textContent === "");
  check("the count line says how many were searched", /^4 of 5 entries match \(searching the latest 5\)/.test(s1.els.qcount.textContent), s1.els.qcount.textContent);
  check("no script errors while searching", [s1, s2, s3, s4, s5].every((r) => r.errors.length === 0));
  // --- short outage wording (dark flag + proof the phone was talking again soon after) ---
  const dark = (t, app, pre = "") => ({ verdict: "flagged", flagged_at: t, reason: pre + "phone-dark: silent for 168s (VPN off / phone off / no signal)", app, url: null, window_title: "phone went dark", grade: "Likely" });
  const act = (t, app, pre = "") => ({ verdict: "clear", flagged_at: t, reason: pre + "phone: browsing", app });
  const d = await run([
    act("2026-12-06T18:20:00+00:00", "Jada's iPhone", "jada-"),                 // 4 min after the first dark flag below
    dark("2026-12-06T18:16:00+00:00", "Jada's iPhone", "jada-"),
    dark("2026-12-06T12:00:00+00:00", "iPhone"),                                // nothing later from this device inside 10 min
    act("2026-12-06T12:40:00+00:00", "iPhone"),                                 // 40 min later: NOT a short outage
    dark("2026-12-06T09:00:00+00:00", "Other phone"),                           // another device's activity must not count
    act("2026-12-06T09:03:00+00:00", "iPhone"),
  ].sort((x, y) => Date.parse(y.flagged_at) - Date.parse(x.flagged_at)));
  const cards = d.feed.split('<div class="card ').slice(1);
  const jada = cards.find((c) => /Jada&#39;s iPhone|Jada's iPhone/.test(c) && /silent for 168s/.test(c)) || "";
  check("a dark flag followed by activity 4 min later reads as a short outage and says how long", /Short outage: silent for 168s, then active again 4 min later/.test(jada) && /short outage<\/span>/.test(jada), jada.slice(0, 300));
  check("...it keeps its red colour and the original reason stays on hover", /^red"/.test(jada) && /title="[^"]*VPN off \/ phone off/.test(jada), jada.slice(0, 120));
  const longer = cards.filter((c) => /VPN off \/ phone off \/ no signal\) \(iPhone, via network\)/.test(c));
  check("a dark flag whose phone came back only 40 min later keeps the original wording", longer.length >= 1 && !longer.some((c) => /Short outage/.test(c)));
  const other = cards.find((c) => /Other phone/.test(c)) || "";
  check("another device's activity does not turn a dark flag into a short outage", /VPN off/.test(other) && !/Short outage/.test(other), other.slice(0, 200));
  check("no script errors with dark flags", d.errors.length === 0, d.errors.join("|").slice(0, 160));
  console.log(fails ? `\nFAILED: ${fails}` : "\nALL OK"); process.exit(fails ? 1 : 0);
})().catch((e) => { console.error("harness error:", e); process.exit(1); });
