// EyeGuard partner dashboard. Loaded as an external script (not inline) so the Content-Security-Policy in
// index.html can say script-src 'self' with no per-edit hash.
// ---- config (public: publishable key is client-safe; data is protected by
// row-level security + disabled signups) ----
const SUPABASE_URL = "https://ucgldleacehxjjwwqomk.supabase.co";
const SUPABASE_KEY = "sb_publishable_y9pDf3aBNY4Le5u9tbUXzg_qCRvMn-b";
const sb = supabase.createClient(SUPABASE_URL, SUPABASE_KEY);

const $ = (id) => document.getElementById(id);
// Module scope: used by load() AND card(). (It was local to load(), so card() threw and the feed rendered empty.)
const isEnc = (p) => /\.enc$/i.test(p||"");
// ---- encrypted review images: per-device key (see frame-viewer.js, docs/BROWSER-IMAGE-VIEWING-DESIGN.md) ----
let device = null;                 // { privateKey, keyId, fingerprint, pem } once this device is enrolled
const frameCache = new Map();      // image_path -> blob: URL of the decrypted frame (memory only)
const FRAME_MSG = {
  legacy: ["Older frame", "Opens on Dad's device only"],
  "not-recipient": ["Not shared with this device", "Saved before this device was approved, or not approved yet"],
  mismatch: ["Not shown", "This image does not match its flag"],
  auth: ["Can't verify this image", "It failed its integrity check"],
  "not-image": ["Can't verify this image", "It failed its integrity check"],
  "bad-format": ["Can't open this image", "Unrecognised format"],
  network: ["Couldn't load this image", "It will be retried on the next refresh"],
};
function lockCard(el, title, sub){
  el.className = "thumb-enc";
  el.replaceChildren();
  const b = document.createElement("b"); b.textContent = "\u{1F512} " + title;
  const s = document.createElement("small"); s.textContent = sub;
  el.append(b, s);
}
async function showFrame(el){
  if(!device || el.dataset.busy) return;
  const path = el.dataset.path, flag = el.dataset.flag;
  el.dataset.busy = "1";
  try{
    if(!EGViewer.nameMatchesFlag(path, flag)) return lockCard(el, ...FRAME_MSG.mismatch);
    let url = frameCache.get(path);
    if(!url){
      lockCard(el, "Decrypting\u2026", "On this device only");
      const { data, error } = await sb.storage.from("frames").createSignedUrl(path, 120);
      if(error || !data) return lockCard(el, ...FRAME_MSG.network);
      let bytes;
      try{ const r = await fetch(data.signedUrl); if(!r.ok) throw new Error("http"); bytes = new Uint8Array(await r.arrayBuffer()); }
      catch(e){ return lockCard(el, ...FRAME_MSG.network); }
      try{
        const jpg = await EGViewer.decryptFrame(bytes, device, path);
        url = URL.createObjectURL(new Blob([jpg], {type:"image/jpeg"}));
        frameCache.set(path, url);
      }catch(e){ return lockCard(el, ...(FRAME_MSG[e.code] || FRAME_MSG.auth)); }
    }
    const img = document.createElement("img"); img.className = "thumb"; img.src = url; img.alt = "review frame";
    img.addEventListener("click", ()=>window.open(url, "_blank", "noopener"));
    el.replaceWith(img);
  } finally { delete el.dataset.busy; }
}
let frameObserver = null;
function hydrateFrames(){
  if(!device) return;
  const els = [...document.querySelectorAll(".thumb-enc[data-path]")];
  if(!("IntersectionObserver" in window)){ els.forEach(showFrame); return; }
  if(frameObserver) frameObserver.disconnect();
  frameObserver = new IntersectionObserver((entries)=>entries.forEach(e=>{
    if(e.isIntersecting){ frameObserver.unobserve(e.target); showFrame(e.target); } }), {rootMargin:"200px"});
  els.forEach(el=>frameObserver.observe(el));
}
function pruneFrameCache(rows){   // keep decrypted frames only for rows still on screen
  const keep = new Set(rows.map(r=>r.image_path));
  for(const [p,u] of frameCache) if(!keep.has(p)){ URL.revokeObjectURL(u); frameCache.delete(p); }
}
function renderViewKey(){
  const box = $("viewkey"); box.replaceChildren();
  const h = document.createElement("h2"); h.textContent = "Image viewing";
  const p = (t)=>{ const e = document.createElement("p"); e.textContent = t; return e; };
  const btn = (id, t, fn, cls)=>{ const b = document.createElement("button"); b.className = "btn" + (cls ? " " + cls : ""); b.id = id; b.textContent = t; b.addEventListener("click", fn); return b; };
  box.append(h);
  if(!(window.crypto && crypto.subtle && window.indexedDB && window.EGViewer)){
    box.append(p("This browser can't hold a viewing key."));
  } else if(!device){
    box.append(p("Images are encrypted. Create a key that stays on this device, then Dad approves it."),
      btn("vkSetup", "Set up", async ()=>{
        try{ device = await EGViewer.enroll(); }catch(e){ alert("Could not create a key in this browser."); return; }
        renderViewKey(); load(); }, "primary"));
  } else {
    const fp = document.createElement("div"); fp.className = "vkfp"; fp.textContent = "Fingerprint: " + device.fingerprint;
    const ta = document.createElement("textarea"); ta.readOnly = true; ta.rows = 6; ta.value = device.pem;
    const row = document.createElement("div"); row.className = "vkbtns";
    row.append(btn("vkCopy", "Copy public key", async ()=>{
      try{ await navigator.clipboard.writeText(device.pem); } catch(e){ ta.select(); document.execCommand("copy"); } }),
      btn("vkRemove", "Remove key", async ()=>{
        if(!confirm("Remove the viewing key from this device? You would need Dad to approve a new key to view images again.")) return;
        await EGViewer.removeDevice(); device = null;
        for(const u of frameCache.values()) URL.revokeObjectURL(u); frameCache.clear();
        renderViewKey(); load(); }));
    box.append(p("Key on this device. Send the public key to Dad and confirm the fingerprint with him. Images saved before he approves stay locked."), fp, ta, row);
  }
}
let pollTimer = null;

// ---------- auth ----------
async function sendLink(){
  const email = $("email").value.trim();
  const msg = $("loginMsg");
  if(!email){ msg.className="msg err"; msg.textContent="Enter your email."; return; }
  $("sendBtn").disabled = true;
  const { error } = await sb.auth.signInWithOtp({
    email,
    options:{ shouldCreateUser:false,
              emailRedirectTo: location.origin + location.pathname }
  });
  $("sendBtn").disabled = false;
  if(error){ msg.className="msg err";
    msg.textContent = /not allowed|signups|Signups/.test(error.message)
      ? "This email isn't registered for access." : error.message; }
  else{ msg.className="msg ok";
    msg.textContent="Check your email for a login link."; }
}
async function signOut(){ await sb.auth.signOut(); location.reload(); }

async function boot(){
  const { data:{ session } } = await sb.auth.getSession();
  if(session){ showApp(session); } else { $("login").classList.remove("hidden"); }
  sb.auth.onAuthStateChange((_e, s)=>{
    if(s && $("app").classList.contains("hidden")) showApp(s);
  });
}
function showApp(session){
  $("login").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("who").textContent = session.user.email;
  history.replaceState(null,"",location.pathname); // strip auth tokens from URL
  if(window.EGViewer) EGViewer.loadDevice().then(d=>{ device = d; renderViewKey(); hydrateFrames(); loadTitles().catch(()=>{}); }).catch(()=>renderViewKey());
  renderViewKey();
  load();
  if(pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(load, 20000); // live refresh
}

// ---------- data ----------
const esc = (s)=>String(s??"").replace(/&/g,"&amp;").replace(/</g,"&lt;")
  .replace(/>/g,"&gt;").replace(/"/g,"&quot;");

// ---------- apps (MDM official list: approve / deny) ----------
// All rights are enforced on the SERVER (eg_mdm_decide accepts only the two partner
// accounts). If this account is not a partner or the SQL is not installed yet the
// panel simply stays hidden.
function ago(iso){
  if(!iso) return "never";
  const m = Math.round((Date.now()-new Date(iso).getTime())/60000);
  return m<2 ? "just now" : m<90 ? m+" min ago" : m<2880 ? Math.round(m/60)+" h ago" : Math.round(m/1440)+" d ago";
}
function arow(a, btns){
  const name = esc(a.app_name||a.bundle_id);
  const sub = esc(a.bundle_id)+(a.app_version? " · v"+esc(a.app_version):"")
    + (a.present? "" : " · not installed now") + " · first seen " + esc(ago(a.first_seen_at));
  return `<div class="arow"><div><div class="aname">${name}</div><div class="asub">${sub}</div></div>`
    + `<div class="abtns">${btns.map(([d,l])=>`<button class="abtn ${d}" data-b="${esc(a.bundle_id)}" data-n="${name}" data-d="${d}">${l}</button>`).join("")}</div></div>`;
}
const KIND = {monitor_silent:"Monitor stopped reporting", no_phone_watched:"No phone being watched",
  app_list_stale:"Phone's app list went stale", phone_unreachable:"Phone unreachable",
  g11_drift:"G11 code differed from approved", g11_outdated:"G11 ran older approved code",
  g11_attest_missing:"G11 integrity report stopped"};
function dur(a,b){
  const m = Math.max(0, Math.round(((b?new Date(b):new Date())-new Date(a))/60000));
  return m<90 ? m+" min" : m<2880 ? (m/60).toFixed(1)+" h" : Math.round(m/1440)+" d";
}
async function loadApps(){
  const box = $("apps");
  const [ov, ap, inc, at] = await Promise.all([sb.rpc("eg_mdm_overview"),
    sb.from("mdm_apps").select("*").order("first_seen_at",{ascending:false}),
    sb.from("mdm_incidents").select("*").order("started_at",{ascending:false}).limit(30),
    sb.rpc("eg_mdm_attest_status")]);
  if(ov.error || ap.error){ box.innerHTML=""; setTab("navApps", false); return; }
  const gaps = inc.error ? [] : (inc.data||[]);
  const o = ov.data||{}, apps = ap.data||[];
  const pend = apps.filter(a=>a.status==="pending"), den = apps.filter(a=>a.status==="denied"),
        okk = apps.filter(a=>a.status==="approved");
  const sup = o.supervised===true ? ["ok","Phone supervised: enforcement possible"]
            : o.supervised===false ? ["warn","Phone NOT supervised: deny flags only, cannot block"]
            : ["warn","Supervision unknown"];
  const blk = den.length===0 ? null
            : o.block_ok===true ? ["ok","Block list applied ("+esc(o.block_count)+")"]
            : ["bad","Block list not applied"+(o.block_detail? ": "+esc(o.block_detail):"")];
  // G11 code integrity: the G11's own report compared by the database with what Dad's CI published
  const as = at && !at.error && at.data ? at.data.state : null;
  const att = as==="ok" ? ["ok","G11 code matches approved (self-reported)"]
            : as==="outdated" ? ["warn","G11 running older approved code"]
            : as==="drift" ? ["bad","G11 CODE DIFFERS FROM APPROVED"]
            : as==="no_manifest" ? ["warn","No approved G11 manifest published yet"] : null;
  const chips = [sup, att, ["", "Last app list "+esc(ago(o.last_snapshot_at))],
                 ["ok", okk.length+" approved"], pend.length? ["warn", pend.length+" pending"] : null,
                 den.length? ["bad", den.length+" denied"] : null, blk].filter(Boolean)
    .map(([c,t])=>`<span class="chip ${c}" aria-label="${t}"><span class="ct">${t}</span></span>`).join("");
  let html = `<div class="apanel"><h2>Apps on the phone</h2><div class="chips">${chips}</div>`;
  if(!o.baseline_closed){
    html += `<div class="asub">Waiting for the first app list from the phone. It becomes the approved list.</div>`;
  }
  if(pend.length) html += `<div class="asec"><h3>Awaiting your decision</h3>`
    + pend.map(a=>arow(a,[["approve","Approve"],["deny","Deny"]])).join("")+`</div>`;
  if(okk.length) html += `<details class="asec"><summary>Approved list (${okk.length})</summary>`
    + okk.map(a=>arow(a,[["revoke","Revoke"]])).join("")+`</details>`;
  if(den.length) html += `<details class="asec"><summary>Denied (${den.length})</summary>`
    + den.map(a=>arow(a,[["approve","Approve instead"]])).join("")+`</details>`;
  if(gaps.length) html += `<details class="asec"${gaps.some(g=>!g.ended_at)?" open":""}><summary>Monitoring gaps (${gaps.length})</summary>`
    + gaps.map(g=>`<div class="arow"><div><div class="aname">${esc(KIND[g.kind]||g.kind)}</div>`
      + `<div class="asub">${esc(new Date(g.started_at).toLocaleString([],{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"}))}`
      + ` · ${g.ended_at? "lasted "+esc(dur(g.started_at,g.ended_at)) : "STILL OPEN ("+esc(dur(g.started_at))+" so far)"}`
      + `${g.detail? " · "+esc(g.detail):""}</div></div>`
      + `<span class="chip ${g.ended_at?"warn":"bad"}"><span class="ct">${g.ended_at?"resolved":"open"}</span></span></div>`).join("")
    + `<div class="asub" style="margin-top:8px">A resolved gap is not proof nothing happened: MDM sees which apps are installed at each check, not what happened in between.</div></details>`;
  html += `<div class="aerr" id="aerr"></div></div>`;
  const wasOpen = [...box.querySelectorAll("details")].map(d=>d.open);   // don't collapse them under the reader
  box.innerHTML = html;
  box.querySelectorAll("details").forEach((d,i)=>{ if(wasOpen[i]) d.open = true; });
  setTab("navApps", true);
  const open = gaps.filter(g=>!g.ended_at).length, need = pend.length + open;
  const bd = $("badgeApps");
  if(bd){ bd.textContent = need; bd.classList.toggle("hidden", !need); bd.classList.toggle("bad", open>0 || den.length>0 && o.block_ok===false); }
}
document.addEventListener("click", async (e)=>{
  const b = e.target.closest(".abtn[data-b]");
  if(!b) return;
  const d = b.dataset.d, n = b.dataset.n || b.dataset.b;
  const q = d==="deny" ? `Deny "${n}"?\n\nIt is flagged and reminded about daily. If the phone is supervised it is also blocked and a removal is attempted. Both partners are emailed.`
          : d==="revoke" ? `Take "${n}" off the approved list?\n\nIt goes back to pending until someone approves it again.`
          : `Approve "${n}"?\n\nIt joins the official list. Both partners are emailed.`;
  if(!confirm(q)) return;
  document.querySelectorAll(".abtn").forEach(x=>x.disabled=true);
  const { error } = await sb.rpc("eg_mdm_decide", {p_bundle_id:b.dataset.b, p_decision:d});
  if(error){ await loadApps(); const el=$("aerr"); if(el) el.textContent="Could not save: "+(error.message||"error"); return; }
  await loadApps();
});

// ---------- Onn TV: what YouTube TV was playing while the screen was black ----------
// YouTube TV video is copy-protected, so the TV's screenshot of it is black. The TV box records the title that YouTube TV says is playing,
// ENCRYPTED for the same keys as the review images; this device decrypts it with its own non-exportable key. Titles are shown as text only
// (textContent, never HTML) and kept in memory only. If this account is not a partner, or no record exists yet, the panel stays empty.
const titleCache = new Map();   // record id -> {title, at} (memory only)
const TITLE_MSG = {
  none: "Encrypted",
  "not-recipient": "Not shared with this device",
  legacy: "Opens on Dad's device only",
  auth: "Can't verify this record",
  "not-title": "Can't verify this record",
  "bad-format": "Unrecognised format",
  mismatch: "Not shown (time does not match)",
};
function b64bytes(s){ const bin = atob(s); const u = new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) u[i] = bin.charCodeAt(i); return u; }
async function titleFor(r){
  if(titleCache.has(r.id)) return titleCache.get(r.id);
  if(!device) return { err: "none" };
  try{
    const t = await EGViewer.decryptTitle(b64bytes(r.ciphertext), device, r.object_name);
    if(Math.abs(t.at - Date.parse(r.received_at)) > 20*60*1000) return { err: "mismatch" };
    titleCache.set(r.id, t);
    return t;
  }catch(e){ return { err: e && e.code || "auth" }; }
}
async function loadTitles(){
  const box = $("onntitles");
  if(!box) return;
  const { data, error } = await sb.from("onn_titles").select("id,received_at,object_name,ciphertext").order("received_at",{ascending:false}).limit(60);
  if(error || !data || !data.length){ box.replaceChildren(); setTab("navTv", false); return; }
  setTab("navTv", true);
  const keep = new Set(data.map(r=>r.id));
  for(const id of titleCache.keys()) if(!keep.has(id)) titleCache.delete(id);
  const panel = document.createElement("div"); panel.className = "apanel";
  const h = document.createElement("h2"); h.textContent = "YouTube TV";
  panel.append(h);
  const list = document.createElement("div"); list.className = "asec";
  panel.append(list);
  for(const r of data){
    const t = await titleFor(r);
    const row = document.createElement("div"); row.className = "arow";
    const left = document.createElement("div");
    const name = document.createElement("div"); name.className = "aname";
    const when = document.createElement("div"); when.className = "asub";
    when.textContent = new Date(r.received_at).toLocaleString([],{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"});
    if(t.err){ name.textContent = "\u{1F512} " + (TITLE_MSG[t.err] || TITLE_MSG.auth); }
    else { name.textContent = t.title; }
    left.append(name, when); row.append(left); list.append(row);
  }
  box.replaceChildren(panel);
}

async function load(){
  loadApps().catch(console.error);
  loadTitles().catch(()=>{});
  const { data, error } = await sb.from("flags")
    .select("*").order("flagged_at",{ascending:false}).limit(1200);
  if(error){ console.error(error); return; }
  const rows = data || [];

  // counts
  $("cRed").textContent    = rows.filter(r=>r.verdict==="flagged").length;
  $("cYellow").textContent = rows.filter(r=>r.verdict==="alert").length;
  $("cGreen").textContent  = rows.filter(r=>r.verdict==="clear").length;
  if(rows.length){
    const t = new Date(rows[0].flagged_at);
    $("lastSeen").textContent = "Latest " + t.toLocaleString([],
      {month:"short",day:"numeric",hour:"numeric",minute:"2-digit"});
  }

  // signed URLs for the images (private bucket)
  // Encrypted frames (.enc) are ciphertext: a browser <img> cannot show them, so they are not fetched here.
  const paths = rows.filter(r=>r.image_path && !isEnc(r.image_path)).map(r=>r.image_path);
  const signed = {};
  if(paths.length){
    const { data:sd } = await sb.storage.from("frames").createSignedUrls(paths, 3600);
    (sd||[]).forEach(x=>{ if(x.signedUrl) signed[x.path]=x.signedUrl; });
  }

  lastFeed = { rows, signed };
  renderFeed();
}

// ---------- search (2026-12-06) ----------
// Searches the entries already loaded (the latest 1200), in the browser only: nothing is sent anywhere. Every word typed must appear
// somewhere in the entry (what the card shows, plus the raw reason, app, site, grade and the date), any case.
let lastFeed = { rows: [], signed: {} };
function plain(html){
  return html.replace(/<[^>]*>/g, " ").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&quot;/g,'"').replace(/&amp;/g,"&").replace(/\s+/g," ");
}
function hay(r, dt, html){
  return (plain(html) + " " + [r.reason, r.app, r.url, r.window_title, r.grade, r.verdict,
    dt.toLocaleDateString([], {weekday:"long",month:"long",day:"numeric"}),
    dt.toLocaleTimeString([], {hour:"numeric",minute:"2-digit"})].filter(Boolean).join(" ")).toLowerCase();
}
function renderFeed(){
  const { rows, signed } = lastFeed;
  const q = ($("q") && $("q").value || "").trim().toLowerCase();
  const terms = q ? q.split(/\s+/) : [];
  const back = outageEnds(rows);
  const byDay = {}; const order = []; let shown = 0;
  for(const r of rows){
    const dt = new Date(r.flagged_at);
    const html = card(r, dt, signed, back.get(r));
    if(terms.length){ const h = hay(r, dt, html); if(!terms.every(t=>h.includes(t))) continue; }
    const day = dt.toLocaleDateString([], {weekday:"long",month:"long",day:"numeric"});
    if(!byDay[day]){ byDay[day]=[]; order.push(day); }
    byDay[day].push(html); shown++;
  }
  const feed = $("feed"), info = $("qcount");
  if(info) info.textContent = terms.length ? shown + " of " + rows.length + " entries match (searching the latest " + rows.length + ")" : "";
  if(!rows.length){ feed.innerHTML='<div class="empty">NO ACTIVITY YET</div>'; return; }
  if(!shown){ feed.innerHTML='<div class="empty">NOTHING MATCHES</div>'; return; }
  feed.innerHTML = order.map(day=>
    `<section class="day"><h2>${esc(day)}<span class="daycount">${byDay[day].length}</span></h2>`
    + `<div class="grid">${byDay[day].join("")}</div></section>`).join("");
  feed.querySelectorAll("img.thumb").forEach(img=>{
    img.onclick=()=>window.open(img.src,"_blank"); });
  pruneFrameCache(rows);
  hydrateFrames();
}

// "Phone went dark" flags are raised after about 170 s of silence. The flag itself cannot say whether the phone came back, but the
// feed can: a later row from the same device is proof the phone was talking again. If that happens within SHORT_OUTAGE_MIN minutes
// the card is worded as a short outage (and says how long). Nothing is hidden, the card keeps its colour and place, and a dark flag
// with no later activity inside that window keeps the original wording. Returns Map(row -> whole minutes until the phone was back).
const SHORT_OUTAGE_MIN = 10;
const isDark = (r) => devReason(r.reason).startsWith("phone-dark");
function outageEnds(rows){
  const out = new Map();
  rows.forEach((r, i) => {                       // rows are newest first, so "later" rows have a LOWER index
    if(!isDark(r)) return;
    const t0 = Date.parse(r.flagged_at);
    for(let j = i-1; j >= 0; j--){               // nearest later row from the same device that is not itself a dark flag
      const q = rows[j];
      if(q.app !== r.app || isDark(q)) continue;
      const m = (Date.parse(q.flagged_at) - t0) / 60000;
      if(m > 0 && m <= SHORT_OUTAGE_MIN) out.set(r, Math.max(1, Math.round(m)));
      break;
    }
  });
  return out;
}
function where(r){
  const app = esc(r.app||"an app");
  const loc = r.url||r.window_title;
  return app + (loc? ` — ${esc(loc)}` : "");
}
// A second monitored phone (2026-10-01, Jada's) prefixes its reasons with
// "jada-" so the server never mistakes them for Jonah's phone. Strip it here
// so the card renders as a Phone card; the device shows via r.app.
function devReason(x){ x = x||""; return x.startsWith("jada-") ? x.slice(5) : x; }
function card(r, dt, signed, backMin){
  const time = dt.toLocaleTimeString([], {hour:"numeric",minute:"2-digit"});
  if(r.verdict==="clear"){
    const label = devReason(r.reason).startsWith("phone") ? "Phone" : "Browsing";
    return `<div class="card green"><div class="body"><div class="rtop">`
      + `<span class="pill green">${label}</span><span class="where">${where(r)}</span><span class="time">${time}</span></div></div></div>`;
  }
  const red = r.verdict==="flagged";
  const rs = devReason(r.reason);
  const drm = rs.startsWith("drm"), tamper = rs.startsWith("tamper"), ext = rs.startsWith("extension");
  const vm = rs.startsWith("vm");
  const txt = rs.startsWith("text"), sig = rs.startsWith("signal"), phone = rs.startsWith("phone");
  const net = rs.startsWith("net-");   // router network monitor: no image exists for these
  const sevCls = red?"red":"yellow";
  const sevTxt = phone ? "Phone"
                     : net ? "Network"
                     : red ? (tamper?"Tamper":sig?"Search":(r.is_nudity?"Nudity":"Revealing"))
                     : (drm?"DRM Video":ext?"Extension":vm?"Virtualization":txt?"Text":sig?"Search":"Suggestive");
  const gcls = {Likely:"g-hi",Possible:"g-mid",Borderline:"g-lo"}[r.grade]||"";
  const grade = r.grade? `<span class="grade ${gcls}">${esc(r.grade)}</span>` : "";
  const shortOut = phone && isDark(r) && backMin != null;
  const place = net && !(r.url||r.window_title) ? "" : `<span class="where">${shortOut ? esc(r.app||"iPhone")+" \u2014 short outage" : where(r)}</span>`;
  const url = r.image_path && signed[r.image_path];
  const img = isEnc(r.image_path)
    ? `<div class="thumb-enc" data-path="${esc(r.image_path)}" data-flag="${esc(r.flagged_at)}"><b>&#128274; Encrypted</b><small>${device ? "Decrypting on this device\u2026" : ""}</small></div>`
    : (url? `<img class="thumb" src="${url}" loading="lazy">` : "");
  const detail = esc((rs.split(/—(.+)/)[1]||"").trim());
  const what = shortOut ? "Short outage: silent for "+esc((rs.match(/silent for (\d+)s/)||[])[1]||"?")+"s, then active again "+esc(backMin)+" min later ("+esc(r.app||"iPhone")+", via network)"
                   : phone ? esc(rs.split(/:(.+)/)[1]||"").trim()+" ("+esc(r.app||"iPhone")+", via network)"
                   : tamper ? esc(rs.split(/:(.+)/)[1]||"").trim()+": possible tampering"
                   : ext ? esc(rs.split(/:(.+)/)[1]||"").trim()+" (review)"
                   : vm ? esc(rs.split(/:(.+)/)[1]||"").trim()+" (review)"
                   : net ? esc(rs.replace(/^net-[a-z]+:\s*/, ""))
                   : txt ? "Explicit text"+(detail? ": "+detail : "")
                   : sig ? "Explicit search"+(detail? ": "+detail : "")
                   : red ? ""
                   : drm ? "Protected video, couldn't be checked. Title logged."
                   : esc((r.reason||"").split(":").pop()||"suggestive");
  return `<div class="card ${sevCls}"${shortOut ? ` title="${esc(rs)}"` : ""}>${img}<div class="body"><div class="rtop">`
    + `<span class="pill ${sevCls}">${sevTxt}</span>${grade}${place}<span class="time">${time}</span>`
    + `</div>${what? `<div class="what">${what}</div>` : ""}</div></div>`;
}

// ---------- sections (sidebar on desktop, bottom bar on phones) ----------
function setTab(id, on){ const t = $(id); if(!t) return; t.classList.toggle("hidden", !on);
  if(!on && document.body.dataset.view === t.dataset.view) setView("home"); }
function setView(v){
  document.body.dataset.view = v;
  document.querySelectorAll(".nb").forEach(b=>b.classList.toggle("active", b.dataset.view===v));
}
document.querySelectorAll(".nb").forEach(b => b.addEventListener("click", () => setView(b.dataset.view)));

// ---------- filters ----------
function flt(s){
  document.body.dataset.filter=s;
  document.querySelectorAll(".fbtn").forEach(b=>b.classList.toggle("active",b.dataset.sev===s));
}
// Event wiring lives here, not in onclick="" attributes: the Content-Security-Policy above allows no inline handlers.
document.getElementById("sendBtn").addEventListener("click", sendLink);
document.getElementById("signOutBtn").addEventListener("click", signOut);
document.querySelectorAll(".fbtn").forEach(b => b.addEventListener("click", () => flt(b.dataset.sev)));
let searchTimer = null;
const qBox = document.getElementById("q");
if(qBox) qBox.addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(renderFeed, 120); });
boot();
