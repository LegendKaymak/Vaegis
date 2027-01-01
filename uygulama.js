"use strict";
// ===== Ayarlar =====
const BROKER = "wss://broker.hivemq.com:8884/mqtt"; // ücretsiz, herkese açık sunucu
const PREFIX = "kaymakchat/v1/";
const PREFIX_E = "kaymakchat/v1e/";    // şifreli odalar: konu adında oda adı bile görünmez
const APP_VER = 29;                    // her yayında artır: farklı sürümdekileri uyarmak için
const PREFIX_V2 = "vaegis/v2/";        // v2: tek kanal, imzalı ve dolgulu zarflar
const HISTORY_LIMIT = 200;
const CHUNK = 12000;                 // büyük mesajlar (fotoğraflar) bu boyutta parçalara bölünür
// Sarı her zaman "sen": kendi balonun, gönder düğmen, okunmamış sayın. Rengi ayarlardan değişir.
const INKS = [["sari", "Sarı", "#ffdf43"], ["yesil", "Yeşil", "#a4e08f"], ["mavi", "Mavi", "#a6d3ff"], ["pembe", "Pembe", "#ffb9d0"], ["turuncu", "Turuncu", "#ffbd73"], ["gri", "Gri", "#d6d6d6"]];
function inkOf(id){ return INKS.find(x => x[0] === id) || INKS[0]; }

// ===== Durum =====
let client = null, nick = "", room = "", base = "";
const myId = Math.random().toString(36).slice(2, 10);
// oy ve tepkiler için cihaza kalıcı kimlik (sayfa yenilense de "senin oyun" olarak kalsın)
let devId = ""; try { devId = localStorage.getItem("kaymakchat_dev") || ""; if (!devId){ devId = "d" + Math.random().toString(36).slice(2, 12); localStorage.setItem("kaymakchat_dev", devId); } } catch(e){ devId = "d" + myId; }
// Oy ve tepkilerde kişi kimliği: cihaz + isim. Aynı tarayıcıda farklı isimle açılan sekmeler ayrı kişi sayılır.
function meId(){ return devId + "~" + nick; }
function isMine(m){ return m.from === myId || (!!m.pid && m.pid === meId()); }

// ===== Cihaz kimliği =====
// Her cihazın kendi imza anahtarı (ECDSA P-256) ve fısıltı anahtarı (ECDH P-256) var.
// Gizli anahtarlar cihazdan çıkmaz; diğerleri sadece açık anahtarı görür.
let idKey = null, idPub = "", idFp = "", dhKey = null, dhPub = "";
const pubKeyCache = new Map(), fpOf = new Map(), dhCache = new Map();
const sessKey = new Map();   // oturum kimliği -> anahtar parmak izi
const pidKey = new Map();    // kişi kimliği -> bu oturumda görülen parmak izi
const dhOf = new Map();      // kişi kimliği -> fısıltı açık anahtarı
const warned = new Set();
let pins = {}; try { pins = JSON.parse(localStorage.getItem("kaymakchat_pins") || "{}") || {}; } catch(e){ pins = {}; }
const verWarned = new Set();
function checkVersion(d){
  const v = Number(d.v) || 0, n = String(d.nick || "?").slice(0, 20);
  if (v > APP_VER) showUpdate();
  else if (v < APP_VER && !verWarned.has(d.id)){
    verWarned.add(d.id);
    addSys(n + " uygulamanın eski bir sürümünü kullanıyor. Bazı bot mesajlarını ve yeni özellikleri göremeyebilir. Uygulamayı kapatıp yeniden açmasını söyle.");
  }
}
function showUpdate(){
  if (document.getElementById("updBar")) return;
  const bar = document.createElement("div"); bar.id = "updBar"; bar.className = "updbar";
  const t = document.createElement("span"); t.textContent = "Vaegis'in yeni sürümü var.";
  const b = document.createElement("button"); b.type = "button"; b.className = "btn small"; b.textContent = "Şimdi güncelle";
  b.onclick = updateNow;
  bar.append(t, b); document.body.appendChild(bar);
}
async function updateNow(){
  try { const r = navigator.serviceWorker && await navigator.serviceWorker.getRegistration(); if (r) await r.update(); } catch(e){}
  location.reload();
}
function savePins(){ try { localStorage.setItem("kaymakchat_pins", JSON.stringify(pins)); } catch(e){} }
const ECP = { name: "ECDSA", hash: "SHA-256" };
async function fingerprint(pubB64){
  if (fpOf.has(pubB64)) return fpOf.get(pubB64);
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", unb64(pubB64)));
  const fp = [...h.slice(0, 8)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase().match(/.{4}/g).join(" ");
  fpOf.set(pubB64, fp); return fp;
}
async function initIdentity(){
  if (idKey) return;
  let st = null; try { st = JSON.parse(localStorage.getItem("kaymakchat_id") || "null"); } catch(e){}
  try {
    if (!(st && st.dev === devId && st.sk && st.dk && st.sp && st.dp)) throw 0;
    idKey = await crypto.subtle.importKey("jwk", st.sk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    dhKey = await crypto.subtle.importKey("jwk", st.dk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
    idPub = st.sp; dhPub = st.dp;
  } catch(e){
    const sk0 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const dk0 = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
    idPub = b64(new Uint8Array(await crypto.subtle.exportKey("raw", sk0.publicKey)));
    dhPub = b64(new Uint8Array(await crypto.subtle.exportKey("raw", dk0.publicKey)));
    const sk = await crypto.subtle.exportKey("jwk", sk0.privateKey), dk = await crypto.subtle.exportKey("jwk", dk0.privateKey);
    // anahtar bozulduysa yeni anahtar = yeni kimlik, eskisiyle karışmasın
    if (st && st.dev === devId){ devId = "d" + Math.random().toString(36).slice(2, 12); try { localStorage.setItem("kaymakchat_dev", devId); } catch(e){} }
    try { localStorage.setItem("kaymakchat_id", JSON.stringify({ dev: devId, sk, dk, sp: idPub, dp: dhPub })); } catch(e){}
    idKey = await crypto.subtle.importKey("jwk", sk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    dhKey = await crypto.subtle.importKey("jwk", dk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveKey"]);
  }
  idFp = await fingerprint(idPub);
}
async function signStr(str){ return b64(new Uint8Array(await crypto.subtle.sign(ECP, idKey, new TextEncoder().encode(str)))); }
async function verifyStr(pubB64, sigB64, str){
  let k = pubKeyCache.get(pubB64);
  if (!k){
    k = await crypto.subtle.importKey("raw", unb64(pubB64), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (pubKeyCache.size > 300) pubKeyCache.clear();
    pubKeyCache.set(pubB64, k);
  }
  return crypto.subtle.verify(ECP, k, unb64(sigB64), new TextEncoder().encode(str));
}
async function hashStr(str){ return b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str)))); }
// fotoğraf, ses ve dosyanın özetini mesajda tut: geçmiş aktarılırken medya çıkarılsa da imza doğrulanabilsin
async function addHashes(m){
  if (m.img && !m.ih) m.ih = await hashStr(m.img);
  if (m.aud && !m.ah) m.ah = await hashStr(m.aud);
  if (m.file && m.file.d && !m.fh) m.fh = await hashStr(m.file.d);
}
// imzalanan kısım: mesajın değişmeyen alanları (tepkiler, oylar, sabitleme hariç)
async function canonMsg(m){
  const o = { id: m.id, from: m.from, nick: m.nick, pid: m.pid || "", t: m.t, text: m.text || "" };
  for (const k of ["c", "re", "me", "exp", "wh", "whn", "cmd", "poll", "loc", "dur"]) if (m[k] !== undefined) o[k] = m[k];
  if (m.file) o.fn = [m.file.n, m.file.ty, m.file.sz];
  o.ih = m.img ? await hashStr(m.img) : (m.ih || "");
  o.ah = m.aud ? await hashStr(m.aud) : (m.ah || "");
  o.fh = m.file && m.file.d ? await hashStr(m.file.d) : (m.fh || "");
  return JSON.stringify(o);
}
function nickOfPid(q){ const i = q.indexOf("~"); return i < 0 ? "" : q.slice(i + 1); }
// zarfın imzalayanı ile mesajın içinde yazan kimlik aynı olmalı
function senderOk(k, d, f, q){
  const nk = d.nick === undefined || String(d.nick) === nickOfPid(q);
  switch (k){
    case "msg": return d.from === f && d.pid === q && nk;
    case "presence": case "voice": return d.id === f && (!d.pid || d.pid === q) && nk;
    case "sfx": case "histreq": return d.id === f;
    case "typing": return d.id === "bot_" + f || (d.id === f && nk);
    case "rtc": return d.from === f;
    case "del": case "edit": return d.from === f && (!d.pid || d.pid === q);
    case "react": case "vote": return d.uid === q;
    case "pic": return d.pid === q;
    case "seen": case "move": return d.pid === q && nk;
    case "watch": return d.pid === q && nk;
    case "pin": case "topic": case "histres": return true;
    default: return false;
  }
}
function warnOnce(key, text){ if (warned.has(key)) return; warned.add(key); addSys(text, true); ui("err"); }
function checkDupNick(q){
  const n = nickOfPid(q); if (!n) return;
  const clash = q !== meId() && (n === nick || [...online.values()].some(u => u.nick === n && u.pid && u.pid !== q));
  if (clash) warnOnce("dup:" + q, "Odada “" + n + "” adını kullanan iki farklı cihaz var. Kimin kim olduğunu profil kartındaki güvenlik anahtarından kontrol et.");
}
// ===== Fısıltı: sadece alıcının cihazı açabilir =====
const WH_FIELDS = ["text", "img", "aud", "dur", "file", "loc", "re", "me", "cmd", "poll"];
async function dhAes(peerPub){
  let k = dhCache.get(peerPub); if (k) return k;
  const pk = await crypto.subtle.importKey("raw", unb64(peerPub), { name: "ECDH", namedCurve: "P-256" }, false, []);
  k = await crypto.subtle.deriveKey({ name: "ECDH", public: pk }, dhKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  if (dhCache.size > 100) dhCache.clear();
  dhCache.set(peerPub, k); return k;
}
async function sealWhisper(m){
  const to = dhOf.get(m.wh);
  if (!to){ snack("Fısıltı gönderilemedi: " + (m.whn || "kişi") + " şu an bağlı değil."); ui("err"); return null; }
  const inner = {}; WH_FIELDS.forEach(k => { if (m[k] !== undefined) inner[k] = m[k]; });
  const o = { ...m }; WH_FIELDS.forEach(k => delete o[k]); o.text = "";
  o.box = await encrypt(JSON.stringify(inner), await dhAes(to), m.id + "|" + m.wh);
  o.dh = dhPub;
  return o;
}
async function openWhisper(d, q){
  if (d.wh !== meId() || typeof d.box !== "string" || typeof d.dh !== "string" || d.dh.length > 100) return null;
  if (dhOf.has(q) && dhOf.get(q) !== d.dh) return null;
  const inner = JSON.parse(await decrypt(d.box, await dhAes(d.dh), d.id + "|" + d.wh));
  const m = { ...d }; delete m.box; delete m.dh;
  WH_FIELDS.forEach(k => { if (inner[k] !== undefined) m[k] = inner[k]; });
  return m;
}
// başkasının aktardığı eski mesajlar: her biri yazarının imzasıyla doğrulanır
async function verifyHist(d){
  if (d.to !== myId || !Array.isArray(d.list)) return null;
  const out = [];
  for (const raw of d.list.slice(0, 400)){
    const m = clean(raw); if (!m || seen.has(m.id) || m.wh) continue;
    if (m.del){ out.push(m); continue; }
    if (!m.sg || !m.pk || !m.pid || nickOfPid(m.pid) !== m.nick) continue;
    const fp = await fingerprint(m.pk);
    if (pins[m.pid] && pins[m.pid] !== fp) continue;
    try { if (!(await verifyStr(m.pk, m.sg, await canonMsg(m)))) continue; } catch(e){ continue; }
    if (!pins[m.pid]) pins[m.pid] = fp;
    out.push(m);
  }
  savePins();
  return { to: d.to, list: out };
}
// Profil fotoğrafları: kişi kimliği (cihaz~isim) -> küçük JPEG. Bu cihazda saklanır.
const pics = new Map();
try { const o = JSON.parse(localStorage.getItem("kaymakchat_pics") || "{}"); for (const [k, v] of Object.entries(o)) pics.set(k, v); } catch(e){}
function savePics(){
  const e = [...pics.entries()].slice(-40);
  try { localStorage.setItem("kaymakchat_pics", JSON.stringify(Object.fromEntries(e))); } catch(err){}
}
function okPic(s){ return typeof s === "string" && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(s) && s.length < 40000; }
function okPid(p){ return typeof p === "string" && p.length < 70 ? p : ""; }
const seen = new Set();
let messages = [];           // {id, from, nick, text, img?, t} veya {sys:true,...}
const online = new Map();    // id -> {nick, last}
const typers = new Map();    // id -> {nick, until}
const chunks = new Map();    // cid -> {kind, n, parts, got, t}
let heartbeat = null, cleaner = null, lastTypingSent = 0, pendingImg = null;
function gizli(){ return document.hidden || (window.matchMedia("(max-width:899px)").matches && $("side").classList.contains("open")); }
let editMsg = null, unread = 0, unreadMark = null;
// Kanallar (Discord gibi): yazı kanalları odadakiler arasında paylaşılır, ses kanalları sabittir
const DEFAULT_CH = ["genel", "oyun", "medya"];
const VCH = [["sohbet", "Sohbet"], ["oyun", "Oyun"], ["muzik", "Müzik"]];
const CH_RE = /^[a-z0-9çğıöşü_-]{1,20}$/;
let channels = [...DEFAULT_CH], curChan = "genel", myVc = null, idle = false, idleTimer = null;
const chanUnread = new Map();
let replyTo = null, menuMsg = null, cryptoKey = null, keyTag = "", joining = false;
let sendQ = Promise.resolve(), recvQ = Promise.resolve();

const $ = id => document.getElementById(id);

// ===== Kişisel ayarlar =====
const prefs = { fs: 15.5, wall: "", ns: true, ptt: false, bio: "", theme: "auto", ink: "sari", logo: "", snd: true, pads: true, vol: 70, notif: false, av: "", status: "on", stext: "", mic: "", spk: "", priv: true };
const EMOJIS = ["👍", "❤️", "😂", "😮", "😢", "🔥"];   // ağda giden adlar; ekranda da bu emojiler görünür
const RX_AD = { "👍": "Beğen", "❤️": "Kalp", "😂": "Gülme", "😮": "Şaşırma", "😢": "Üzülme", "🔥": "Ateş", "👏": "Alkış" };   // ekran okuyucu için
if (/(^|\.)netlify\.app$/.test(location.hostname)) document.documentElement.classList.add("netlify");
try { Object.assign(prefs, JSON.parse(localStorage.getItem("kaymakchat_prefs") || "{}")); } catch(e){}
prefs.av = "";   // hazır profil resimleri kaldırıldı: fotoğraf ya da boş kullanıcı simgesi
function savePrefs(){ try { localStorage.setItem("kaymakchat_prefs", JSON.stringify(prefs)); } catch(e){} }
const darkMq = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme(){
  const dark = prefs.theme === "dark" || (prefs.theme === "auto" && darkMq.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.documentElement.style.setProperty("--ben", inkOf(prefs.ink)[2]);
  const meta = document.querySelector('meta[name="theme-color"]'); if (meta) meta.content = dark ? "#141415" : "#fafafa";
}
// oda: kapı isimliği gibi köşeli plaka, üstünde odanın baş harfleri (film-gecesi: FG)
function paintRoom(el, r){
  const k = String(r || "").split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  el.className = "avatar plaka"; el.textContent = ((k.length > 1 ? [...k[0]][0] + [...k[1]][0] : [...(k[0] || "?")].slice(0, 2).join(""))).toLocaleUpperCase("tr-TR");
}
let roomPass = "", roomCode = [], roomFresh = false, prep = null, freshKey = null;
// yazılan odanın anahtarı arkada önceden hazırlanır, "Odaya gir" beklemeden açılır
async function prepRoom(){
  const r = normRoom($("room").value), saved = roomKeys()[r];
  let p = $("pass").value, fresh = false;
  if (!p && saved) p = saved.p;
  if (!p){ if (!freshKey || freshKey.r !== r) freshKey = { r, p: newRoomKey() }; p = freshKey.p; fresh = true; }
  if (prep && prep.room === r && prep.pass === p) return prep;
  const k = await deriveKey(p, r);
  return prep = { room: r, pass: p, fresh, key: k.key, tag: k.tag, code: k.code };
}
let prepT = null;
function previewRoom(now){
  clearTimeout(prepT);
  prepT = setTimeout(() => { if (window.crypto && crypto.subtle) prepRoom().catch(() => {}); }, now ? 0 : 280);
}
applyTheme();
darkMq.addEventListener("change", applyTheme);

// ===== Simgeler: sayfanın içindeki çizimler (index.html başındaki <symbol> listesi) =====
// uygulama simgesi: varsayılan siyah beyaz, ayarlardan değişir
const LOGOS = [["", "Siyah beyaz"], ["gece", "Gece"], ["bal", "Bal"], ["gunbatimi", "Gün batımı"], ["turuncu", "Turuncu pembe"], ["seftali", "Şeftali"], ["nar", "Nar"], ["cimen", "Çimen"], ["deniz", "Deniz"], ["gokyuzu", "Gökyüzü"]];
if (!LOGOS.some(l => l[0] === prefs.logo)) prefs.logo = "";
function logoYol(id = prefs.logo){ return id ? "simge/" + id + "-192.png" : "icon-192.png"; }
function applyLogo(){
  document.querySelectorAll('link[rel="icon"], link[rel="apple-touch-icon"]').forEach(l => { l.href = logoYol(); });
  document.querySelector('link[rel="manifest"]').href = prefs.logo ? "manifest-" + prefs.logo + ".webmanifest" : "manifest.webmanifest";
  document.querySelector(".logo").src = logoYol();
  $("logolar").querySelectorAll("button").forEach(b => b.classList.toggle("sel", b.dataset.l === prefs.logo));
}
LOGOS.forEach(([id, ad]) => {
  const b = document.createElement("button"), i = document.createElement("img"); b.type = "button"; b.className = "lsec"; b.dataset.l = id; b.title = ad; b.setAttribute("aria-label", ad);
  i.src = logoYol(id); i.alt = ""; i.loading = "lazy"; b.appendChild(i);
  b.onclick = () => { prefs.logo = id; savePrefs(); applyLogo(); };
  $("logolar").appendChild(b);
});
applyLogo();
const SVGNS = "http://www.w3.org/2000/svg";
function setIcon(el, name){ el.querySelector("use").setAttribute("href", "#i-" + name); }
function iconEl(name){
  const v = document.createElementNS(SVGNS, "svg"), u = document.createElementNS(SVGNS, "use");
  v.setAttribute("class", "ic"); v.setAttribute("aria-hidden", "true"); u.setAttribute("href", "#i-" + name); v.appendChild(u); return v;
}
function botAv(){ const e = document.createElement("div"); e.className = "avatar botav"; e.textContent = "/"; return e; }
function zarSvg(v){
  const P = { 1: [[12, 12]], 2: [[7, 7], [17, 17]], 3: [[7, 7], [12, 12], [17, 17]], 4: [[7, 7], [17, 7], [7, 17], [17, 17]], 5: [[7, 7], [17, 7], [12, 12], [7, 17], [17, 17]], 6: [[7, 6.5], [17, 6.5], [7, 12], [17, 12], [7, 17.5], [17, 17.5]] }[v] || [];
  return '<svg viewBox="0 0 24 24" class="zar" role="img" aria-label="' + v + '"><rect x="1" y="1" width="22" height="22" rx="4" fill="#fff" stroke="#000" stroke-width="1.4"/>' + P.map(([x, y]) => '<circle cx="' + x + '" cy="' + y + '" r="2.1"/>').join("") + "</svg>";
}
// eski sürümlerden ve geçmişten gelen bot yazılarının başındaki emojiyi göstermeyiz
function sade(t){ return String(t).replace(/^(?:[\p{Extended_Pictographic}\u2680-\u2685]\uFE0F?\s*)+/u, ""); }

// ===== Yardımcılar =====
function hueOf(str){
  let h = 0; for (const c of str) h = (h * 31 + c.charCodeAt(0)) % 360;
  return Math.round(h * 137.508) % 360;   // benzer adlar (Kaymak2, Kaymak3) uzak renklere düşsün
}
function renkOf(str){ return Math.floor(hueOf(str) / 45);}
function initial(s){ return (s.trim()[0] || "?").toLocaleUpperCase("tr"); }
function fmtTime(t){
  const d = new Date(t), now = new Date();
  const hm = d.toLocaleTimeString("tr-TR", {hour:"2-digit", minute:"2-digit"});
  return d.toDateString() === now.toDateString() ? hm : d.toLocaleDateString("tr-TR",{day:"2-digit",month:"2-digit"}) + " " + hm;
}
function uid(){ return myId + "_" + Date.now().toString(36) + "_" + Math.random().toString(36).slice(2,6); }
function okAud(s){ return typeof s === "string" && /^data:audio\/(webm|mp4|ogg|mpeg|aac|x-m4a)(;\s?codecs=[\w.,-]+)?;base64,[A-Za-z0-9+/=]+$/.test(s) && s.length < 700000; }
function okAv(){ return ""; }
function paintAvatar(el, name, av, pid){
  const pic = pid && pics.get(pid);
  if (pic){ el.classList.add("pic"); el.style.background = "center/cover url(" + pic + ")"; el.textContent = initial(name); return; }
  el.replaceChildren(iconEl("kisi"));   // fotoğraf yoksa boş kullanıcı simgesi
}
function fmtDur(s){ s = Math.max(0, Math.round(s)); return Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"); }
const BIG_EMOJI = /^(?:\p{Extended_Pictographic}(?:\uFE0F|\u200D\p{Extended_Pictographic}|[\u{1F3FB}-\u{1F3FF}])*\s*){1,3}$/u;
function okImg(s){ return typeof s === "string" && /^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(s) && s.length < 2_000_000; }
let snackTimer = null;
function snack(text){
  document.querySelectorAll(".snack").forEach(e => e.remove());
  const el = document.createElement("div"); el.className = "snack"; el.textContent = /^[^.!?]*\.$/.test(text) ? text.slice(0, -1) : text;
  document.querySelector(".app").appendChild(el);
  clearTimeout(snackTimer); snackTimer = setTimeout(() => el.remove(), 3200);
}

function clean(m){
  if (!m || typeof m.id !== "string") return null;
  const out = { id: m.id.slice(0,80), from: String(m.from || "?").slice(0,40), nick: String(m.nick || "?").slice(0,20),
    text: typeof m.text === "string" ? m.text.slice(0, 1000) : "", t: Number(m.t) || Date.now() };
  if (okAv(m.av)) out.av = m.av;
  if (okPid(m.pid)) out.pid = m.pid;
  if (typeof m.sg === "string" && m.sg.length < 120) out.sg = m.sg;
  if (typeof m.pk === "string" && m.pk.length < 100) out.pk = m.pk;
  for (const k of ["ih", "ah", "fh"]) if (typeof m[k] === "string" && m[k].length < 60) out[k] = m[k];
  if (typeof m.c === "string" && CH_RE.test(m.c) && m.c !== "genel") out.c = m.c;
  if (m.pin) out.pin = true;
  if (m.del){ out.del = true; out.text = ""; return out; }
  if (!extraClean(m, out)) return null;
  if (m.cmd && typeof m.cmd === "object"){
    const v = Number(m.cmd.v);
    if (m.cmd.k === "bot" && Array.isArray(m.cmd.p)){
      let tot = 0;
      const pp = m.cmd.p.slice(0, 16).map(x => Array.isArray(x) && typeof x[0] === "string" ? (tot += x[0].length, x[1] ? [x[0].slice(0, 700), 1] : [x[0].slice(0, 700)]) : null).filter(Boolean);
      if (pp.length && tot <= 2000){
        out.cmd = { k: "bot", p: pp };
        if (typeof m.cmd.fx === "string" && (m.cmd.fx === "konfeti" || /^yagmur:[^\s]{1,8}$/u.test(m.cmd.fx))) out.cmd.fx = m.cmd.fx;
        out.text = ""; return out;
      }
    }
    if (m.cmd.k === "8top" && v >= 0 && v < EIGHT.length){ out.cmd = { k: "8top", v: Math.round(v), q: String(m.cmd.q || "").slice(0, 120) }; out.text = ""; return out; }
    if (m.cmd.k === "rnd" && Number.isInteger(v) && Number.isInteger(m.cmd.mx) && m.cmd.mx >= 2 && m.cmd.mx <= 1e6 && v >= 1 && v <= m.cmd.mx){ out.cmd = { k: "rnd", v, mx: m.cmd.mx }; out.text = ""; return out; }
    if (m.cmd.k === "zar" && v >= 1 && v <= 6){ out.cmd = { k: "zar", v: Math.round(v) }; out.text = ""; return out; }
    if (m.cmd.k === "para" && (v === 0 || v === 1)){ out.cmd = { k: "para", v }; out.text = ""; return out; }
  }
  if (okImg(m.img)) out.img = m.img;
  if (m.imgGone) out.imgGone = true;
  if (okAud(m.aud)){ out.aud = m.aud; out.dur = Math.min(120, Math.max(0, Number(m.dur) || 0)); }
  if (m.audGone) out.audGone = true;
  if (m.edited) out.edited = true;
  if (m.poll && typeof m.poll === "object" && typeof m.poll.q === "string" && Array.isArray(m.poll.o)){
    const o = m.poll.o.filter(x => typeof x === "string" && x.trim()).map(x => x.slice(0, 60)).slice(0, 4);
    if (o.length >= 2){
      out.poll = { q: m.poll.q.slice(0, 120), o }; out.text = "";
      const v = {};
      if (m.votes && typeof m.votes === "object") for (const [k, i] of Object.entries(m.votes)) if (Number.isInteger(i) && i >= 0 && i < o.length) v[k.slice(0, 40)] = i;
      out.votes = v;
    }
  }
  if (m.re && typeof m.re === "object" && typeof m.re.id === "string")
    out.re = { id: m.re.id.slice(0,80), nick: String(m.re.nick || "?").slice(0,20), text: String(m.re.text || "").slice(0,80) };
  if (m.reacts && typeof m.reacts === "object"){
    const r = {};
    for (const e of EMOJIS){
      const ids = m.reacts[e];
      if (Array.isArray(ids)){ const l = [...new Set(ids.filter(x => typeof x === "string"))].slice(0, 40); if (l.length) r[e] = l; }
    }
    if (Object.keys(r).length) out.reacts = r;
  }
  if (!out.text && !out.img && !out.imgGone && !out.aud && !out.audGone && !out.poll && !out.file && !out.loc && !out.game) return null;
  return out;
}

// ===== Sesler (hepsi tarayıcıda üretilir, dosya yok) =====
let audioCtx = null, master = null, noiseBuf = null, keepAlive = null;
function getCtx(){
  try {
    if (!audioCtx){
      audioCtx = new (window.AudioContext || window.webkitAudioContext)({ latencyHint: "interactive" });
      // sınırlayıcı: üst üste binen sesler cızırtı yapmasın
      const lim = audioCtx.createDynamicsCompressor();
      lim.threshold.value = -6; lim.knee.value = 6; lim.ratio.value = 12; lim.attack.value = .003; lim.release.value = .12;
      master = audioCtx.createGain(); master.connect(lim); lim.connect(audioCtx.destination);
      const n = audioCtx.sampleRate * 2; noiseBuf = audioCtx.createBuffer(1, n, audioCtx.sampleRate);
      const d = noiseBuf.getChannelData(0); for (let i = 0; i < n; i++) d[i] = Math.random() * 2 - 1;
      // sessiz kaynak: ses çıkışı uykuya geçmesin, ilk ses gecikmesin ya da başı kesilmesin (özellikle Bluetooth)
      try { keepAlive = audioCtx.createConstantSource(); keepAlive.offset.value = 0; keepAlive.connect(audioCtx.destination); keepAlive.start(); } catch(e){}
      decodeSoundFiles();
    }
    if (audioCtx.state !== "running" && audioCtx.state !== "closed") audioCtx.resume().catch(() => {});
    master.gain.setTargetAtTime(prefs.vol / 100, audioCtx.currentTime, .01);
  } catch(e){}
  return audioCtx;
}
// ses motorunu ilk dokunuşta hazırla: dosyalar ilk ses çalınmadan çözülmüş olsun (iOS kilidi de açılır)
function warmAudio(){
  if (!prefs.snd && !prefs.pads) return;
  const c = getCtx(); if (!c) return;
  try { const b = c.createBuffer(1, 1, c.sampleRate), s0 = c.createBufferSource(); s0.buffer = b; s0.connect(c.destination); s0.start(0); } catch(e){}
}
["pointerdown", "keydown", "touchend"].forEach(ev => document.addEventListener(ev, warmAudio, { capture: true, passive: true }));
document.addEventListener("visibilitychange", () => {
  if (!audioCtx) return;
  let call = false; try { call = inVoice; } catch(e){}
  if (document.hidden){ if (!call) audioCtx.suspend().catch(() => {}); }   // arka planda pil harcamasın
  else audioCtx.resume().catch(() => {});
});
// Bir nota: f -> f2 kayabilir
function tone(at, o){
  const c = audioCtx, t = c.currentTime + at, osc = c.createOscillator(), g = c.createGain();
  osc.type = o.type || "sine"; osc.frequency.setValueAtTime(o.f, t);
  if (o.f2) osc.frequency.exponentialRampToValueAtTime(o.f2, t + o.dur);
  if (o.vib){ const l = c.createOscillator(), lg = c.createGain(); l.frequency.value = 6; lg.gain.value = o.vib; l.connect(lg); lg.connect(osc.frequency); l.start(t); l.stop(t + o.dur + .05); }
  const v = o.vol || .2, a = o.attack || .006;
  g.gain.setValueAtTime(0.0001, t); g.gain.linearRampToValueAtTime(v, t + a);
  if (o.hold) g.gain.setValueAtTime(v, t + o.dur * o.hold);
  g.gain.exponentialRampToValueAtTime(0.0001, t + o.dur);
  let node = osc;
  if (o.lp){ const f = c.createBiquadFilter(); f.type = o.bp ? "bandpass" : "lowpass"; f.frequency.value = o.lp; f.Q.value = o.q || 1; osc.connect(f); node = f; }
  node.connect(g); g.connect(master); osc.start(t); osc.stop(t + o.dur + .05);
}
function noise(at, o){
  const c = audioCtx, t = c.currentTime + at, src = c.createBufferSource(), g = c.createGain(), f = c.createBiquadFilter();
  src.buffer = noiseBuf; src.loop = true;
  f.type = o.type || "lowpass"; f.frequency.setValueAtTime(o.f, t); f.Q.value = o.q || 1;
  if (o.f2) f.frequency.exponentialRampToValueAtTime(o.f2, t + o.dur);
  g.gain.setValueAtTime(0.0001, t); g.gain.linearRampToValueAtTime(o.vol || .2, t + (o.attack || .004));
  g.gain.exponentialRampToValueAtTime(0.0001, t + o.dur);
  src.connect(f); f.connect(g); g.connect(master); src.start(t, Math.random()); src.stop(t + o.dur + .05);
}
// Arayüz sesleri
const UI_SOUNDS = {
  send(){ tone(0, {f:520, f2:980, dur:.1, vol:.16}); },
  recv(){ tone(0, {f:700, dur:.09, vol:.13}); tone(.09, {f:1050, dur:.14, vol:.13}); },
  vjoin(){ [392, 523, 784].forEach((f, i) => tone(i * .09, {f, type:"triangle", dur:.2, vol:.2})); },
  vleave(){ [784, 523, 330].forEach((f, i) => tone(i * .09, {f, type:"triangle", dur:.2, vol:.2})); },
  peerIn(){ tone(0, {f:523, type:"triangle", dur:.13, vol:.16}); tone(.11, {f:784, type:"triangle", dur:.2, vol:.16}); },
  peerOut(){ tone(0, {f:659, type:"triangle", dur:.13, vol:.16}); tone(.11, {f:440, type:"triangle", dur:.2, vol:.16}); },
  mute(){ tone(0, {f:420, f2:260, dur:.11, vol:.18}); },
  unmute(){ tone(0, {f:320, f2:620, dur:.11, vol:.18}); },
  deaf(){ tone(0, {f:500, f2:180, dur:.22, vol:.18}); },
  undeaf(){ tone(0, {f:180, f2:520, dur:.22, vol:.18}); },
  enter(){ tone(0, {f:440, type:"triangle", dur:.12, vol:.14}); tone(.1, {f:660, type:"triangle", dur:.22, vol:.14}); },
  tap(){ tone(0, {f:900, dur:.04, vol:.08}); },
  dice(){ for (let i = 0; i < 6; i++) noise(i * .055 + Math.random() * .02, {type:"bandpass", f:1800 + Math.random() * 1500, q:3, dur:.035, vol:.3}); tone(.38, {f:660, dur:.12, vol:.14}); },
  coin(){ tone(0, {f:1900, dur:.5, vol:.12}); tone(0, {f:2840, dur:.5, vol:.08}); },
  rec(){ tone(0, {f:620, dur:.08, vol:.16}); },
  err(){ tone(0, {f:170, type:"sawtooth", dur:.25, vol:.14, lp:900}); }
};
// Ses dosyaları: "sesler" klasöründe dosya varsa o çalar, yoksa tarayıcıda üretilen ses çalar.
// sesler/liste.json içinde mevcut dosya adları yazar, örn. ["gonder.mp3","korna.mp3"]
const SND_FILE = { send:"gonder", recv:"mesaj", vjoin:"katil", vleave:"ayril", peerIn:"biri-geldi", peerOut:"biri-gitti", mute:"sustur", unmute:"ac",
  deaf:"kulaklik-kapat", undeaf:"kulaklik-ac", enter:"giris", err:"hata", dice:"zar", coin:"para", tap:"dokun", rec:"kayit" };
const sndBuf = new Map();    // dosya adı (uzantısız) -> AudioBuffer
const sndRaw = new Map();    // dosya adı -> indirilen ham veri (çözülmeyi bekliyor)
const sndWait = new Map();   // dosya adı -> çözülünce çalınacak istek
let sndList = null, sndDecoding = false;
// dosyaları sayfa açılır açılmaz indir (ses motoru beklemeden)
const sndFetch = (location.protocol === "file:" ? Promise.resolve([]) : fetch("sesler/liste.json", { cache: "no-cache" })
  .then(r => r.ok ? r.json() : []).catch(() => []))
  .then(list => {
    sndList = new Set((Array.isArray(list) ? list : []).filter(f => typeof f === "string" && /^[a-z0-9-]+\.(mp3|ogg|wav|m4a)$/.test(f)).slice(0, 60).map(f => f.replace(/\.\w+$/, "")));
    return Promise.all([...sndList].map(n => {
      const f = (Array.isArray(list) ? list : []).find(x => x.replace(/\.\w+$/, "") === n);
      return fetch("sesler/" + f).then(r => r.ok ? r.arrayBuffer() : null).then(b => { if (b) sndRaw.set(n, b); else sndList.delete(n); }).catch(() => sndList.delete(n));
    }));
  });
async function decodeSoundFiles(){
  if (sndDecoding) return; sndDecoding = true;
  await sndFetch;
  // sık çalınanlar önce çözülsün
  const first = ["dokun", "gonder", "mesaj", "giris", "katil", "ayril"];
  const order = [...first.filter(n => sndRaw.has(n)), ...[...sndRaw.keys()].filter(n => !first.includes(n))];
  for (const n of order){
    const raw = sndRaw.get(n); sndRaw.delete(n);
    try {
      const buf = await new Promise((ok, no) => { const r = audioCtx.decodeAudioData(raw, ok, no); if (r && r.then) r.then(ok, no); });
      sndBuf.set(n, buf);
      const w = sndWait.get(n); sndWait.delete(n);
      if (w && performance.now() - w.at < 400) startBuf(buf, w.gain);   // geç kaldıysa hiç çalma, takılmış gibi durmasın
    } catch(e){ sndList.delete(n); }
  }
}
const lastPlay = new Map();
let voices = 0;
function startBuf(b, gain){
  if (voices >= 10) return;   // aynı anda çok fazla ses: motoru boğma
  const c = audioCtx, go = () => {
    const src = c.createBufferSource(), g = c.createGain();
    src.buffer = b; g.gain.value = gain; src.connect(g); g.connect(master);
    voices++; src.onended = () => { voices--; try { g.disconnect(); } catch(e){} };
    src.start(c.currentTime + .005);
  };
  // uyuyan motoru önce uyandır, sonra çal: yoksa ses gecikir ya da başı kesilir
  if (c.state === "running") go(); else c.resume().then(go).catch(() => {});
}
function playFile(name, gain){
  const now = performance.now();
  if (now - (lastPlay.get(name) || 0) < 45) return true;   // aynı ses üst üste tetiklenirse tek çalsın
  lastPlay.set(name, now);
  const b = sndBuf.get(name);
  if (b){ startBuf(b, gain); return true; }
  // dosya var ama henüz hazır değil: hazır olunca çal (sentetik sesle karışmasın)
  if (sndList === null || sndList.has(name)){ sndWait.set(name, { gain, at: now }); return true; }
  return false;
}
function synth(fn){
  const c = audioCtx;
  if (c.state === "running") fn(); else c.resume().then(fn).catch(() => {});
}
function ui(name){
  if (!prefs.snd || !getCtx()) return;
  try { if (!playFile(SND_FILE[name], .7)) synth(UI_SOUNDS[name]); } catch(e){}
}
// Ses kanalı efektleri: basan kişi dahil kanaldaki herkeste çalar
const PADS = [
  ["korna", "Korna", () => { [466, 588, 699].forEach(f => tone(0, {f, f2:f*.96, type:"sawtooth", dur:.85, vol:.13, hold:.8, lp:2600})); }],
  ["tada", "Tada", () => { [523, 659, 784].forEach((f, i) => tone(i * .1, {f, type:"triangle", dur:.16, vol:.2})); [523, 659, 784, 1047].forEach(f => tone(.32, {f, type:"triangle", dur:.75, vol:.14, hold:.5})); }],
  ["alkis", "Alkış", () => { for (let i = 0; i < 46; i++){ const t = Math.random() * 1.7; noise(t, {type:"bandpass", f:900 + Math.random() * 1900, q:1.2, dur:.07, vol:.22 * Math.sin(Math.PI * (t / 1.8 + .12))}); } }],
  ["uzgun", "Üzgün", () => { [[311,.36],[293,.36],[277,.36],[261,1]].reduce((at, [f, d]) => { tone(at, {f, f2:d > .5 ? f * .93 : null, type:"sawtooth", dur:d, vol:.16, hold:.7, lp:1300, vib:d > .5 ? 6 : 0}); return at + d; }, 0); }],
  ["davul", "Ba-dum", () => { tone(0, {f:190, f2:90, dur:.16, vol:.4}); noise(0, {f:2500, dur:.07, vol:.15}); tone(.17, {f:140, f2:65, dur:.2, vol:.42}); noise(.17, {f:2000, dur:.08, vol:.15}); noise(.42, {type:"highpass", f:6000, dur:.9, vol:.2}); tone(.42, {f:100, f2:50, dur:.2, vol:.3}); }],
  ["zil", "Zil", () => { [0, .28].forEach(at => [1318, 1976, 2637].forEach((f, i) => tone(at, {f, dur:1.1, vol:.14 / (i + 1)}))); }],
  ["bum", "Bum", () => { noise(0, {f:1400, f2:60, dur:1.2, vol:.5}); tone(0, {f:130, f2:32, dur:.9, vol:.5}); }],
  ["vak", "Vak", () => { [0, .22].forEach(at => tone(at, {f:520, f2:330, type:"sawtooth", dur:.16, vol:.3, lp:1300, bp:true, q:4})); }],
  ["lazer", "Lazer", () => { [0, .16, .32].forEach(at => tone(at, {f:2200, f2:180, type:"square", dur:.15, vol:.1})); }],
  ["yanlis", "Yanlış", () => { tone(0, {f:160, type:"square", dur:.22, vol:.13, hold:.8, lp:1500}); tone(.26, {f:120, type:"square", dur:.5, vol:.13, hold:.8, lp:1500}); }],
  ["dogru", "Doğru", () => { tone(0, {f:880, dur:.12, vol:.2}); tone(.12, {f:1320, dur:.45, vol:.2}); }],
  ["islik", "Islık", () => { tone(0, {f:900, f2:2100, dur:.22, vol:.16}); tone(.3, {f:1900, f2:800, dur:.4, vol:.16}); }]
];
function playPad(key){
  if (!prefs.pads || !getCtx()) return;
  const p = PADS.find(x => x[0] === key); if (!p) return;
  try { if (!playFile(key, 1)) synth(p[2]); } catch(e){}
}

// ===== Geçmiş (tarayıcıda) =====
function storeKey(){ return "kaymakchat_hist_" + room + (keyTag ? "_" + keyTag : ""); }
function saveHistory(){
  let list = messages.filter(m => !m.sys && !m.local).slice(-HISTORY_LIMIT).map(m => ({...m}));
  for (let tries = 0; tries < 60; tries++){
    try { localStorage.setItem(storeKey(), JSON.stringify(list)); return; }
    catch(e){
      // yer kalmadıysa en eski fotoğrafı ya da sesli mesajı geçmişten çıkar
      const i = list.findIndex(m => m.img || m.aud || (m.file && m.file.d));
      if (i < 0){ list = list.slice(Math.floor(list.length / 2)); if (!list.length) return; }
      else if (list[i].img){ delete list[i].img; list[i].imgGone = true; }
      else if (list[i].aud){ delete list[i].aud; list[i].audGone = true; }
      else { list[i].file = { ...list[i].file }; delete list[i].file.d; }
    }
  }
}
function loadHistory(){
  try { return (JSON.parse(localStorage.getItem(storeKey()) || "[]") || []).map(clean).filter(Boolean); } catch(e){ return []; }
}

// ===== Gönderme (büyük mesajlar parçalanır) =====
// ===== Oda şifresi: uçtan uca şifreleme (AES-256-GCM, anahtar şifreden türetilir) =====
async function deriveKey(pass, roomName){
  const enc = new TextEncoder();
  const km = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode("kaymakchat/" + roomName), iterations: 250000, hash: "SHA-256" }, km, 512));
  const key = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  const tag = [...bits.slice(32, 44)].map(b => b.toString(16).padStart(2, "0")).join("");
  // güvenlik kodu: konu adından bağımsız baytlardan, 12 grup x 5 rakam
  const cb = bits.slice(44, 64); let code = [];
  for (let i = 0; i < 12; i++){ const v = ((cb[i] << 16) | (cb[(i + 7) % 20] << 8) | cb[(i + 13) % 20]) % 100000; code.push(String(v).padStart(5, "0")); }
  return { key, tag, code };
}
// Oda anahtarları bu cihazda saklanır: { oda: { p: anahtar, t: konu etiketi } }
function roomKeys(){ try { const o = JSON.parse(localStorage.getItem("kaymakchat_keys") || "{}"); return o && typeof o === "object" ? o : {}; } catch(e){ return {}; } }
function saveRoomKey(r, p, t, c){ try { const o = roomKeys(); o[r] = { p, t, c }; localStorage.setItem("kaymakchat_keys", JSON.stringify(o)); } catch(e){} }
function newRoomKey(){ const b = crypto.getRandomValues(new Uint8Array(18)); return b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function normRoom(v){ return (v.trim() || "genel").toLocaleLowerCase("tr").replace(/[^a-z0-9çğıöşü_-]/g, "-"); }
function showE2E(){
  const box = $("e2eCode"); box.innerHTML = "";
  roomCode.forEach(g => { const s = document.createElement("span"); s.textContent = g; box.appendChild(s); });
  $("e2eScrim").classList.add("show");
}
function b64(bytes){ let s = ""; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(s){ const b = atob(s), u = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
function gcm(iv, aad){ const o = { name: "AES-GCM", iv }; if (aad) o.additionalData = new TextEncoder().encode(aad); return o; }
async function encrypt(str, key, aad){
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(gcm(iv, aad), key, new TextEncoder().encode(str)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return b64(out);
}
async function decrypt(s, key, aad){
  const u = unb64(s);
  return new TextDecoder().decode(await crypto.subtle.decrypt(gcm(u.subarray(0, 12), aad), key, u.subarray(12)));
}
// Zarf: { i: içerik, s: imza, p: imza açık anahtarı } -> boyut gizlemek için dolgu -> AES-GCM (oda etiketine bağlı)
// İçerik: { k: tür, d: veri, f: oturum, q: kişi kimliği, ts: zaman }. Tüm türler aynı kanaldan gider.
const sentChunks = new Set(), seenIv = new Set();
const MAX_SKEW = 10 * 60000;   // bundan eski ya da ileri tarihli zarflar reddedilir (tekrar oynatma koruması)
function padStr(str){ const b = str.length < 4096 ? 256 : 4096; return str + " ".repeat((b - str.length % b) % b); }
function deliver(str){
  const key = cryptoKey, tag = keyTag;
  if (!key || typeof str !== "string" || str.length < 40) return;
  const ivk = str.slice(0, 16);
  if (seenIv.has(ivk)) return;
  seenIv.add(ivk); if (seenIv.size > 5000) seenIv.clear();
  recvQ = recvQ.then(async () => {
    const fr = JSON.parse(await decrypt(str, key, tag));
    if (key !== cryptoKey || !fr || typeof fr.i !== "string" || typeof fr.s !== "string" || typeof fr.p !== "string" || fr.p.length > 100) return;
    if (!(await verifyStr(fr.p, fr.s, fr.i))) return;
    const e = JSON.parse(fr.i);
    if (!e || typeof e.k !== "string" || typeof e.f !== "string" || typeof e.q !== "string" || e.q.length > 70 || !e.d || typeof e.d !== "object") return;
    if (!(Math.abs(Date.now() - Number(e.ts)) < MAX_SKEW)) return;
    const fp = await fingerprint(fr.p);
    const sk = sessKey.get(e.f); if (sk && sk !== fp) return;
    if (!senderOk(e.k, e.d, e.f, e.q)) return;
    let d = e.d;
    if (e.f !== myId){
      const pinned = pins[e.q];
      if (pinned && pinned !== fp){
        warnOnce("imp:" + e.q, "Biri “" + nickOfPid(e.q) + "” adına, onun güvenlik anahtarı olmadan mesaj göndermeye çalıştı. Engellendi.");
        return;
      }
      if (!pinned){ pins[e.q] = fp; savePins(); }
      sessKey.set(e.f, fp); pidKey.set(e.q, fp);
      if ((e.k === "presence" || e.k === "voice") && typeof d.dh === "string" && d.dh.length < 100) dhOf.set(e.q, d.dh);
      if (e.k === "presence" && d.type === "join") checkDupNick(e.q);
    }
    if (e.k === "msg"){
      if (d.wh){ if (e.f === myId) return; d = await openWhisper(d, e.q); if (!d) return; }
      else if (d.pk && d.pk !== fr.p) return;
      await addHashes(d);
    }
    if (e.k === "histres"){ d = await verifyHist(d); if (!d) return; }
    if (key === cryptoKey) handle(e.k, d);
  }).catch(() => {});
}
function pub(kind, obj){
  if (!client || !client.connected){ queueOut(kind, obj); return; }
  const key = cryptoKey, tag = keyTag;
  if (!key || !idKey) return;
  sendQ = sendQ.then(async () => {
    if (kind === "msg" && obj.pid === meId() && !obj.wh){
      await addHashes(obj);
      const c = clean(obj);
      if (c){ obj.pk = idPub; obj.sg = await signStr(await canonMsg(c)); saveHistory(); }
    }
    if (kind === "edit"){
      const m = messages.find(x => x.id === obj.mid);
      if (m && isMine(m)){ m.pk = idPub; m.sg = await signStr(await canonMsg(clean(m))); obj.sg = m.sg; saveHistory(); }
    }
    let o = obj;
    if (kind === "msg" && obj.wh){ o = await sealWhisper(obj); if (!o) return null; }
    const inner = JSON.stringify({ k: kind, d: o, f: myId, q: meId(), ts: Date.now() });
    const frame = JSON.stringify({ i: inner, s: await signStr(inner), p: idPub });
    return encrypt(padStr(frame), key, tag);
  }).then(c => { if (c && key === cryptoKey) rawPub(c); }).catch(() => {});
}
function rawPub(str){
  if (!client || !client.connected) return;
  if (str.length <= CHUNK){ client.publish(base + "x", str, { qos: 1 }); return; }
  const cid = uid(), n = Math.ceil(str.length / CHUNK);
  sentChunks.add(cid); if (sentChunks.size > 300) sentChunks.clear();
  for (let i = 0; i < n; i++)
    client.publish(base + "x", JSON.stringify({ c: cid, i, n, p: str.slice(i * CHUNK, (i + 1) * CHUNK) }), { qos: 1 });
}
function onChunk(d){
  if (!d || typeof d.c !== "string" || d.c.length > 40 || sentChunks.has(d.c) || typeof d.p !== "string") return;
  if (!(d.n > 0 && d.n < 400 && d.i >= 0 && d.i < d.n)) return;
  let c = chunks.get(d.c);
  if (!c){ if (chunks.size > 50) return; c = { n: d.n, parts: new Array(d.n), got: 0, t: Date.now() }; chunks.set(d.c, c); }
  if (c.n !== d.n) return;
  if (c.parts[d.i] === undefined){ c.parts[d.i] = d.p; c.got++; }
  if (c.got === c.n){ chunks.delete(d.c); deliver(c.parts.join("")); }
}

// ===== Ekrana yazma =====
function nearBottom(px){ const b = $("msgs"); return b.scrollHeight - b.scrollTop - b.clientHeight < px; }
function scrollDown(){ const b = $("msgs"); b.scrollTop = b.scrollHeight; $("downBtn").classList.add("hidden"); }
function chanOf(m){ return "genel"; }   // tek sohbet: kanal ayrımı yok
function view(){ return messages.filter(m => chanOf(m) === curChan && !isBlocked(m)); }
function ensureChan(c){
  if (!CH_RE.test(c) || channels.includes(c) || channels.length >= 15) return false;
  channels.push(c); saveChans(); return true;
}
function chanKey(){ return "kaymakchat_ch_" + room + (keyTag ? "_" + keyTag : ""); }
function saveChans(){ try { localStorage.setItem(chanKey(), JSON.stringify(channels.filter(c => !DEFAULT_CH.includes(c)))); } catch(e){} }
function updateEmpty(){ const any = view().some(m => !m.sys); $("empty").classList.toggle("hidden", any || roomFresh); if (any && $("e2eNew")) $("e2eNew").remove(); }
function rowEls(){ return $("msgs").querySelectorAll(":scope > .row, :scope > .sys"); }
function dayLabel(t){
  const d = new Date(t), now = new Date(), y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === now.toDateString()) return "Bugün";
  if (d.toDateString() === y.toDateString()) return "Dün";
  return d.toLocaleDateString("tr-TR", { day: "numeric", month: "long", year: d.getFullYear() === now.getFullYear() ? undefined : "numeric", weekday: "long" });
}
function regroup(){
  // aynı kişinin art arda mesajlarını tek grup gibi göster, gün değişince tarih ayracı koy
  const box = $("msgs");
  box.querySelectorAll(":scope > .daysep, :scope > .unreadsep").forEach(e => e.remove());
  const rows = rowEls(); let prev = null, lastDay = "";
  view().forEach((m, i) => {
    const el = rows[i]; if (!el) return;
    el.classList.toggle("cont", !!(prev && !m.sys && !prev.sys && !m.cmd && !prev.cmd && !m.poll && !prev.poll && !m.game && !prev.game && (prev.pid || prev.from) === (m.pid || m.from) && prev.nick === m.nick && m.t - prev.t < 300000));
    const day = new Date(m.t).toDateString();
    if (!m.sys && day !== lastDay){
      const sep = document.createElement("div"); sep.className = "daysep"; sep.textContent = dayLabel(m.t);
      box.insertBefore(sep, el); lastDay = day;
      el.classList.remove("cont");
    }
    if (unreadMark && m.id === unreadMark){
      const u = document.createElement("div"); u.className = "unreadsep"; u.textContent = "Okunmamış mesajlar";
      box.insertBefore(u, el); el.classList.remove("cont");
    }
    prev = m;
  });
}

function buildRow(m){
  if (m.sys && m.bot) return botRow(m, [[m.text]]);
  if (m.sys){
    const el = document.createElement("div"); el.className = "sys" + (m.warn ? " uyari" : ""); el.textContent = m.text; return el;
  }
  if (m.cmd){
    if (m.cmd.k === "bot") return botRow(m, m.cmd.p);
    if (m.cmd.k === "zar") return botRow(m, [[m.nick + " zar attı\n"], { zar: [m.cmd.v] }]);
    if (m.cmd.k === "8top") return botRow(m, [[m.nick + (m.cmd.q ? " sordu: " + m.cmd.q + "\n" : " 8 topa sordu\n")], [EIGHT[m.cmd.v], 1]]);
    if (m.cmd.k === "rnd") return botRow(m, [[m.nick + " için 1 ile " + m.cmd.mx + " arasında sayı: "], [String(m.cmd.v), 1]]);
    return botRow(m, [[m.nick + " yazı tura attı: "], [m.cmd.v ? "Yazı" : "Tura", 1]]);
  }
  if (m.me){
    const el = document.createElement("div"); el.className = "sys meact"; el.dataset.id = m.id;
    el.textContent = m.nick + " " + m.text; return el;
  }
  const mine = isMine(m) && !m.game;
  const row = document.createElement("div");
  row.className = "row" + (mine ? " mine" : "") + (!mine && mentionsMe(m.text) ? " ment" : "");
  row.dataset.id = m.id;
  const av = document.createElement("div");
  av.className = "avatar";
  if (m.game){ av.classList.add("botav"); av.textContent = "/"; row.classList.add("bot"); }
  else paintAvatar(av, m.nick, m.av, m.pid);
  const b = document.createElement("div"); b.className = "bubble" + (m.img ? " hasimg" : "") + (m.del ? " del" : "");
  if (!m.del) b.onclick = () => openMsgMenu(m);
  if (!mine || m.pin){
    const hd = document.createElement("div"); hd.className = "mhead";
    if (!mine && m.game){ const n = document.createElement("span"); n.className = "name"; n.textContent = "KaymakBot"; const bd = document.createElement("span"); bd.className = "botbadge"; bd.textContent = "bot"; hd.append(n, bd); }
    else if (!mine){ const n = document.createElement("span"); n.className = "name"; n.dataset.r = renkOf(m.nick); n.textContent = m.nick; hd.appendChild(n); }
    if (m.pin) hd.appendChild(iconEl("keep"));
    b.appendChild(hd);
  }
  if (m.re){
    const q = document.createElement("div"); q.className = "quote";
    const qb = document.createElement("b"); qb.textContent = m.re.nick;
    q.append(qb, document.createTextNode(m.re.text || "Fotoğraf"));
    q.onclick = e => { e.stopPropagation(); jumpTo(m.re.id); };
    b.appendChild(q);
  }
  if (m.del){ const g = document.createElement("div"); g.textContent = "Bu mesaj silindi"; b.appendChild(g); }
  if (m.img){
    const img = document.createElement("img"); img.src = m.img; img.alt = "Fotoğraf"; img.loading = "lazy";
    img.onclick = e => { e.stopPropagation(); $("lightImg").src = m.img; $("lightbox").classList.add("show"); };
    img.onload = () => { if (nearBottom(400)) scrollDown(); };
    b.appendChild(img);
  } else if (m.imgGone){
    const g = document.createElement("div"); g.className = "gone"; g.textContent = "Fotoğraf (artık bu cihazda yok)"; b.appendChild(g);
  }
  if (m.aud){
    const w = document.createElement("div"); w.className = "vmsg";
    const btn = document.createElement("button"); btn.type = "button"; btn.className = "ib"; btn.title = "Sesli mesajı dinle";
    const ic = iconEl("play_arrow-fill"); btn.appendChild(ic);
    const bar = document.createElement("div"); bar.className = "vbar"; const fill = document.createElement("i");
    paintPeaks(m, bar, fill);
    const tt = document.createElement("small"); tt.textContent = fmtDur(m.dur || 0);
    let a = null;
    btn.onclick = e => {
      e.stopPropagation();
      if (!a){
        a = new Audio(m.aud); applySink(a);
        a.ontimeupdate = () => { fill.style.width = Math.min(100, a.currentTime / (m.dur || a.duration || 1) * 100) + "%"; tt.textContent = fmtDur(a.currentTime); };
        a.onplay = () => setIcon(ic, "pause-fill");
        a.onpause = () => setIcon(ic, "play_arrow-fill");
        a.onended = () => { fill.style.width = "0%"; tt.textContent = fmtDur(m.dur || 0); };
      }
      if (a.paused){ if (curAudio && curAudio !== a) curAudio.pause(); curAudio = a; a.play().catch(() => snack("Bu sesli mesaj bu cihazda çalınamıyor.")); }
      else a.pause();
    };
    const sp = document.createElement("button"); sp.type = "button"; sp.className = "speed"; sp.textContent = "1x"; sp.title = "Dinleme hızı";
    sp.onclick = e => { e.stopPropagation(); const r = sp.textContent === "1x" ? 1.5 : sp.textContent === "1.5x" ? 2 : 1; sp.textContent = r + "x"; if (a) a.playbackRate = r; };
    const _play = btn.onclick; btn.onclick = e => { _play(e); if (a) a.playbackRate = parseFloat(sp.textContent); };
    w.append(btn, bar, tt, sp); b.appendChild(w);
  } else if (m.audGone){
    const g = document.createElement("div"); g.className = "gone"; g.textContent = "Sesli mesaj (artık bu cihazda yok)"; b.appendChild(g);
  }
  if (m.text){ const tx = document.createElement("div"); tx.className = "txt" + (!m.img && !m.re && BIG_EMOJI.test(m.text) ? " big" : ""); richText(tx, m.text); b.appendChild(tx); }
  if (m.reacts){
    const rs = document.createElement("div"); rs.className = "reacts";
    for (const e of EMOJIS){
      const ids = m.reacts[e]; if (!ids || !ids.length) continue;
      const c = document.createElement("button"); c.type = "button";
      c.className = "react" + (ids.includes(meId()) ? " me" : ""); c.textContent = e + (ids.length > 1 ? " " + ids.length : ""); c.setAttribute("aria-label", RX_AD[e] + ", " + ids.length + " kişi");
      c.onclick = ev => { ev.stopPropagation(); toggleReact(m, e); };
      rs.appendChild(c);
    }
    if (rs.children.length) b.appendChild(rs);
  }
  if (m.poll){
    const w = document.createElement("div"); w.className = "poll";
    const q = document.createElement("div"); q.className = "pq"; q.textContent = m.poll.q || "Anket";
    w.appendChild(q);
    const votes = m.votes || {}, total = Object.keys(votes).length, mineV = votes[meId()];
    m.poll.o.forEach((o, i) => {
      const n = Object.values(votes).filter(v => v === i).length, pct = total ? Math.round(n / total * 100) : 0;
      const bt = document.createElement("button"); bt.type = "button"; bt.className = "popt" + (mineV === i ? " me" : "");
      const bar = document.createElement("i"); bar.style.width = pct + "%";
      const lb = document.createElement("span"); lb.textContent = o;
      const nb = document.createElement("b"); nb.textContent = total ? "%" + pct : "";
      bt.append(bar, lb, nb);
      bt.onclick = e => { e.stopPropagation(); vote(m, mineV === i ? -1 : i); };
      w.appendChild(bt);
    });
    const sm = document.createElement("small"); sm.textContent = total ? total + " oy" + (mineV !== undefined ? ", sen de verdin" : "") : "Henüz oy yok. Bir seçeneğe dokun.";
    w.appendChild(sm);
    b.appendChild(w);
  }
  const tm = document.createElement("div"); tm.className = "time";
  if (m.edited){ const ed = document.createElement("span"); ed.className = "edited"; ed.textContent = "düzenlendi"; tm.appendChild(ed); }
  tm.appendChild(document.createTextNode(fmtTime(m.t))); b.appendChild(tm);
  row.append(av, b);
  decorateRow(row, b, m, mine);
  return row;
}
let curAudio = null;
function mentionsMe(text){
  if (!text || !nick) return false;
  const n = nick.toLocaleLowerCase("tr");
  return (text.toLocaleLowerCase("tr").match(/@[\p{L}\p{N}_]+/gu) || []).some(x => x.slice(1) === n || x === "@herkes");
}
// Yazı biçimleri: *kalın* (**kalın** da olur), _italik_, ~çizili~ (~~çizili~~ da olur), `kod`, ||gizli||
function fmt(el, text){
  text.split(/(\*\*[^*\n]+\*\*|~~[^~\n]+~~|`[^`\n]+`|\|\|[^|\n]+\|\||\*[^*\s](?:[^*\n]*[^*\s])?\*(?![\p{L}\p{N}])|(?<![\p{L}\p{N}_])_[^_\s](?:[^_\n]*[^_\s])?_(?![\p{L}\p{N}_])|~[^~\s](?:[^~\n]*[^~\s])?~)/gu).forEach((t, i) => {
    if (!t) return;
    if (!(i % 2)){ el.appendChild(document.createTextNode(t)); return; }
    let tag = "i", inner = t.slice(1, -1), sp = false;
    if (t.startsWith("**")){ tag = "b"; inner = t.slice(2, -2); }
    else if (t.startsWith("~~")){ tag = "s"; inner = t.slice(2, -2); }
    else if (t.startsWith("||")){ tag = "span"; inner = t.slice(2, -2); sp = true; }
    else if (t.startsWith("`")) tag = "code";
    else if (t.startsWith("*")) tag = "b";
    else if (t.startsWith("~")) tag = "s";
    const n = document.createElement(tag); n.textContent = inner;
    if (sp){ n.className = "spoiler"; n.title = "Görmek için dokun"; n.onclick = e => { if (!n.classList.contains("open")){ e.stopPropagation(); n.classList.add("open"); } }; }
    el.appendChild(n);
  });
}
function linkify(el, text){
  // bağlantıları tıklanabilir yap, @isimleri vurgula (metin her zaman düz metin olarak eklenir)
  text.split(/(https?:\/\/[^\s<>"']+)/g).forEach((part, i) => {
    if (i % 2){
      const a = document.createElement("a"); a.href = part; a.textContent = part; a.target = "_blank"; a.rel = "noopener noreferrer";
      a.onclick = e => e.stopPropagation(); el.appendChild(a);
    } else if (part){
      part.split(/(@[\p{L}\p{N}_]+)/gu).forEach((q, j) => {
        if (j % 2){ const sp = document.createElement("span"); sp.className = "mention"; sp.textContent = q; el.appendChild(sp); }
        else if (q) fmt(el, q);
      });
    }
  });
}
function rowById(id){ return [...rowEls()].find(e => e.dataset.id === id); }
function updateRow(m){ const el = rowById(m.id); if (el){ el.replaceWith(buildRow(m)); regroup(); } }
function jumpTo(id){
  let el = rowById(id);
  if (!el){
    const m = messages.find(x => x.id === id);
    if (m && chanOf(m) !== curChan){ switchChan(chanOf(m)); el = rowById(id); }
  }
  if (!el){ snack("Bu mesaj artık burada yok."); return; }
  el.scrollIntoView({ block: "center", behavior: "smooth" });
  el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");
}

// ===== Tepki, yanıt, silme =====
function applyReact(d){
  const m = messages.find(x => x.id === d.mid);
  if (!m || m.sys || m.del || typeof d.uid !== "string" || !EMOJIS.includes(d.e)) return;
  m.reacts = m.reacts || {};
  const l = m.reacts[d.e] || [], i = l.indexOf(d.uid);
  if (d.on && i < 0) l.push(d.uid); else if (!d.on && i >= 0) l.splice(i, 1); else return;
  if (l.length) m.reacts[d.e] = l; else delete m.reacts[d.e];
  saveHistory(); updateRow(m);
}
function toggleReact(m, e){
  const on = !(m.reacts && m.reacts[e] && m.reacts[e].includes(meId()));
  const d = { mid: m.id, uid: meId(), e, on };
  applyReact(d); pub("react", d); ui("tap");
}
function applyEdit(d){
  const m = messages.find(x => x.id === d.mid);
  if (!m || m.sys || m.del || !(m.from === d.from || (d.pid && m.pid === d.pid)) || typeof d.text !== "string" || !d.text.trim() || !m.text) return;
  m.text = d.text.slice(0, 1000); m.edited = true;
  if (typeof d.sg === "string" && d.sg.length < 120) m.sg = d.sg;
  saveHistory(); updateRow(m);
}
function applyVote(d){
  const m = messages.find(x => x.id === d.mid);
  if (!m || !m.poll || typeof d.uid !== "string") return;
  m.votes = m.votes || {};
  if (Number.isInteger(d.i) && d.i >= 0 && d.i < m.poll.o.length) m.votes[d.uid] = d.i; else delete m.votes[d.uid];
  saveHistory(); updateRow(m);
}
function vote(m, i){ const d = { mid: m.id, uid: meId(), i }; applyVote(d); pub("vote", d); ui("tap"); }
function setEdit(m){
  editMsg = m;
  if (m){
    setReply(null);
    $("replyBar").classList.add("show"); $("replyText").textContent = "Düzenleniyor: " + m.text;
    $("text").value = m.text; $("text").focus();
  } else { $("replyBar").classList.remove("show"); $("text").value = ""; }
  updateCharCnt();
}
function applyPin(d){
  const m = messages.find(x => x.id === d.mid);
  if (!m || m.sys || m.del || m.cmd) return;
  if (!!m.pin === !!d.on) return;
  if (d.on) m.pin = true; else delete m.pin;
  saveHistory(); updateRow(m); renderPins();
}
function pinned(){ return view().filter(m => m.pin && !m.del); }
function renderPins(){
  const list = pinned();
  $("pinCount").textContent = list.length; $("pinCount").classList.toggle("hidden", !list.length);
  const box = $("pinList"); box.innerHTML = "";
  if (!list.length){ const p = document.createElement("p"); p.className = "hint"; p.textContent = "Sabitlenen mesaj yok. Bir mesaja dokunup Sabitle'yi seç."; box.appendChild(p); return; }
  list.slice().reverse().forEach(m => {
    const b = document.createElement("button"); b.type = "button"; b.className = "pinitem";
    const n = document.createElement("b"); n.textContent = m.nick + ", " + fmtTime(m.t);
    const t = document.createElement("span"); t.textContent = m.text || (m.img ? "Fotoğraf" : m.aud ? "Sesli mesaj" : m.poll ? "Anket: " + m.poll.q : "");
    b.append(n, t); b.onclick = () => { $("pinScrim").classList.remove("show"); jumpTo(m.id); };
    box.appendChild(b);
  });
}
function applyDel(d){
  const m = messages.find(x => x.id === d.mid);
  if (!m || m.sys || m.del || !(m.from === d.from || (d.pid && m.pid === d.pid))) return;   // herkes sadece kendi mesajını silebilir
  m.del = true; m.text = ""; delete m.img; delete m.imgGone; delete m.reacts; delete m.re; delete m.pin;
  saveHistory(); updateRow(m); renderPins();
}
function openMsgMenu(m){
  if (m.del || m.cmd) return;
  menuMsg = m;
  const row = $("emojiRow"); row.innerHTML = "";
  EMOJIS.forEach(e => {
    const b = document.createElement("button"); b.type = "button"; b.textContent = e; b.title = RX_AD[e]; b.setAttribute("aria-label", RX_AD[e]);
    if (m.reacts && m.reacts[e] && m.reacts[e].includes(meId())) b.className = "me";
    b.onclick = () => { closeMsgMenu(); toggleReact(m, e); };
    row.appendChild(b);
  });
  $("actCopy").classList.toggle("hidden", !m.text);
  $("actPinText").textContent = m.pin ? "Sabitlemeyi kaldır" : "Sabitle";
  $("actEdit").classList.toggle("hidden", !isMine(m) || !m.text);
  $("actDel").classList.toggle("hidden", !isMine(m));
  $("actStarText").textContent = isStarred(m.id) ? "Yıldızı kaldır" : "Yıldızla";
  $("actSpeak").classList.toggle("hidden", !m.text || !("speechSynthesis" in window));
  $("actInfo").classList.toggle("hidden", !isMine(m));
  $("msgScrim").classList.add("show");
}
function closeMsgMenu(){ $("msgScrim").classList.remove("show"); }
function setReply(m){
  replyTo = m ? { id: m.id, nick: m.nick, text: (m.text || (m.aud ? "Sesli mesaj" : m.poll ? "Anket: " + m.poll.q : "Fotoğraf")).slice(0, 80) } : null;
  $("replyBar").classList.toggle("show", !!replyTo);
  if (replyTo){ $("replyText").textContent = replyTo.nick + ": " + replyTo.text; $("text").focus(); }
}

// ===== Bildirim =====
function notify(m){
  if (prefs.status === "dnd" || roomMuted()) return;
  if (!prefs.notif || !document.hidden || !("Notification" in window) || Notification.permission !== "granted") return;
  const hide = prefs.priv !== false;
  const title = hide ? "Vaegis" : m.nick + ", " + room, opts = { body: hide ? "Yeni mesaj" : m.text || (m.aud ? "Sesli mesaj gönderdi" : m.poll ? "Anket: " + m.poll.q : m.cmd ? "Zar ya da yazı tura attı" : "Fotoğraf gönderdi"), icon: logoYol(), badge: logoYol(), tag: "kaymakchat-" + room };
  try {
    if (navigator.serviceWorker && navigator.serviceWorker.controller) navigator.serviceWorker.ready.then(r => r.showNotification(title, opts)).catch(() => {});
    else new Notification(title, opts);
  } catch(e){}
}

function insertMessage(m){
  // zaman sırasına göre doğru yere yerleştir
  let i = messages.length;
  while (i > 0 && messages[i - 1].t > m.t) i--;
  messages.splice(i, 0, m);
  if (isBlocked(m)) return;   // engellenen kişinin mesajı ekrana gelmez
  if (chanOf(m) !== curChan){
    // başka kanala gelen mesaj: kanal listesinde okunmamış olarak işaretle
    if (ensureChan(chanOf(m)) || (!m.sys && m.from !== myId)){
      if (!m.sys && m.from !== myId) chanUnread.set(chanOf(m), (chanUnread.get(chanOf(m)) || 0) + 1);
      renderSide();
    }
    return;
  }
  const atBottom = nearBottom(150);
  const el = buildRow(m);
  el.classList.add("enter"); el.addEventListener("animationend", () => el.classList.remove("enter"), { once: true });
  $("msgs").insertBefore(el, rowEls()[view().indexOf(m)] || null);
  updateEmpty(); regroup(); if (m.pin) renderPins();
  if (atBottom || m.from === myId) scrollDown();
  else if (!m.sys) $("downBtn").classList.remove("hidden");
}
function addSys(text, warn){ const m = { sys: true, warn: !!warn, id: uid(), text, t: Date.now() }; if (curChan !== "genel") m.c = curChan; insertMessage(m); }
function addMessage(m, save = true){
  if (seen.has(m.id)) return false;
  seen.add(m.id);
  insertMessage(m);
  if (save) saveHistory();
  if (!m.sys) renderSide();
  return true;
}
function e2eNoteEl(){
  let n = $("e2eNote");
  if (!n){
    n = document.createElement("button"); n.type = "button"; n.id = "e2eNote"; n.className = "e2enote";
    n.append(iconEl("lock"), document.createTextNode("Mesajlar uçtan uca şifreli"));
    n.onclick = showE2E;
  }
  return n;
}
function freshNoteEl(){
  let n = $("e2eNew");
  if (!n){
    n = document.createElement("div"); n.id = "e2eNew"; n.className = "e2enew";
    const t = document.createElement("p"); t.textContent = "Burada henüz kimse yok. Arkadaşın davet bağlantısıyla girebilir.";
    const b = document.createElement("button"); b.type = "button"; b.className = "btn"; b.textContent = "Davet et"; b.onclick = invite;
    n.append(t, b);
  }
  return n;
}
function renderAll(){
  const box = $("msgs");
  rowEls().forEach(e => e.remove());
  box.insertBefore(e2eNoteEl(), box.firstChild);
  const fr = $("e2eNew"); if (roomFresh && !view().some(m => !m.sys)) box.insertBefore(freshNoteEl(), e2eNoteEl().nextSibling); else if (fr) fr.remove();
  for (const m of view()) box.appendChild(buildRow(m));
  updateEmpty(); regroup(); renderPins(); scrollDown();
}
function switchChan(c){
  if (!channels.includes(c)) return;
  curChan = c; chanUnread.delete(c);
  if (editMsg) setEdit(null); setReply(null);
  $("chanTitle").textContent = c; 
  typers.clear(); renderTyping();
  renderAll(); renderSide(); closeDrawers();
}
function closeDrawers(){ const acik = $("side").classList.contains("open"); $("side").classList.remove("open"); if (acik) setTimeout(gorundu, 0); $("members").classList.remove("open"); $("sideScrim").classList.remove("show"); }
function effStatus(){ return prefs.status === "on" && idle ? "idle" : prefs.status; }
const ST_TEXT = { on: "Çevrimiçi", idle: "Boşta", dnd: "Rahatsız etme" };
function presenceObj(type){
  return { v: APP_VER, id: myId, nick, type, dh: dhPub, av: prefs.av, pid: meId(), bio: (prefs.bio || "").slice(0, 100), tp: topic.text, tpt: topic.t, st: effStatus(), tx: (prefs.stext || "").slice(0, 40), ch: channels.filter(c => !DEFAULT_CH.includes(c)) };
}
function sendPresence(){ pub("presence", presenceObj("ping")); renderOnline(); }
function memberRow(name, av, st, tx, inV, pid){
  const r = document.createElement("div"); r.className = "mrow";
  const w = document.createElement("div"); w.className = "avwrap";
  const a = document.createElement("div"); a.className = "avatar"; paintAvatar(a, name.replace(" (sen)", ""), av, pid);
  const d = document.createElement("span"); d.className = "sdot" + (st === "idle" ? " idle" : st === "dnd" ? " dnd" : "");
  w.append(a, d);
  const who = document.createElement("div"); who.className = "who";
  const b = document.createElement("b"); b.textContent = name;
  const sm = document.createElement("small"); sm.textContent = tx || ST_TEXT[st] || ST_TEXT.on;
  who.append(b, sm); r.append(w, who);
  if (inV) r.appendChild(iconEl("volume_up"));
  return r;
}
// Sol taraf: sohbet listesi (WhatsApp gibi). Son girilen odalar, en üstte şu anki oda.
const previewCache = new Map();
function lockedRooms(){ try { const r = JSON.parse(localStorage.getItem("kaymakchat_locked") || "[]"); return Array.isArray(r) ? r : []; } catch(e){ return []; } }
function duz(t){ return t.replace(/\|\|[^|\n]+\|\|/g, "(gizli)").replace(/(\*\*?|~~?|`)(\S(?:[^\n]*?\S)?)\1/g, "$2"); }
function msgPreview(m){ return m ? (m.bot || m.cmd ? "KaymakBot" : m.nick) + ": " + (duz(m.bot || m.cmd ? sade(m.text || "").replace(/[⚀-⚅](?=\d)/g, "") : m.text || "") || (m.img ? "Fotoğraf" : m.aud ? "Sesli mesaj" : m.poll ? "Anket: " + m.poll.q : m.file ? "Dosya: " + m.file.n : m.loc ? "Konum" : m.game ? "XOX oyunu" : m.cmd ? "Zar ya da yazı tura" : m.del ? "Silinen mesaj" : "Mesaj")) : ""; }
function roomPreview(r, locked){
  if (r === room){ const last = messages.filter(m => !m.sys).pop(); return msgPreview(last) || "Henüz mesaj yok"; }
  if (locked) return "Anahtar bu cihazda yok";
  if (!previewCache.has(r)){
    let t = "";
    try { const k = roomKeys()[r]; const l = JSON.parse(localStorage.getItem("kaymakchat_hist_" + r + (k && k.t ? "_" + k.t : "")) || "[]"); t = msgPreview(clean(l[l.length - 1])); } catch(e){}
    previewCache.set(r, t || "Girmek için dokun");
  }
  return previewCache.get(r);
}
function roomTime(r){
  let t = 0;
  if (r === room){ const l = messages.filter(m => !m.sys).pop(); t = l ? l.t : 0; }
  else { try { const k = roomKeys()[r], l = JSON.parse(localStorage.getItem("kaymakchat_hist_" + r + (k && k.t ? "_" + k.t : "")) || "[]"); t = l.length ? Number(l[l.length - 1].t) || 0 : 0; } catch(e){} }
  if (!t) return "";
  const lb = dayLabel(t); return lb === "Bugün" ? fmtTime(t) : lb === "Dün" ? "Dün" : new Date(t).toLocaleDateString("tr-TR", { day: "numeric", month: "short" });
}
function switchRoom(r){
  const k = roomKeys()[r];
  if (k) document.documentElement.classList.add("gecis");   // giriş ekranı araya girip yanıp sönmesin
  if (room) leave(); $("room").value = r; $("pass").value = k ? k.p : ""; previewRoom(true);
  if (k) join().finally(() => document.documentElement.classList.remove("gecis"));
  else { girisModu("yeni"); $("pass").focus(); snack("Bu odanın anahtarı bu cihazda yok. Şifresini yaz ya da davet bağlantısıyla gir."); }
}
function chatRow(r, fn){
  const b = document.createElement("button"); b.type = "button"; b.className = "chatrow" + (r === room ? " sel" : "");
  const a = document.createElement("div"); paintRoom(a, r);
  const who = document.createElement("div"); who.className = "who";
  const n = document.createElement("b"); n.textContent = r;
  const tt = document.createElement("time"); tt.textContent = roomTime(r);
  const up = document.createElement("div"); up.className = "ust"; up.append(n, tt);
  const sm = document.createElement("small"); sm.textContent = roomPreview(r, !roomKeys()[r]);
  const alt = document.createElement("div"); alt.className = "altsat"; alt.appendChild(sm);
  if (r === room && unread){ const s = document.createElement("span"); s.className = "say"; s.textContent = unread; alt.appendChild(s); tt.className = "yeni"; }
  who.append(up, alt); b.append(a, who); b.onclick = fn; return b;
}
function renderSide(){
  const box = $("chans"); box.innerHTML = "";
  [room, ...recentRooms().filter(r => r !== room)].forEach(r => box.appendChild(chatRow(r, () => { if (r === room) closeDrawers(); else switchRoom(r); })));
  $("menuBadge").classList.add("hidden");
  // kendi panelim
  const ma = $("meAv"); ma.className = "avatar"; ma.style.background = ""; paintAvatar(ma, nick, prefs.av, meId());
  $("meDot").className = "sdot" + (effStatus() === "idle" ? " idle" : effStatus() === "dnd" ? " dnd" : "");
  $("meName").textContent = nick; $("meStatus").textContent = prefs.stext || ST_TEXT[effStatus()];
}

function renderOnline(){
  const now = Date.now();
  for (const [id, u] of online) if (now - u.last > 25000) online.delete(id);
  const inV = new Set(activeVoice().map(([id]) => id));
  const people = [{ id: myId, me: true, bio: prefs.bio, n: nick + " (sen)", av: prefs.av, st: effStatus(), tx: prefs.stext, v: inVoice, pid: meId() },
    ...[...online.entries()].map(([id, u]) => ({ id, n: u.nick, av: u.av, st: u.st, tx: u.tx, v: inV.has(id), pid: u.pid, bio: u.bio }))];
  $("onlineCount").textContent = people.length;
  if (people.length > 1 && $("e2eNew")){ $("e2eNew").remove(); roomFresh = false; updateEmpty(); }
  const list = $("members"); list.innerHTML = "";
  const satir = (ic, t, fn, cls) => { const b = document.createElement("button"); b.type = "button"; b.className = "satir" + (cls ? " " + cls : ""); b.append(iconEl(ic), document.createTextNode(t)); b.onclick = fn; return b; };
  const bar = document.createElement("div"); bar.className = "obar"; const gb = document.createElement("button"); gb.type = "button"; gb.className = "ib"; gb.setAttribute("aria-label", "Kapat"); gb.appendChild(iconEl("arrow_back")); gb.onclick = closeDrawers; bar.appendChild(gb);
  const top = document.createElement("div"); top.className = "obas"; const ta = document.createElement("div"); paintRoom(ta, room); const th = document.createElement("h2"); th.textContent = room; top.append(ta, th);
  if (topic.text){ const tp = document.createElement("p"); tp.textContent = topic.text; top.appendChild(tp); }
  list.append(bar, top, satir("person_add", "Davet et", invite), satir("lock", "Güvenlik kodu", showE2E), satir("photo_library", "Medya ve dosyalar", () => $("mGal").click()));
  const l = document.createElement("div"); l.className = "clabel"; const sp = document.createElement("span"); sp.textContent = people.length + " kişi"; l.appendChild(sp); list.appendChild(l);
  people.forEach(u => { const r = memberRow(u.n, u.av, u.st, u.tx, u.v, u.pid); r.classList.add("tap"); r.onclick = () => openProfile(u); list.appendChild(r); });
  renderOffline(list, people);
  list.appendChild(satir("logout", "Odadan ayrıl", leave, "danger"));
  renderHead();
}
function inviteUrl(){ return location.origin + location.pathname + "?oda=" + encodeURIComponent(room) + "#k=" + encodeURIComponent(roomPass); }
let qrLib = null;
function loadQr(){
  if (!qrLib) qrLib = new Promise((ok, no) => { const sc = document.createElement("script"); sc.src = "lib/qrcode.js"; sc.onload = ok; sc.onerror = () => { qrLib = null; no(); }; document.head.appendChild(sc); });
  return qrLib;
}
async function invite(){
  closeDrawers();
  $("invQr").innerHTML = "";
  $("inviteScrim").classList.add("show"); ui("tap");
  try {
    await loadQr();
    const q = qrcode(0, "M"); q.addData(inviteUrl()); q.make();
    const n = q.getModuleCount(); let d = "";
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.isDark(y, x)) d += "M" + x + " " + y + "h1v1h-1z";
    $("invQr").innerHTML = '<svg viewBox="0 0 ' + n + " " + n + '" shape-rendering="crispEdges" role="img" aria-label="Davet kodu"><path d="' + d + '" fill="#000"/></svg>';
    $("invQr").classList.remove("hidden");
  } catch(e){ $("invQr").classList.add("hidden"); }
}
function renderTyping(){
  const now = Date.now();
  for (const [id, t] of typers) if (t.until < now) typers.delete(id);
  renderHead();
}
let connOn = false, connText = "Bağlanıyor…";
function setStatus(on, text){ connOn = on; connText = text; renderHead(); }
function renderHead(){
  const el = $("statusText"), ty = [...new Set([...typers.values()].map(t => t.nick))];
  $("chat").classList.toggle("kopuk", !connOn);
  $("headSub").classList.toggle("yaziyor", connOn && ty.length > 0);
  if (!connOn) el.textContent = connText;
  else if (ty.length){
    el.textContent = (ty.length > 2 ? ty.length + " kişi" : ty.join(" ve ")) + " yazıyor";
    const d = document.createElement("span"); d.className = "tdots"; d.innerHTML = "<i></i><i></i><i></i>"; el.appendChild(d);
  }
  else if (topic.text) el.textContent = topic.text;
  else {
    const n = [...new Set([...online.values()].map(u => u.nick))];
    el.textContent = !n.length ? "Şu an sadece sen varsın" : "Sen, " + (n.length > 3 ? n.slice(0, 2).join(", ") + " ve " + (n.length - 2) + " kişi" : n.join(", "));
  }
}

// ===== Gelen veriler =====
let lastRecvSound = 0;
function handle(kind, d){
  if (!d || typeof d !== "object") return;
  if (kind === "msg"){
    const m = clean(d); if (!m) return;
    typers.delete(m.from); typers.delete("bot_" + m.from); renderTyping();
    if (addMessage(m) && m.from !== myId && !isBlocked(m)){
      afterIncoming(m);
      if (m.cmd && m.cmd.k !== "bot") ui(m.cmd.k === "zar" ? "dice" : "coin");
      if (m.cmd && m.cmd.fx) runFx(m.cmd.fx);
      if (m.text && tahmin && /^\/tahmin\s+\d+/i.test(m.text)) tahminGuess(m.nick, parseInt(m.text.split(/\s+/)[1], 10));
      if (document.hidden) document.title = "Yeni mesaj, Vaegis";
      notify(m);
      if (gizli()){ unread++; if (!unreadMark) unreadMark = m.id; updateBadge(); }
      if (mentionsMe(m.text)){ ui("vjoin"); if (!document.hidden) snack(m.nick + " senden bahsetti."); }
      if (prefs.status !== "dnd" && !roomMuted() && Date.now() - lastRecvSound > 700){ lastRecvSound = Date.now(); ui("recv"); }
    }
  }
  else if (kind === "presence"){
    if (d.id === myId) return;
    if (d.type === "leave"){
      if (online.has(d.id)) addSys(online.get(d.id).nick + " odadan çıktı");
      online.delete(d.id);
    } else {
      checkVersion(d);
      if (!online.has(d.id) && d.type === "join"){ addSys(String(d.nick).slice(0,20) + " odaya girdi"); ui("enter"); }
      // yeni gelen beni hemen görsün
      if (d.type === "join") setTimeout(() => { pub("presence", presenceObj("ping")); sendPic(); }, 200 + Math.random() * 800);
      onPresence(d);
      online.set(d.id, { nick: String(d.nick).slice(0,20), av: okAv(d.av), pid: okPid(d.pid), bio: typeof d.bio === "string" ? d.bio.slice(0, 100) : "", st: ["on","idle","dnd"].includes(d.st) ? d.st : "on", tx: typeof d.tx === "string" ? d.tx.slice(0, 40) : "", last: Date.now() });
      if (Array.isArray(d.ch)){ let ch = false; d.ch.slice(0, 15).forEach(c => { if (typeof c === "string" && ensureChan(c)) ch = true; }); if (ch) renderSide(); }
    }
    renderOnline();
  }
  else if (kind === "typing"){
    if (d.id === myId || d.id === "bot_" + myId || (d.c || "genel") !== curChan) return;
    typers.set(d.id, { nick: String(d.nick).slice(0,20), until: Date.now() + 3000 });
    renderTyping();
  }
  else if (kind === "voice") handleVoice(d);
  else if (kind === "rtc") handleRtc(d);
  else if (kind === "sfx") handleSfx(d);
  else if (kind === "react") applyReact(d);
  else if (kind === "del") applyDel(d);
  else if (kind === "edit") applyEdit(d);
  else if (kind === "pin") applyPin(d);
  else if (kind === "pic") applyPic(d);
  else if (kind === "seen") applySeen(d);
  else if (kind === "move") applyMove(d);
  else if (kind === "topic") applyTopic(d);
  else if (kind === "vote") applyVote(d);
  else if (kind === "watch") handleWatch(d);
  else if (kind === "histreq"){
    if (d.id === myId) return;
    // yeni gelen birine elimizdeki eski mesajları gönder (en son 10 fotoğraf dahil)
    let extra = messages.filter(m => !m.sys && !m.local && m.t > (Number(d.since) || 0)).slice(-HISTORY_LIMIT);
    let imgs = 0;
    extra = extra.slice().reverse().map(m => {
      if (m.wh) return null;   // fısıltılar başkasına aktarılmaz
      if ((m.img || m.aud || (m.file && m.file.d)) && ++imgs > 10){
        const c = {...m};
        if (c.img){ delete c.img; c.imgGone = true; }
        if (c.aud){ delete c.aud; c.audGone = true; }
        if (c.file && c.file.d){ c.file = { ...c.file }; delete c.file.d; }
        return c;
      }
      return m;
    }).filter(Boolean).reverse();
    if (extra.length) setTimeout(() => pub("histres", { to: d.id, list: extra }), Math.random() * 1200);
  }
  else if (kind === "histres"){
    if (d.to !== myId || !Array.isArray(d.list)) return;
    let added = false;
    d.list.map(clean).filter(Boolean).forEach(m => {
      if (seen.has(m.id)) return;
      seen.add(m.id);
      messages.push(m); added = true; ensureChan(chanOf(m));
    });
    if (added){ messages.sort((a,b) => a.t - b.t); saveHistory(); renderAll(); renderSide(); }
  }
}

// ===== Ses kanalı (Discord gibi, WebRTC) =====
// Ses doğrudan kişiler arasında akar; sunucu sadece bağlantı kurmak için kullanılır.
const ICE = [
  { urls: ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"] },
  { urls: "stun:stun.cloudflare.com:3478" }
];
const VOICE_MAX = 8;
let inVoice = false, localStream = null, muted = false, deafened = false, padsOpen = false;
let voicePing = null, levelTimer = null, localAnalyser = null, lastPad = 0;
const voiceUsers = new Map();   // id -> {nick, muted, deaf, last}
const peers = new Map();        // id -> {pc, audio, analyser, pending}
const failures = new Map();     // id -> başarısız deneme sayısı
const padTimes = new Map();     // id -> son efekt zamanı
const localMuted = new Set();   // sadece benim için susturduğum kişiler

function makeAnalyser(stream){
  try { const ctx = getCtx(); const an = ctx.createAnalyser(); an.fftSize = 512; ctx.createMediaStreamSource(stream).connect(an); return an; }
  catch(e){ return null; }
}
function level(an){
  if (!an) return 0;
  const a = new Uint8Array(an.fftSize); an.getByteTimeDomainData(a);
  let s = 0; for (const v of a){ const x = (v - 128) / 128; s += x * x; }
  return Math.sqrt(s / a.length);
}
function activeVoice(vc){
  const now = Date.now();
  return [...voiceUsers.entries()].filter(([, u]) => now - u.last < 25000 && (!vc || u.vc === vc));
}
function busiestVc(){
  let best = "sohbet", n = 0;
  VCH.forEach(([id]) => { const k = activeVoice(id).length; if (k > n){ n = k; best = id; } });
  return best;
}
function vcName(id){ const v = VCH.find(x => x[0] === id); return v ? v[1] : "Sohbet"; }
function myState(type){ return { fx: inVoice ? curFx : "", hand: handUp, dh: dhPub, vid: camStream ? "cam" : screenStream ? "scr" : "", id: myId, nick, type, muted: muted || deafened, deaf: deafened, av: prefs.av, pid: meId(), vc: myVc || "sohbet" }; }

// ===== Giriş ve çıkış cihazı seçimi =====
function micConstraints(useChosen){
  const c = { echoCancellation: true, noiseSuppression: prefs.ns !== false, autoGainControl: true };
  if (useChosen && prefs.mic) c.deviceId = { exact: prefs.mic };
  return c;
}
async function getMic(){
  // seçili mikrofon takılı değilse varsayılana düş
  try { return await navigator.mediaDevices.getUserMedia({ audio: micConstraints(true), video: false }); }
  catch(e){
    if (!prefs.mic) throw e;
    const st = await navigator.mediaDevices.getUserMedia({ audio: micConstraints(false), video: false });
    snack("Seçili mikrofon bulunamadı, varsayılan kullanılıyor."); return st;
  }
}
const canSink = typeof HTMLMediaElement !== "undefined" && "setSinkId" in HTMLMediaElement.prototype;
function applySink(el){ if (canSink && el) el.setSinkId(prefs.spk || "").catch(() => {}); }
function applySinkAll(){
  for (const p of peers.values()) applySink(p.audio);
  if (curAudio) applySink(curAudio);
  try { if (audioCtx && audioCtx.setSinkId) audioCtx.setSinkId(prefs.spk || "").catch(() => {}); } catch(e){}
}
async function fillDevices(){
  const mic = $("micSel"), spk = $("spkSel");
  let devs = [];
  try { devs = await navigator.mediaDevices.enumerateDevices(); } catch(e){}
  const fill = (sel, kind, cur, word) => {
    sel.innerHTML = "";
    const d0 = document.createElement("option"); d0.value = ""; d0.textContent = "Varsayılan"; sel.appendChild(d0);
    let n = 0, found = !cur;
    devs.filter(d => d.kind === kind && d.deviceId && d.deviceId !== "default" && d.deviceId !== "communications").forEach(d => {
      const o = document.createElement("option"); o.value = d.deviceId; o.textContent = d.label || (word + " " + (++n));
      if (d.deviceId === cur) found = true; sel.appendChild(o);
    });
    sel.value = found ? cur : "";
  };
  fill(mic, "audioinput", prefs.mic, "Mikrofon");
  fill(spk, "audiooutput", prefs.spk, "Hoparlör");
  spk.disabled = !canSink || spk.options.length < 2;
  const noLabels = devs.length && !devs.some(d => d.label);
  $("devHint").textContent = !canSink ? "Bu tarayıcı çıkış cihazı seçmeye izin vermiyor. Çıkışı telefonun ya da bilgisayarın ses ayarından değiştirebilirsin."
    : noLabels ? "Cihaz adlarını görmek için bir kez ses kanalına katılıp mikrofon izni ver." : "Arama sırasında değiştirirsen hemen geçer.";
}
async function changeMic(id){
  prefs.mic = id; savePrefs();
  if (!inVoice) return;
  try {
    const st = await getMic(), old = rawMic;
    rawMic = st;
    await setVoiceFx(curFx, true);
    if (old) old.getTracks().forEach(t => t.stop());
    snack("Mikrofon değiştirildi."); ui("unmute"); fillDevices();
  } catch(e){ snack("Bu mikrofon açılamadı."); ui("err"); }
}
function changeSpk(id){ prefs.spk = id; savePrefs(); applySinkAll(); ui("recv"); }

async function joinVoice(vc){
  vc = "sohbet";   // tek sesli arama
  if (inVoice && myVc === vc){ closeDrawers(); return; }
  if (inVoice) leaveVoice(true);      // başka ses kanalına geçiş
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !window.RTCPeerConnection){
    snack("Bu tarayıcı sesli sohbeti desteklemiyor."); ui("err"); return;
  }
  if (activeVoice(vc).length >= VOICE_MAX){ snack("Ses kanalı dolu. En fazla " + VOICE_MAX + " kişi girebilir."); ui("err"); return; }
  getCtx();
  try {
    rawMic = await getMic(); localStream = rawMic;
  } catch(e){
    snack("Mikrofon izni yok. Adres çubuğundan mikrofona izin verip tekrar dene."); ui("err"); return;
  }
  inVoice = true; myVc = vc; muted = false; deafened = false; failures.clear(); handUp = false; curFx = "normal";
  applySinkAll();
  if (prefs.vfx && prefs.vfx !== "normal") await setVoiceFx(prefs.vfx, true);
  // kanalda zaten bulunanlarla hemen bağlan
  for (const [id] of activeVoice(vc)) if (myId < id) connectPeer(id, true);
  localAnalyser = makeAnalyser(localStream);
  pub("voice", myState("join"));
  voicePing = setInterval(() => pub("voice", myState("ping")), 8000);
  levelTimer = setInterval(updateLevels, 120);
  ui("vjoin"); startCallTimer();
  renderVoice(); renderOnline(); closeDrawers();
}

function leaveVoice(silent){
  if (!inVoice) return;
  pub("voice", myState("leave"));
  stopShare(true); stopCam(true); stopCallTimer();
  for (const id of [...peers.keys()]) closePeer(id);
  $("stage").innerHTML = ""; $("stage").classList.remove("show");
  teardownFx(); vmon = false; setMonitor();
  if (localStream) localStream.getTracks().forEach(t => t.stop());
  if (rawMic) rawMic.getTracks().forEach(t => t.stop());
  localStream = null; rawMic = null; fxDest = null; localAnalyser = null; handUp = false; curFx = "normal";
  $("handBtn").classList.remove("sel"); $("vfxBtn").classList.remove("sel");
  clearInterval(voicePing); clearInterval(levelTimer);
  inVoice = false; myVc = null; muted = false; deafened = false; padsOpen = false;
  $("vPop").classList.add("hidden"); volPopId = null;
  if (!silent) ui("vleave");
  renderVoice(); renderOnline();
}

// ===== Ses değiştirici =====
// "Normal"de mikrofon sesi doğrudan gider. Efekt seçilince ses bir işleme zincirinden geçip herkese öyle gönderilir.
const VFX = [["normal", "Normal"], ["robot", "Robot"], ["kalin", "Kalın"], ["ince", "İnce"], ["canavar", "Canavar"], ["uzayli", "Uzaylı"],
  ["yanki", "Yankı"], ["magara", "Mağara"], ["telsiz", "Telsiz"], ["megafon", "Megafon"], ["helyum", "Helyum"], ["dev", "Dev"]];
const PITCH = { kalin: .76, ince: 1.45, canavar: .58, uzayli: 1.22, helyum: 1.9, dev: .5 };
let rawMic = null, fxNodes = [], fxSrc = null, fxDest = null, fxOut = null, fxReady = null, monGain = null, monSrc = null, vmon = false, handUp = false, curFx = "normal";
function vfxOf(id){ return VFX.find(x => x[0] === id) || VFX[0]; }
function setMicEnabled(){ const st = rawMic || localStream; if (st) st.getAudioTracks().forEach(t => t.enabled = micOn()); }
function loadWorklet(){
  const c = getCtx();
  if (!c || !c.audioWorklet || typeof AudioWorkletNode === "undefined") return Promise.reject(new Error("worklet yok"));
  if (!fxReady) fxReady = c.audioWorklet.addModule("ses-efekt.js").catch(e => { fxReady = null; throw e; });
  return fxReady;
}
function shaper(c, k){ const n = c.createWaveShaper(), N = 2048, cu = new Float32Array(N); for (let i = 0; i < N; i++){ const x = i * 2 / N - 1; cu[i] = (1 + k) * x / (1 + k * Math.abs(x)); } n.curve = cu; n.oversample = "2x"; return n; }
function irBuf(c, dur, decay){ const n = Math.floor(c.sampleRate * dur), b = c.createBuffer(2, n, c.sampleRate); for (let ch = 0; ch < 2; ch++){ const d = b.getChannelData(ch); for (let i = 0; i < n; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / n, decay); } return b; }
function buildFx(c, id, inp, out){
  const add = n => (fxNodes.push(n), n);
  const chain = (...ns) => { for (let i = 0; i < ns.length - 1; i++) ns[i].connect(ns[i + 1]); };
  const filt = (type, f, q) => { const b = add(c.createBiquadFilter()); b.type = type; b.frequency.value = f; if (q) b.Q.value = q; return b; };
  const gain = v => { const g = add(c.createGain()); g.gain.value = v; return g; };
  if (PITCH[id]){
    const pn = add(new AudioWorkletNode(c, "vaegis-pitch", { numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [1], parameterData: { ratio: PITCH[id] } }));
    if (id === "canavar"){ chain(inp, pn, add(shaper(c, 5)), filt("lowpass", 2000), gain(.75), out); }
    else if (id === "dev"){ const cv = add(c.createConvolver()); cv.buffer = irBuf(c, 1.6, 2.5); chain(inp, pn, filt("lowshelf", 200), out); pn.connect(cv); chain(cv, gain(.45), out); }
    else if (id === "uzayli"){
      // dalgalanan gecikme: titrek, uzaylı gibi ses
      const dl = add(c.createDelay(.05)); dl.delayTime.value = .01;
      const lfo = add(c.createOscillator()), lg = gain(.006); lfo.frequency.value = 7; lfo.connect(lg); lg.connect(dl.delayTime); lfo.start();
      chain(inp, pn, dl, out); pn.connect(gain(.5)).connect(out);
    }
    else chain(inp, pn, out);
  }
  else if (id === "robot"){
    // halka modülasyonu + kısa metalik geri besleme
    const ring = gain(0), osc = add(c.createOscillator()); osc.frequency.value = 55; osc.connect(ring.gain); osc.start();
    const dl = add(c.createDelay(.05)); dl.delayTime.value = .011; const fb = gain(.5);
    chain(inp, filt("highpass", 160), ring, gain(1.8), out); ring.connect(dl); dl.connect(fb); fb.connect(dl); dl.connect(out);
  }
  else if (id === "yanki"){
    const dl = add(c.createDelay(1)); dl.delayTime.value = .32; const fb = gain(.42), lp = filt("lowpass", 3200);
    inp.connect(out); inp.connect(dl); chain(dl, lp, fb, dl); lp.connect(out);
  }
  else if (id === "magara"){
    const cv = add(c.createConvolver()); cv.buffer = irBuf(c, 2.8, 2);
    inp.connect(gain(.8)).connect(out); inp.connect(cv); chain(cv, gain(.9), out);
  }
  else if (id === "telsiz"){ chain(inp, filt("highpass", 550), add(shaper(c, 14)), filt("lowpass", 2600), gain(.5), out); }
  else if (id === "megafon"){ chain(inp, filt("bandpass", 1500, .9), add(shaper(c, 30)), filt("highpass", 400), gain(.45), out); }
  else inp.connect(out);
}
function teardownFx(){
  fxNodes.forEach(n => { try { n.disconnect(); } catch(e){} try { if (n.stop) n.stop(); } catch(e){} try { if (n.port) n.port.postMessage("stop"); } catch(e){} });
  fxNodes = [];
  if (fxSrc){ try { fxSrc.disconnect(); } catch(e){} fxSrc = null; }
  if (fxOut){ try { fxOut.disconnect(); } catch(e){} fxOut = null; }
}
async function setVoiceFx(id, quiet){
  id = vfxOf(id)[0];
  prefs.vfx = id; savePrefs();
  if (!inVoice || !rawMic){ renderVfx(); return; }
  const c = getCtx();
  if (PITCH[id]){
    try { await loadWorklet(); }
    catch(e){ snack("Bu tarayıcı ses perdesini değiştirmeyi desteklemiyor. Başka bir efekt seç."); ui("err"); if (id !== "normal") return setVoiceFx("normal", true); }
  }
  teardownFx();
  let track;
  if (id === "normal"){ track = rawMic.getAudioTracks()[0]; localStream = rawMic; }
  else {
    try {
      fxSrc = c.createMediaStreamSource(rawMic);
      const inp = c.createGain(); fxNodes.push(inp); fxSrc.connect(inp);
      fxOut = c.createGain();
      buildFx(c, id, inp, fxOut);
      if (!fxDest || fxDest.stream.getAudioTracks()[0].readyState === "ended"){ fxDest = c.createMediaStreamDestination(); fxDest.channelCount = 1; }
      fxOut.connect(fxDest);
      track = fxDest.stream.getAudioTracks()[0];
      localStream = new MediaStream([track]);
    } catch(e){ snack("Ses efekti açılamadı."); ui("err"); return setVoiceFx("normal", true); }
  }
  curFx = id;
  for (const pr of peers.values()) for (const sn of pr.pc.getSenders()) if (sn.track && sn.track.kind === "audio") await sn.replaceTrack(track).catch(() => {});
  setMicEnabled(); localAnalyser = makeAnalyser(localStream); setMonitor();
  pub("voice", myState("ping")); renderVoice(); renderVfx();
  if (!quiet){ ui("tap"); snack(id === "normal" ? "Sesin normale döndü." : vfxOf(id)[1] + " sesi açık. Herkes seni böyle duyuyor."); }
}
function setMonitor(){
  if (monSrc){ try { monSrc.disconnect(); } catch(e){} monSrc = null; }
  if (monGain){ try { monGain.disconnect(); } catch(e){} }
  if (fxOut && monGain) try { fxOut.disconnect(monGain); } catch(e){}   // dikkat: disconnect(null) bütün bağlantıları koparır
  if (!vmon || !inVoice || !rawMic) return;
  const c = getCtx();
  if (!monGain){ monGain = c.createGain(); monGain.gain.value = .9; }
  monGain.connect(c.destination);
  if (fxOut) fxOut.connect(monGain);
  else { monSrc = c.createMediaStreamSource(rawMic); monSrc.connect(monGain); }
}
function renderVfx(){
  const box = $("vfxTiles"); if (!box) return;
  box.innerHTML = "";
  const cur = inVoice ? curFx : (prefs.vfx || "normal");
  VFX.forEach(([id, name]) => {
    const b = document.createElement("button"); b.type = "button"; b.className = "vfx" + (id === cur ? " sel" : "");
    b.textContent = name;
    b.onclick = () => setVoiceFx(id);
    box.appendChild(b);
  });
  $("vmonSwitch").classList.toggle("on", vmon); $("vmonSwitch").setAttribute("aria-checked", vmon);
  $("vfxBtn").classList.toggle("sel", inVoice && curFx !== "normal");
}
function setHand(v){
  handUp = v; $("handBtn").classList.toggle("sel", v); $("handBtn").title = v ? "Elini indir" : "El kaldır";
  pub("voice", myState("ping")); renderVoice(); ui("tap");
}

function setMuted(v){
  muted = v;
  setMicEnabled();
  pub("voice", myState("ping")); renderVoice();
}
function setDeafened(v){
  deafened = v;
  for (const id of peers.keys()) applyVol(id);
  setMuted(muted);
}

// Kişi başına ses düzeyi: %0–100 ses öğesinin kendisiyle, %100 üstü (kısık gelenler için) ses motoruyla yükseltilir
function volOf(id){ const u = voiceUsers.get(id); const v = u && u.pid && vols[u.pid] != null ? Number(vols[u.pid]) : 1; return isFinite(v) ? Math.min(2, Math.max(0, v)) : 1; }
function applyVol(id){
  const p = peers.get(id); if (!p || !p.audio) return;
  const v = volOf(id), off = deafened || localMuted.has(id);
  if (v <= 1){
    if (p.boost) p.boost.gain.value = 0;
    p.audio.muted = off; if (Math.abs(p.audio.volume - v) > .001) p.audio.volume = v;
  } else {
    try {
      if (!p.boost && p.stream){
        const c = getCtx(); p.boostSrc = c.createMediaStreamSource(p.stream); p.boost = c.createGain();
        p.boostSrc.connect(p.boost); p.boost.connect(c.destination);
      }
      if (p.boost){ p.audio.muted = true; p.boost.gain.value = off ? 0 : v; }
      else { p.audio.muted = off; p.audio.volume = 1; }
    } catch(e){ p.audio.muted = off; p.audio.volume = 1; }
  }
}
function setVol(pid, v){ vols[pid] = Math.min(2, Math.max(0, v)); lsSet("kaymakchat_vols", vols); for (const [id, u] of voiceUsers) if (u.pid === pid) applyVol(id); }
let volPopId = null;
function openVolPop(id){
  const u = voiceUsers.get(id); if (!u) return;
  volPopId = id;
  $("vPopName").textContent = u.nick;
  $("vPopVol").value = Math.round(volOf(id) * 100);
  syncVolPop(); $("vPop").classList.remove("hidden"); ui("tap");
}
function syncVolPop(){
  if (!volPopId) return;
  const u = voiceUsers.get(volPopId); if (!u){ $("vPop").classList.add("hidden"); volPopId = null; return; }
  const v = Number($("vPopVol").value), lm = localMuted.has(volPopId);
  $("vPopVal").textContent = "%" + v;
  setIcon($("vPopMute"), lm || v === 0 ? "volume_off" : "volume_up");
  $("vPopMute").title = lm ? u.nick + " sesini aç" : u.nick + " sesini kendin için kapat";
  $("vPopMute").classList.toggle("off", lm);
  $("vPopVol").disabled = lm;
}
function closePeer(id){
  const p = peers.get(id); if (!p) return;
  peers.delete(id);
  try { p.pc.close(); } catch(e){}
  if (p.boost){ try { p.boostSrc.disconnect(); p.boost.disconnect(); } catch(e){} }
  if (p.audio){ p.audio.srcObject = null; p.audio.remove(); }
  removeTile(id);
}

// ===== Ekran paylaşımı (bilgisayarda) =====
let screenStream = null;
const canShare = !!(navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia);
function showTile(id, stream, label){
  removeTile(id);
  const t = document.createElement("div"); t.className = "tile"; t.dataset.id = id;
  const v = document.createElement("video"); v.autoplay = true; v.muted = true; v.setAttribute("playsinline", ""); v.srcObject = stream;
  const l = document.createElement("span"); l.textContent = label;
  t.append(v, l); t.title = "Tam ekran için dokun";
  t.onclick = () => { if (document.fullscreenElement) document.exitFullscreen(); else if (t.requestFullscreen) t.requestFullscreen().catch(() => {}); };
  $("stage").appendChild(t); $("stage").classList.add("show");
  v.play().catch(() => {});
}
function removeTile(id){
  const t = document.querySelector('#stage .tile[data-id="' + id + '"]'); if (t) t.remove();
  $("stage").classList.toggle("show", !!$("stage").children.length);
}
function reconnectAll(){
  // paylaşım açılıp kapanınca bağlantılar yeni görüntü durumuyla yeniden kurulur
  for (const [id] of activeVoice(myVc)) connectPeer(id, true);
}
async function startShare(){
  if (!inVoice || screenStream) return;
  if (camStream) stopCam(true);
  try { screenStream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: 15 }, audio: false }); }
  catch(e){ screenStream = null; return; }
  const tr = screenStream.getVideoTracks()[0];
  if (tr) tr.onended = () => stopShare();
  showTile(myId, screenStream, "Senin ekranın");
  reconnectAll(); ui("vjoin"); renderVoice();
}
function stopShare(silent){
  if (!screenStream) return;
  screenStream.getTracks().forEach(t => { t.onended = null; t.stop(); });
  screenStream = null; removeTile(myId);
  if (!silent){ reconnectAll(); ui("vleave"); renderVoice(); }
}

function connectPeer(id, initiator){
  closePeer(id);
  const pc = new RTCPeerConnection({ iceServers: ICE });
  const p = { pc, audio: null, analyser: null, pending: [] };
  peers.set(id, p);
  localStream.getTracks().forEach(t => pc.addTrack(t, localStream));
  const vs = screenStream || camStream;
  if (vs) vs.getTracks().forEach(t => pc.addTrack(t, vs));
  // karşı taraf ekran paylaşıyorsa görüntüsünü alabilmek için bir görüntü hattı açık tutulur
  else if (initiator){ try { pc.addTransceiver("video", { direction: "recvonly" }); } catch(e){} }
  pc.onicecandidate = e => { if (e.candidate) pub("rtc", { from: myId, to: id, type: "ice", c: e.candidate.toJSON() }); };
  pc.ontrack = e => {
    const st = (e.streams && e.streams[0]) || new MediaStream([e.track]);
    if (e.track.kind === "video"){
      const u = voiceUsers.get(id);
      showTile(id, st, (u ? u.nick : "Biri") + (u && u.vid === "cam" ? ", kamera" : " ekranını paylaşıyor"));
      return;
    }
    if (!p.audio){
      p.audio = document.createElement("audio");
      p.audio.autoplay = true; p.audio.setAttribute("playsinline", "");
      $("audios").appendChild(p.audio);
    }
    p.audio.srcObject = st; p.stream = st; applySink(p.audio); applyVol(id);
    p.audio.play().catch(() => {});
    p.analyser = makeAnalyser(st);
  };
  pc.onconnectionstatechange = () => {
    if (peers.get(id) !== p) return;
    if (pc.connectionState === "connected") failures.delete(id);
    if (pc.connectionState === "failed"){
      closePeer(id);
      const n = (failures.get(id) || 0) + 1; failures.set(id, n);
      const u = voiceUsers.get(id);
      if (n === 3){ addSys((u ? u.nick : "Biri") + " ile ses bağlantısı kurulamadı. Ağ (mobil veri ya da okul wifi) engelliyor olabilir."); ui("err"); }
    }
    renderVoice();
  };
  if (initiator){
    pc.createOffer()
      .then(o => pc.setLocalDescription(o))
      .then(() => pub("rtc", { from: myId, to: id, type: "offer", sdp: pc.localDescription.sdp }))
      .catch(() => {});
  }
  return p;
}

function handleVoice(d){
  if (typeof d.id !== "string" || d.id === myId) return;
  const n = String(d.nick || "?").slice(0, 20);
  const old = voiceUsers.get(d.id);
  if (d.type === "leave"){
    if (old && inVoice && old.vc === myVc) ui("peerOut");
    voiceUsers.delete(d.id); closePeer(d.id); failures.delete(d.id);
    renderVoice(); renderOnline(); return;
  }
  const vc = VCH.some(x => x[0] === d.vc) ? d.vc : "sohbet";
  const fx = VFX.some(x => x[0] === d.fx) ? d.fx : "normal", hand = d.hand === true;
  if (hand && !(old && old.hand) && inVoice){ snack(n + " el kaldırdı."); ui("peerIn"); }
  voiceUsers.set(d.id, { nick: n, muted: !!d.muted, deaf: !!d.deaf, av: okAv(d.av), pid: okPid(d.pid), vid: d.vid === "cam" ? "cam" : d.vid === "scr" ? "scr" : "", vc, fx, hand, last: Date.now() });
  if (inVoice){
    const cameIn = vc === myVc && (!old || old.vc !== myVc), wentOut = old && old.vc === myVc && vc !== myVc;
    if (cameIn) ui("peerIn"); else if (wentOut) ui("peerOut");
    if (d.type === "join") pub("voice", myState("here"));
    if (vc !== myVc) closePeer(d.id);
    // Çakışma olmasın diye bağlantıyı her zaman kimliği küçük olan başlatır
    else if (!peers.has(d.id) && myId < d.id && (failures.get(d.id) || 0) < 3) connectPeer(d.id, true);
  }
  renderVoice(); if (!old) renderOnline();
}

async function handleRtc(d){
  if (d.to !== myId || !inVoice || typeof d.from !== "string") return;
  const id = d.from;
  try {
    if (d.type === "offer" && typeof d.sdp === "string"){
      const p = connectPeer(id, false);
      await p.pc.setRemoteDescription({ type: "offer", sdp: d.sdp });
      for (const c of p.pending.splice(0)) await p.pc.addIceCandidate(c).catch(() => {});
      await p.pc.setLocalDescription(await p.pc.createAnswer());
      pub("rtc", { from: myId, to: id, type: "answer", sdp: p.pc.localDescription.sdp });
    } else if (d.type === "answer" && typeof d.sdp === "string"){
      const p = peers.get(id);
      if (!p || p.pc.signalingState !== "have-local-offer") return;
      await p.pc.setRemoteDescription({ type: "answer", sdp: d.sdp });
      for (const c of p.pending.splice(0)) await p.pc.addIceCandidate(c).catch(() => {});
    } else if (d.type === "ice" && d.c && typeof d.c === "object"){
      const p = peers.get(id); if (!p) return;
      if (p.pc.remoteDescription) await p.pc.addIceCandidate(d.c).catch(() => {});
      else p.pending.push(d.c);
    }
  } catch(e){}
}

// Ses efektleri: kanaldaki herkese "şu efekti çal" haberi gider, herkes kendi cihazında çalar
function sendPad(key){
  if (!inVoice) return;
  const now = Date.now();
  if (now - lastPad < 600) return;
  lastPad = now;
  pub("sfx", { id: myId, s: key });
  if (!deafened) playPad(key);
  showPad(myId, key);
}
function handleSfx(d){
  if (!inVoice || typeof d.id !== "string" || d.id === myId || !voiceUsers.has(d.id) || voiceUsers.get(d.id).vc !== myVc) return;
  const now = Date.now();
  if (now - (padTimes.get(d.id) || 0) < 500) return;   // biri üst üste basıp rahatsız etmesin
  padTimes.set(d.id, now);
  if (!deafened && !localMuted.has(d.id)) playPad(String(d.s));
  showPad(d.id, String(d.s));
}
function showPad(id, key){
  const p = PADS.find(x => x[0] === key); if (!p) return;
  const el = document.querySelector('#vlist .vuser[data-id="' + id + '"]'); if (!el) return;
  const pop = document.createElement("span"); pop.className = "pop"; pop.textContent = p[1];
  el.appendChild(pop); setTimeout(() => pop.remove(), 1500);
}

function vuserEl(id, name, isMuted, wait, avv, pid){
  const el = document.createElement("div");
  el.className = "vuser" + (wait ? " wait" : ""); el.dataset.id = id;
  const av = document.createElement("div"); av.className = "avatar";
  paintAvatar(av, name.replace(" (sen)", ""), avv, pid);
  const vb = (cls, inner, title) => { const e = document.createElement("span"); e.className = "vb " + cls; e.append(inner); if (title) e.title = title; av.appendChild(e); };
  if (isMuted) vb("sagalt kapali", iconEl("mic_off"), "Mikrofonu kapalı");
  const nm = document.createElement("span"); nm.className = "nm"; nm.textContent = id === myId ? "Sen" : name;
  const vu = id === myId ? { fx: curFx, hand: handUp } : voiceUsers.get(id);
  if (vu && vu.fx && vu.fx !== "normal")vb("sagust", iconEl("graphic_eq"), vfxOf(vu.fx)[1] + " sesi");
  if (vu && vu.hand) vb("solust el", iconEl("back_hand"), "El kaldırdı");
  el.append(av, nm);
  if (wait) el.title = "Bağlanıyor…";
  if (id !== myId && inVoice){
    // dokununca bu kişiyi sadece kendin için susturur ya da açarsın
    el.classList.add("other");
    if (localMuted.has(id)) vb("solalt", iconEl("volume_off"), "Senin için susturuldu");
    el.title = name + ": ses düzeyi ve susturma";
    el.onclick = () => openVolPop(id);
    const vv = Math.round(volOf(id) * 100);
    if (vv !== 100 && !localMuted.has(id))vb("solalt", "%" + vv);
  }
  return el;
}
function renderVoice(){
  const shownVc = inVoice ? myVc : busiestVc();
  const others = activeVoice(shownVc);
  const count = activeVoice().length + (inVoice ? 1 : 0);
  $("voiceBtn").classList.toggle("live", inVoice);
    $("voiceCount").textContent = count; $("voiceCount").classList.toggle("hidden", !count);
  $("voiceBtn").title = inVoice ? "Sesli aramadasın" : (count ? count + " kişi aramada. Katıl" : "Sesli aramaya katıl");
  $("voicebar").classList.toggle("show", inVoice || others.length > 0);
  $("joinVoiceBtn").lastChild.textContent = "Katıl";
  $("voicebar").classList.toggle("mine", inVoice);
  $("vctrl").classList.toggle("hidden", !inVoice);
  $("vjoin").classList.toggle("hidden", inVoice);
  $("pads").classList.toggle("show", inVoice && padsOpen);
  $("padBtn").classList.toggle("sel", padsOpen);
  const list = $("vlist"); const pops = new Map();
  list.querySelectorAll(".vuser").forEach(e => { const p = e.querySelector(".pop"); if (p) pops.set(e.dataset.id, p); });
  list.innerHTML = "";
  if (inVoice) list.appendChild(vuserEl(myId, nick + " (sen)", muted || deafened, false, prefs.av, meId()));
  for (const [id, u] of others){
    const p = peers.get(id);
    const wait = inVoice && !(p && p.pc.connectionState === "connected");
    list.appendChild(vuserEl(id, u.nick, u.muted, wait, u.av, u.pid));
  }
  list.querySelectorAll(".vuser").forEach(e => { const p = pops.get(e.dataset.id); if (p) e.appendChild(p); });
  const off = muted || deafened;
  $("muteBtn").classList.toggle("off", off);
  setIcon($("muteBtn"), off ? "mic_off" : "mic");
  $("muteBtn").title = off ? "Mikrofonu aç" : "Mikrofonu kapat";
  $("deafBtn").classList.toggle("off", deafened);
  setIcon($("deafBtn"), deafened ? "headset_off" : "headphones");
  $("deafBtn").title = deafened ? "Sesi aç" : "Sesi kapat";
  $("shareBtn").classList.toggle("hidden", !canShare);
  $("camBtn").classList.toggle("sel", !!camStream);
  setIcon($("camBtn"), camStream ? "videocam_off" : "videocam");
  $("camBtn").title = camStream ? "Kamerayı kapat" : "Kamerayı aç";
  $("shareBtn").classList.toggle("sel", !!screenStream);
  setIcon($("shareBtn"), screenStream ? "stop_screen_share" : "screen_share");
  $("shareBtn").title = screenStream ? "Ekran paylaşımını durdur" : "Ekranını paylaş";
  renderSide();
}
function updateLevels(){
  document.querySelectorAll("#vlist .vuser, #chans .svu").forEach(el => {
    const id = el.dataset.id;
    let lv = 0;
    if (id === myId) lv = (muted || deafened) ? 0 : level(localAnalyser);
    else { const p = peers.get(id); lv = p ? level(p.analyser) : 0; }
    el.classList.toggle("speaking", lv > 0.035);
  });
}

// ===== Sesli mesaj =====
let rec = null, recChunks = [], recStart = 0, recTimer = null, recStream = null, recCancelled = false;
async function startRec(){
  if (rec) return;
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || !window.MediaRecorder){ snack("Bu tarayıcı sesli mesaj kaydedemiyor."); ui("err"); return; }
  try { recStream = await getMic(); }
  catch(e){ snack("Mikrofon izni yok. Adres çubuğundan mikrofona izin verip tekrar dene."); ui("err"); return; }
  const mime = ["audio/webm;codecs=opus", "audio/mp4", "audio/ogg;codecs=opus"].find(t => MediaRecorder.isTypeSupported(t)) || "";
  try { rec = new MediaRecorder(recStream, mime ? { mimeType: mime, audioBitsPerSecond: 24000 } : { audioBitsPerSecond: 24000 }); }
  catch(e){ recStream.getTracks().forEach(t => t.stop()); recStream = null; snack("Kayıt başlatılamadı."); ui("err"); return; }
  recChunks = []; recCancelled = false;
  rec.ondataavailable = e => { if (e.data && e.data.size) recChunks.push(e.data); };
  rec.onstop = finishRec;
  rec.start(); recStart = Date.now(); ui("rec");
  $("sendForm").classList.add("hidden"); $("recBar").classList.add("show"); $("recTime").textContent = "0:00";
  recTimer = setInterval(() => {
    const sec = (Date.now() - recStart) / 1000;
    $("recTime").textContent = fmtDur(sec);
    if (sec >= 60) stopRec(false);      // en fazla 1 dakika
  }, 200);
}
function stopRec(cancel){
  if (!rec || rec.state === "inactive") return;
  recCancelled = cancel;
  try { rec.stop(); } catch(e){}
}
function finishRec(){
  clearInterval(recTimer);
  const dur = (Date.now() - recStart) / 1000, type = (rec && rec.mimeType) || "audio/webm";
  if (recStream) recStream.getTracks().forEach(t => t.stop());
  rec = null; recStream = null;
  $("recBar").classList.remove("show"); $("sendForm").classList.remove("hidden");
  if (recCancelled) return;
  if (dur < 0.7){ snack("Kayıt çok kısa oldu."); return; }
  const fr = new FileReader();
  fr.onload = () => {
    const url = String(fr.result).replace(/^data:([^;,]+);\s+codecs/, "data:$1;codecs");
    if (!okAud(url)){ snack("Sesli mesaj gönderilemedi."); ui("err"); return; }
    const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), aud: url, dur: Math.round(dur * 10) / 10 };
    if (prefs.av) m.av = prefs.av;
  m.pid = meId(); applyCompose(m);
    if (replyTo) m.re = replyTo;
    addMessage(m); pub("msg", m); ui("send"); setReply(null); scrollDown();
  };
  fr.readAsDataURL(new Blob(recChunks, { type }));
}

// ===== Zar ve yazı tura =====
function sendCmd(k){
  const v = k === "zar" ? 1 + Math.floor(Math.random() * 6) : Math.floor(Math.random() * 2);
  const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), cmd: { k, v }, pid: meId() };
  addMessage(m); pub("msg", m); ui(k === "zar" ? "dice" : "coin"); scrollDown();
}

// ===== Fotoğraf =====
function loadImage(file){
  return new Promise((res, rej) => {
    const url = URL.createObjectURL(file), img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); res(img); };
    img.onerror = () => { URL.revokeObjectURL(url); rej(new Error("resim açılamadı")); };
    img.src = url;
  });
}
async function compress(file){
  const img = await loadImage(file);
  let max = 1280, q = 0.8, url = "";
  const cv = document.createElement("canvas"), cx = cv.getContext("2d");
  for (let k = 0; k < 8; k++){
    const s = Math.min(1, max / Math.max(img.naturalWidth, img.naturalHeight));
    cv.width = Math.max(1, Math.round(img.naturalWidth * s));
    cv.height = Math.max(1, Math.round(img.naturalHeight * s));
    cx.fillStyle = "#fff"; cx.fillRect(0, 0, cv.width, cv.height);
    cx.drawImage(img, 0, 0, cv.width, cv.height);
    url = cv.toDataURL("image/jpeg", q);
    if (url.length < 260000) break;
    max = Math.round(max * 0.8); q = Math.max(0.5, q - 0.07);
  }
  return url;
}
async function pickImage(file){
  if (!file || !file.type.startsWith("image/")) return;
  try {
    pendingImg = await compress(file);
    $("previewImg").src = pendingImg;
    $("preview").classList.add("show");
    $("text").focus();
  } catch(e){ snack("Bu fotoğraf açılamadı. Başka bir fotoğraf dene."); ui("err"); }
}
function clearImage(){ pendingImg = null; setTimeout(syncCompose, 0); $("preview").classList.remove("show"); $("previewImg").removeAttribute("src"); $("file").value = ""; }

// ===== Bağlantı =====
async function join(){
  if (joining) return;
  joining = true;
  try { await doJoin(); } finally { joining = false; }
}
async function doJoin(){
  nick = $("nick").value.trim().slice(0,20) || "Misafir";
  if (myPic()){ pics.set(meId(), myPic()); savePics(); }
  room = normRoom($("room").value);
  cryptoKey = null; keyTag = ""; sendQ = Promise.resolve(); recvQ = Promise.resolve();
  if (!window.crypto || !crypto.subtle){ snack("Bu tarayıcı şifrelemeyi desteklemiyor. Chrome, Safari ya da Firefox'un güncel sürümünü kullan."); ui("err"); return; }
  let k = null;
  try { k = await prepRoom(); cryptoKey = k.key; keyTag = k.tag; roomCode = k.code; roomFresh = k.fresh && !roomKeys()[room]; }
  catch(e){ snack("Şifreleme anahtarı hazırlanamadı. Tekrar dene."); ui("err"); return; }
  roomPass = k.pass; freshKey = null; saveRoomKey(room, k.pass, keyTag, roomCode);
  try { await initIdentity(); } catch(e){ snack("Cihaz anahtarı hazırlanamadı. Tekrar dene."); ui("err"); return; }
  sessKey.clear(); pidKey.clear(); dhOf.clear(); warned.clear(); seenIv.clear();
  base = PREFIX_V2 + keyTag + "/";
  try {
    localStorage.setItem("kaymakchat_nick", nick); localStorage.setItem("kaymakchat_room", room);
    const rooms = [room, ...recentRooms().filter(r => r !== room)].slice(0, 8);
    localStorage.setItem("kaymakchat_rooms", JSON.stringify(rooms));
    const lk = lockedRooms().filter(r => r !== room && rooms.includes(r)); if (cryptoKey) lk.push(room);
    localStorage.setItem("kaymakchat_locked", JSON.stringify(lk));
    previewCache.clear();
  } catch(e){}

  $("login").classList.add("hidden");
  $("chat").classList.remove("hidden");
  $("roomTitle").textContent = room;
  paintRoom($("roomAvatar"), room); applyTheme();

  messages = []; seen.clear(); chanUnread.clear(); curChan = "genel"; channels = [...DEFAULT_CH];
  try { (JSON.parse(localStorage.getItem(chanKey()) || "[]") || []).forEach(c => { if (typeof c === "string" && CH_RE.test(c) && !channels.includes(c) && channels.length < 15) channels.push(c); }); } catch(e){}
  loadHistory().forEach(m => { if (seen.has(m.id)) return; seen.add(m.id); messages.push(m); ensureChan(chanOf(m)); });
  messages.sort((a,b) => a.t - b.t);
  $("chanTitle").textContent = curChan; 
  onJoinExtras();
  setStatus(false, "Bağlanıyor…");
  renderAll(); renderOnline(); renderVoice();
  ui("enter");

  client = mqtt.connect(BROKER, { clientId: "kaymak_" + myId, clean: true, reconnectPeriod: 2000 });

  client.on("connect", () => {
    setStatus(true, "");
    client.subscribe(base + "#", { qos: 1 });
    setTimeout(flushOut, 300);
    pub("presence", presenceObj("join"));
    sendPic();
    if (inVoice) pub("voice", myState("join"));
    const last = messages.filter(m => !m.sys).pop();
    pub("histreq", { id: myId, since: last ? last.t : 0 });
    pub("watch", { a: "hello", pid: meId(), nick });
  });
  client.on("reconnect", () => setStatus(false, "Yeniden bağlanıyor…"));
  client.on("offline", () => setStatus(false, "Bağlantı yok"));
  client.on("error", () => setStatus(false, "Bağlantı hatası"));

  client.on("message", (topic, payload) => {
    if (payload.length > 64000 || topic !== base + "x") return;
    const str = payload.toString();
    if (str[0] === "{"){ let d; try { d = JSON.parse(str); } catch(e){ return; } onChunk(d); }
    else deliver(str);
  });

  heartbeat = setInterval(() => pub("presence", presenceObj("ping")), 10000);
  cleaner = setInterval(() => {
    renderOnline(); renderTyping();
    const now = Date.now();
    for (const [cid, c] of chunks) if (now - c.t > 90000) chunks.delete(cid);
    let vchanged = false;
    for (const [id, u] of voiceUsers) if (now - u.last > 25000){ voiceUsers.delete(id); closePeer(id); vchanged = true; }
    if (vchanged){ renderVoice(); renderOnline(); }
  }, 3000);
}

function recentRooms(){
  try { const r = JSON.parse(localStorage.getItem("kaymakchat_rooms") || "[]"); return Array.isArray(r) ? r.filter(x => typeof x === "string").slice(0, 8) : []; }
  catch(e){ return []; }
}
function renderRecent(){
  const box = $("recent"); box.innerHTML = "";
  recentRooms().forEach(r => box.appendChild(chatRow(r, () => switchRoom(r))));
}
// Giriş ekranının halleri: ilk (ilk açılış), liste (sohbetler), yeni (başka oda), davet (bağlantıyla gelen)
function girisModu(m){
  $("login").dataset.mod = m;
  $("loginTitle").textContent = m === "davet" ? $("room").value : m === "yeni" ? "Yeni sohbet" : "Vaegis";
  $("loginLead").textContent = m === "davet" ? "Bu odaya davet edildin" : m === "ilk" ? "Arkadaşlarınla şifreli sohbet" : "";
  if (m === "liste") renderRecent();
}
function anaEkran(){ girisModu(recentRooms().length && $("nick").value.trim() ? "liste" : "ilk"); }
function leave(){
  watchLeave();
  stopRec(true); if (curAudio) curAudio.pause();
  leaveVoice(true); voiceUsers.clear(); localMuted.clear(); setReply(null); closeMsgMenu(); renderVoice();
  pub("presence", { id: myId, nick, type: "leave" });
  clearInterval(heartbeat); clearInterval(cleaner);
  if (client) client.end(true);
  online.clear(); typers.clear(); chunks.clear(); clearImage();
  closeDrawers();
  $("chat").classList.add("hidden");
  $("login").classList.remove("hidden");
  room = ""; roomCode = []; roomPass = ""; unread = 0; unreadMark = null;
  anaEkran();
}

// ===== Ayarlar sayfası =====
function renderPrefs(){
  $("themeSeg").querySelectorAll("button").forEach(b => b.classList.toggle("sel", b.dataset.v === prefs.theme));
  $("swatches").querySelectorAll(".sw").forEach(b => b.classList.toggle("sel", b.dataset.i === inkOf(prefs.ink)[0]));
  $("sndSwitch").classList.toggle("on", prefs.snd); $("sndSwitch").setAttribute("aria-checked", prefs.snd);
  $("padSwitch").classList.toggle("on", prefs.pads); $("padSwitch").setAttribute("aria-checked", prefs.pads);
  const pv = $("picPrev"); pv.className = "avatar"; pv.style.background = "";
  if (myPic()){ pv.classList.add("pic"); pv.style.background = "center/cover url(" + myPic() + ")"; pv.textContent = ""; }
  else paintAvatar(pv, nick || "?", prefs.av);
  $("picDel").classList.toggle("hidden", !myPic());
  $("statusSeg").querySelectorAll("button").forEach(b => b.classList.toggle("sel", b.dataset.v === prefs.status));
  if (document.activeElement !== $("stIn")) $("stIn").value = prefs.stext || "";
  $("notifSwitch").classList.toggle("on", prefs.notif); $("notifSwitch").setAttribute("aria-checked", prefs.notif);
  $("volRange").value = prefs.vol;
  $("privSwitch").classList.toggle("on", prefs.priv !== false); $("privSwitch").setAttribute("aria-checked", prefs.priv !== false);
  $("myFp").textContent = idFp ? "Cihazının kodu: " + idFp + ". Arkadaşların profil kartında aynı kodu görmeli." : "";
}
INKS.forEach(([id, label, c]) => {
  const b = document.createElement("button"); b.type = "button"; b.className = "sw"; b.dataset.i = id; b.title = label; b.setAttribute("aria-label", label); b.style.background = c; b.appendChild(iconEl("check"));
  b.onclick = () => { prefs.ink = id; savePrefs(); applyTheme(); renderPrefs(); ui("tap"); };
  $("swatches").appendChild(b);
});
// ===== Profil fotoğrafı =====
function myPic(){ return okPic(prefs.pic) ? prefs.pic : ""; }
function sendPic(){ if (myPic()) pub("pic", { pid: meId(), url: myPic() }); }
function applyPic(d){
  const pid = okPid(d.pid); if (!pid) return;
  if (d.url === ""){ if (!pics.delete(pid)) return; }
  else if (okPic(d.url)){ if (pics.get(pid) === d.url) return; pics.set(pid, d.url); }
  else return;
  savePics(); refreshAvatars();
}
let picRefresh = null;
function refreshAvatars(){
  clearTimeout(picRefresh);
  picRefresh = setTimeout(() => { if (!$("chat").classList.contains("hidden")){ renderAll(); renderOnline(); renderVoice(); } }, 150);
}
async function makePic(file){
  const img = await loadImage(file);
  const S = 128, cv = document.createElement("canvas"); cv.width = cv.height = S;
  const cx = cv.getContext("2d"), m = Math.min(img.naturalWidth, img.naturalHeight);
  // ortadan kare kırp
  cx.drawImage(img, (img.naturalWidth - m) / 2, (img.naturalHeight - m) / 2, m, m, 0, 0, S, S);
  let q = .85, url = cv.toDataURL("image/jpeg", q);
  while (url.length > 30000 && q > .4){ q -= .1; url = cv.toDataURL("image/jpeg", q); }
  return url;
}
function setMyPic(url){
  prefs.pic = url; savePrefs();
  if (url) pics.set(meId(), url); else pics.delete(meId());
  savePics(); renderPrefs(); refreshAvatars();
  if (client && client.connected) pub("pic", { pid: meId(), url });
}
$("picBtn").onclick = () => $("picFile").click();
$("picFile").onchange = async e => {
  const f = e.target.files[0]; e.target.value = "";
  if (!f || !f.type.startsWith("image/")) return;
  try { setMyPic(await makePic(f)); snack("Profil fotoğrafın güncellendi."); ui("send"); }
  catch(err){ snack("Bu fotoğraf açılamadı. Başka bir fotoğraf dene."); ui("err"); }
};
$("picDel").onclick = () => { setMyPic(""); snack("Profil fotoğrafın kaldırıldı."); ui("tap"); };
if (myPic() && nick) pics.set(meId(), myPic());

$("statusSeg").querySelectorAll("button").forEach(b => b.onclick = () => {
  prefs.status = b.dataset.v; savePrefs(); renderPrefs(); ui("tap");
  if (client && client.connected){ sendPresence(); renderSide(); }
});
$("stIn").onchange = () => { prefs.stext = $("stIn").value.trim().slice(0, 40); savePrefs(); if (client && client.connected){ sendPresence(); renderSide(); } };
$("themeSeg").querySelectorAll("button").forEach(b => b.onclick = () => { prefs.theme = b.dataset.v; savePrefs(); applyTheme(); renderPrefs(); ui("tap"); });
$("sndSwitch").onclick = () => { prefs.snd = !prefs.snd; savePrefs(); renderPrefs(); ui("unmute"); };
$("padSwitch").onclick = () => { prefs.pads = !prefs.pads; savePrefs(); renderPrefs(); ui("tap"); };
$("notifSwitch").onclick = async () => {
  if (prefs.notif){ prefs.notif = false; }
  else if (!("Notification" in window)){ snack("Bu tarayıcı bildirimleri desteklemiyor."); }
  else {
    const p = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
    if (p === "granted"){ prefs.notif = true; snack("Uygulama arka plandayken yeni mesajlar bildirilecek."); }
    else snack("Bildirim izni verilmedi. Tarayıcı ayarlarından izin verebilirsin.");
  }
  savePrefs(); renderPrefs(); ui("tap");
};
$("volRange").oninput = e => { prefs.vol = Number(e.target.value); savePrefs(); if (master) master.gain.value = prefs.vol / 100; };
$("volRange").onchange = () => ui("recv");
$("micSel").onchange = e => changeMic(e.target.value);
$("spkSel").onchange = e => changeSpk(e.target.value);
if (navigator.mediaDevices && navigator.mediaDevices.addEventListener) navigator.mediaDevices.addEventListener("devicechange", () => { if ($("scrim").classList.contains("show")) fillDevices(); });
$("setBtn").onclick = () => { fillDevices(); renderPrefs(); $("scrim").classList.add("show"); ui("tap"); };
$("setClose").onclick = () => $("scrim").classList.remove("show");
$("scrim").onclick = e => { if (e.target === $("scrim")) $("scrim").classList.remove("show"); };

// ===== Ses efekti tuşları =====
PADS.forEach(([key, label]) => {
  const b = document.createElement("button"); b.className = "pad"; b.type = "button"; b.title = label + " efekti";
  b.textContent = label;
  b.onclick = () => { sendPad(key); b.classList.add("hit"); setTimeout(() => b.classList.remove("hit"), 180); };
  $("pads").appendChild(b);
});

// ===== Uygulama olarak yükleme =====
let installEvt = null;
const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone;
function showInstall(){
  const can = !!installEvt && !standalone;
  $("installBtn").classList.toggle("hidden", !can);
  $("installBtn2").classList.toggle("hidden", !can);
  $("installHint").textContent = standalone ? "Vaegis bu cihazda uygulama olarak yüklü."
    : can ? "Yükleyince Vaegis ana ekranda kendi simgesiyle açılır."
    : 'Ana ekrana eklemek için tarayıcı menüsünden "Uygulamayı yükle" ya da "Ana ekrana ekle" seçeneğine dokun.';
}
window.addEventListener("beforeinstallprompt", e => { e.preventDefault(); installEvt = e; showInstall(); });
window.addEventListener("appinstalled", () => { installEvt = null; showInstall(); snack("Vaegis yüklendi."); });
async function doInstall(){ if (!installEvt) return; installEvt.prompt(); try { await installEvt.userChoice; } catch(e){} installEvt = null; showInstall(); }
$("installBtn").onclick = doInstall; $("installBtn2").onclick = doInstall;
showInstall();
if ("serviceWorker" in navigator && location.protocol !== "file:"){
  navigator.serviceWorker.register("sw.js").then(reg => {
    const check = () => reg.update().catch(() => {});
    setInterval(check, 30 * 60000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) check(); });
    reg.addEventListener("updatefound", () => { if (navigator.serviceWorker.controller) showUpdate(); });
  }).catch(() => {});
}

// ===== Olaylar =====
$("joinBtn").onclick = join;
["nick","room","pass"].forEach(id => $(id).addEventListener("keydown", e => { if (e.key === "Enter") join(); }));
$("leaveBtn").onclick = leave;
$("onlineBtn").onclick = () => {
  if (window.matchMedia("(min-width:1150px)").matches){
    const c = $("members").classList.toggle("collapsed"); document.documentElement.classList.toggle("mcollapsed", c);
  } else { $("side").classList.remove("open"); const o = $("members").classList.toggle("open"); $("sideScrim").classList.toggle("show", o); }
  ui("tap");
};
$("menuBtn").onclick = () => { $("members").classList.remove("open"); $("sideScrim").classList.remove("show"); renderSide(); $("side").classList.add("open"); ui("tap"); };
$("sideScrim").onclick = closeDrawers;
function yeniOda(){ if (room) leave(); $("room").value = ""; $("pass").value = ""; girisModu(recentRooms().length ? "yeni" : "ilk"); $("room").focus(); }
$("newRoomBtn").onclick = yeniOda; $("evYeni").onclick = yeniOda; $("otherRoom").onclick = yeniOda;
$("evGeri").onclick = anaEkran;
$("hinfo").onclick = () => $("onlineBtn").click();
$("hinfo").onkeydown = e => { if (e.target === $("hinfo") && (e.key === "Enter" || e.key === " ")){ e.preventDefault(); $("onlineBtn").click(); } };
$("mPeople").onclick = () => { closeMore(); $("onlineBtn").click(); };
$("mSearch").onclick = () => { closeMore(); $("searchBtn").click(); };
$("mPins").onclick = () => { closeMore(); $("pinBtn").click(); };
$("mInvite").onclick = () => { closeMore(); invite(); };
$("invCopy").onclick = () => { const u = inviteUrl(); (navigator.clipboard ? navigator.clipboard.writeText(u) : Promise.reject()).then(() => snack("Davet bağlantısı kopyalandı.")).catch(() => snack(u)); };
$("invShare").classList.toggle("hidden", !navigator.share);
$("invShare").onclick = () => navigator.share({ title: "Vaegis", text: room + " odasına gel", url: inviteUrl() }).catch(() => {});
$("sendBtn").addEventListener("pointerdown", e => e.preventDefault());   // gönderince telefon klavyesi kapanmasın
$("shareBtn").onclick = () => { if (screenStream) stopShare(); else startShare(); };
function runSearch(){
  const q = $("searchIn").value.trim().toLocaleLowerCase("tr"), box = $("searchRes"); box.innerHTML = "";
  if (q.length < 2){ const p = document.createElement("p"); p.className = "hint"; p.textContent = "Aramak için en az iki harf yaz."; box.appendChild(p); return; }
  const hits = messages.filter(m => !m.sys && !m.del && ((m.text || "").toLocaleLowerCase("tr").includes(q) || (m.poll && m.poll.q.toLocaleLowerCase("tr").includes(q)) || m.nick.toLocaleLowerCase("tr") === q)).slice(-40).reverse();
  if (!hits.length){ const p = document.createElement("p"); p.className = "hint"; p.textContent = "Bu kelimeyle mesaj bulunamadı."; box.appendChild(p); return; }
  hits.forEach(m => {
    const b = document.createElement("button"); b.type = "button"; b.className = "sres";
    const h = document.createElement("b"); h.textContent = m.nick + ", " + fmtTime(m.t);
    const t = document.createElement("span"); t.textContent = m.text || (m.poll ? "Anket: " + m.poll.q : m.img ? "Fotoğraf" : m.aud ? "Sesli mesaj" : "");
    b.append(h, t); b.onclick = () => { $("searchScrim").classList.remove("show"); closeDrawers(); jumpTo(m.id); };
    box.appendChild(b);
  });
}
$("searchBtn").onclick = () => { closeDrawers(); $("searchIn").value = ""; runSearch(); $("searchScrim").classList.add("show"); setTimeout(() => $("searchIn").focus(), 50); };
$("searchIn").addEventListener("input", runSearch);
$("searchScrim").onclick = e => { if (e.target === $("searchScrim")) $("searchScrim").classList.remove("show"); };
// Klavye: boş kutuda yukarı ok son mesajını düzenler, Ctrl+K arama açar
const finePtr = window.matchMedia("(hover:hover) and (pointer:fine)");
$("text").addEventListener("keydown", e => {
  // bilgisayarda Enter gönderir, Shift+Enter satır atlar; telefonda Enter satır atlar, gönder düğmesi gönderir
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing && finePtr.matches){ e.preventDefault(); $("sendForm").requestSubmit(); return; }
  if (e.key === "ArrowUp" && !$("text").value && !editMsg){
    const last = view().filter(m => isMine(m) && m.text && !m.sys && !m.del && !m.cmd).pop();
    if (last){ e.preventDefault(); setEdit(last); }
  }
});
document.addEventListener("keydown", e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !$("chat").classList.contains("hidden")){ e.preventDefault(); $("searchBtn").click(); } });
$("meWho").onclick = () => $("setBtn").click();
$("pinBtn").onclick = () => { renderPins(); $("pinScrim").classList.add("show"); ui("tap"); };
$("pinScrim").onclick = e => { if (e.target === $("pinScrim")) $("pinScrim").classList.remove("show"); };
$("actPin").onclick = () => {
  closeMsgMenu(); if (!menuMsg) return;
  const d = { mid: menuMsg.id, on: !menuMsg.pin };
  applyPin(d); pub("pin", d); snack(d.on ? "Mesaj sabitlendi." : "Sabitleme kaldırıldı.");
};
$("chanScrim").onclick = e => { if (e.target === $("chanScrim")) $("chanScrim").classList.remove("show"); };
function addChan(){
  const c = $("chanIn").value.trim().toLocaleLowerCase("tr").replace(/\s+/g, "-").replace(/[^a-z0-9çğıöşü_-]/g, "").slice(0, 20);
  if (!c){ snack("Kanal için bir ad yaz."); return; }
  if (!channels.includes(c)){
    if (channels.length >= 15){ snack("En fazla 15 yazı kanalı olabilir."); return; }
    ensureChan(c); sendPresence();
  }
  $("chanScrim").classList.remove("show"); switchChan(c);
}
$("chanAdd").onclick = addChan;
$("chanIn").addEventListener("keydown", e => { if (e.key === "Enter") addChan(); });
// 5 dakika arka planda kalınca "Boşta" görün
document.addEventListener("visibilitychange", () => {
  clearTimeout(idleTimer);
  if (document.hidden) idleTimer = setTimeout(() => { idle = true; if (client && client.connected) sendPresence(); }, 300000);
  else if (idle){ idle = false; if (client && client.connected){ sendPresence(); renderSide(); } }
});
$("voiceBtn").onclick = () => { if (!inVoice) joinVoice(); };
$("joinVoiceBtn").onclick = joinVoice;
$("hangBtn").onclick = () => leaveVoice(false);
$("muteBtn").onclick = () => {
  if (deafened){ setDeafened(false); ui("undeaf"); }
  else { setMuted(!muted); ui(muted ? "mute" : "unmute"); }
};
$("deafBtn").onclick = () => { setDeafened(!deafened); ui(deafened ? "deaf" : "undeaf"); };
$("padBtn").onclick = () => { padsOpen = !padsOpen; renderVoice(); ui("tap"); };
$("addWatch").onclick = openWatchSheet;
$("wMin").onclick = () => { W.min = !W.min; renderWatch(); ui("tap"); };
$("wJoinBtn").onclick = async () => { W.joined = true; renderWatch(); getCtx(); await ensurePlayer(); wSync(true); ui("vjoin"); };
$("watchGo").onclick = () => {
  const v = ytId($("watchIn").value) || (/^[\w-]{11}$/.test($("watchIn").value.trim()) ? $("watchIn").value.trim() : "");
  if (!v){ snack("Geçerli bir YouTube bağlantısı yapıştır."); ui("err"); return; }
  startWatch(v);
};
$("watchQueue").onclick = async () => {
  const v = ytId($("watchIn").value); if (!v || !isHost()){ snack("Geçerli bir YouTube bağlantısı yapıştır."); ui("err"); return; }
  if (W.q.length >= 20){ snack("Sıra dolu (en fazla 20 video)."); return; }
  W.q.push({ vid: v, title: await ytTitle(v), by: nick }); $("watchScrim").classList.remove("show"); renderWatch(); wSend(); snack("Sıraya eklendi."); ui("send");
};
$("watchIn").addEventListener("keydown", e => { if (e.key === "Enter") $("watchGo").click(); });
$("vfxBtn").onclick = () => { renderVfx(); $("vfxScrim").classList.add("show"); ui("tap"); };
$("handBtn").onclick = () => setHand(!handUp);
$("vmonSwitch").onclick = () => { vmon = !vmon; setMonitor(); renderVfx(); ui("tap"); if (vmon) snack("Kendi sesini duyuyorsun. Kulaklık takılı değilse yankı olur."); };
$("addBtn").onclick = () => { $("addScrim").classList.add("show"); ui("tap"); };
$("addScrim").onclick = e => { if (e.target === $("addScrim")) $("addScrim").classList.remove("show"); };
$("addPhoto").onclick = () => { $("addScrim").classList.remove("show"); $("file").click(); };
$("addDice").onclick = () => { $("addScrim").classList.remove("show"); sendCmd("zar"); };
$("addCoin").onclick = () => { $("addScrim").classList.remove("show"); sendCmd("para"); };
$("addPoll").onclick = () => {
  $("addScrim").classList.remove("show");
  $("pollQ").value = ""; document.querySelectorAll(".popt-in").forEach(i => i.value = "");
  $("pollScrim").classList.add("show"); setTimeout(() => $("pollQ").focus(), 50);
};
$("pollScrim").onclick = e => { if (e.target === $("pollScrim")) $("pollScrim").classList.remove("show"); };
$("pollSend").onclick = () => {
  const q = $("pollQ").value.trim(), o = [...document.querySelectorAll(".popt-in")].map(i => i.value.trim()).filter(Boolean);
  if (!q){ snack("Anket için bir soru yaz."); $("pollQ").focus(); return; }
  if (o.length < 2){ snack("En az iki seçenek yaz."); return; }
  $("pollScrim").classList.remove("show");
  const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), poll: { q, o }, votes: {} };
  if (prefs.av) m.av = prefs.av;
  m.pid = meId(); applyCompose(m);
  addMessage(m); pub("msg", m); ui("send"); scrollDown();
};
$("actEdit").onclick = () => { closeMsgMenu(); if (menuMsg && isMine(menuMsg) && menuMsg.text) setEdit(menuMsg); };
// sürükle bırak ile fotoğraf
let dragN = 0;
document.addEventListener("dragenter", e => { if ($("chat").classList.contains("hidden") || ![...(e.dataTransfer?.types || [])].includes("Files")) return; dragN++; $("dropzone").classList.add("show"); });
document.addEventListener("dragleave", () => { dragN = Math.max(0, dragN - 1); if (!dragN) $("dropzone").classList.remove("show"); });
document.addEventListener("dragover", e => { if (!$("chat").classList.contains("hidden")) e.preventDefault(); });
document.addEventListener("drop", e => {
  if ($("chat").classList.contains("hidden")) return;
  e.preventDefault(); dragN = 0; $("dropzone").classList.remove("show");
  const f = [...(e.dataTransfer?.files || [])].find(x => x.type.startsWith("image/")); if (f) pickImage(f);
});
$("recBtn").onclick = startRec;
$("recSend").onclick = () => stopRec(false);
$("recCancel").onclick = () => { stopRec(true); ui("mute"); };
$("file").onchange = e => { const fs = [...e.target.files].filter(f => f.type.startsWith("image/")); e.target.value = ""; if (fs.length > 1) sendImages(fs); else pickImage(fs[0]); };
$("previewX").onclick = clearImage;
$("replyX").onclick = () => { if (editMsg) setEdit(null); else setReply(null); };
$("msgScrim").onclick = e => { if (e.target === $("msgScrim")) closeMsgMenu(); };
$("actReply").onclick = () => { closeMsgMenu(); if (menuMsg) setReply(menuMsg); };
$("actCopy").onclick = () => {
  closeMsgMenu(); if (!menuMsg) return;
  if (navigator.clipboard) navigator.clipboard.writeText(menuMsg.text).then(() => snack("Metin kopyalandı.")).catch(() => snack("Kopyalanamadı."));
};
$("actDel").onclick = () => {
  closeMsgMenu(); if (!menuMsg || !isMine(menuMsg)) return;
  const d = { mid: menuMsg.id, from: myId, pid: meId() };
  applyDel(d); pub("del", d); snack("Mesaj silindi.");
};
$("downBtn").onclick = scrollDown;
let stick = true;   // en alttaysak, tepki ya da düzenleme satırı büyütse de altta kal
$("msgs").addEventListener("scroll", () => { const y = $("msgs").scrollTop; stick = nearBottom(60) || (stick && y >= lastTop); lastTop = y; if (nearBottom(60)) $("downBtn").classList.add("hidden"); });
let lastTop = 0;
new MutationObserver(() => { if (stick) scrollDown(); }).observe($("msgs"), { childList: true, subtree: true });
new ResizeObserver(() => { if (stick) scrollDown(); }).observe($("msgs"));
document.addEventListener("paste", e => {
  if ($("chat").classList.contains("hidden")) return;
  const it = [...(e.clipboardData?.items || [])].find(i => i.type.startsWith("image/"));
  if (it){ e.preventDefault(); pickImage(it.getAsFile()); }
});
$("lightbox").onclick = () => { $("lightbox").classList.remove("show"); $("lightImg").removeAttribute("src"); };

$("sendForm").onsubmit = e => {
  e.preventDefault();
  const text = $("text").value.trim();
  if (editMsg){
    const em = editMsg; setEdit(null);
    if (text && text !== em.text){ const d = { mid: em.id, from: myId, pid: meId(), text }; applyEdit(d); pub("edit", d); ui("send"); }
    return;
  }
  if (!text && !pendingImg) return;
  if (!pendingImg && text.startsWith("/") && runCommand(text)){ $("text").value = ""; saveDraft(); updateCharCnt(); return; }
  if (!pendingImg && /^\/(zar|yaz[ıi]\s?tura)$/i.test(text)){ $("text").value = ""; sendCmd(/zar/i.test(text) ? "zar" : "para"); return; }
  const m = { id: uid(), from: myId, nick, c: curChan, text: emojiShortcuts(text), t: Date.now() };
  if (prefs.av) m.av = prefs.av;
  m.pid = meId(); applyCompose(m);
  if (pendingImg) m.img = pendingImg;
  if (replyTo) m.re = replyTo;
  addMessage(m);
  pub("msg", m);
  ui("send");
  $("text").value = ""; clearImage(); setReply(null); saveDraft(); updateCharCnt(); maybeConfetti(m.text);
  if (!m.wh && /@(kaymak)?bot\b/i.test(m.text)) botLater(() => botShare([[botReply(m.text, m.nick)]]), true);
  $("emojiPop").classList.remove("show");
  scrollDown();
};
$("text").addEventListener("input", () => {
  saveDraft(); updateCharCnt();
  if (Date.now() - lastTypingSent > 1500){ lastTypingSent = Date.now(); pub("typing", { id: myId, nick, c: curChan }); }
});
document.addEventListener("keydown", e => { if (e.key === "Escape"){ $("lightbox").click(); $("scrim").classList.remove("show"); $("addScrim").classList.remove("show"); $("pollScrim").classList.remove("show"); $("pinScrim").classList.remove("show"); $("chanScrim").classList.remove("show"); $("searchScrim").classList.remove("show"); document.querySelectorAll(".scrim.x").forEach(x => x.classList.remove("show")); $("emojiPop").classList.remove("show"); closeDrawers(); closeMsgMenu(); if (editMsg) setEdit(null); } });
function updateBadge(){
  document.title = (unread ? "(" + unread + ") " : "") + "Vaegis"; if (room) renderSide();
  try { if (navigator.setAppBadge){ if (unread) navigator.setAppBadge(unread); else navigator.clearAppBadge(); } } catch(e){}
}
// sohbet yeniden görünür oldu: okunmamışları işaretle, görüldü bilgisini gönder
function gorundu(){
  if (gizli() || !room) return;
  if (unread){ regroup(); unread = 0; updateBadge(); const u = $("msgs").querySelector(".unreadsep"); if (u) u.scrollIntoView({ block: "center" }); }
  else document.title = "Vaegis";
  sendSeenSoon();
  // ayraç bir süre görünsün, sonra kalksın
  setTimeout(() => { if (!gizli()){ unreadMark = null; regroup(); } }, 8000);
}
document.addEventListener("visibilitychange", gorundu);
window.addEventListener("beforeunload", () => {
  if (inVoice) pub("voice", myState("leave"));
  pub("presence", { id: myId, nick, type: "leave" });
});

// Önceki ad/oda hatırlansın
try {
  $("nick").value = localStorage.getItem("kaymakchat_nick") || "";
  $("room").value = localStorage.getItem("kaymakchat_room") || "";
} catch(e){}
// Davet bağlantısıyla gelindiyse sadece adını yazar
anaEkran();
try {
  const o = new URLSearchParams(location.search).get("oda"); if (o){ $("room").value = o.slice(0, 30); if (!roomKeys()[normRoom(o)]) girisModu(recentRooms().length ? "yeni" : "ilk"); }
  const k = new URLSearchParams(location.hash.slice(1)).get("k");
  if (o && k){
    $("pass").value = k.slice(0, 60);
    girisModu("davet");
    history.replaceState(null, "", location.pathname + location.search);
  }
} catch(e){}
previewRoom(true);

// =====================================================================
// ===== 50 yenilik =====
// =====================================================================
var EIGHT = ["Kesinlikle evet.","Kesinlikle.","Hiç şüphe yok.","Evet, kesin.","Buna güvenebilirsin.","Bence evet.","Büyük ihtimalle.","Görünüşe göre iyi.","Evet.","İşaretler evet diyor.",
  "Şu an belli değil, tekrar sor.","Sonra tekrar sor.","Şimdi söylemesem daha iyi.","Şu an tahmin edemiyorum.","Odaklan ve tekrar sor.","Buna güvenme.","Cevabım hayır.","Kaynaklarım hayır diyor.","Pek iyi görünmüyor.","Çok şüpheli."];
var EMOJI_LIST = "😀 😂 🤣 😊 😍 😘 😎 🤔 😅 😭 😡 😱 🥳 😴 🙄 😇 🤩 😜 🤗 🤫 👍 👎 👏 🙏 💪 🤝 ✌️ 👋 👀 🔥 ❤️ 💔 💯 ✨ 🎉 🎂 🎁 🏆 ⚽ 🏀 🎮 🎧 🎵 📚 💻 📱 🚗 ✈️ 🏠 🍕 🍔 🍟 🍩 ☕ 🍺 🐶 🐱 🦊 🐼 🌈 ☀️ 🌙 ⭐ ⚡ ✅ ❌ ❓ 💤".split(" ");
var EXP_MODES = [[0, "kapalı"], [60000, "1 dakika"], [3600000, "1 saat"], [86400000, "1 gün"]];
var stars = new Set(), known = new Map(), seenBy = new Map(), outbox = [], pendingIds = new Set();
var topic = { text: "", t: 0 }, expIdx = 0, wTo = null, pttDown = false, camStream = null;
var callStart = 0, callTimer = null, callQual = "", lastSeenSent = 0, seenT = null;
var QK = new Set(["msg", "react", "del", "edit", "vote", "pin", "pic", "move", "topic"]);
function rk(name){ return "kaymakchat_" + name + "_" + room + (keyTag ? "_" + keyTag : ""); }
function lsGet(k, d){ try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? d : v; } catch(e){ return d; } }
function lsSet(k, v){ try { localStorage.setItem(k, JSON.stringify(v)); } catch(e){} }
var blocked = new Set(lsGet("kaymakchat_blocked", []));
var mutedRooms = new Set(lsGet("kaymakchat_mutedrooms", []));
var vols = lsGet("kaymakchat_vols", {});
function isBlocked(m){ return !!(m && m.pid && blocked.has(m.pid) && m.pid !== meId()); }
function roomMuted(){ return mutedRooms.has(room); }
function isStarred(id){ return stars.has(id); }
function ago(t){
  const s = (Date.now() - t) / 1000;
  if (s < 90) return "az önce"; if (s < 3600) return Math.round(s / 60) + " dk önce";
  if (s < 86400) return Math.round(s / 3600) + " sa önce";
  return new Date(t).toLocaleDateString("tr-TR", { day: "numeric", month: "long" });
}
function fmtSize(b){ return b < 1024 ? b + " B" : b < 1048576 ? (b / 1024).toFixed(0) + " KB" : (b / 1048576).toFixed(1) + " MB"; }

// --- temizleme: yeni mesaj alanları
function extraClean(m, out){
  if (m.me === true) out.me = true;
  if (typeof m.exp === "number"){ if (m.exp < Date.now()) return false; out.exp = Math.min(m.exp, Date.now() + 2 * 86400000); }
  if (typeof m.wh === "string" && m.wh.length < 70){
    if (m.wh !== meId() && m.pid !== meId()) return false;     // fısıltı bana değilse gösterme
    out.wh = m.wh; out.whn = String(m.whn || "").slice(0, 20);
  }
  if (m.file && typeof m.file === "object" && typeof m.file.n === "string"){
    const f = { n: m.file.n.slice(0, 80), ty: String(m.file.ty || "").slice(0, 80), sz: Math.max(0, Number(m.file.sz) || 0) };
    if (typeof m.file.d === "string" && /^data:[\w.+-]*\/?[\w.+-]*;base64,[A-Za-z0-9+/=]+$/.test(m.file.d) && m.file.d.length < 600000) f.d = m.file.d;
    out.file = f;
  }
  if (m.loc && typeof m.loc === "object"){
    const la = Number(m.loc.la), lo = Number(m.loc.lo);
    if (isFinite(la) && isFinite(lo) && Math.abs(la) <= 85 && Math.abs(lo) <= 180) out.loc = { la: Math.round(la * 1e5) / 1e5, lo: Math.round(lo * 1e5) / 1e5 };
  }
  if (m.game && typeof m.game === "object" && /^[-XO]{9}$/.test(m.game.b || ""))
    out.game = { b: m.game.b, x: okPid(m.game.x), xn: String(m.game.xn || "").slice(0, 20), o: okPid(m.game.o), on: String(m.game.on || "").slice(0, 20) };
  return true;
}

// --- mesaj oluşturma yardımcıları
function baseMsg(){
  const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), pid: meId() };
  if (prefs.av) m.av = prefs.av;
  applyCompose(m);
  return m;
}
function sendM(m){ addMessage(m); pub("msg", m); ui("send"); scrollDown(); }
function applyCompose(m){
  if (EXP_MODES[expIdx][0]) m.exp = m.t + EXP_MODES[expIdx][0];
  if (wTo){ m.wh = wTo.pid; m.whn = wTo.nick; }
}

// --- zengin metin: ``` kod ```, > alıntı, bağlantı, biçim
function richText(el, text){
  text.split(/```([\s\S]*?)```/g).forEach((part, i) => {
    if (i % 2){ const pre = document.createElement("pre"); pre.textContent = part.replace(/^\n/, ""); el.appendChild(pre); return; }
    if (!part) return;
    const lines = part.split("\n");
    let buf = [];
    const flush = () => { if (buf.length){ linkify(el, buf.join("")); buf = []; } };
    lines.forEach((ln, j) => {
      if (/^>\s?/.test(ln)){
        flush();
        const q = document.createElement("span"); q.className = "bq"; linkify(q, ln.replace(/^>\s?/, "")); el.appendChild(q);
      } else buf.push(ln + (j < lines.length - 1 ? "\n" : ""));
    });
    flush();
  });
}
function ytId(text){ const r = /(?:youtube\.com\/(?:watch\?v=|shorts\/)|youtu\.be\/)([\w-]{11})/.exec(text || ""); return r ? r[1] : ""; }

// --- satır süsleme: tikler, yıldız, süre, fısıltı, kartlar, oyun, kaydırma, çift tık
function tickInfo(m){
  if (pendingIds.has(m.id)) return ["schedule", "", "Bağlantı bekleniyor"];
  const seen = [...seenBy.values()].some(v => v.t >= m.t);
  return seen ? ["done_all", " seen", "Görüldü"] : ["check", "", "Gönderildi"];
}
function setTick(k, m){ const [ic, c, t] = tickInfo(m); k.className = "tk" + c; k.title = t; k.replaceChildren(iconEl(ic)); }
function mark(icon, title){ const e = document.createElement("span"); e.className = "ti"; e.title = title; e.appendChild(iconEl(icon)); return e; }
function decorateRow(row, b, m, mine){
  const tm = b.querySelector(":scope > .time");
  if (tm){
    tm.title = new Date(m.t).toLocaleString("tr-TR", { dateStyle: "full", timeStyle: "short" });
    if (m.exp) tm.prepend(mark("timer", "Kaybolan mesaj: " + new Date(m.exp).toLocaleString("tr-TR") + " tarihinde silinir"));
    if (stars.has(m.id)) tm.prepend(mark("star-fill", "Yıldızlı"));
    if (mine && !m.del){ const k = document.createElement("span"); setTick(k, m); tm.appendChild(k); }
  }
  if (m.wh){
    row.classList.add("whisper");
    const l = document.createElement("div"); l.className = "whl";
    l.append(iconEl("hearing"), mine ? (m.whn || "?") + " kişisine fısıltı" : "Sana fısıldadı");
    b.insertBefore(l, b.firstChild);
  }
  const before = tm || null;
  if (m.file){
    const c = document.createElement(m.file.d ? "button" : "div"); c.className = "card";
    if (m.file.d){ c.type = "button"; c.title = "İndir"; c.onclick = e => { e.stopPropagation(); downloadData(m.file.d, m.file.n); }; }
    const w = document.createElement("div"); const n = document.createElement("b"); n.textContent = m.file.n;
    const sm = document.createElement("small"); sm.textContent = fmtSize(m.file.sz) + (m.file.d ? ", indirmek için dokun" : ", artık bu cihazda yok");
    w.append(n, sm); c.append(iconEl("description"), w); b.insertBefore(c, before);
  }
  if (m.loc){
    const z = 15, n2 = Math.pow(2, z), la = m.loc.la * Math.PI / 180;
    const xt = (m.loc.lo + 180) / 360 * n2, yt = (1 - Math.log(Math.tan(la) + 1 / Math.cos(la)) / Math.PI) / 2 * n2;
    const a = document.createElement("a"); a.className = "map"; a.target = "_blank"; a.rel = "noopener noreferrer";
    a.href = "https://www.openstreetmap.org/?mlat=" + m.loc.la + "&mlon=" + m.loc.lo + "#map=16/" + m.loc.la + "/" + m.loc.lo;
    a.onclick = e => e.stopPropagation(); a.title = "Haritada aç";
    const img = document.createElement("img"); img.alt = "Harita"; img.loading = "lazy"; img.src = "https://tile.openstreetmap.org/" + z + "/" + Math.floor(xt) + "/" + Math.floor(yt) + ".png";
    const pin = document.createElement("span"); pin.className = "pin"; pin.appendChild(iconEl("location_on-fill"));
    pin.style.left = ((xt % 1) * 100) + "%"; pin.style.top = ((yt % 1) * 100) + "%";
    const at = document.createElement("small"); at.textContent = "© OpenStreetMap";
    a.append(img, pin, at); b.insertBefore(a, before);
    const cap = document.createElement("div"); cap.className = "gone"; cap.textContent = "Konum. Haritada açmak için dokun"; b.insertBefore(cap, before);
  }
  if (m.game) b.insertBefore(renderGame(m), before);
  const yid = ytId(m.text);
  if (yid){
    const a = document.createElement("a"); a.className = "yt"; a.target = "_blank"; a.rel = "noopener noreferrer"; a.href = "https://www.youtube.com/watch?v=" + yid;
    a.onclick = e => e.stopPropagation();
    const img = document.createElement("img"); img.alt = "YouTube videosu"; img.loading = "lazy"; img.src = "https://i.ytimg.com/vi/" + yid + "/hqdefault.jpg";
    a.append(img, iconEl("play_arrow-fill")); b.insertBefore(a, before);
    const wb = document.createElement("button"); wb.type = "button"; wb.className = "btn tonal small ytw";
    wb.append(iconEl("smart_display"), document.createTextNode("Birlikte izle"));
    wb.onclick = e => { e.stopPropagation(); startWatch(yid); };
    b.insertBefore(wb, before);
  }
  const tx = b.querySelector(":scope > .txt");
  if (tx && m.text && m.text.length > 600){
    tx.classList.add("clamp");
    const mb = document.createElement("button"); mb.type = "button"; mb.className = "more"; mb.textContent = "Devamını oku";
    mb.onclick = e => { e.stopPropagation(); const c = tx.classList.toggle("clamp"); mb.textContent = c ? "Devamını oku" : "Daha az göster"; };
    tx.after(mb);
  }
  // tek dokunuş menü, çift dokunuş ❤️
  const open = b.onclick;
  if (open && !m.del){
    let t = null;
    b.onclick = e => { if (e.detail > 1) return; clearTimeout(t); t = setTimeout(() => open(e), 240); };
    b.ondblclick = e => {
      clearTimeout(t); e.preventDefault();
      if (!(m.reacts && m.reacts["❤️"] && m.reacts["❤️"].includes(meId()))) toggleReact(m, "❤️");
      const h = document.createElement("span"); h.className = "heart"; h.textContent = "❤️";
      const nb = rowById(m.id); const bb = nb && nb.querySelector(".bubble"); (bb || b).appendChild(h); setTimeout(() => h.remove(), 800);
    };
  }
  // telefonda sağa kaydırınca yanıtla
  if (!m.del){
    let sx = 0, sy = 0, dx = 0, on = false;
    row.addEventListener("touchstart", e => { sx = e.touches[0].clientX; sy = e.touches[0].clientY; dx = 0; on = true; }, { passive: true });
    row.addEventListener("touchmove", e => {
      if (!on) return;
      dx = e.touches[0].clientX - sx; const dy = e.touches[0].clientY - sy;
      if (Math.abs(dy) > 30){ on = false; row.style.transform = ""; return; }
      if (dx > 0) row.style.transform = "translateX(" + Math.min(dx, 80) + "px)";
    }, { passive: true });
    row.addEventListener("touchend", () => { row.style.transform = ""; if (on && dx > 64){ setReply(m); ui("tap"); } on = false; });
  }
}
function updateTicks(){
  rowEls().forEach(el => {
    const k = el.querySelector(".tk"); if (!k) return;
    const m = messages.find(x => x.id === el.dataset.id); if (!m) return;
    setTick(k, m);
  });
}
function downloadData(d, name){
  try {
    const bin = atob(d.split(",")[1]), u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
    const url = URL.createObjectURL(new Blob([u], { type: "application/octet-stream" }));
    const a = document.createElement("a"); a.href = url; a.download = name || "dosya"; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  } catch(e){ snack("Dosya indirilemedi."); }
}

// --- görüldü bilgisi
function sendSeenSoon(){
  clearTimeout(seenT);
  seenT = setTimeout(() => {
    if (gizli() || !client || !client.connected || $("chat").classList.contains("hidden")) return;
    const last = messages.filter(m => !m.sys && !isMine(m)).pop();
    if (last && last.t > lastSeenSent){ lastSeenSent = last.t; pub("seen", { pid: meId(), nick, t: last.t }); }
  }, 700);
}
function applySeen(d){
  if (typeof d.pid !== "string" || d.pid === meId() || typeof d.t !== "number") return;
  const old = seenBy.get(d.pid);
  if (!old || d.t > old.t){ seenBy.set(d.pid, { nick: String(d.nick || "?").slice(0, 20), t: d.t }); updateTicks(); }
}
function afterIncoming(m){ sendSeenSoon(); maybeConfetti(m.text); }
document.addEventListener("visibilitychange", () => { if (!document.hidden) sendSeenSoon(); });

// --- bağlantı yokken sıra
function queueOut(kind, obj){
  if (!QK.has(kind) || !base) return;
  outbox.push([kind, obj]); if (outbox.length > 200) outbox.shift();
  if (kind === "msg" && obj && obj.id){ pendingIds.add(obj.id); setTimeout(updateTicks, 0); }
}
function flushOut(){
  if (!client || !client.connected || !outbox.length) return;
  const q = outbox.splice(0); q.forEach(([k, o]) => pub(k, o));
  if (pendingIds.size){ pendingIds.clear(); updateTicks(); }
  snack(q.length + " bekleyen işlem gönderildi.");
}

// --- taslak ve karakter sayacı
function saveDraft(){ if (!room || editMsg) return; try { const v = $("text").value; if (v) localStorage.setItem(rk("draft"), v); else localStorage.removeItem(rk("draft")); } catch(e){} }
function updateCharCnt(){
  const n = $("text").value.length, c = $("charCnt");
  c.classList.toggle("hidden", n < 800); c.textContent = n + "/1000"; c.classList.toggle("warn", n > 950);
  syncCompose();
}
// kutu yazıyla birlikte uzar; yazı varken gönder, yokken mikrofon görünür
function syncCompose(){
  const t = $("text"); t.style.height = "auto"; t.style.height = Math.min(t.scrollHeight, 144) + "px";
  $("sendForm").classList.toggle("yazili", !!t.value.trim() || !!pendingImg || !!editMsg);
}

// --- emoji
function emojiShortcuts(t){
  const map = { ":)": "🙂", ":-)": "🙂", ":(": "🙁", ":-(": "🙁", ":D": "😄", ";)": "😉", "<3": "❤️", ":P": "😛", ":p": "😛", ":O": "😮", ":o": "😮", "xD": "😆", "XD": "😆", ":'(": "😢", "B)": "😎" };
  return t.replace(/(^|\s)(:-?\)|:-?\(|:D|;\)|<3|:[Pp]|:[Oo]|[xX]D|:'\(|B\))(?=\s|$)/g, (all, sp, k) => sp + (map[k] || k));
}
(function(){
  const pop = document.createElement("div"); pop.className = "emojipop"; pop.id = "emojiPop";
  EMOJI_LIST.forEach(e => {
    const b = document.createElement("button"); b.type = "button"; b.textContent = e;
    b.onclick = () => {
      const t = $("text"), s0 = t.selectionStart ?? t.value.length, s1 = t.selectionEnd ?? t.value.length;
      t.value = t.value.slice(0, s0) + e + t.value.slice(s1); t.focus(); t.setSelectionRange(s0 + e.length, s0 + e.length);
      saveDraft(); updateCharCnt();
    };
    pop.appendChild(b);
  });
  $("sendForm").before(pop);
  const wb = document.createElement("div"); wb.className = "whbar"; wb.id = "whBar";
  const ws = document.createElement("span"); ws.id = "whText";
  const wx = document.createElement("button"); wx.className = "ib"; wx.type = "button"; wx.title = "Fısıltıyı kapat"; wx.setAttribute("aria-label", "Fısıltıyı kapat"); wx.appendChild(iconEl("close"));
  wx.onclick = () => setWhisper(null);
  wb.append(iconEl("hearing"), ws, wx); $("replyBar").before(wb);
})();
$("msgs").addEventListener("scroll", () => $("emojiPop").classList.remove("show"), { passive: true });
$("emojiBtn").onclick = e => { e.stopPropagation(); $("emojiPop").classList.toggle("show"); ui("tap"); };
document.addEventListener("click", e => { const p = $("emojiPop"); if (p.classList.contains("show") && !p.contains(e.target) && e.target.closest("#emojiBtn") == null) p.classList.remove("show"); });

// --- kaybolan mesajlar
function renderExp(){
  const [ms, label] = EXP_MODES[expIdx];
  $("addExpText").textContent = ms ? "Kaybolan: " + label : "Kaybolan";
  $("addExp").classList.toggle("on", !!ms);
  $("expChip").classList.toggle("hidden", !ms); $("expChip").title = "Kaybolan mesajlar açık (" + label + "). Kapatmak için dokun.";
}
$("addExp").onclick = () => {
  expIdx = (expIdx + 1) % EXP_MODES.length; lsSet(rk("exp"), expIdx); renderExp(); ui("tap");
  snack(expIdx ? "Yeni mesajların " + EXP_MODES[expIdx][1] + " sonra herkesten silinecek." : "Kaybolan mesajlar kapatıldı.");
};
$("expChip").onclick = () => { expIdx = 0; lsSet(rk("exp"), 0); renderExp(); snack("Kaybolan mesajlar kapatıldı."); };
setInterval(() => {
  const now = Date.now(), n = messages.length;
  messages = messages.filter(m => !(m.exp && m.exp < now));
  if (messages.length !== n){ saveHistory(); renderAll(); }
}, 3000);

// --- fısıltı
function setWhisper(u){
  wTo = u ? { pid: u.pid, nick: u.nick } : null;
  $("whBar").classList.toggle("show", !!wTo);
  if (wTo){ $("whText").textContent = wTo.nick + " kişisine fısıldıyorsun. Bu mesajları sadece o görür."; $("text").focus(); }
}

// --- konfeti
function maybeConfetti(t){ if (t && /tebrik|kutlu|doğum günü|yaşasın|helal|🎉|🥳|🎂/i.test(t)) confetti(); }
function confetti(){
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || document.querySelector(".confetti")) return;
  const c = document.createElement("canvas"); c.className = "confetti"; c.width = innerWidth; c.height = innerHeight; document.body.appendChild(c);
  const x = c.getContext("2d"), cols = ["#ff4d6d", "#ffd23f", "#3bceac", "#5b8def", "#b15cff", "#ff8c42"];
  const ps = Array.from({ length: 140 }, () => ({ x: Math.random() * c.width, y: -20 - Math.random() * c.height * .4, vx: (Math.random() - .5) * 3, vy: 2 + Math.random() * 4, r: Math.random() * 6.3, s: 5 + Math.random() * 6, c: cols[Math.floor(Math.random() * cols.length)] }));
  const t0 = performance.now();
  (function f(t){
    x.clearRect(0, 0, c.width, c.height);
    ps.forEach(p => { p.x += p.vx; p.y += p.vy; p.vy += .04; p.r += .1; x.save(); x.translate(p.x, p.y); x.rotate(p.r); x.fillStyle = p.c; x.fillRect(-p.s / 2, -p.s / 4, p.s, p.s / 2); x.restore(); });
    if (t - t0 < 2400) requestAnimationFrame(f); else c.remove();
  })(t0);
}

// --- çoklu fotoğraf, dosya, konum
async function sendImages(files){
  const list = files.slice(0, 10);
  if (files.length > 10) snack("En fazla 10 fotoğraf birden gönderilebilir.");
  for (const f of list){
    try { const url = await compress(f); const m = baseMsg(); m.img = url; sendM(m); await new Promise(r => setTimeout(r, 250)); }
    catch(e){ snack("Bir fotoğraf açılamadı, atlandı."); }
  }
}
$("addFile").onclick = () => { $("addScrim").classList.remove("show"); $("anyFile").click(); };
$("anyFile").onchange = e => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  if (f.size > 400 * 1024){ snack("Dosya en fazla 400 KB olabilir. Bu dosya " + fmtSize(f.size) + "."); ui("err"); return; }
  const fr = new FileReader();
  fr.onload = () => { const m = baseMsg(); m.file = { n: f.name.slice(0, 80), ty: f.type.slice(0, 80), sz: f.size, d: String(fr.result).replace(/^data:([^;,]*)(;[^,]*)?;base64,/, "data:application/octet-stream;base64,") }; sendM(m); };
  fr.onerror = () => snack("Dosya okunamadı.");
  fr.readAsDataURL(f);
};
$("addLoc").onclick = () => {
  $("addScrim").classList.remove("show");
  if (!navigator.geolocation){ snack("Bu cihaz konum vermiyor."); return; }
  snack("Konumun alınıyor…");
  navigator.geolocation.getCurrentPosition(p => { const m = baseMsg(); m.loc = { la: p.coords.latitude, lo: p.coords.longitude }; sendM(m); },
    () => { snack("Konum izni verilmedi. Tarayıcı ayarlarından konuma izin verebilirsin."); ui("err"); }, { enableHighAccuracy: true, timeout: 15000 });
};

// --- sesle yazma ve sesli okuma
var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
$("addDict").classList.toggle("hidden", !SR);
$("addDict").onclick = () => {
  $("addScrim").classList.remove("show"); if (!SR) return;
  const r = new SR(); r.lang = "tr-TR"; r.interimResults = true; r.continuous = false;
  const startVal = $("text").value ? $("text").value.replace(/\s*$/, " ") : "";
  r.onresult = e => { let t = ""; for (const res of e.results) t += res[0].transcript; $("text").value = startVal + t; updateCharCnt(); };
  r.onerror = () => snack("Ses anlaşılamadı. Mikrofon iznini kontrol et.");
  r.onend = () => { saveDraft(); $("text").focus(); };
  try { r.start(); snack("Dinliyorum, konuş…"); ui("rec"); } catch(e){ snack("Sesle yazma başlatılamadı."); }
};
$("actSpeak").onclick = () => {
  closeMsgMenu(); if (!menuMsg || !menuMsg.text || !("speechSynthesis" in window)) return;
  speechSynthesis.cancel(); const u = new SpeechSynthesisUtterance(menuMsg.text); u.lang = "tr-TR"; speechSynthesis.speak(u);
};

// --- yıldız, mesaj bilgisi
$("actStar").onclick = () => {
  closeMsgMenu(); if (!menuMsg) return;
  if (stars.has(menuMsg.id)) stars.delete(menuMsg.id); else stars.add(menuMsg.id);
  lsSet(rk("stars"), [...stars].slice(-300)); updateRow(menuMsg);
  snack(stars.has(menuMsg.id) ? "Yıldızlı mesajlara eklendi." : "Yıldız kaldırıldı."); ui("tap");
};
function openList(title, fill){ $("listTitle").textContent = title; const b = $("listBody"); b.innerHTML = ""; fill(b); $("listScrim").classList.add("show"); }
function hint(box, t){ const p = document.createElement("p"); p.className = "hint"; p.textContent = t; box.appendChild(p); }
function resultBtn(box, head, body, onClick){
  const b = document.createElement("button"); b.type = "button"; b.className = "sres";
  const h = document.createElement("b"); h.textContent = head; const t = document.createElement("span"); t.textContent = body;
  b.append(h, t); b.onclick = onClick; box.appendChild(b);
}
function msgLabel(m){ return m.text || (m.img ? "Fotoğraf" : m.aud ? "Sesli mesaj" : m.poll ? "Anket: " + m.poll.q : m.file ? "Dosya: " + m.file.n : m.loc ? "Konum" : m.game ? "XOX oyunu" : ""); }
$("actInfo").onclick = () => {
  closeMsgMenu(); const m = menuMsg; if (!m) return;
  openList("Mesaj bilgisi", box => {
    hint(box, "Gönderildi: " + new Date(m.t).toLocaleString("tr-TR", { dateStyle: "long", timeStyle: "short" }) + (m.exp ? ". Silinecek: " + new Date(m.exp).toLocaleString("tr-TR", { timeStyle: "short", dateStyle: "short" }) : ""));
    const saw = [...seenBy.values()].filter(v => v.t >= m.t);
    if (!saw.length) hint(box, "Henüz kimse görmedi.");
    saw.forEach(v => resultBtn(box, "Gördü", v.nick, () => {}));
  });
};

// --- diğer menüsü
$("moreBtn").onclick = () => { const np = pinned().length; $("mPinsText").textContent = "Sabitlenen mesajlar" + (np ? " (" + np + ")" : ""); $("mMuteText").textContent = roomMuted() ? "Bu odanın sesini aç" : "Bu odayı sessize al"; $("moreScrim").classList.add("show"); ui("tap"); };
$("lockIc").onclick = e => { e.stopPropagation(); showE2E(); };
$("privSwitch").onclick = () => { prefs.priv = prefs.priv === false; savePrefs(); $("privSwitch").classList.toggle("on", prefs.priv); $("privSwitch").setAttribute("aria-checked", prefs.priv); ui("tap"); };
function setPrivacy(on){ document.documentElement.classList.toggle("privacy", on && prefs.priv !== false && !$("chat").classList.contains("hidden")); }
document.addEventListener("visibilitychange", () => setPrivacy(document.hidden));
window.addEventListener("pagehide", () => setPrivacy(true));
window.addEventListener("pageshow", () => setPrivacy(false));
let wipeArm = 0;
$("wipeBtn").onclick = async () => {
  if (Date.now() - wipeArm > 4000){ wipeArm = Date.now(); $("wipeText").textContent = "Emin misin? Silmek için tekrar dokun"; setTimeout(() => { $("wipeText").textContent = "Bu cihazdaki tüm verileri sil"; }, 4000); ui("err"); return; }
  try { leave(); } catch(e){}
  try { Object.keys(localStorage).filter(k => k.startsWith("kaymakchat")).forEach(k => localStorage.removeItem(k)); } catch(e){}
  try { sessionStorage.clear(); } catch(e){}
  try { if (window.caches) for (const k of await caches.keys()) await caches.delete(k); } catch(e){}
  try { if (navigator.serviceWorker) for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister(); } catch(e){}
  location.replace(location.pathname);
};
const PASS_HINT = $("e2eHintText").textContent;
$("pass").addEventListener("input", () => {
  const v = $("pass").value, weak = v.length > 0 && (v.length < 8 || /^(\d+|[a-zçğıöşü]+)$/i.test(v) && v.length < 12);
  $("e2eHintText").textContent = weak ? "Bu şifre kolay tahmin edilir. En az 8 karakter, harf ve rakam karışık kullan ya da boş bırak, uygulama güçlü bir anahtar oluştursun." : PASS_HINT;
  $("e2eHint").classList.toggle("pwarn", weak); previewRoom();
});
$("room").addEventListener("input", () => previewRoom());
$("e2eInvite").onclick = () => { $("e2eScrim").classList.remove("show"); invite(); };
document.querySelectorAll(".scrim.x").forEach(sc => sc.addEventListener("click", e => { if (e.target === sc) sc.classList.remove("show"); }));
function closeMore(){ $("moreScrim").classList.remove("show"); }
$("mStars").onclick = () => {
  closeMore();
  openList("Yıldızlı mesajlar", box => {
    const list = messages.filter(m => stars.has(m.id) && !m.del).reverse();
    if (!list.length) hint(box, "Yıldızlı mesaj yok. Bir mesaja dokunup Yıldızla'yı seç.");
    list.forEach(m => resultBtn(box, m.nick + ", " + fmtTime(m.t), msgLabel(m), () => { $("listScrim").classList.remove("show"); jumpTo(m.id); }));
  });
};
$("mGal").onclick = () => {
  closeMore();
  openList("Medya, dosya ve bağlantılar", box => {
    const imgs = view().filter(m => m.img && !m.del).reverse();
    const files = view().filter(m => m.file && !m.del).reverse();
    const links = []; view().forEach(m => { (m.text || "").replace(/https?:\/\/[^\s<>"']+/g, u => { links.push([m, u]); return u; }); });
    if (!imgs.length && !files.length && !links.length) hint(box, "Bu sohbette henüz fotoğraf, dosya ya da bağlantı yok.");
    if (imgs.length){
      const g = document.createElement("div"); g.className = "gal";
      imgs.forEach(m => { const i = document.createElement("img"); i.src = m.img; i.alt = "Fotoğraf"; i.loading = "lazy"; i.onclick = () => { $("lightImg").src = m.img; $("lightbox").classList.add("show"); }; g.appendChild(i); });
      box.appendChild(g);
    }
    files.forEach(m => resultBtn(box, m.nick + ", " + fmtSize(m.file.sz), m.file.n, () => m.file.d ? downloadData(m.file.d, m.file.n) : snack("Bu dosya artık bu cihazda yok.")));
    links.reverse().slice(0, 30).forEach(([m, u]) => resultBtn(box, m.nick, u, () => window.open(u, "_blank", "noopener")));
  });
};
$("mTopic").onclick = () => { closeMore(); $("topicIn").value = topic.text; $("topicScrim").classList.add("show"); setTimeout(() => $("topicIn").focus(), 50); };
$("mMute").onclick = () => {
  closeMore(); if (roomMuted()) mutedRooms.delete(room); else mutedRooms.add(room);
  lsSet("kaymakchat_mutedrooms", [...mutedRooms]); snack(roomMuted() ? "Bu oda sessize alındı. Mesaj sesi ve bildirim gelmez." : "Bu odanın sesi açıldı."); ui("tap");
};
$("mExport").onclick = () => {
  closeMore();
  const lines = messages.filter(m => !m.sys && !m.del).map(m => "[" + new Date(m.t).toLocaleString("tr-TR") + "] " + m.nick + ": " + (m.cmd ? "(oyun)" : msgLabel(m)));
  const url = URL.createObjectURL(new Blob(["Vaegis, " + room + " odası\n\n" + lines.join("\n")], { type: "text/plain;charset=utf-8" }));
  const a = document.createElement("a"); a.href = url; a.download = "vaegis-" + room + ".txt"; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000); snack("Sohbet indirildi.");
};
var clearArm = 0;
$("mClear").onclick = () => {
  if (Date.now() - clearArm > 4000){ clearArm = Date.now(); $("mClearText").textContent = "Emin misin? Silmek için tekrar dokun"; setTimeout(() => { $("mClearText").textContent = "Bu cihazdaki geçmişi temizle"; }, 4000); return; }
  clearArm = 0; closeMore();
  messages = messages.filter(m => m.sys); seen.clear(); saveHistory(); renderAll(); renderSide();
  $("mClearText").textContent = "Bu cihazdaki geçmişi temizle"; snack("Bu cihazdaki geçmiş silindi. Başkalarının cihazında durur.");
};
function showKeys(){
  openList("Klavye kısayolları", box => {
    [["Mesajı gönder", "Enter"], ["Son mesajını düzenle", "↑"], ["Mesajlarda ara", "Ctrl + K"], ["Pencereyi kapat", "Esc"], ["Bas-konuş (açıksa)", "Boşluk (basılı)"], ["Bu pencere", "?"]].forEach(([a, k]) => {
      const r = document.createElement("div"); r.className = "kb"; const s1 = document.createElement("span"); s1.textContent = a; const kb = document.createElement("kbd"); kb.textContent = k; r.append(s1, kb); box.appendChild(r);
    });
    hint(box, "Mesaj biçimleri: *kalın*, _italik_, ~çizili~, `kod`, ```kod bloğu```, > alıntı, ||gizli||. KaymakBot komutları için /info yaz.");
  });
}
$("mKeys").onclick = () => { closeMore(); showKeys(); };
function typingTarget(e){ const t = e.target; return t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable); }
document.addEventListener("keydown", e => { if (e.key === "?" && !typingTarget(e) && !$("chat").classList.contains("hidden")){ e.preventDefault(); showKeys(); } });

// --- oda konusu
function renderTopic(){ renderHead(); if (!$("chat").classList.contains("hidden")) renderOnline(); }
function applyTopic(d){
  if (typeof d.text !== "string" || typeof d.t !== "number" || d.t <= topic.t || d.t > Date.now() + 60000) return;
  topic = { text: d.text.slice(0, 80), t: d.t }; lsSet(rk("topic"), topic); renderTopic();
  if (!d.silent) addSys(String(d.nick || "Biri").slice(0, 20) + (topic.text ? " oda konusunu değiştirdi: " + topic.text : " oda konusunu kaldırdı"));
}
$("topicSave").onclick = () => {
  const d = { text: $("topicIn").value.trim().slice(0, 80), t: Date.now(), nick };
  $("topicScrim").classList.remove("show"); applyTopic(d); pub("topic", d); ui("send");
};
$("topicIn").addEventListener("keydown", e => { if (e.key === "Enter") $("topicSave").click(); });

// --- profil kartı, son görülme, engelleme
var knownSaveT = null;
function onPresence(d){
  if (okPid(d.pid)){
    known.set(d.pid, { nick: String(d.nick || "?").slice(0, 20), av: okAv(d.av), last: Date.now(), bio: typeof d.bio === "string" ? d.bio.slice(0, 100) : "" });
    clearTimeout(knownSaveT); knownSaveT = setTimeout(() => lsSet(rk("members"), [...known.entries()].slice(-60)), 1500);
  }
  if (typeof d.tp === "string" && typeof d.tpt === "number" && d.tpt > topic.t) applyTopic({ text: d.tp, t: d.tpt, silent: true });
}
function renderOffline(list, people){
  const on = new Set(people.map(u => u.pid).filter(Boolean));
  const off = [...known.entries()].filter(([pid]) => !on.has(pid) && pid !== meId()).sort((a, b) => b[1].last - a[1].last).slice(0, 20);
  if (!off.length) return;
  const l = document.createElement("div"); l.className = "clabel"; const sp = document.createElement("span"); sp.textContent = "Çevrimdışı"; l.appendChild(sp);
  list.appendChild(l);
  off.forEach(([pid, k]) => {
    const r = memberRow(k.nick, k.av, "on", "Son görülme: " + ago(k.last), false, pid);
    r.classList.add("off", "tap"); r.querySelector(".sdot").className = "sdot offd";
    r.onclick = () => openProfile({ n: k.nick, av: k.av, pid, bio: k.bio, offline: true, last: k.last });
    list.appendChild(r);
  });
}
var profU = null;
function openProfile(u){
  profU = u;
  const a = $("profAv"); a.className = "avatar"; a.style.background = ""; a.textContent = "";
  paintAvatar(a, u.n.replace(" (sen)", ""), u.av, u.pid);
  $("profName").textContent = u.n;
  $("profSt").textContent = u.offline ? "Son görülme: " + ago(u.last) : (u.tx || ST_TEXT[u.st] || "Çevrimiçi") + (u.v ? ", aramada" : "");
  $("profBio").textContent = u.bio || (u.me ? "Hakkımda yazısı eklemek için Ayarlar'a git." : "");
  const fpv = u.me ? idFp : (u.pid && (pidKey.get(u.pid) || pins[u.pid])) || "";
  $("profFp").textContent = fpv ? "Cihaz kodu: " + fpv : "";
  $("profFp").title = "Bu kod kişinin cihazına özel. Kendi telefonunda Ayarlar > Güvenlik'te yazan kodla aynı olmalı.";
  const other = !u.me && !!u.pid;
  $("profWh").classList.toggle("hidden", !other || !!u.offline);
  $("profBlock").classList.toggle("hidden", !other);
  $("profBlockText").textContent = blocked.has(u.pid) ? "Engeli kaldır" : "Engelle";
  const p = u.id && peers.get(u.id);
  $("profVolRow").classList.toggle("hidden", !(other && p && p.audio));
  $("profVol").value = Math.round((vols[u.pid] ?? 1) * 100);
  $("profScrim").classList.add("show"); ui("tap");
}
$("profWh").onclick = () => { $("profScrim").classList.remove("show"); closeDrawers(); setWhisper({ pid: profU.pid, nick: profU.n }); };
$("profBlock").onclick = () => {
  const pid = profU.pid; if (!pid) return;
  if (blocked.has(pid)) blocked.delete(pid); else blocked.add(pid);
  lsSet("kaymakchat_blocked", [...blocked]); $("profScrim").classList.remove("show");
  snack(blocked.has(pid) ? profU.n + " engellendi. Mesajları bu cihazda görünmez." : profU.n + " engeli kaldırıldı.");
  if (wTo && wTo.pid === pid) setWhisper(null);
  renderAll(); renderOnline();
};
$("profVol").oninput = e => { if (!profU || !profU.pid) return; setVol(profU.pid, Number(e.target.value) / 100); };
setInterval(() => { for (const id of peers.keys()) applyVol(id); }, 1500);
$("vPopVol").oninput = () => { const u = voiceUsers.get(volPopId); if (!u || !u.pid) return; setVol(u.pid, Number($("vPopVol").value) / 100); syncVolPop(); };
$("vPopVol").onchange = () => renderVoice();
$("vPopMute").onclick = () => {
  const id = volPopId, u = voiceUsers.get(id); if (!u) return;
  if (localMuted.has(id)) localMuted.delete(id); else localMuted.add(id);
  applyVol(id); syncVolPop(); renderVoice();
  snack(localMuted.has(id) ? u.nick + " senin için susturuldu." : u.nick + " sesi açıldı."); ui(localMuted.has(id) ? "mute" : "unmute");
};
document.querySelectorAll(".vpopq button").forEach(b => b.onclick = () => { $("vPopVol").value = b.dataset.v; $("vPopVol").oninput(); renderVoice(); ui("tap"); });
$("vPopX").onclick = () => { $("vPop").classList.add("hidden"); volPopId = null; };

// --- KaymakBot: bot balonu, yerel bot mesajı, komut önerileri
function botRow(m, parts){
  const row = document.createElement("div"); row.className = "row bot"; if (m.id) row.dataset.id = m.id;
  const av = botAv();
  const b = document.createElement("div"); b.className = "bubble";
  const hd = document.createElement("div"); hd.className = "mhead";
  const n = document.createElement("span"); n.className = "name"; n.textContent = "KaymakBot";
  const bd = document.createElement("span"); bd.className = "botbadge"; bd.textContent = "bot";
  hd.append(n, bd); b.appendChild(hd);
  const tx = document.createElement("div"); tx.className = "txt";
  parts.forEach((p, i) => {
    if (p.zar){ p.zar.forEach(v => { const z = document.createElement("span"); z.innerHTML = zarSvg(v); tx.appendChild(z.firstChild); }); return; }
    let [t, strong] = p; if (!i) t = sade(t);
    const zr = strong && /^(?:[⚀-⚅]\d\s*)+$/.test(t) && t.match(/\d/g);
    if (zr){ zr.forEach(v => { const z = document.createElement("span"); z.innerHTML = zarSvg(Number(v)); tx.appendChild(z.firstChild); }); return; }
    if (strong){ const s2 = document.createElement("b"); s2.className = "botres"; s2.textContent = t; tx.appendChild(s2); } else tx.appendChild(document.createTextNode(t));
  });
  b.appendChild(tx);
  const tm = document.createElement("div"); tm.className = "time"; tm.textContent = fmtTime(m.t || Date.now()); b.appendChild(tm);
  row.append(av, b); return row;
}
// Bot hemen cevap vermez: kısa bir süre "KaymakBot yazıyor" görünür
function botLater(fn, shared){
  typers.set("kaymakbot", { nick: "KaymakBot", until: Date.now() + 4000 }); renderTyping();
  if (shared) pub("typing", { id: "bot_" + myId, nick: "KaymakBot", c: curChan });
  setTimeout(() => { typers.delete("kaymakbot"); renderTyping(); fn(); }, 650 + Math.random() * 550);
}
function botSay(text){ botLater(() => { const m = { sys: true, bot: true, id: uid(), text, t: Date.now() }; insertMessage(m); scrollDown(); ui("recv"); }); }
// Yazılan komut sohbette senin mesajın olarak görünür
var BOT_SHARED = ["/xox", "/oyun", "/zar", "/dice", "/yazıtura", "/yazitura", "/coin", "/para", "/8top", "/8ball", "/rastgele", "/random", "/sayı", "/sayi",
  "/tkm", "/kura", "/takım", "/takim", "/hesap", "/bilmece", "/kim", "/doğruluk", "/dogruluk", "/cesaret",
  "/sayaç", "/sayac", "/konfeti", "/yağmur", "/yagmur", "/tahmin", "/şans", "/sans", "/burç", "/burc", "/kelime"];
var BOT_LOCAL = ["/info", "/bot", "/help", "/yardım", "/yardim", "/komutlar", "/hatırlat", "/hatirlat", "/remind", "/istatistik", "/zamanla"];
function echoCmd(text, shared){
  const m = baseMsg(); m.text = text.slice(0, 300);
  if (shared){ addMessage(m); pub("msg", m); }
  else { m.local = true; seen.add(m.id); insertMessage(m); }   // kişisel komutlar sadece sende görünür
  ui("send"); scrollDown();
}
var BOT_CMDS = [
  ["/info", "KaymakBot'un yapabildikleri"],
  ["/xox", "XOX oyunu başlat"],
  ["/izle", "YouTube'u birlikte izle (örn. /izle youtu.be/...)"],
  ["/tahmin", "Sayı tahmin oyunu: herkes /tahmin 42 yazar"],
  ["/tkm", "Taş kağıt makas (örn. /tkm taş)"],
  ["/bilmece", "Bilmece sor, 15 sn sonra cevap gelsin"],
  ["/doğruluk", "Doğruluk sorusu"],
  ["/cesaret", "Cesaret görevi"],
  ["/kim", "Odadan birini seçer (örn. /kim en çok uyur)"],
  ["/şans", "Bugünkü şansın"],
  ["/kura", "Kura çek (örn. /kura pizza, döner, lahmacun)"],
  ["/takım", "Takım böl (örn. /takım 2 Kaymak1, Kaymak2, Kaymak3, Kaymak4)"],
  ["/hesap", "Hesap makinesi (örn. /hesap 12*(3+4))"],
  ["/kelime", "Rastgele bir kelime (çizim ya da anlatma oyunu için)"],
  ["/sayaç", "Geri sayım (örn. /sayaç 30)"],
  ["/konfeti", "Herkesin ekranına konfeti"],
  ["/yağmur", "Yazdığın emojiyi yağdırır"],
  ["/istatistik", "Odanın mesaj istatistikleri"],
  ["/zamanla", "Mesajı sonra gönder (örn. /zamanla 5dk geliyorum)"],
  ["/zar", "Zar at (örn. /zar 3 ile üç zar)"],
  ["/yazıtura", "Yazı tura at"],
  ["/8top", "Sihirli 8 topa soru sor"],
  ["/rastgele", "Rastgele sayı (örn. /rastgele 50)"],
  ["/hatırlat", "Hatırlatıcı kur (örn. /hatırlat 10dk su iç)"],
  ["/me", "Eylem yaz (örn. /me dans ediyor)"],
  ["/shrug", "¯\\_(ツ)_/¯ ekle"],
  ["/tableflip", "(╯°□°)╯︵ ┻━┻"],
  ["/unflip", "┬─┬ノ( º _ ºノ)"]
];
function botInfo(){
  botSay("Merhaba, ben KaymakBot. Mesaj kutusuna şunları yazabilirsin:\n\n" + BOT_CMDS.map(([c, d]) => c + ": " + d).join("\n") +
    "\n\nBana yazmak için mesajında @bot de, örn. \"@bot nasılsın\".\nYazı biçimleri: *kalın*, _italik_, ~çizili~, `kod`, ||gizli||, > alıntı.");
}
(function(){
  const pop = document.createElement("div"); pop.className = "cmdpop"; pop.id = "cmdPop";
  $("sendForm").before(pop);
  const show = () => {
    const v = $("text").value;
    if (!/^\/\S*$/.test(v)){ pop.classList.remove("show"); return; }
    const q = v.toLocaleLowerCase("tr");
    const list = BOT_CMDS.filter(([c]) => c.startsWith(q) || c.replace("ı", "i").startsWith(q));
    pop.innerHTML = "";
    if (!list.length){ pop.classList.remove("show"); return; }
    list.forEach(([c, d]) => {
      const b = document.createElement("button"); b.type = "button";
      const k = document.createElement("span"); k.textContent = c; const sm = document.createElement("small"); sm.textContent = d;
      b.append(k, sm);
      b.onclick = () => {
        pop.classList.remove("show");
        if (["/info", "/xox", "/zar", "/yazıtura", "/shrug", "/tableflip", "/unflip", "/tahmin", "/bilmece", "/doğruluk", "/cesaret", "/şans", "/kelime", "/konfeti", "/istatistik"].includes(c)){ $("text").value = c; $("sendForm").requestSubmit(); }
        else { $("text").value = c + " "; $("text").focus(); }
      };
      pop.appendChild(b);
    });
    pop.classList.add("show");
  };
  $("text").addEventListener("input", show);
  $("text").addEventListener("blur", () => setTimeout(() => pop.classList.remove("show"), 200));
})();
$("sendForm").addEventListener("submit", () => $("cmdPop").classList.remove("show"));
$("addBot").onclick = () => { $("addScrim").classList.remove("show"); botInfo(); };

// --- komutlar
function runCommand(text){
  const sp = text.indexOf(" "), cmd = (sp < 0 ? text : text.slice(0, sp)).toLocaleLowerCase("tr"), arg = sp < 0 ? "" : text.slice(sp + 1).trim();
  const sendText = t => { const m = baseMsg(); m.text = t.slice(0, 1000); if (replyTo){ m.re = replyTo; setReply(null); } sendM(m); maybeConfetti(m.text); };
  const sendC = c => botLater(() => { const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), cmd: c, pid: meId() }; addMessage(m); pub("msg", m); ui("dice"); scrollDown(); }, true);
  if (BOT_SHARED.includes(cmd)) echoCmd(text, true);
  else if (BOT_LOCAL.includes(cmd)) echoCmd(text, false);
  if (cmd === "/me"){ if (!arg) return false; const m = baseMsg(); m.me = true; m.text = arg.slice(0, 300); sendM(m); return true; }
  if (cmd === "/shrug"){ sendText((arg + " ¯\\_(ツ)_/¯").trim()); return true; }
  if (cmd === "/tableflip"){ sendText((arg + " (╯°□°)╯︵ ┻━┻").trim()); return true; }
  if (cmd === "/unflip"){ sendText((arg + " ┬─┬ノ( º _ ºノ)").trim()); return true; }
  if (cmd === "/info" || cmd === "/bot" || cmd === "/help"){ botInfo(); return true; }
  if (cmd === "/xox" || cmd === "/oyun"){ botLater(newXox, true); return true; }
  if ((cmd === "/zar" || cmd === "/dice") && parseInt(arg, 10) > 1){
    const n = Math.min(10, parseInt(arg, 10)), r = Array.from({ length: n }, () => 1 + Math.floor(Math.random() * 6));
    botLater(() => { botShare([[nick + " " + n + " zar attı\n"], [r.map(v => "⚀⚁⚂⚃⚄⚅"[v - 1] + v).join("  "), 1], ["\nToplam: "], [String(r.reduce((a, b) => a + b, 0)), 1]]); ui("dice"); }, true);
    return true;
  }
  if (cmd === "/zar" || cmd === "/dice"){ botLater(() => sendCmd("zar"), true); return true; }
  if (cmd === "/yazıtura" || cmd === "/yazitura" || cmd === "/coin" || cmd === "/para"){ botLater(() => sendCmd("para"), true); return true; }
  if (cmd === "/8top" || cmd === "/8ball"){ sendC({ k: "8top", v: Math.floor(Math.random() * EIGHT.length), q: arg.slice(0, 120) }); return true; }
  if (cmd === "/rastgele" || cmd === "/random" || cmd === "/sayı" || cmd === "/sayi"){
    const mx = Math.min(1e6, Math.max(2, parseInt(arg, 10) || 100)); sendC({ k: "rnd", v: 1 + Math.floor(Math.random() * mx), mx }); return true;
  }
  if (cmd === "/hatırlat" || cmd === "/hatirlat" || cmd === "/remind"){
    const r = /^(\d+)\s*(sn|saniye|s|dk|dakika|d|sa|saat)?\s*(.*)$/i.exec(arg);
    if (!r){ botSay("Kullanım: /hatırlat 10dk çamaşırları as"); return true; }
    const n = parseInt(r[1], 10), u = (r[2] || "dk").toLowerCase();
    const ms = n * (u.startsWith("s") && u !== "sa" && u !== "saat" ? 1000 : u === "sa" || u === "saat" ? 3600000 : 60000);
    if (!ms || ms > 86400000){ botSay("Hatırlatıcı en fazla 24 saat sonrasına kurulabilir."); return true; }
    const what = r[3] || "Hatırlatıcı";
    botSay("Tamam, hatırlatacağım: " + what + " (" + new Date(Date.now() + ms).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) + ")");
    setTimeout(() => {
      botSay("Hatırlatma: " + what); ui("vjoin"); snack(what);
      try { if ("Notification" in window && Notification.permission === "granted") new Notification("Vaegis hatırlatıcı", { body: what, icon: logoYol() }); } catch(e){}
    }, ms);
    return true;
  }
  if (cmd === "/yardım" || cmd === "/yardim" || cmd === "/komutlar"){ botInfo(); return true; }
  if (cmd === "/izle" || cmd === "/watch"){ const v = ytId(arg); if (v) startWatch(v); else openWatchSheet(); return true; }
  return runMoreCommands(cmd, arg);
}

// ===== KaymakBot: eğlence komutları =====
function pick(a){ return a[Math.floor(Math.random() * a.length)]; }
function botShare(parts, fx){
  const m = { id: uid(), from: myId, nick, c: curChan, text: "", t: Date.now(), pid: meId(),
    cmd: { k: "bot", p: parts.map(([t, b]) => b ? [String(t), 1] : [String(t)]) } };
  m.text = (parts.map(x => String(x[0])).join("")).slice(0, 1000);   // eski sürümler bunu düz mesaj olarak gösterir
  if (fx) m.cmd.fx = fx;
  addMessage(m); pub("msg", m); ui("recv"); scrollDown();
  if (fx) runFx(fx);
}
function runFx(fx){
  if (fx === "konfeti") confetti();
  else if (fx.startsWith("yagmur:")) emojiRain(fx.slice(7));
}
function emojiRain(e){
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || document.querySelector(".erain")) return;
  const box = document.createElement("div"); box.className = "erain";
  for (let i = 0; i < 42; i++){
    const sp = document.createElement("span"); sp.textContent = e;
    const dur = 2.2 + Math.random() * 2.2;
    sp.style.cssText = "left:" + (Math.random() * 100) + "%; font-size:" + (22 + Math.random() * 26) + "px; animation-duration:" + dur + "s; animation-delay:" + (Math.random() * 1.4) + "s; --rot:" + (Math.random() * 360 - 180) + "deg";
    box.appendChild(sp);
  }
  document.body.appendChild(box); setTimeout(() => box.remove(), 5200);
}
var BILMECE = [["Ne kadar çok kurursa o kadar ıslanır?", "Havlu"], ["Elleri var ama alkışlayamaz. Nedir?", "Saat"], ["Dişleri var ama ısırmaz. Nedir?", "Tarak"],
  ["Gözü var ama göremez. Nedir?", "İğne"], ["Ağzı var konuşmaz, yatağı var uyumaz. Nedir?", "Nehir"], ["Ne kadar çok alırsan o kadar büyür. Nedir?", "Çukur"],
  ["Tuşları var ama kapı açamaz. Nedir?", "Piyano"], ["Kırılmadan kullanılamaz. Nedir?", "Yumurta"], ["Adını söylersen bozulur. Nedir?", "Sessizlik"],
  ["Sabah dört, öğlen iki, akşam üç ayakla yürür. Nedir?", "İnsan (bebekken emekler, büyüyünce yürür, yaşlanınca baston kullanır)"],
  ["Dışı yeşil, içi kırmızı, çekirdeği kara. Nedir?", "Karpuz"], ["Hep önündedir ama asla göremezsin. Nedir?", "Gelecek"],
  ["Gece gelir, sabah gider, gündüz görünmez. Nedir?", "Yıldızlar"], ["Kanadı yok uçar, gözü yok ağlar. Nedir?", "Bulut"], ["Ayağı yok yürür, ağzı yok konuşur. Nedir?", "Mektup"]];
var DOGRULUK = ["En son kime yalan söyledin?", "Telefonundaki en utanç verici fotoğraf ne?", "Hiç birinin mesajını görüp cevap vermedin mi? Kimdi?", "Gizlice hoşlandığın bir ünlü var mı?",
  "Çocukken en büyük korkun neydi?", "Bu odadan en çok kimi özlersin?", "Hiç sınavda kopya çektin mi?", "En son ne zaman ağladın?", "Yaptığın en çılgınca şey ne?",
  "Kimseye söylemediğin bir yeteneğin var mı?", "En sevdiğin çizgi film karakteri hangisi ve neden?", "Bir gün görünmez olsan ne yapardın?", "En kötü kuaför deneyimin ne?",
  "Bu odadaki kişilerden biriyle hayat değiştirebilsen kim olurdu?", "En son internetten ne aradın?"];
var CESARET = ["Sonraki mesajını tamamen emojiyle yaz.", "En sevdiğin şarkıdan bir kısmı sesli mesajla söyle.", "Bir dakika boyunca her mesajın sonuna \"efendim\" ekle.",
  "Profil simgeni 10 dakikalığına komik bir şeyle değiştir.", "Odadaki birine güzel bir iltifat et.", "Sesli mesajla bir hayvan taklidi yap.", "Bir sonraki mesajını tersten yaz.",
  "Kendini 3 kelimeyle anlat.", "Telefonundaki son fotoğrafı anlat (göstermek zorunda değilsin).", "Odaya bir tekerleme yaz ve sesli mesajla hızlıca söyle.",
  "Sonraki üç mesajını şiir gibi kafiyeli yaz.", "Bir dakikalığına adını değiştirip ünlü birinin adını kullan.", "Odaya bir bilmece sor.", "En komik yüz ifadeni çizim olarak gönder."];
var KELIME = ["zürafa", "uçurtma", "dondurma", "astronot", "şemsiye", "penguen", "ejderha", "kaykay", "volkan", "deniz feneri", "korsan", "robot", "kaktüs", "gökkuşağı",
  "sihirbaz", "çadır", "dinozor", "trambolin", "denizaltı", "kardan adam", "fil", "pizza", "roket", "ahtapot", "kale", "bisiklet", "papağan", "yanardağ", "maymun", "piyano"];
var SANS = ["Bugün beklemediğin güzel bir mesaj alabilirsin.", "Bugün şansın yaver gidiyor, ama yine de kapıyı kilitle.", "Bugün bir arkadaşın sana sürpriz yapabilir.",
  "Bugün atıştırmalıklara dikkat, hepsi sana bakıyor.", "Bugün bir şeyi kaybedip başka bir şey bulacaksın.", "Bugün yaptığın her şaka güldürecek.",
  "Bugün yorgun olabilirsin, erken uyu.", "Bugün öğrendiğin bir şey ileride çok işine yarayacak.", "Bugün yolda tanıdık bir yüz göreceksin.", "Bugün tam bir çay günü."];
var BURC = { koç: "Bugün enerjin yüksek, ama sıranı beklemeyi unutma.", boğa: "Bugün iyi bir yemek seni çok mutlu edecek.", ikizler: "Bugün çok konuşacaksın, bataryayı şarj et.",
  yengeç: "Bugün evde olmak sana iyi gelecek.", aslan: "Bugün herkes sana bakıyor, saçını düzelt.", başak: "Bugün her şeyi düzenleyeceksin, odadan başla.",
  terazi: "Bugün karar vermekte zorlanabilirsin, /kura komutu yardımcı olur.", akrep: "Bugün sezgilerin çok güçlü.", yay: "Bugün yeni bir yer keşfetmek için güzel bir gün.",
  oğlak: "Bugün çok çalışacaksın, ara vermeyi unutma.", kova: "Bugün aklına parlak bir fikir gelecek.", balık: "Bugün hayal gücün tavan yapacak." };

// güvenli hesap makinesi: sadece sayılar ve + - * / % ^ ( )
function calc(src){
  const t = src.replace(/×|x/gi, "*").replace(/÷|:/g, "/").replace(/,/g, ".").replace(/\s+/g, "");
  if (!/^[\d.+\-*/%^()√]+$/.test(t) || t.length > 120) throw 0;
  let i = 0;
  const num = () => { const m = /^\d+(\.\d+)?/.exec(t.slice(i)); if (!m) throw 0; i += m[0].length; return parseFloat(m[0]); };
  const prim = () => {
    if (t[i] === "("){ i++; const v = expr(); if (t[i] !== ")") throw 0; i++; return v; }
    if (t[i] === "√"){ i++; return Math.sqrt(unary()); }
    return num();
  };
  const unary = () => { if (t[i] === "-"){ i++; return -unary(); } if (t[i] === "+"){ i++; return unary(); } return prim(); };
  const pow = () => { const b = unary(); if (t[i] === "^"){ i++; return Math.pow(b, pow()); } return b; };
  const term = () => { let v = pow(); while ("*/%".includes(t[i]) && t[i]){ const o = t[i++], r = pow(); v = o === "*" ? v * r : o === "/" ? v / r : v % r; } return v; };
  const expr = () => { let v = term(); while ((t[i] === "+" || t[i] === "-")){ const o = t[i++], r = term(); v = o === "+" ? v + r : v - r; } return v; };
  const v = expr(); if (i !== t.length || !isFinite(v)) throw 0;
  return v;
}
function hashNum(str){ let h = 2166136261; for (const ch of str) h = Math.imul(h ^ ch.codePointAt(0), 16777619); return h >>> 0; }
function botReply(text, who){
  const t = text.toLocaleLowerCase("tr").replace(/@(kaymak)?bot/g, "").trim();
  if (/selam|merhaba|sa\b|günaydın|iyi akşamlar|hey/.test(t)) return pick(["Selam " + who + "!", "Merhaba " + who + ", hoş geldin!", "Selam! Bugün nasılsın?"]);
  if (/nasılsın|naber|ne haber|iyi misin/.test(t)) return pick(["İyiyim, devrelerim tıkır tıkır çalışıyor. Sen nasılsın?", "Harikayım! Bir zar atalım mı? /zar", "Biraz uykuluyum ama iyiyim."]);
  if (/kimsin|adın ne|sen ne/.test(t)) return "Ben KaymakBot, bu odanın eğlence botuyum. Ne yapabildiğimi görmek için /info yaz.";
  if (/saat kaç|saat/.test(t)) return "Saat " + new Date().toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) + ".";
  if (/teşekkür|sağ ol|eyvallah|tşk/.test(t)) return pick(["Rica ederim!", "Ne demek, her zaman!", "Benim için zevkti."]);
  if (/seviyorum|aşkım|canım/.test(t)) return pick(["Ben de seni seviyorum ama ben bir botum, kalbim yok, işlemcim var.", "Ah, utandım."]);
  if (/sıkıldım|canım sıkkın/.test(t)) return pick(["Hadi bir oyun oynayalım: /xox ya da /tahmin", "Bir bilmece sorayım mı? /bilmece yaz.", "Sayı tutuyorum, tahmin et: /tahmin"]);
  if (/ne yapabilirsin|yardım|komut/.test(t)) return "Oyunlar, bilmeceler, kura, hesap makinesi ve daha fazlası. Hepsini görmek için /info yaz.";
  if (/\?$/.test(t)) return pick(["Bence evet.", "Hmm, emin değilim.", "Kesinlikle hayır!", "Bunu 8 topa sor: /8top", "Bunu düşünmem lazım…"]);
  return pick(["Anladım!", "İlginç, devam et.", "Hmm.", "Bunu not ettim.", "Sana katılıyorum " + who + "."]);
}
let tahmin = null;   // bu cihazda başlatılan sayı tahmin oyunu
function tahminGuess(who, n){
  if (!tahmin || !Number.isInteger(n)) return;
  tahmin.tries++;
  const g = tahmin;
  botLater(() => {
    if (n === g.secret){ botShare([[who + " bildi! Sayı "], [String(g.secret), 1], [" idi. Toplam " + g.tries + " tahmin yapıldı."]], "konfeti"); tahmin = null; }
    else botShare([[who + ": " + n + ". Sayı "], [n < g.secret ? "daha büyük" : "daha küçük", 1]]);
  }, true);
}
function runMoreCommands(cmd, arg){
  const later = fn => { botLater(fn, true); return true; };
  if (cmd === "/tkm"){
    const map = { taş: "Taş", tas: "Taş", kağıt: "Kağıt", kagit: "Kağıt", makas: "Makas" };
    const k = Object.keys(map).find(x => arg.toLocaleLowerCase("tr").startsWith(x));
    if (!k){ botSay("Kullanım: /tkm taş, /tkm kağıt ya da /tkm makas"); return true; }
    const me = map[k], bot = pick(["Taş", "Kağıt", "Makas"]);
    const beats = { "Taş": "Makas", "Kağıt": "Taş", "Makas": "Kağıt" };
    const res = me === bot ? "Berabere!" : beats[me] === bot ? nick + " kazandı!" : "KaymakBot kazandı!";
    return later(() => botShare([[nick + ": " + me + "\nKaymakBot: " + bot + "\n"], [res, 1]]));
  }
  if (cmd === "/kura"){
    const opts = arg.split(/[,;\n]| veya | ya da /).map(x => x.trim()).filter(Boolean).slice(0, 30);
    if (opts.length < 2){ botSay("Kullanım: /kura pizza, döner, lahmacun"); return true; }
    return later(() => botShare([["Kura çekildi (" + opts.length + " seçenek): "], [pick(opts), 1]]));
  }
  if (cmd === "/takım" || cmd === "/takim"){
    const m = /^(\d+)\s+(.*)$/.exec(arg); const n = m ? Math.min(10, Math.max(2, parseInt(m[1], 10))) : 2;
    const names = (m ? m[2] : arg).split(/[,;\n]/).map(x => x.trim()).filter(Boolean).slice(0, 40);
    if (names.length < 2){ botSay("Kullanım: /takım 2 Kaymak1, Kaymak2, Kaymak3, Kaymak4"); return true; }
    for (let i = names.length - 1; i > 0; i--){ const j = Math.floor(Math.random() * (i + 1)); [names[i], names[j]] = [names[j], names[i]]; }
    const teams = Array.from({ length: n }, () => []); names.forEach((x, i) => teams[i % n].push(x));
    return later(() => botShare([["Takımlar:\n"], ...teams.flatMap((tm, i) => [["Takım " + (i + 1) + ": ", 1], [tm.join(", ") + (i < n - 1 ? "\n" : "")]])]));
  }
  if (cmd === "/hesap"){
    let v; try { v = calc(arg); } catch(e){ botSay("Bunu hesaplayamadım. Örnek: /hesap 12*(3+4) ya da /hesap 2^10"); return true; }
    const out = Math.abs(v) >= 1e15 ? v.toExponential(6) : (+v.toPrecision(12)).toLocaleString("tr-TR", { maximumFractionDigits: 10 });
    return later(() => botShare([[arg.slice(0, 80) + " = "], [out, 1]]));
  }
  if (cmd === "/bilmece"){
    const [q, a] = pick(BILMECE);
    later(() => botShare([["Bilmece: "], [q, 1], ["\nCevap 15 saniye sonra…"]]));
    setTimeout(() => botLater(() => botShare([["Bilmecenin cevabı: "], [a, 1]]), true), 16000);
    return true;
  }
  if (cmd === "/kim"){
    const people = [nick, ...[...online.values()].map(u => u.nick)].filter((x, i, a) => a.indexOf(x) === i);
    return later(() => botShare([[(arg ? "Kim " + arg.replace(/\?+$/, "") + "?" : "Seçilen kişi:") + " "], [pick(people), 1]]));
  }
  if (cmd === "/doğruluk" || cmd === "/dogruluk") return later(() => botShare([[nick + " için doğruluk sorusu: "], [pick(DOGRULUK), 1]]));
  if (cmd === "/cesaret") return later(() => botShare([[nick + " için cesaret görevi: "], [pick(CESARET), 1]]));
  if (cmd === "/kelime") return later(() => botShare([["Kelimen: "], [pick(KELIME), 1], ["\nÇiz ya da anlat, diğerleri tahmin etsin!"]]));
  if (cmd === "/şans" || cmd === "/sans"){
    const d = new Date(), i = hashNum(meId() + d.toDateString()) % SANS.length, stars = 1 + hashNum(d.toDateString() + nick) % 5;
    return later(() => botShare([[nick + " için bugünün şansı: 5 üzerinden " + stars + "\n"], [SANS[i], 1]]));
  }
  if (cmd === "/burç" || cmd === "/burc"){
    const b = arg.toLocaleLowerCase("tr").trim();
    if (!BURC[b]){ botSay("Kullanım: /burç aslan (" + Object.keys(BURC).join(", ") + ")"); return true; }
    return later(() => botShare([[b[0].toLocaleUpperCase("tr") + b.slice(1) + ": "], [BURC[b], 1], ["\nEğlence amaçlıdır."]]));
  }
  if (cmd === "/tahmin"){
    const n = parseInt(arg, 10);
    if (!arg){
      if (tahmin){ botSay("Zaten bir oyun açık: 1 ile 100 arasında bir sayı tuttum. /tahmin 50 gibi yaz."); return true; }
      tahmin = { secret: 1 + Math.floor(Math.random() * 100), tries: 0 };
      return later(() => botShare([[nick + " bir sayı tahmin oyunu başlattı! 1 ile 100 arasında bir sayı tuttum.\nTahmin etmek için yaz: "], ["/tahmin 50", 1]]));
    }
    if (tahmin && Number.isInteger(n)) tahminGuess(nick, n);
    return true;
  }
  if (cmd === "/sayaç" || cmd === "/sayac"){
    const sec = Math.min(600, Math.max(3, parseInt(arg, 10) || 10));
    later(() => botShare([[nick + " " + sec + " saniyelik geri sayım başlattı. Bitiş: "], [new Date(Date.now() + sec * 1000).toLocaleTimeString("tr-TR"), 1]]));
    setTimeout(() => { botShare([["Süre doldu!", 1], [" (" + sec + " saniye)"]]); ui("vjoin"); }, sec * 1000 + 900);
    return true;
  }
  if (cmd === "/konfeti") return later(() => botShare([[nick + " konfeti patlattı!"]], "konfeti"));
  if (cmd === "/yağmur" || cmd === "/yagmur"){
    const e = [...arg].find(ch => /\p{Extended_Pictographic}/u.test(ch));
    if (!e){ botSay("Yağdırmak istediğin emojiyi de yaz. Örnek: /yağmur ve ardından bir emoji"); return true; }
    return later(() => botShare([[nick + " " + e + " yağdırıyor!"]], "yagmur:" + e));
  }
  if (cmd === "/istatistik"){
    const list = messages.filter(m => !m.sys && !m.local && !m.cmd), by = {};
    list.forEach(m => { by[m.nick] = (by[m.nick] || 0) + 1; });
    const top = Object.entries(by).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const ph = list.filter(m => m.img || m.imgGone).length, au = list.filter(m => m.aud || m.audGone).length;
    botSay(room + " odası (bu cihazdaki geçmiş)\nToplam mesaj: " + list.length + "\nFotoğraf: " + ph + "\nSesli mesaj: " + au + "\n\n" +
      (top.length ? top.map(([n, c], i) => (i + 1) + "." + " " + n + ": " + c).join("\n") : "Henüz mesaj yok."));
    return true;
  }
  if (cmd === "/zamanla"){
    const r = /^(\d+)\s*(sn|saniye|s|dk|dakika|d|sa|saat)?\s+(.+)$/i.exec(arg);
    if (!r){ botSay("Kullanım: /zamanla 5dk geliyorum"); return true; }
    const n = parseInt(r[1], 10), u = (r[2] || "dk").toLowerCase();
    const ms = n * (u === "sa" || u === "saat" ? 3600000 : u.startsWith("s") ? 1000 : 60000);
    if (!ms || ms > 6 * 3600000){ botSay("En fazla 6 saat sonrasına zamanlayabilirsin."); return true; }
    const txt = r[3].slice(0, 1000);
    botSay("Mesajın " + new Date(Date.now() + ms).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) + " saatinde gönderilecek: \"" + txt + "\"\n(Uygulama o saate kadar açık kalmalı.)");
    setTimeout(() => { if (!client) return; const m = baseMsg(); m.text = txt; sendM(m); }, ms);
    return true;
  }
  return false;
}

// ===== Birlikte izle (YouTube) =====
// Videoyu "host" kontrol eder; durumu (video, saniye, oynuyor mu) herkese yollar, diğerleri kendi oynatıcısını buna eşitler.
// Saat farkı sorun olmasın diye herkes, durumu aldığı ANA göre ilerlemeyi kendisi hesaplar.
const W = { vid: "", title: "", host: "", hostNick: "", playing: false, pos: 0, rate: 1, seen: 0, q: [], joined: false, min: false, reqs: new Map() };
let ytApi = null, yt = null, ytReady = false, wTick = null, wBeat = 0, wReactAt = new Map(), wPlayerVid = "";
const W_STALE = 16000;      // host bu kadar süre ses vermezse kontrol başkasına geçebilir
const W_REACTS = ["😂", "❤️", "🔥", "👏", "😮", "😢"];
function isHost(){ return !!W.vid && W.host === meId(); }
function hostStale(){ return !!W.vid && !isHost() && Date.now() - W.seen > W_STALE; }
function wExpected(){ return W.playing ? W.pos + (Date.now() - W.seen) / 1000 * W.rate : W.pos; }
function ytThumb(v){ return "https://i.ytimg.com/vi/" + v + "/mqdefault.jpg"; }
const ytTitles = new Map();
async function ytTitle(v){
  if (ytTitles.has(v)) return ytTitles.get(v);
  try {
    const r = await fetch("https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + v), { referrerPolicy: "no-referrer", credentials: "omit" });
    const j = r.ok ? await r.json() : null, t = j && typeof j.title === "string" ? j.title.slice(0, 120) : "";
    ytTitles.set(v, t); return t;
  } catch(e){ return ""; }
}
function loadYT(){
  if (ytApi) return ytApi;
  ytApi = new Promise((ok, no) => {
    if (window.YT && window.YT.Player) return ok();
    const prev = window.onYouTubeIframeAPIReady;
    window.onYouTubeIframeAPIReady = () => { if (typeof prev === "function") try { prev(); } catch(e){} ok(); };
    const sc = document.createElement("script"); sc.src = "https://www.youtube.com/iframe_api"; sc.async = true;
    sc.onerror = () => { ytApi = null; no(new Error("yt")); };
    document.head.appendChild(sc);
    setTimeout(() => { if (!(window.YT && window.YT.Player)){ ytApi = null; no(new Error("zaman aşımı")); } }, 20000);
  });
  return ytApi;
}
function wSend(extra){
  pub("watch", Object.assign({ a: "st", pid: meId(), nick, vid: W.vid, title: W.title, playing: W.playing, pos: Math.max(0, +wExpected().toFixed(2)), rate: W.rate,
    host: W.host, hn: W.hostNick, q: W.q.slice(0, 20) }, extra || {}));
  wBeat = Date.now();
}
function destroyPlayer(){
  if (yt){ try { yt.destroy(); } catch(e){} }
  yt = null; ytReady = false; wPlayerVid = "";
  const pl = $("wPlayer"), old = $("wFrame"); if (old) old.remove();
  const f = document.createElement("div"); f.id = "wFrame"; pl.insertBefore(f, pl.firstChild);
}
// host kontrolleri görür ve kullanır; izleyenlerde kontroller kapalıdır
let playerIsHost = null;
async function ensurePlayer(){
  if (yt && playerIsHost === isHost()) return yt;
  destroyPlayer();
  try { await loadYT(); } catch(e){ snack("YouTube oynatıcısı yüklenemedi. İnternet bağlantını kontrol et."); ui("err"); W.joined = false; renderWatch(); return null; }
  playerIsHost = isHost();
  return new Promise(ok => {
    yt = new YT.Player("wFrame", {
      host: "https://www.youtube-nocookie.com", videoId: W.vid, width: "100%", height: "100%",
      playerVars: { autoplay: 1, controls: playerIsHost ? 1 : 0, disablekb: playerIsHost ? 0 : 1, rel: 0, playsinline: 1, modestbranding: 1, iv_load_policy: 3, start: Math.floor(wExpected()) },
      events: {
        onReady: () => { ytReady = true; wPlayerVid = W.vid; wSync(true); ok(yt); },
        onStateChange: wOnState,
        onError: e => { if (isHost()){ snack("Bu video oynatılamıyor (yerleştirmeye kapalı olabilir). Sıradakine geçiliyor."); ui("err"); wNext(); } }
      }
    });
  });
}
function wOnState(e){
  if (!ytReady) return;
  const S = YT.PlayerState;
  if (isHost()){
    if (e.data === S.PLAYING || e.data === S.PAUSED){
      W.playing = e.data === S.PLAYING; W.pos = yt.getCurrentTime() || 0; W.seen = Date.now(); W.rate = yt.getPlaybackRate() || 1;
      if (!W.title){ const t = (yt.getVideoData() || {}).title; if (t){ W.title = t.slice(0, 120); renderWatch(); } }
      wSend();
    } else if (e.data === S.ENDED){ if (W.q.length) wNext(); else { W.playing = false; W.pos = yt.getDuration() || W.pos; W.seen = Date.now(); wSend(); } }
  } else if (W.joined && e.data === S.PAUSED && W.playing){
    // izleyende video kendiliğinden durduysa (ör. tarayıcı engelledi) yeniden başlat
    setTimeout(() => { if (W.playing && ytReady && yt.getPlayerState() === S.PAUSED) yt.playVideo(); }, 400);
  }
}
// izleyenin oynatıcısını host'un durumuna eşitle
function wSync(force){
  if (!yt || !ytReady || !W.vid) return;
  const S = YT.PlayerState, want = wExpected();
  if (wPlayerVid !== W.vid){ wPlayerVid = W.vid; if (W.playing) yt.loadVideoById({ videoId: W.vid, startSeconds: want }); else yt.cueVideoById({ videoId: W.vid, startSeconds: want }); return; }
  if (isHost()) return;
  const st = yt.getPlayerState(), cur = yt.getCurrentTime() || 0;
  if (Math.abs((yt.getPlaybackRate() || 1) - W.rate) > .01) try { yt.setPlaybackRate(W.rate); } catch(e){}
  if (W.playing){
    if (force || Math.abs(cur - want) > 1.6) yt.seekTo(want, true);
    if (st !== S.PLAYING && st !== S.BUFFERING) yt.playVideo();
  } else {
    if (st === S.PLAYING || st === S.BUFFERING) yt.pauseVideo();
    if (force || Math.abs(cur - want) > .8) yt.seekTo(want, true);
  }
}
function wLoop(){
  if (!W.vid){ clearInterval(wTick); wTick = null; return; }
  if (isHost() && yt && ytReady){
    const cur = yt.getCurrentTime() || 0;
    // host ileri ya da geri sardıysa hemen bildir
    if (wPlayerVid === W.vid && Math.abs(cur - wExpected()) > 1.5){ W.pos = cur; W.seen = Date.now(); wSend(); }
    const r = yt.getPlaybackRate() || 1; if (r !== W.rate){ W.pos = cur; W.seen = Date.now(); W.rate = r; wSend(); }
  }
  if (isHost() && Date.now() - wBeat > 5000) wSend();          // yeni gelenler ve kayıplar için düzenli durum
  if (!isHost() && W.joined) wSync(false);
  renderWatchMeta();
}
function startLoop(){ if (!wTick) wTick = setInterval(wLoop, 1000); }
// izlemeyi başlat ya da (biri zaten kontrol ediyorsa) sıraya ekle
async function startWatch(vid){
  if (!client || !client.connected){ snack("Bağlantı yok. Biraz sonra tekrar dene."); ui("err"); return; }
  $("watchScrim").classList.remove("show"); $("addScrim").classList.remove("show");
  if (W.vid && !isHost() && !hostStale()){
    const title = await ytTitle(vid);
    pub("watch", { a: "q", pid: meId(), nick, vid, title });
    snack("Video sıraya eklendi. " + W.hostNick + " sırası gelince oynatacak."); ui("send"); return;
  }
  if (isHost()){ W.vid = vid; W.title = ""; W.pos = 0; W.seen = Date.now(); W.playing = true; }
  else Object.assign(W, { vid, title: "", host: meId(), hostNick: nick, playing: true, pos: 0, rate: 1, seen: Date.now(), q: W.q || [] });
  W.joined = true; W.min = false; if (padsOpen){ padsOpen = false; renderVoice(); }
  ytTitle(vid).then(t => { if (W.vid === vid && t && !W.title){ W.title = t; renderWatch(); wSend(); } });
  renderWatch(); startLoop(); wSend({ start: 1 });
  await ensurePlayer(); wSync(true); ui("send");
}
function wNext(){
  if (!isHost()) return;
  const n = W.q.shift();
  if (!n){ snack("Sırada video yok."); return; }
  W.vid = n.vid; W.title = n.title || ""; W.pos = 0; W.seen = Date.now(); W.playing = true;
  if (!W.title) ytTitle(n.vid).then(t => { if (W.vid === n.vid && t){ W.title = t; renderWatch(); wSend(); } });
  wSync(true); renderWatch(); wSend({ start: 1 });
}
function wEnd(){
  if (!isHost()) return;
  pub("watch", { a: "end", pid: meId(), nick });
  closeWatch(); addSys("Birlikte izlemeyi bitirdin.");
}
function closeWatch(){
  destroyPlayer(); playerIsHost = null;
  Object.assign(W, { vid: "", title: "", host: "", hostNick: "", playing: false, pos: 0, q: [], joined: false });
  W.reqs.clear(); renderWatch();
}
function wGiveTo(pid, n){
  if (!isHost()) return;
  pub("watch", { a: "give", pid: meId(), nick, to: pid, tn: n, pos: +wExpected().toFixed(2), playing: W.playing });
  W.host = pid; W.hostNick = n; W.seen = Date.now(); W.reqs.delete(pid);
  $("wGive").classList.add("hidden");
  if (W.joined) ensurePlayer();     // kontroller kapansın
  renderWatch(); snack("Kontrol " + n + " kişisine geçti."); ui("tap");
}
function watchLeave(){
  if (!isHost()) return;
  const other = [...online.values()].find(u => u.pid && u.pid !== meId());
  if (other) wGiveTo(other.pid, other.nick); else pub("watch", { a: "end", pid: meId(), nick });
  closeWatch();
}
function floatReact(e){
  const f = $("wFloat"); if (!f || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  if (!RX_AD[e]) return;
  const sp = document.createElement("span"); sp.textContent = e; sp.style.left = (8 + Math.random() * 80) + "%";
  f.appendChild(sp); setTimeout(() => sp.remove(), 2700);
}
function handleWatch(d){
  if (!d || typeof d.a !== "string" || typeof d.pid !== "string") return;
  const mine = d.pid === meId(), n = String(d.nick || "?").slice(0, 20), okVid = v => typeof v === "string" && /^[\w-]{11}$/.test(v);
  if (d.a === "st"){
    if (mine || !okVid(d.vid) || d.host !== d.pid) return;
    // sadece mevcut host, ya da izleme yokken / host kaybolmuşken biri yeni başlatabilir
    if (W.vid && W.host && W.host !== d.pid && !hostStale()){
      if (!(isHost() && d.start && d.pid < meId())) return;   // ikisi aynı anda başlattıysa kimliği küçük olan kazanır
    }
    const fresh = !W.vid || W.host !== d.pid, newVid = W.vid !== d.vid;
    const wasHost = isHost();
    W.vid = d.vid; W.title = typeof d.title === "string" ? d.title.slice(0, 120) : ""; W.host = d.pid; W.hostNick = n;
    W.playing = !!d.playing; W.pos = Math.max(0, Number(d.pos) || 0); W.rate = Math.min(2, Math.max(.25, Number(d.rate) || 1)); W.seen = Date.now();
    W.q = Array.isArray(d.q) ? d.q.filter(x => x && okVid(x.vid)).slice(0, 20).map(x => ({ vid: x.vid, title: String(x.title || "").slice(0, 120), by: String(x.by || "").slice(0, 20) })) : [];
    if (fresh && d.start && !wasHost) { addSys(n + " birlikte izlemeyi başlattı" + (W.title ? ": " + W.title : "") + ". Katılmak için videonun üstündeki düğmeye dokun."); ui("peerIn"); }
    else if (newVid && d.start) addSys("Şimdi oynuyor: " + (W.title || "yeni video"));
    if (wasHost && W.joined) ensurePlayer();
    startLoop(); renderWatch();
    if (W.joined) wSync(newVid);
  }
  else if (d.a === "end"){ if (d.pid !== W.host) return; closeWatch(); addSys(n + " birlikte izlemeyi bitirdi."); }
  else if (d.a === "give"){
    if (d.pid !== W.host || typeof d.to !== "string") return;
    W.host = d.to; W.hostNick = String(d.tn || "?").slice(0, 20); W.seen = Date.now();
    if (typeof d.pos === "number"){ W.pos = d.pos; W.playing = !!d.playing; }
    if (d.to === meId()){ snack("Videonun kontrolü artık sende."); ui("vjoin"); if (W.joined) ensurePlayer(); wSend(); }
    else if (W.joined && playerIsHost) ensurePlayer();
    renderWatch();
  }
  else if (d.a === "claim"){
    if (!W.vid || mine || !(Date.now() - W.seen > W_STALE)) return;
    W.host = d.pid; W.hostNick = n; W.seen = Date.now();
    addSys("Videonun kontrolünü " + n + " aldı."); renderWatch();
  }
  else if (d.a === "q"){
    if (!isHost() || !okVid(d.vid) || W.q.length >= 20) return;
    W.q.push({ vid: d.vid, title: String(d.title || "").slice(0, 120), by: n });
    snack(n + " sıraya video ekledi."); renderWatch(); wSend();
  }
  else if (d.a === "req"){
    if (!isHost() || mine) return;
    W.reqs.set(d.pid, n); renderWatch(); ui("peerIn");
  }
  else if (d.a === "react"){
    if (!W.vid || !W_REACTS.includes(d.e)) return;
    const t = Date.now(); if (t - (wReactAt.get(d.pid) || 0) < 350) return; wReactAt.set(d.pid, t);
    floatReact(d.e);
  }
  else if (d.a === "hello"){ if (isHost() && !mine) setTimeout(() => wSend(), 300 + Math.random() * 500); }
}
function renderWatchMeta(){
  if (!W.vid) return;
  $("wHost").textContent = (isHost() ? "Kontrol sende" : W.hostNick + " kontrol ediyor") + (hostStale() ? ", bağlantısı koptu" : "") + (W.q.length ? ", sırada " + W.q.length + " video var" : "");
  const stale = hostStale(), btn = document.getElementById("wClaim");
  if (stale !== !!btn) renderWatch();
}
function wBtn(icon, text, fn, id){
  const b = document.createElement("button"); b.type = "button"; b.className = "btn tonal small"; if (id) b.id = id;
  b.append(iconEl(icon), document.createTextNode(text)); b.onclick = e => { e.stopPropagation(); fn(); }; return b;
}
function renderWatch(){
  const box = $("watch"); if (!box) return;
  box.classList.toggle("show", !!W.vid);
  if (!W.vid){ $("wGive").classList.add("hidden"); return; }
  box.classList.toggle("host", isHost()); box.classList.toggle("joined", W.joined); box.classList.toggle("min", W.min);
  $("wTitle").textContent = W.title || "Birlikte izle";
  setIcon($("wMin"), W.min ? "keyboard_arrow_down" : "keyboard_arrow_up");
  $("wMin").title = W.min ? "Büyüt" : "Küçült";
  $("wThumb").onerror = () => $("wThumb").classList.add("hidden"); $("wThumb").onload = () => $("wThumb").classList.remove("hidden"); if ($("wThumb").src !== ytThumb(W.vid)) $("wThumb").src = ytThumb(W.vid);
  // kontrol istekleri
  const note = $("wNote"); note.innerHTML = ""; note.classList.add("hidden");
  if (isHost() && W.reqs.size){
    const [pid, rn] = [...W.reqs.entries()][0];
    const t = document.createElement("span"); t.textContent = rn + " videonun kontrolünü istiyor.";
    note.append(t, wBtn("swap_horiz", "Ver", () => wGiveTo(pid, rn)), wBtn("close", "Hayır", () => { W.reqs.delete(pid); renderWatch(); }));
    note.classList.remove("hidden");
  }
  // tepkiler
  const rx = $("wReacts"); if (!rx.childElementCount) W_REACTS.forEach(e => {
    const b = document.createElement("button"); b.type = "button"; b.textContent = e; b.title = RX_AD[e]; b.setAttribute("aria-label", RX_AD[e]);
    b.onclick = () => { const t = Date.now(); if (t - (wReactAt.get(meId()) || 0) < 350) return; wReactAt.set(meId(), t); floatReact(e); pub("watch", { a: "react", pid: meId(), nick, e }); };
    rx.appendChild(b);
  });
  // düğmeler
  const act = $("wAct"); act.innerHTML = "";
  if (isHost()){
    act.append(wBtn("playlist_add", "Video", openWatchSheet));
    if (W.q.length) act.append(wBtn("skip_next", "Sıradaki", wNext));
    act.append(wBtn("swap_horiz", "Devret", () => { renderGive(); $("wGive").classList.toggle("hidden"); }));
    act.append(wBtn("stop_circle", "Bitir", wEnd));
  } else {
    act.append(wBtn("playlist_add", "Sıraya ekle", openWatchSheet));
    if (W.joined) act.append(wBtn("sync", "Eşitle", () => { wSync(true); snack("Video " + W.hostNick + " ile eşitlendi."); }));
    if (hostStale()) act.append(wBtn("swap_horiz", "Kontrolü al", () => {
      Object.assign(W, { host: meId(), hostNick: nick, seen: Date.now() }); pub("watch", { a: "claim", pid: meId(), nick });
      if (W.joined) ensurePlayer(); wSend(); renderWatch(); snack("Videonun kontrolü artık sende.");
    }, "wClaim"));
    else act.append(wBtn("swap_horiz", "Kontrolü iste", () => { pub("watch", { a: "req", pid: meId(), nick }); snack(W.hostNick + " kişisine istek gönderildi."); ui("send"); }));
    if (W.joined) act.append(wBtn("close", "Ayrıl", () => { W.joined = false; destroyPlayer(); playerIsHost = null; renderWatch(); }));
  }
  // sıra
  const qb = $("wQueue"); qb.innerHTML = "";
  if (W.q.length){
    const h = document.createElement("small"); h.textContent = "Sıradakiler"; qb.appendChild(h);
    W.q.forEach((it, i) => {
      const r = document.createElement("div"); r.className = "wq";
      const im = document.createElement("img"); im.src = ytThumb(it.vid); im.alt = ""; im.loading = "lazy";
      const tt = document.createElement("span"); tt.textContent = it.title || "YouTube videosu";
      if (it.by){ const sm = document.createElement("small"); sm.textContent = it.by + " ekledi"; tt.appendChild(sm); }
      r.append(im, tt);
      if (isHost()){
        const up = document.createElement("button"); up.type = "button"; up.className = "ib"; up.title = "Şimdi oynat"; up.appendChild(iconEl("play_arrow-fill"));
        up.onclick = () => { W.q.splice(i, 1); W.q.unshift(it); wNext(); };
        const rm = document.createElement("button"); rm.type = "button"; rm.className = "ib"; rm.title = "Sıradan çıkar"; rm.appendChild(iconEl("close"));
        rm.onclick = () => { W.q.splice(i, 1); renderWatch(); wSend(); };
        r.append(up, rm);
      }
      qb.appendChild(r);
    });
  }
  renderWatchMeta();
}
function renderGive(){
  const g = $("wGive"); g.innerHTML = "";
  const ppl = [...online.values()].filter(u => u.pid && u.pid !== meId());
  if (!ppl.length){ const t = document.createElement("small"); t.textContent = "Odada kontrolü verebileceğin kimse yok."; g.appendChild(t); return; }
  ppl.forEach(u => g.appendChild(wBtn("swap_horiz", u.nick, () => wGiveTo(u.pid, u.nick))));
}
function openWatchSheet(){
  $("addScrim").classList.remove("show");
  const queue = W.vid && !isHost() && !hostStale();
  $("watchHint").textContent = queue ? W.hostNick + " şu an kontrol ediyor. Eklediğin video sıraya girer."
    : isHost() ? "Yeni bir YouTube bağlantısı yapıştır. Şimdi oynatmak ya da sıraya eklemek için seç."
    : "Bir YouTube bağlantısı yapıştır. Video odadaki herkeste aynı anda oynar, kontrol sende olur.";
  $("watchGoText").textContent = queue ? "Sıraya ekle" : isHost() ? "Şimdi oynat" : "Birlikte izlemeye başla";
  $("watchQueue") && $("watchQueue").classList.toggle("hidden", !isHost());
  $("watchIn").value = ""; $("watchScrim").classList.add("show"); setTimeout(() => $("watchIn").focus(), 60);
}

// --- XOX
var LINES = [[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]];
function xoxWin(b){ for (const l of LINES) if (b[l[0]] !== "-" && b[l[0]] === b[l[1]] && b[l[1]] === b[l[2]]) return l; return null; }
function xoxTurn(b){ const nx = [...b].filter(c => c === "X").length, no = [...b].filter(c => c === "O").length; return nx === no ? "X" : "O"; }
function renderGame(m){
  const g = m.game, w = document.createElement("div");
  const win = xoxWin(g.b), full = !g.b.includes("-"), turn = xoxTurn(g.b);
  const who = document.createElement("div"); who.className = "xst"; who.textContent = (g.xn || "?") + " bir XOX oyunu başlattı"; w.appendChild(who);
  const st = document.createElement("div"); st.className = "xst";
  st.textContent = win ? (g.b[win[0]] === "X" ? g.xn : g.on) + " kazandı!" : full ? "Berabere"
    : turn === "O" && !g.on ? "Rakip bekleniyor. İlk dokunan O olur." : "Sıra: " + (turn === "X" ? g.xn : g.on) + " (" + turn + ")";
  const bd = document.createElement("div"); bd.className = "xox";
  [...g.b].forEach((c, i) => {
    const bt = document.createElement("button"); bt.type = "button"; bt.setAttribute("aria-label", c === "-" ? "Boş" : c);
    if (c !== "-") bt.innerHTML = '<svg viewBox="0 0 32 32" class="' + c.toLowerCase() + '" fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="round">' + (c === "X" ? '<path d="M6 6l20 20M26 6L6 26"/>' : '<circle cx="16" cy="16" r="10.5"/>') + "</svg>";
    if (win && win.includes(i)) bt.classList.add("win");
    bt.onclick = e => { e.stopPropagation(); tryMove(m, i); };
    bd.appendChild(bt);
  });
  w.append(st, bd);
  if (win || full){
    const again = document.createElement("button"); again.type = "button"; again.className = "btn tonal small"; again.textContent = "Rövanş";
    again.onclick = e => { e.stopPropagation(); newXox(); }; w.appendChild(again);
  }
  return w;
}
function moveOk(g, pid, i){
  if (!/^[0-8]$/.test(String(i)) || g.b[i] !== "-" || xoxWin(g.b)) return "";
  const turn = xoxTurn(g.b);
  if (turn === "X") return pid === g.x ? "X" : "";
  if (pid === g.x) return "";
  if (!g.o || g.o === pid) return "O";
  return "";
}
function tryMove(m, i){
  const mark = moveOk(m.game, meId(), i);
  if (!mark){ snack(xoxWin(m.game.b) || !m.game.b.includes("-") ? "Oyun bitti. Rövanş'a dokunabilirsin." : "Şu an senin sıran değil."); return; }
  const d = { mid: m.id, pid: meId(), nick, i }; applyMove(d); pub("move", d);
}
function applyMove(d){
  const m = messages.find(x => x.id === d.mid); if (!m || !m.game || typeof d.pid !== "string") return;
  const g = m.game, mark = moveOk(g, d.pid, d.i); if (!mark) return;
  if (mark === "O" && !g.o){ g.o = d.pid; g.on = String(d.nick || "?").slice(0, 20); }
  g.b = g.b.slice(0, d.i) + mark + g.b.slice(d.i + 1);
  saveHistory(); updateRow(m);
  const w = xoxWin(g.b);
  if (w){ const winner = g.b[w[0]] === "X" ? g.x : g.o; if (winner === meId()){ ui("vjoin"); confetti(); } else if (g.x === meId() || g.o === meId()) ui("err"); }
  else ui("tap");
}
function newXox(){ const m = baseMsg(); m.game = { b: "---------", x: meId(), xn: nick, o: "", on: "" }; sendM(m); }
$("addXox").onclick = () => { $("addScrim").classList.remove("show"); newXox(); };

// --- çizim
var drawCol = "#222222", drawW = 6, drawing = false, lastPt = null;
(function(){
  const cols = ["#222222", "#e63946", "#f4a261", "#2a9d8f", "#457b9d", "#9b5de5", "#ffffff"];
  cols.forEach((c, i) => {
    const b = document.createElement("button"); b.type = "button"; b.className = "dcol" + (i ? "" : " sel"); b.style.background = c; b.title = i === cols.length - 1 ? "Silgi" : "Renk";
    if (c === "#ffffff") b.style.boxShadow = "inset 0 0 0 1px #999";
    b.onclick = () => { drawCol = c; document.querySelectorAll(".dcol").forEach(x => x.classList.toggle("sel", x === b)); };
    $("dtools").appendChild(b);
  });
  const sz = document.createElement("input"); sz.type = "range"; sz.min = 2; sz.max = 30; sz.value = 6; sz.style.maxWidth = "120px"; sz.setAttribute("aria-label", "Kalem kalınlığı");
  sz.oninput = () => drawW = Number(sz.value); $("dtools").appendChild(sz);
  const c = $("drawC"), x = c.getContext("2d");
  const clear = () => { x.fillStyle = "#fff"; x.fillRect(0, 0, c.width, c.height); };
  clear();
  const pt = e => { const r = c.getBoundingClientRect(); return [(e.clientX - r.left) * c.width / r.width, (e.clientY - r.top) * c.height / r.height]; };
  c.addEventListener("pointerdown", e => { drawing = true; lastPt = pt(e); c.setPointerCapture(e.pointerId); x.fillStyle = drawCol; x.beginPath(); x.arc(lastPt[0], lastPt[1], drawW / 2, 0, 7); x.fill(); });
  c.addEventListener("pointermove", e => {
    if (!drawing) return; const p = pt(e);
    x.strokeStyle = drawCol; x.lineWidth = drawW; x.lineCap = "round"; x.lineJoin = "round";
    x.beginPath(); x.moveTo(lastPt[0], lastPt[1]); x.lineTo(p[0], p[1]); x.stroke(); lastPt = p;
  });
  ["pointerup", "pointercancel", "pointerleave"].forEach(ev => c.addEventListener(ev, () => drawing = false));
  $("drawClear").onclick = clear;
  $("drawSend").onclick = () => { const m = baseMsg(); m.img = c.toDataURL("image/jpeg", .85); $("drawScrim").classList.remove("show"); sendM(m); clear(); };
})();
$("addDraw").onclick = () => { $("addScrim").classList.remove("show"); $("drawScrim").classList.add("show"); };

// --- arama: süre, kalite, bas-konuş, gürültü engelleme, kamera
function micOn(){ return !(muted || deafened) && (!prefs.ptt || pttDown); }
function applyMic(){ setMicEnabled(); }
function startCallTimer(){ stopCallTimer(); callStart = Date.now(); callQual = ""; callTimer = setInterval(tickCall, 1000); tickCall(); }
function stopCallTimer(){ clearInterval(callTimer); callTimer = null; const ci = $("callInfo"); if (ci) ci.textContent = ""; }
async function tickCall(){
  if (!inVoice){ stopCallTimer(); return; }
  const sec = Math.floor((Date.now() - callStart) / 1000);
  if (sec % 3 === 0){
    let rtt = null;
    for (const p of peers.values()){
      try { const st = await p.pc.getStats(); st.forEach(r => { if (r.type === "candidate-pair" && r.state === "succeeded" && r.currentRoundTripTime != null) rtt = Math.max(rtt || 0, r.currentRoundTripTime * 1000); }); } catch(e){}
    }
    callQual = rtt == null ? (peers.size ? "bağlanıyor" : "kimse yok") : (rtt < 150 ? "bağlantı iyi" : rtt < 350 ? "bağlantı orta" : "bağlantı zayıf");
  }
  const ci = $("callInfo"); if (ci) ci.textContent = fmtDur(sec) + (callQual ? ", " + callQual : "") + (prefs.ptt ? (pttDown ? ". Konuşuyorsun" : ". Konuşmak için boşluğa basılı tut") : "");
}
document.addEventListener("keydown", e => {
  if (!prefs.ptt || !inVoice || e.code !== "Space" || e.repeat || typingTarget(e)) return;
  e.preventDefault(); pttDown = true; applyMic(); tickCall();
});
document.addEventListener("keyup", e => { if (e.code === "Space" && pttDown){ pttDown = false; applyMic(); tickCall(); } });
window.addEventListener("blur", () => { if (pttDown){ pttDown = false; applyMic(); } });
async function startCam(){
  if (!inVoice || camStream) return;
  if (screenStream) stopShare(true);
  try { camStream = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: "user" }, audio: false }); }
  catch(e){ camStream = null; snack("Kamera açılamadı. Kamera iznini kontrol et."); ui("err"); return; }
  showTile(myId, camStream, "Kameran"); const t = document.querySelector('#stage .tile[data-id="' + myId + '"]'); if (t) t.classList.add("mirror");
  pub("voice", myState("ping")); reconnectAll(); ui("vjoin"); renderVoice();
}
function stopCam(silent){
  if (!camStream) return;
  camStream.getTracks().forEach(t => t.stop()); camStream = null; removeTile(myId);
  if (!silent){ pub("voice", myState("ping")); reconnectAll(); ui("vleave"); renderVoice(); }
}
$("camBtn").onclick = () => { if (camStream) stopCam(); else startCam(); };

// --- ayarlar: hakkımda, yazı boyutu, duvar kağıdı, gürültü engelleme, bas-konuş
var WALLS = [["", "Düz"], ["dots", "Noktalı"], ["grid", "Kareli"], ["cizgi", "Çizgili"]];
if (!WALLS.some(w => w[0] === prefs.wall)) prefs.wall = "";
function applyLook(){
  document.documentElement.style.setProperty("--fs", (Number(prefs.fs) || 15.5) + "px");
  const box = $("msgs"); WALLS.forEach(([w]) => { if (w) box.classList.remove("wall-" + w); }); if (prefs.wall) box.classList.add("wall-" + prefs.wall);
}
WALLS.forEach(([w, label]) => {
  const b = document.createElement("button"); b.type = "button"; b.className = "wl"; const kg = document.createElement("i"); if (w) kg.className = "wall-" + w; b.append(kg, label); b.dataset.w = w; b.title = label; b.setAttribute("aria-label", "Duvar kağıdı: " + label);
  b.onclick = () => { prefs.wall = w; savePrefs(); applyLook(); renderLook(); ui("tap"); };
  $("walls").appendChild(b);
});
function renderLook(){
  $("fsSeg").querySelectorAll("button").forEach(b => b.classList.toggle("sel", Number(b.dataset.v) === Number(prefs.fs)));
  $("walls").querySelectorAll(".wl").forEach(b => b.classList.toggle("sel", b.dataset.w === (prefs.wall || "")));
  $("nsSwitch").classList.toggle("on", prefs.ns !== false); $("nsSwitch").setAttribute("aria-checked", prefs.ns !== false);
  $("pttSwitch").classList.toggle("on", !!prefs.ptt); $("pttSwitch").setAttribute("aria-checked", !!prefs.ptt);
  if (document.activeElement !== $("bioIn")) $("bioIn").value = prefs.bio || "";
}
$("fsSeg").querySelectorAll("button").forEach(b => b.onclick = () => { prefs.fs = Number(b.dataset.v); savePrefs(); applyLook(); renderLook(); ui("tap"); });
$("nsSwitch").onclick = () => { prefs.ns = prefs.ns === false; savePrefs(); renderLook(); ui("tap"); if (inVoice) changeMic(prefs.mic); };
$("pttSwitch").onclick = () => { prefs.ptt = !prefs.ptt; savePrefs(); renderLook(); applyMic(); ui("tap"); snack(prefs.ptt ? "Bas-konuş açık. Aramada konuşmak için boşluk tuşuna basılı tut." : "Bas-konuş kapandı."); };
$("bioIn").onchange = () => { prefs.bio = $("bioIn").value.trim().slice(0, 100); savePrefs(); if (client && client.connected) sendPresence(); };
$("setBtn").addEventListener("click", renderLook);
applyLook();

// --- odaya girerken
function onJoinExtras(){
  stars = new Set(lsGet(rk("stars"), []));
  known = new Map(lsGet(rk("members"), []));
  topic = lsGet(rk("topic"), { text: "", t: 0 }); if (typeof topic.text !== "string") topic = { text: "", t: 0 };
  seenBy.clear(); outbox = []; pendingIds.clear(); lastSeenSent = 0; setWhisper(null);
  expIdx = Number(lsGet(rk("exp"), 0)) || 0; if (expIdx >= EXP_MODES.length) expIdx = 0;
  renderExp(); renderTopic(); applyLook();
  try { $("text").value = localStorage.getItem(rk("draft")) || ""; } catch(e){}
  updateCharCnt();
  setTimeout(sendSeenSoon, 2500);
}

// --- sesli mesajın gerçek ses dalgası
const peakCache = new Map();
async function peaksOf(m){
  if (peakCache.has(m.id)) return peakCache.get(m.id);
  const u = unb64(m.aud.split(",")[1]), OC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
  const c = new OC(1, 1, 22050), buf = await new Promise((ok, no) => { const r = c.decodeAudioData(u.buffer, ok, no); if (r && r.then) r.then(ok, no); });
  const d = buf.getChannelData(0), N = 34, st = Math.floor(d.length / N) || 1, out = [];
  for (let i = 0; i < N; i++){ let mx = 0; for (let j = i * st; j < (i + 1) * st && j < d.length; j += 8) mx = Math.max(mx, Math.abs(d[j])); out.push(mx); }
  const top = Math.max(...out, .02), res = out.map(v => Math.max(.1, v / top)); peakCache.set(m.id, res); return res;
}
function paintPeaks(m, bar, fill){
  const draw = p => {
    const g = p.map((v, i) => '<rect x="' + (i * 4 + .5) + '" y="' + (12 - v * 11).toFixed(1) + '" width="2.6" height="' + (v * 22).toFixed(1) + '" rx="1.3"/>').join("");
    const v = cls => { const w = document.createElement("span"); w.innerHTML = '<svg viewBox="0 0 136 24" preserveAspectRatio="none" fill="currentColor" class="' + cls + '" aria-hidden="true">' + g + "</svg>"; return w.firstChild; };
    const over = v("ust"); bar.replaceChildren(v("alt"), fill); fill.replaceChildren(over);
    const fit = () => { over.style.width = bar.clientWidth + "px"; }; requestAnimationFrame(fit); bar.addEventListener("pointerenter", fit); new ResizeObserver(fit).observe(bar);
  };
  draw(peakCache.get(m.id) || Array(34).fill(.14));
  if (!peakCache.has(m.id)) peaksOf(m).then(draw).catch(() => {});
}

// --- telefonda geri tuşu: açık pencere, sonra sohbet, sonra liste; listedeyken uygulamadan çıkar
(function(){
  let depth = 0, skip = 0, t = null;
  const mob = window.matchMedia("(max-width:899px)"), pens = [...document.querySelectorAll(".scrim"), $("lightbox")];
  const sheet = () => pens.some(e => e.classList.contains("show")) || $("members").classList.contains("open");
  const chat = () => !$("chat").classList.contains("hidden");
  const want = () => (sheet() ? 1 : 0) + (chat() ? (mob.matches && !$("side").classList.contains("open") ? 1 : 0) : $("login").dataset.mod === "yeni" ? 1 : 0);
  const sync = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      if (document.documentElement.classList.contains("gecis")) return sync();
      const w = want();
      if (w > depth) while (depth < w){ depth++; history.pushState({ v: depth }, ""); }
      else if (w < depth){ skip++; history.go(w - depth); depth = w; }
    }, 40);
  };
  const ob = new MutationObserver(sync);
  [...pens, $("side"), $("members"), $("chat")].forEach(e => ob.observe(e, { attributes: true, attributeFilter: ["class"] }));
  ob.observe($("login"), { attributes: true, attributeFilter: ["data-mod"] });
  window.addEventListener("popstate", () => {
    if (skip){ skip--; return; }
    depth = Math.max(0, depth - 1);
    if (sheet()){ pens.forEach(e => e.classList.remove("show")); if ($("members").classList.contains("open")){ $("members").classList.remove("open"); $("sideScrim").classList.remove("show"); } }
    else if (chat() && mob.matches && !$("side").classList.contains("open")) $("menuBtn").click();
    else if ($("login").dataset.mod === "yeni") anaEkran();
    sync();
  });
  sync();
})();
