"use strict";
// Calendar: { "2027-01-01": { v: ["23:10", ""], t: 1798800000000 } }
// v: [] = nothing that day, "" = no time given, null = mark removed. t = when it was edited.
// Everything is encrypted with one random data key before it is stored or sent.
// Each password (edit / view) unlocks its own wrapped copy of that key.
const API = "/api/siuuuuu";
const CACHE = "siuuuuu-cache-"; // + role, localStorage: { salt, wrapped, blob }, encrypted
const AUTO_LOCK = 5 * 60_000;
const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, "0");
const iso = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const parse = (s) => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };
const today = () => iso(new Date());

// ---------- Encryption ----------
const enc = new TextEncoder();
const toB64 = (bytes) => { let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s); };
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function derive(password, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const master = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: fromB64(salt), iterations: 600_000 }, base, 256);
  const hkdf = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits", "deriveKey"]);
  const part = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: enc.encode(info) });
  return {
    salt,
    wrapKey: await crypto.subtle.deriveKey(part("encryption"), hkdf, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]),
    token: toB64(await crypto.subtle.deriveBits(part("access"), hkdf, 256)),
  };
}
async function encrypt(key, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(value))));
  const out = new Uint8Array(12 + body.length);
  out.set(iv); out.set(body, 12);
  return toB64(out);
}
const importKey = (raw) => crypto.subtle.importKey("raw", fromB64(raw), "AES-GCM", true, ["encrypt", "decrypt"]);
async function wrap(wrapKey, key) { return encrypt(wrapKey, toB64(await crypto.subtle.exportKey("raw", key))); }
async function unwrap(wrapKey, wrapped) { return importKey(await decrypt(wrapKey, wrapped)); }
async function decrypt(key, blob) {
  const bytes = fromB64(blob);
  const body = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, key, bytes.slice(12));
  return JSON.parse(new TextDecoder().decode(body));
}

// ---------- Device storage ----------
// "Do not ask on this device" keeps the session key in IndexedDB.
function db(mode, run) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("siuuuuu", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("keys");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction("keys", mode);
      const req = run(tx.objectStore("keys"));
      tx.oncomplete = () => { open.result.close(); resolve(req.result); };
      tx.onerror = tx.onabort = () => { open.result.close(); reject(tx.error); };
    };
  });
}
const savedSession = () => db("readonly", (s) => s.get("session")).catch(() => null);
const saveSession = (v) => db("readwrite", (s) => s.put(v, "session"));
const forgetSession = () => db("readwrite", (s) => s.delete("session")).catch(() => {});

function readCache(role) {
  try { return JSON.parse(localStorage.getItem(CACHE + role)); } catch { return null; }
}
let persistQueue = Promise.resolve();
function persist() {
  const s = session, snapshot = structuredClone(days);
  persistQueue = persistQueue.then(async () => {
    localStorage.setItem(CACHE + s.role, JSON.stringify({ salt: s.salt, wrapped: s.wrapped, blob: await encrypt(s.key, snapshot) }));
  }).catch(() => {});
  return persistQueue;
}

// ---------- Sync ----------
class Offline extends Error {}
async function api(method, token, body) {
  let res;
  try {
    res = await fetch(API, {
      method, cache: "no-store",
      headers: { ...(token && { authorization: `Bearer ${token}` }), ...(body && { "content-type": "application/json" }) },
      body: body && JSON.stringify(body),
    });
  } catch { throw new Offline(); }
  if (res.ok) return { status: 200, ...(await res.json()) };
  if (res.status === 401 || res.status === 409) return { status: res.status };
  throw new Offline();
}
// The newest edit of each day wins, so changes to different days never collide.
function merge(a, b) {
  const out = { ...a };
  for (const [k, y] of Object.entries(b)) {
    const x = out[k];
    if (!x || y.t > x.t || (y.t === x.t && JSON.stringify(y.v) > JSON.stringify(x.v))) out[k] = y;
  }
  return out;
}
const same = (a, b) => {
  const flat = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k].t, o[k].v]));
  return flat(a) === flat(b);
};

let session = null, days = {}, syncing = false, again = false, hasViewer = false;
const canEdit = () => session?.role === "edit";
async function sync() {
  if (!session) return;
  if (syncing) { again = true; return; }
  syncing = true;
  const s = session;
  try {
    for (let tries = 0; tries < 6; tries++) {
      again = false;
      const remote = await api("GET", s.token);
      if (session !== s) return;
      if (remote.status === 401) {
        if (!canEdit()) { await persistQueue; localStorage.removeItem(CACHE + "view"); }
        await lock("Пароль не подошёл. Войди ещё раз.");
        return;
      }
      if (!remote.exists) throw new Error("missing");
      hasViewer = !!remote.hasViewer;
      const theirs = await decrypt(s.key, remote.blob);
      if (session !== s) return;
      const merged = canEdit() ? merge(days, theirs) : theirs;
      if (!same(merged, days)) { days = merged; persist(); render(); }
      if (!same(merged, theirs)) {
        const put = await api("PUT", s.token, { version: remote.version, blob: await encrypt(s.key, merged) });
        if (session !== s) return;
        if (put.status !== 200) continue;
      }
      if (!again) { $("sync").textContent = canEdit() ? "Сохранено на всех устройствах." : "Только просмотр."; return; }
    }
    $("sync").textContent = "Не удалось синхронизировать. Записи пока на этом устройстве.";
  } catch (e) {
    if (session === s) $("sync").textContent = e instanceof Offline
      ? (canEdit() ? "Нет связи. Записи на этом устройстве, отправлю позже." : "Нет связи. Показаны последние загруженные записи.")
      : "Ошибка синхронизации.";
  } finally {
    syncing = false;
    if (session && session !== s) sync();
  }
}

// ---------- Login ----------
let creating = false;
function showLogin(message) {
  $("app").hidden = true; $("login").hidden = false;
  $("pw2row").hidden = !creating; $("pw2").required = creating;
  $("pw").autocomplete = creating ? "new-password" : "current-password";
  $("pw").minLength = creating ? 8 : 0;
  $("intro").textContent = creating ? "Придумай пароль от 8 символов. Восстановить его нельзя, поэтому запиши." : "Введи пароль.";
  $("enter").textContent = creating ? "Создать" : "Войти";
  fail(message);
}
function fail(message) { $("error").textContent = message || ""; $("error").hidden = !message; }
async function lock(message) {
  session = null; days = {}; hasViewer = false;
  if ($("viewer").open) $("viewer").close();
  $("grid").replaceChildren(); $("list").replaceChildren();
  $("sync").textContent = "";
  await forgetSession();
  creating = false;
  showLogin(message);
}
function start(s, initial) {
  session = s; days = initial;
  selected = today(); view = parse(selected.slice(0, 8) + "01");
  $("pw").value = $("pw2").value = "";
  $("login").hidden = true; $("app").hidden = false;
  for (const id of ["actions", "hint", "export", "import", "access"]) $(id).hidden = !canEdit();
  $("sync").textContent = "Синхронизация…";
  render(); persist(); sync();
}
async function openCache(role, salt, wrapKey) {
  const c = readCache(role);
  if (!c || c.salt !== salt) return null;
  try {
    const key = await unwrap(wrapKey, c.wrapped);
    return { key, wrapped: c.wrapped, role, days: await decrypt(key, c.blob) };
  } catch { return null; }
}
$("login").onsubmit = async (e) => {
  e.preventDefault();
  const password = $("pw").value, remember = $("remember").checked;
  fail();
  if (creating && password !== $("pw2").value) return fail("Пароли не совпадают.");
  $("enter").disabled = true;
  try {
    let meta = null;
    try { meta = await api("GET"); } catch (err) { if (!(err instanceof Offline)) throw err; }
    let s, initial;
    if (creating) {
      if (!meta) return fail("Нет связи. Попробуй ещё раз.");
      if (meta.exists) { creating = false; return showLogin("Пароль уже создан. Введи его."); }
      const d = await derive(password, toB64(crypto.getRandomValues(new Uint8Array(16))));
      const key = await importKey(toB64(crypto.getRandomValues(new Uint8Array(32))));
      s = { role: "edit", salt: d.salt, token: d.token, key, wrapped: await wrap(d.wrapKey, key) };
      const put = await api("PUT", s.token, { salt: s.salt, wrapped: s.wrapped, version: 0, blob: await encrypt(key, {}) });
      if (put.status !== 200) { creating = false; return showLogin("Пароль уже создан. Введи его."); }
      initial = {};
    } else {
      if (meta && !meta.exists) { creating = true; return showLogin(); }
      const salt = meta?.salt ?? (readCache("edit") ?? readCache("view"))?.salt;
      if (!salt) return fail("Нет связи. Первый вход на устройстве возможен только с интернетом.");
      const d = await derive(password, salt);
      if (meta) {
        const res = await api("GET", d.token);
        if (res.status === 401) return fail("Неверный пароль.");
        const key = await unwrap(d.wrapKey, res.wrapped);
        s = { role: res.role, salt, token: d.token, key, wrapped: res.wrapped };
        initial = await decrypt(key, res.blob);
        // Edits made offline on this device and not sent yet.
        if (res.role === "edit") initial = merge(initial, (await openCache("edit", salt, d.wrapKey))?.days ?? {});
      } else {
        const c = (await openCache("edit", salt, d.wrapKey)) ?? (await openCache("view", salt, d.wrapKey));
        if (!c) return fail("Неверный пароль.");
        s = { role: c.role, salt, token: d.token, key: c.key, wrapped: c.wrapped };
        initial = c.days;
      }
    }
    if (remember) await saveSession(s).catch(() => {});
    s.remembered = remember;
    start(s, initial);
  } catch (err) {
    fail(err instanceof Offline ? "Нет связи. Попробуй ещё раз." : "Не получилось войти. Попробуй ещё раз.");
  } finally { $("enter").disabled = false; }
};
$("lock").onclick = async () => { await persistQueue; await lock(); };

// ---------- View-only password ----------
function viewerMessage(text, bad) { $("vmsg").textContent = text || ""; $("vmsg").classList.toggle("bad", !!bad); }
$("access").onclick = () => {
  $("vpw").value = ""; viewerMessage();
  $("vstate").textContent = hasViewer
    ? "Пароль для просмотра включён. Новый пароль заменит старый."
    : "С этим паролем можно только смотреть записи, менять их нельзя.";
  $("voff").hidden = !hasViewer;
  $("viewer").showModal();
};
$("vclose").onclick = () => $("viewer").close();
async function saveViewer(password) {
  const s = session;
  if (!s || !canEdit()) return;
  $("vsave").disabled = $("voff").disabled = true;
  viewerMessage("Сохраняю…");
  try {
    let view = null;
    if (password !== null) {
      const d = await derive(password, s.salt);
      if (d.token === s.token) return viewerMessage("Этот пароль уже твой основной. Придумай другой.", true);
      view = { token: d.token, wrapped: await wrap(d.wrapKey, s.key) };
    }
    while (syncing) await new Promise((r) => setTimeout(r, 50));
    if (session !== s) return;
    syncing = true;
    let status = 0;
    try {
      for (let tries = 0; tries < 4 && status !== 200; tries++) {
        const remote = await api("GET", s.token);
        if (remote.status !== 200) break;
        status = (await api("PUT", s.token, { version: remote.version, view })).status;
      }
    } finally { syncing = false; }
    if (session !== s) return;
    sync();
    if (status !== 200) return viewerMessage("Не получилось. Попробуй ещё раз.", true);
    hasViewer = !!view;
    $("vpw").value = ""; $("voff").hidden = !hasViewer;
    $("vstate").textContent = hasViewer ? "Пароль для просмотра включён." : "Пароль для просмотра выключен.";
    viewerMessage(hasViewer ? "Готово. Теперь можно дать его другому человеку." : "Готово. Старый пароль больше не подходит.");
  } catch {
    viewerMessage("Нет связи. Попробуй ещё раз.", true);
  } finally { $("vsave").disabled = $("voff").disabled = false; }
}
$("vform").onsubmit = (e) => { e.preventDefault(); saveViewer($("vpw").value); };
$("voff").onclick = () => saveViewer(null);

// ---------- Calendar ----------
let selected = today(), view = parse(selected.slice(0, 8) + "01");
const marks = (k) => days[k]?.v ?? null;
function setDay(k, v) {
  days = { ...days, [k]: { v, t: Math.max(Date.now(), (days[k]?.t ?? 0) + 1) } };
}
function edit(k, v) {
  if (!canEdit()) return;
  setDay(k, v);
  $("sync").textContent = "Сохраняю…";
  persist(); sync();
}
function times(n) {
  const few = n % 10 >= 2 && n % 10 <= 4 && !(n % 100 >= 12 && n % 100 <= 14);
  return `${n} ${few ? "раза" : "раз"}`;
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function render() {
  const now = today(), y = view.getFullYear(), m = view.getMonth();
  $("month").textContent = `${view.toLocaleDateString("ru", { month: "long" })} ${y}`;
  $("next").disabled = iso(new Date(y, m + 1, 1)) > now;

  const grid = $("grid");
  const focused = grid.contains(document.activeElement) ? document.activeElement.dataset.date : null;
  grid.replaceChildren(...["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"].map((d) => el("div", "wd", d)));
  const count = new Date(y, m + 1, 0).getDate();
  let total = 0, active = 0;
  for (let d = 1; d <= count; d++) {
    const key = iso(new Date(y, m, d)), v = marks(key), n = v ? v.length : 0;
    total += n; if (n) active++;
    const b = el("button", "day");
    if (v) b.classList.add(n ? "l" + Math.min(n, 3) : "no");
    if (key === now) b.classList.add("today");
    if (d === 1) b.style.gridColumnStart = (view.getDay() + 6) % 7 + 1;
    b.dataset.date = key;
    b.disabled = key > now;
    b.setAttribute("aria-pressed", key === selected);
    b.setAttribute("aria-label", `${d}: ${v ? (n ? times(n) : "не было") : "не отмечено"}`);
    b.append(el("span", "n", d), el("span", "c", v ? (n || "–") : ""));
    b.onclick = () => { selected = key; render(); };
    grid.append(b);
    if (key === focused) b.focus();
  }
  $("sTotal").textContent = total;
  $("sDays").textContent = active;
  const last = Object.keys(days).filter((k) => marks(k)?.length && k <= now).sort().pop();
  $("sSince").textContent = last ? Math.round((parse(now) - parse(last)) / 864e5) : "—";

  const day = selected, v = marks(day);
  $("date").textContent = parse(day).toLocaleDateString("ru", { weekday: "long", day: "numeric", month: "long" });
  $("status").textContent = v ? (v.length ? times(v.length) : "Не было") : "Не отмечено";
  $("list").replaceChildren(...(v || []).map((t, i) => {
    if (!canEdit()) {
      const row = el("li");
      row.append(el("span", "", `${i + 1}-й`), el("b", "", t || "без времени"));
      return row;
    }
    const li = el("li"), input = el("input"), x = el("button", "x", "×");
    input.type = "time"; input.value = t;
    input.setAttribute("aria-label", `Время, раз ${i + 1}`);
    input.onchange = () => {
      const cur = marks(day);
      if (cur && i < cur.length) edit(day, cur.with(i, input.value));
    };
    x.setAttribute("aria-label", `Удалить раз ${i + 1}`);
    x.onclick = () => {
      const rest = (marks(day) || []).filter((_, j) => j !== i);
      edit(day, rest.length ? rest : null); render();
    };
    li.append(el("span", "", `${i + 1}-й`), input, x);
    return li;
  }));
  $("none").hidden = !!v;
  $("clear").hidden = !v;
}
$("add").onclick = () => { edit(selected, [...(marks(selected) || []), ""]); render(); };
$("none").onclick = () => { edit(selected, []); render(); };
$("clear").onclick = () => {
  if (marks(selected)?.length && !confirm("Удалить все отметки за этот день?")) return;
  edit(selected, null); render();
};
$("prev").onclick = () => { view = new Date(view.getFullYear(), view.getMonth() - 1, 1); render(); };
$("next").onclick = () => { view = new Date(view.getFullYear(), view.getMonth() + 1, 1); render(); };
$("now").onclick = () => { selected = today(); view = parse(selected.slice(0, 8) + "01"); render(); };

// ---------- Backup (plain JSON: { "2027-01-01": ["23:10", ""] }) ----------
function clean(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("format");
  for (const [k, v] of Object.entries(raw)) {
    if (!/^\d{4}-\d\d-\d\d$/.test(k) || iso(parse(k)) !== k || !Array.isArray(v) ||
        !v.every((t) => t === "" || /^([01]\d|2[0-3]):[0-5]\d$/.test(t))) throw new Error("format");
  }
  return raw;
}
$("export").onclick = async () => {
  const plain = Object.fromEntries(Object.keys(days).sort().filter(marks).map((k) => [k, marks(k)]));
  const file = new File([JSON.stringify(plain, null, 2)], `calendar-${today()}.json`, { type: "application/json" });
  if (matchMedia("(pointer: coarse)").matches && navigator.canShare?.({ files: [file] })) {
    try { await navigator.share({ files: [file] }); return; } catch (e) { if (e.name === "AbortError") return; }
  }
  const a = el("a"), url = URL.createObjectURL(file);
  a.href = url; a.download = file.name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$("import").onclick = () => $("file").click();
$("file").onchange = async (e) => {
  const f = e.target.files[0]; e.target.value = "";
  if (!f) return;
  try {
    const next = clean(JSON.parse(await f.text()));
    if (!canEdit()) return;
    if (Object.keys(days).some(marks) && !confirm("Заменить текущие записи копией из файла на всех устройствах?")) return;
    for (const k of new Set([...Object.keys(days), ...Object.keys(next)])) setDay(k, next[k] ?? null);
    edit(selected, marks(selected)); render();
  } catch { alert("Это не похоже на копию календаря."); }
};

// ---------- Start ----------
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (!session) return;
  if (!session.remembered && hiddenAt && Date.now() - hiddenAt > AUTO_LOCK) { persistQueue.then(() => lock()); return; }
  render(); sync();
});
addEventListener("online", sync);
setInterval(() => { if (!document.hidden) sync(); }, 60_000);

(async () => {
  if (!location.pathname.endsWith("/")) return location.replace("/siuuuuu/");
  navigator.serviceWorker?.register("/siuuuuu/sw.js").catch(() => {});
  const s = await savedSession();
  if (s) {
    s.remembered = true;
    const c = readCache(s.role);
    let cached = {};
    if (c?.salt === s.salt) try { cached = await decrypt(s.key, c.blob); } catch {}
    return start(s, cached);
  }
  try { creating = !(await api("GET")).exists; } catch { creating = false; }
  showLogin();
})();
