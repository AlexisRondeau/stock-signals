// The password page. The app itself is one locked file (AES-256-GCM); the password makes the key in the browser and is never stored or sent.
// The device keeps the key in a form that scripts can use but not read, so the password is asked once, and again after it was changed.
"use strict";
const lock = {
  // app.bin: 4 letters, rounds (4 bytes), salt (16), iv (12), then the locked files
  async box() {
    const r = await fetch(document.body.dataset.box, {signal: AbortSignal.timeout(60000)}); if (!r.ok) throw new Error(r.status);
    const all = await r.arrayBuffer(); if (new TextDecoder().decode(all.slice(0, 4)) !== "SSB1") throw new Error("not the app");
    return {rounds: new DataView(all).getUint32(4), salt: all.slice(8, 24), iv: all.slice(24, 36), body: all.slice(36)};
  },
  async key(word, box) {
    const raw = await crypto.subtle.importKey("raw", new TextEncoder().encode(word.normalize("NFKC").trim()), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", salt: box.salt, iterations: box.rounds}, raw, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
  },
  // null: the key does not fit
  async files(key, box) {
    try { return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name: "AES-GCM", iv: box.iv}, key, box.body))); } catch { return null; }
  },
  // the key on this device. Without a store (private window) the password is asked each time
  async kept(mode, act) {
    const db = await new Promise((ok, no) => { const r = indexedDB.open("stock-signals", 1); r.onupgradeneeded = () => r.result.createObjectStore("lock"); r.onsuccess = () => ok(r.result); r.onerror = r.onblocked = () => no(r.error); });
    try { return await new Promise((ok, no) => { const t = db.transaction("lock", mode), r = act(t.objectStore("lock")); t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => no(t.error); }); } finally { db.close(); }
  },
  read() { return this.kept("readonly", s => s.get("key")).catch(() => null); },
  save(key) { return this.kept("readwrite", s => s.put(key, "key")).catch(() => null); },
  forget() { return this.kept("readwrite", s => s.delete("key")); },
};
const unlocked = {
  files: null,
  url(name, type, before = "") { return URL.createObjectURL(new Blob([before, this.files[name]], {type})); },
  worker() {
    const engine = Object.fromEntries(Object.entries(this.files).filter(([n]) => n.endsWith(".py")));
    return new Worker(this.url("worker.js", "text/javascript", `self.OPENED = ${JSON.stringify({base: new URL(".", document.baseURI).href, files: engine})};\n`));
  },
  forget: () => lock.forget(),
  // puts the app's page in place of this one, then starts its scripts in their order
  async start(files) {
    this.files = files;
    const page = new DOMParser().parseFromString(files["index.html"], "text/html"), name = x => x.split("?")[0];
    const scripts = [...page.querySelectorAll("script[src]")].map(s => { s.remove(); return name(s.getAttribute("src")); });
    const load = (tag, set) => new Promise((ok, no) => { const x = Object.assign(document.createElement(tag), set); x.onload = ok; x.onerror = () => no(new Error("start")); (tag === "link" ? document.head : document.body).append(x); });
    await load("link", {rel: "stylesheet", href: this.url("app.css", "text/css")});
    document.querySelector('link[href^="gate.css"]').remove();
    document.body.replaceWith(document.adoptNode(page.body));
    for (const s of scripts) await load("script", {src: this.url(s, "text/javascript")});
  },
};
(async () => {
  const at = id => document.getElementById(id), gate = at("gate"), why = at("why"), word = at("word"), enter = at("enter");
  const say = (text, bad = true) => { why.textContent = text; why.className = bad ? "bad" : ""; };
  const ask = () => { at("wait").hidden = true; gate.hidden = false; };
  if (!window.crypto?.subtle || !window.indexedDB) { ask(); at("open").hidden = true; return say("This browser is too old for this app. Please update it."); }
  // the button works from the first moment, also while the app is still on its way
  let coming = null, busy = false; const load = () => coming ??= lock.box().catch(e => { coming = null; throw e; });
  at("see").onchange = e => { word.type = e.target.checked ? "text" : "password"; };
  at("open").onsubmit = async e => {
    e.preventDefault(); if (busy || !word.value.trim()) return; busy = enter.disabled = true; enter.textContent = "Opening...";
    try {
      const box = await load(), key = await lock.key(word.value, box), files = await lock.files(key, box);
      if (files) { await lock.save(key); return await unlocked.start(files); }
      say("This password is not right. Check the capital letters and the spaces.");
    } catch { say("The app could not be loaded. Check your connection and try again."); }
    busy = enter.disabled = false; enter.textContent = "Open"; word.focus();
  };
  const old = await lock.read(); let box = null;
  if (!old) ask();
  try { box = await load(); } catch {}
  if (old && box) {
    const files = await lock.files(old, box);
    if (files) return unlocked.start(files);
    await lock.forget().catch(() => null);
    ask(); say("The password was changed. Ask the person who shared this app with you for the new one. Your own numbers are still here.", false);
  } else if (old) { ask(); say("The app could not be loaded. Check your connection, then reload this page. The password on this device is still saved."); at("open").hidden = true; return; }
})();
