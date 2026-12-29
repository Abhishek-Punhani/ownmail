"use strict";
// Everything from a mail is put on the page as text (textContent). Only its design stands in a
// frame of its own, where nothing can run and which cannot see this page. The browser is told
// to refuse any code that would turn text into HTML (trusted types).
const $ = id => document.getElementById(id);
const state = {folder: "INBOX", next: 0, words: "", mail: [], picked: new Set(), open: null, info: null, turn: 0, answering: null, once: "", room: ""};
const names = {INBOX: "Inbox", drafts: "To approve"};
const title = f => names[f] || f;
const root = document.documentElement;
try { root.dataset.theme = localStorage.getItem("theme") || ""; } catch { /* not allowed to remember */ }

const shapes = {
  INBOX: "M4 13l2.500-8h11L20 13v6H4zM4 13h5l1.500 2.500h3L15 13h5", Sent: "M20 4L10 14M20 4l-6 16-4-6-6-4z", Drafts: "M5 19l1-4L16 5l3 3L9 18z", Archive: "M4 5h16v4H4zM5.500 9v10h13V9M10 13h4",
  Trash: "M5 7h14M9 7V4h6v3M7 7l1 13h8l1-13", Spam: "M12 4l8 14H4zM12 10v4M12 16.500v.1", Suspicious: "M12 3l8 3v6c0 4.500-3.500 7.500-8 9-4.500-1.500-8-4.500-8-9V6zM12 8v5M12 15.500v.1", drafts: "M5 5h14v11h-8l-4 4v-4H5zM9 10.500l2 2 4-4",
  write: "M12 5v14M5 12h14", menu: "M4 7h16M4 12h16M4 17h16", out: "M14 5H5v14h9M10 12h10M17 9l3 3-3 3", people: "M9 11a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7zM3 20c0-4 2.500-6 6-6s6 2 6 6M16 4.500a3.500 3.500 0 0 1 0 6M18 14.500c2 .8 3 2.700 3 5.500",
  groups: "M5 9h14v10H5zM8 9V6h8v3M9 13h6M9 16h4", wall: "M12 3l8 3v6c0 4.500-3.500 7.500-8 9-4.500-1.500-8-4.500-8-9V6zM8.500 12l2.500 2.500 4.500-5", record: "M12 7v5l3 2M12 21a9 9 0 1 0-9-9M3 5v4h4", settings: "M4 7h9M17 7h3M15 9a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM4 17h3M11 17h9M9 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4z",
  back: "M11 6l-6 6 6 6M5 12h14", reply: "M9 7L4 12l5 5M4 12h9c4 0 6 2 7 5", all: "M7 7l-5 5 5 5M12 7l-5 5 5 5M7 12h8c3 0 5 2 6 5", star: "M12 4l2.500 5.200 5.700.7-4.200 3.900 1.100 5.700L12 16.700l-5.100 2.800L8 13.800 3.800 9.900l5.700-.7z", unread: "M4 6h16v12H4zM4 7l8 6 8-6", refresh: "M19 12a7 7 0 1 1-2-5l2 2M19 4v5h-5",
  yes: "M5 12.500l4.500 4.500L19 7.500", lock: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3",
};
function icon(name) {
  const ns = "http://www.w3.org/2000/svg", e = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  e.setAttribute("viewBox", "0 0 24 24"); e.setAttribute("class", "i"); e.setAttribute("aria-hidden", "true"); p.setAttribute("d", shapes[name]); e.append(p);
  return e;
}

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k.startsWith("aria-") ? e.setAttribute(k, v) : e[k] = v;
  e.append(...kids.filter(k => k !== null && k !== undefined));
  return e;
}

async function call(path, body) {
  let r;
  try {
    r = await fetch(path, body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  } catch {
    throw new Error("The server does not answer.");
  }
  let v = null;
  try { v = await r.json(); } catch { /* not ours */ }
  if (r.status === 401 && v && v.gate) location.replace("/"); // the gate in front of us has closed
  if (r.status === 401 && path !== "/login") signedOut();
  if (r.status === 403 && v && v.prove) { // a change that needs the password once more
    if (!await prove()) throw new Error("Nothing was changed.");
    return call(path, body);
  }
  if (!r.ok) throw new Error(v && v.error || "The server refused this.");
  return v;
}

let timer;
function toast(text, undo) {
  $("toast").replaceChildren(text, undo ? el("button", {textContent: "Undo", onclick: () => { $("toast").hidden = true; undo(); }}) : "");
  $("toast").hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => { $("toast").hidden = true; }, undo ? 9000 : 5000);
}
const guard = f => async (...a) => { try { return await f(...a); } catch (e) { toast(e.message); } };

function signedOut() {
  // Nothing readable stays on the page.
  state.mail = []; state.open = null; state.info = null; state.picked.clear(); state.turn++;
  $("rows").replaceChildren(); $("view").replaceChildren(); $("folders").replaceChildren();
  if ($("editor").open) $("editor").close();
  $("editor-form").reset();
  if ($("form").open) $("form").close();
  $("form").replaceChildren(); $("room").replaceChildren(); $("room").hidden = true; state.room = "";
  $("app").hidden = true; $("login").hidden = false;
}

function when(sec) {
  const d = new Date(sec * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
  return d.toLocaleDateString([], d.getFullYear() === now.getFullYear() ? {day: "numeric", month: "short"} : {day: "numeric", month: "short", year: "numeric"});
}
const size = n => n < 1000 ? n + " B" : n < 1e6 ? Math.round(n / 1000) + " kB" : (n / 1e6).toFixed(1) + " MB";

const face = n => (n || "?").trim().replace(/^[^\p{L}\p{N}]+/u, "").slice(0, 1).toUpperCase() || "?";

// avatar is the first letter, or the photo if we know whose it is. A mail that only claims
// to come from a colleague must not get the colleague's photo, so "sure" has to be true.
let photos = Date.now();
function avatar(name, address, sure) {
  const e = el("span", {className: "face", "aria-hidden": "true", textContent: face(name)});
  const a = (address || "").toLowerCase();
  if (sure && a.split("@")[1] === state.info.me.split("@")[1]) {
    const i = el("img", {alt: ""});
    i.onload = () => e.replaceChildren(i);
    i.src = "/api/photo?of=" + encodeURIComponent(a) + "&v=" + photos;
  }
  return e;
}
const certain = m => m.mark === "verified" || (m.place || m.folder) === "Sent";

// shrink cuts a square out of the middle, in the browser, so that only a small picture is sent.
async function shrink(file) {
  let b;
  try { b = await createImageBitmap(file); } catch { throw new Error("This browser cannot read that picture. Try a JPEG or PNG."); }
  const n = Math.min(b.width, b.height), c = el("canvas", {width: 512, height: 512}), x = c.getContext("2d");
  x.fillStyle = "#fff"; x.fillRect(0, 0, 512, 512); x.imageSmoothingQuality = "high";
  x.drawImage(b, (b.width - n) / 2, (b.height - n) / 2, n, n, 0, 0, 512, 512);
  b.close();
  return c.toDataURL("image/jpeg", 0.92).split(",")[1];
}

function drawMe() {
  const f = avatar(state.info.me, state.info.me, true);
  f.id = "face"; $("face").replaceWith(f);
}

async function folders() {
  const i = state.info = await call("/api/folders");
  $("me").textContent = i.me; $("me").title = i.me; drawMe();
  const item = (name, n) => el("button", {className: "go", onclick: guard(() => go(name)), "aria-current": String(!state.room && name === state.folder)}, icon(name), title(name), n ? el("span", {textContent: n}) : null);
  $("folders").replaceChildren(...i.folders.map(f => item(f.name, f.unread)), ...(i.drafts || state.folder === "drafts" ? [item("drafts", i.drafts)] : []));
  $("places").replaceChildren(...Object.entries(rooms).filter(([, r]) => i.admin || !r.admin).map(([k, r]) =>
    el("button", {className: "go", onclick: guard(() => enter(k)), "aria-current": String(state.room === k)}, icon(k), r.name)));
  document.title = (i.folders[0].unread ? "(" + i.folders[0].unread + ") " : "") + "Ownmail";
}

async function go(folder) {
  state.folder = folder; state.words = ""; $("words").value = ""; $("app").classList.remove("menu");
  leave(); close();
  await Promise.all([folders(), load(true)]);
}

function hello() {
  const h = new Date().getHours(), i = state.info, n = i.folders[0].unread;
  return el("div", {className: "hello"}, el("h2", {textContent: h < 5 ? "Good night" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening"}),
    el("p", {textContent: n ? (n === 1 ? "One new mail is waiting." : n + " new mails are waiting.") : "You have read everything."}),
    i.drafts ? el("p", {textContent: i.drafts === 1 ? "An AI app wrote a draft for you to approve." : "AI apps wrote " + i.drafts + " drafts for you to approve."}) : null,
    i.open ? el("span", {className: "chip"}, icon("lock"), "Locked on the disk, open for you") : el("span", {className: "chip warn"}, icon("lock"), "The vault is closed: you can read, but not send"));
}

async function load(fresh) {
  const turn = ++state.turn;
  if (fresh) { state.next = 0; state.picked.clear(); }
  if (state.folder === "drafts") return drafts(turn);
  const v = state.words
    ? await call("/api/search", {Folder: state.folder, Words: state.words, Before: state.next})
    : await call("/api/list?folder=" + encodeURIComponent(state.folder) + "&before=" + state.next);
  if (turn !== state.turn) return; // the person went on
  state.mail = fresh ? v.mail || [] : state.mail.concat(v.mail || []);
  state.next = v.next;
  draw();
}

const talks = ["INBOX", "Sent", "Archive"]; // folders where mails stand as conversations

// groups puts the mails of a conversation behind its newest one.
function groups() {
  const by = new Map(), out = [];
  for (const m of state.mail) {
    const g = !state.words && talks.includes(state.folder) && m.thread && by.get(m.thread);
    if (g) { g.push(m); continue; }
    const n = [m];
    out.push(n);
    if (m.thread) by.set(m.thread, n);
  }
  return out;
}

function draw() {
  const out = ["Sent", "Drafts"].includes(state.folder);
  $("rows").replaceChildren(...groups().map(g => {
    const m = g[0], uids = g.map(x => x.uid), has = k => g.some(x => x[k]);
    const who = out ? "To: " + (m.to || "nobody") : m.name || m.from || "(no sender)";
    const pick = el("input", {type: "checkbox", checked: uids.every(u => state.picked.has(u)), "aria-label": "Choose " + (m.subject || "mail"),
      onchange: e => { uids.forEach(u => e.target.checked ? state.picked.add(u) : state.picked.delete(u)); tools(); }});
    const mark = g.some(x => x.mark === "suspicious") ? el("span", {className: "warn", textContent: "⚠ "}) : null;
    return el("div", {className: "row" + (g.every(x => x.seen) ? "" : " new") + (uids.includes(state.open) ? " on" : "")}, pick,
      el("button", {onclick: guard(() => show(m.uid))},
        el("span", {className: "top"}, el("span", {className: "who1"}, mark, (has("star") ? "★ " : "") + who, g.length > 1 ? el("span", {className: "count", textContent: g.length, title: g.length + " mails"}) : null), el("time", {textContent: when(m.date)})),
        el("span", {className: "sub", textContent: (has("files") ? "📎 " : "") + (m.subject || "(no subject)")}),
        el("span", {className: "snip", textContent: m.snippet})));
  }));
  if (!state.mail.length) $("rows").replaceChildren(el("p", {className: "empty", textContent: state.words ? (state.next ? "Nothing found yet." : "Nothing found.") : "No mail here."}));
  $("more").hidden = !state.next;
  $("more").textContent = state.words ? "Search older mail" : "Show more";
  tools();
}

const button = (text, f, i) => el("button", {onclick: guard(f)}, i ? icon(i) : null, text);
const small = (text, f, i) => el("button", {className: "icon", title: text, "aria-label": text, onclick: guard(f)}, icon(i));

function actions(uids) {
  const f = state.folder, b = [];
  if (f === "Trash" || f === "Spam") b.push(button("Delete for good", async () => {
    if (!confirm("Delete " + (uids.length === 1 ? "this mail" : uids.length + " mails") + " for good? This cannot be undone.")) return;
    await act({Do: "erase", UIDs: uids}); toast("Deleted.");
  }));
  if (f === "Spam" || f === "Suspicious") b.push(button("Not spam", () => move(uids, "INBOX"), "yes"));
  else if (f === "Trash" || f === "Archive") b.push(button("To the inbox", () => move(uids, "INBOX"), "INBOX"));
  else if (f === "INBOX") b.push(button("Archive", () => move(uids, "Archive"), "Archive"), button("Spam", () => move(uids, "Spam"), "Spam"));
  if (f !== "Trash" && f !== "Spam") b.push(button("Trash", () => move(uids, "Trash"), "Trash"));
  return b;
}

function tools() {
  if (state.folder === "drafts") return $("tools").replaceChildren(el("h2", {textContent: title("drafts")}));
  const l = [...state.picked];
  $("tools").replaceChildren(...(l.length
    ? [el("span", {textContent: l.length + " chosen"}), ...actions(l), button("Read", () => act({Do: "seen", UIDs: l})), button("Unread", () => act({Do: "unseen", UIDs: l}))]
    : [el("h2", {textContent: title(state.folder)}), small("Refresh", () => Promise.all([folders(), load(true)]), "refresh")]));
}

async function act(q) {
  const v = await call("/api/do", {Folder: state.folder, ...q});
  if (q.UIDs.includes(state.open) && (q.Do === "move" || q.Do === "erase")) close();
  await Promise.all([folders(), load(true)]);
  return v;
}

async function move(uids, to) {
  const from = state.folder, v = await act({Do: "move", To: to, UIDs: uids});
  // Moving out of Spam makes an exception for the sender; moving in teaches the filter.
  toast("Moved to " + title(to) + ".", from === "Spam" || to === "Spam" || !v.uids ? null : guard(async () => {
    await call("/api/do", {Do: "move", Folder: to, To: from, UIDs: v.uids});
    await Promise.all([folders(), load(true)]);
  }));
}

function close() { state.open = null; $("view").replaceChildren(...(state.info ? [hello()] : [])); $("app").classList.remove("reading"); }

// body shows a mail as the sender designed it, or as text only.
function body(box, l, design, pictures) {
  const again = (d, p) => () => body(box, l, d, p);
  const bar = l.html ? el("div", {className: "tools"},
    el("button", {textContent: design ? "Show text only" : "Show the design", onclick: again(!design, false)}),
    design && l.pictures && !pictures && !l.careful ? el("button", {textContent: "Load pictures", title: "The sender can then see that you opened this mail.", onclick: again(true, true)}) : null,
    design && l.careful ? el("span", {className: "warn", textContent: "Links and pictures are off, because this mail raised doubts."}) : null) : null;
  let inside;
  if (design) {
    inside = el("iframe", {className: "design", title: "The mail as it was designed"});
    inside.sandbox = "allow-popups allow-popups-to-escape-sandbox";
    inside.src = "/api/page?folder=" + encodeURIComponent(l.place) + "&uid=" + l.uid + (pictures ? "&pictures=1" : "");
  } else inside = el("pre", {className: "text", textContent: l.text || "(This mail has no text.)"});
  box.replaceChildren(...[bar, inside].filter(Boolean));
}

const fetchMail = async (folder, uid) => Object.assign(await call("/api/mail?folder=" + encodeURIComponent(folder) + "&uid=" + uid), {place: folder});

// letter builds one opened mail.
function letter(l, many) {
  const proof = l.mark === "verified" ? el("span", {className: "chip good"}, icon("wall"), "Sender's domain is proven")
    : l.mark === "suspicious" ? el("span", {className: "chip warn"}, icon("Suspicious"), "Failed the sender checks")
    : ["Sent", "Drafts"].includes(l.place) ? null : el("span", {className: "chip warn"}, icon("Suspicious"), "Not proven who sent this");
  const remarks = (l.remarks || []).map(r => el("li", {textContent: r.replace(/^(note|warning|danger) /, "")}));
  const bad = (l.remarks || []).some(r => !r.startsWith("note"));
  const box = el("div", {className: "body"});
  const parts = [
    el("div", {className: "sender"}, avatar(l.name || l.from, l.from, certain(l)),
      el("p", {}, el("b", {textContent: l.name || l.from}), l.name ? " " + l.from : "", el("br"), "to " + (l.to || "nobody"), l.cc ? el("br") : null, l.cc ? "cc " + l.cc : null),
      el("time", {textContent: new Date(l.date * 1000).toLocaleString([], {dateStyle: "medium", timeStyle: "short"})}),
      many ? small("Reply to this mail", () => reply(l, false), "reply") : null),
    proof,
  ];
  if (remarks.length) parts.push(el("div", {className: bad ? "note bad" : "note"}, bad ? "Be careful with this mail:" : "Remarks:", el("ul", {}, ...remarks)));
  if (l.hidden) parts.push(el("div", {className: "note", textContent: "This mail also holds text that is hidden from people."}));
  parts.push(box);
  if (l.cut) parts.push(el("p", {className: "warn", textContent: "This mail is very long or damaged. Only a part is shown."}));
  if (l.links && l.links.length) parts.push(el("details", {className: "note"}, el("summary", {textContent: "Links in this mail (" + l.links.length + ")"}), "Select one to copy its true address:",
    el("ul", {}, ...l.links.map(k => el("li", {}, k.shown && k.shown !== k.url ? "“" + k.shown + "” leads to " : "",
      el("button", {textContent: k.url, onclick: guard(async () => { await navigator.clipboard.writeText(k.url); toast("Copied. Open it only if you trust the sender."); })}))))));
  if (l.attached && l.attached.length) parts.push(el("div", {className: "note"}, "Files. They come from the sender, so open them with care:",
    el("ul", {}, ...l.attached.map((a, n) => el("li", {}, el("a", {textContent: a.name, download: a.name,
      href: "/api/file?folder=" + encodeURIComponent(l.place) + "&uid=" + l.uid + "&n=" + n}), " " + size(a.size))))));
  body(box, l, l.html && !l.careful, false);
  return parts.filter(Boolean);
}

async function seen(folder, uids) {
  if (!uids.length) return;
  await call("/api/do", {Folder: folder, Do: "seen", UIDs: uids});
  if (folder === state.folder) for (const m of state.mail) if (uids.includes(m.uid)) m.seen = true;
  folders().catch(() => {});
  draw();
}

async function show(uid) {
  const folder = state.folder;
  const [l, talk] = await Promise.all([fetchMail(folder, uid), talks.includes(folder) ? call("/api/talk?folder=" + encodeURIComponent(folder) + "&uid=" + uid) : null]);
  if (folder !== state.folder) return;
  state.open = uid;
  const all = talk && talk.length > 1 ? talk : [{...l, folder}];
  const here = all.filter(t => t.folder === folder).map(t => t.uid);
  const parts = [
    el("div", {className: "tools"}, el("button", {className: "back", onclick: close}, icon("back"), "Back"),
      button("Reply", () => reply(l, false), "reply"), button("All", () => reply(l, true), "all"), ...actions(here),
      small(l.star ? "Remove the star" : "Star", async () => { await act({Do: l.star ? "unstar" : "star", UIDs: [uid]}); await show(uid); }, "star"),
      small("Mark unread", async () => { await act({Do: "unseen", UIDs: [uid]}); close(); draw(); }, "unread")),
    el("h2", {className: "subject", textContent: (l.star ? "★ " : "") + (l.subject || "(no subject)")}),
  ];
  let main = null;
  if (all.length === 1) parts.push(...letter(l, false));
  else for (const t of all) {
    const card = el("article", {className: "card"}), mine = t.folder === folder && t.uid === uid;
    const unfold = m => card.replaceChildren(...letter(m, true));
    if (mine) { main = card; unfold(l); } else card.append(el("button", {className: "fold", onclick: guard(async () => {
      unfold(await fetchMail(t.folder, t.uid));
      if (!t.seen) await seen(t.folder, [t.uid]);
    })}, avatar(t.name || t.from, t.from, certain(t)),
      el("span", {className: "gist"}, el("b", {textContent: (t.mark === "suspicious" ? "⚠ " : "") + (t.folder === "Sent" ? "You" : t.name || t.from) + (t.seen || t.folder === "Sent" ? "" : " · new")}), el("span", {textContent: t.snippet})),
      el("time", {textContent: when(t.date)})));
    parts.push(card);
  }
  $("view").replaceChildren(...parts);
  $("app").classList.add("reading");
  $("view").scrollTop = 0; $("view").focus({preventScroll: true});
  if (main) main.scrollIntoView({block: "nearest"});
  if (!l.seen) await seen(folder, [uid]); else draw();
}

function drafts(turn) {
  return call("/api/drafts").then(l => {
    if (turn !== state.turn) return;
    $("more").hidden = true; tools();
    $("rows").replaceChildren(...(l || []).map(d => el("div", {className: "note"},
      el("div", {className: "soft"}, el("b", {textContent: d.app}), " wants to answer", el("br"), "To " + d.to, el("br"), "Subject: " + d.subject),
      d.proven ? null : el("p", {className: "warn", textContent: "It is not proven that the mail came from this address."}),
      el("pre", {className: "text", textContent: d.text}),
      el("div", {className: "tools"}, el("button", {className: "main", textContent: "Send it", onclick: guard(() => decide(d.code, true))}), button("Drop it", () => decide(d.code, false))))));
    if (!l || !l.length) $("rows").replaceChildren(el("p", {className: "empty", textContent: "No AI app waits for your decision."}));
  });
}

async function decide(code, send) {
  await call("/api/decide", {Code: code, Send: send});
  toast(send ? "On its way." : "Dropped.");
  await Promise.all([folders(), load(true)]);
}

const list = s => s.split(/[,;]/).map(a => a.trim()).filter(Boolean);
const fresh = () => [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join("");

function write(to = "", cc = "", subject = "", text = "", answering = null, as = "") {
  $("editor-form").reset();
  const from = state.info.from;
  $("from").replaceChildren(...from.map(a => el("option", {value: a, textContent: a})));
  $("from-line").hidden = from.length < 2;
  if (as && from.includes(as)) $("from").value = as;
  $("to").value = to; $("cc").value = cc; $("subject").value = subject; $("text").value = text;
  $("editor-title").textContent = answering ? "Reply" : "New mail";
  $("editor-error").textContent = state.info && !state.info.sending ? "Sending is switched off on this server." : state.info && !state.info.open ? "The vault on the server is closed, so nothing can be sent now." : "";
  state.answering = answering; state.once = fresh();
  $("editor").showModal();
  (to ? $("text") : $("to")).focus(); $("text").setSelectionRange(0, 0);
}

function reply(l, all) {
  const ours = state.info.from.map(a => a.toLowerCase()), mine = ours.includes(l.from.toLowerCase());
  const got = list(l.to + "," + (l.cc || "")).map(a => (a.match(/<([^>]+)>$/) || [, a])[1].toLowerCase());
  const as = mine ? l.from.toLowerCase() : got.find(a => ours.includes(a)) || ""; // answer from the address they wrote to
  const to = mine ? l.to : l.reply;
  const cc = all ? [...new Set(list((mine ? "" : l.to + ",") + l.cc))].filter(a => !ours.includes(a.toLowerCase()) && a.toLowerCase() !== to.toLowerCase()) : [];
  const old = l.text.slice(0, 20000).split("\n").map(t => "> " + t).join("\n");
  write(to, cc.join(", "), /^re:/i.test(l.subject) ? l.subject : "Re: " + l.subject, "\n\n" + (l.name || l.from) + " wrote on " + new Date(l.date * 1000).toLocaleString() + ":\n" + old, {folder: l.place, uid: l.uid}, as);
}

function base64(file) {
  return new Promise((ok, no) => {
    const r = new FileReader();
    r.onload = () => ok(r.result.slice(r.result.indexOf(",") + 1)); r.onerror = () => no(new Error("Cannot read " + file.name + "."));
    r.readAsDataURL(file);
  });
}

$("editor-form").onsubmit = async e => {
  e.preventDefault();
  $("send").disabled = true; $("editor-error").textContent = "";
  try {
    const fs = [...$("files").files];
    if (fs.reduce((n, f) => n + f.size, 0) > 17e6) throw new Error("The files are too large. Together they may have 17 MB.");
    const files = await Promise.all(fs.map(async f => ({name: f.name, type: f.type || "application/octet-stream", content: await base64(f)})));
    const a = state.answering;
    await call("/api/send", {From: $("from").value, To: list($("to").value), Cc: list($("cc").value), Bcc: list($("bcc").value), Subject: $("subject").value, Text: $("text").value,
      Files: files, Folder: a ? a.folder : "", UID: a ? a.uid : 0, Once: state.once});
    $("editor").close(); $("editor-form").reset();
    toast("On its way.");
    await Promise.all([folders(), state.folder === "Sent" ? load(true) : null]);
  } catch (e) {
    $("editor-error").textContent = e.message;
  } finally {
    $("send").disabled = false;
  }
};
const discard = () => { if (!$("text").value.trim() || confirm("Discard this mail?")) $("editor").close(); };
$("discard").onclick = discard;
$("editor").oncancel = e => { e.preventDefault(); discard(); };
$("editor-form").addEventListener("change", () => { state.once = fresh(); }); // a changed mail is a new mail

// ---- a small form in front of the page

// ask shows fields and calls done with their values. The form stays open if done fails.
function ask(head, text, fields, action, done, danger) {
  const d = $("form"), err = el("p", {className: "error", role: "alert"});
  return new Promise(ok => {
    // Not with the browser's "close" event: it can come late, when another form is open.
    const end = result => { if (d.open) d.close(); d.replaceChildren(); ok(result); };
    const yes = action ? el("button", {className: danger ? "danger" : "main", textContent: action}) : null;
    const f = el("form", {onsubmit: async e => {
      e.preventDefault(); err.textContent = ""; yes.disabled = true;
      try { end(await done() ?? true); } catch (x) { err.textContent = x.message; } finally { yes.disabled = false; }
    }}, el("h2", {id: "form-title", textContent: head}), text ? el("p", {className: "soft", textContent: text}) : null, ...fields, err,
    el("div", {className: "foot"}, el("button", {type: "button", textContent: action ? "Cancel" : "Close", onclick: () => end(false)}), yes));
    d.oncancel = e => { e.preventDefault(); end(false); };
    d.replaceChildren(f);
    if (!d.open) d.showModal();
    (f.querySelector("input:not([type=checkbox]),select") || yes || f.querySelector("button")).focus();
  });
}
const input = (label, props = {}) => { const i = el("input", {autocomplete: "off", ...props}); return [el("label", {}, label, i), i]; };
const choose = (label, options, value) => { const i = el("select", {}, ...options.map(([v, t]) => el("option", {value: v, textContent: t}))); i.value = value; return [el("label", {}, label, i), i]; };
const check = (label, on, more) => { const i = el("input", {type: "checkbox", checked: on}); return [el("label", {className: "check"}, i, el("span", {}, label, more ? el("small", {textContent: more}) : null)), i]; };

let proving = null; // one question at a time
function prove() {
  if (proving) return proving;
  const before = [...$("form").childNodes], cancel = $("form").oncancel, [l, i] = input("Device password", {type: "password", autocomplete: "current-password", required: true});
  // The question may come from inside another form. That one comes back afterwards.
  proving = ask("Is it you?", "A change like this needs your device password again. It counts for ten minutes.", [l], "Continue", async () => { await call("/api/prove", {Password: i.value.trim()}); })
    .then(ok => { if (before.length) { $("form").replaceChildren(...before); $("form").oncancel = cancel; $("form").showModal(); } return ok; }).finally(() => { proving = null; });
  return proving;
}

function password(head, address, pw) {
  const p = el("span", {className: "pass", textContent: pw});
  return ask(head, "This password is shown only once. Give it to this person in a safe way. It opens the mailbox " + address + ".",
    [p, el("button", {type: "button", textContent: "Copy", onclick: guard(async () => { await navigator.clipboard.writeText(pw); toast("Copied."); })})]);
}

// ---- rooms: pages that take the place of the mail

function leave() { state.room = ""; $("room").hidden = true; $("room").replaceChildren(); $("list").hidden = false; $("view").hidden = false; }

async function enter(name) {
  state.room = name; $("app").classList.remove("menu", "reading");
  const body = await rooms[name].draw();
  if (state.room !== name) return;
  $("list").hidden = true; $("view").hidden = true; $("room").hidden = false;
  const r = rooms[name];
  $("room").replaceChildren(el("div", {className: "room"}, el("header", {}, el("button", {className: "icon back", "aria-label": "Folders", onclick: () => $("app").classList.toggle("menu")}, icon("menu")),
    el("div", {}, el("h2", {textContent: r.name}), el("p", {textContent: r.text})), r.add ? el("button", {className: "main", onclick: guard(r.add)}, icon("write"), r.verb) : null), ...body));
  $("room").focus({preventScroll: true});
  folders().catch(() => {});
}
const again = () => enter(state.room);
const change = async q => { const v = await call("/api/admin", q); await again(); return v; };
const tag = (t, c = "") => el("span", {className: "tag " + c, textContent: t});
const table = l => l.length ? el("div", {className: "table"}, ...l) : el("p", {className: "note soft", textContent: "Nothing here yet."});
const words = s => s.split(/[\s,;]+/).filter(Boolean);
const day = s => new Date(s).toLocaleString([], {dateStyle: "medium", timeStyle: "short"});
let office = null;
const load2 = async () => { office = await call("/api/admin"); office.groups ||= []; office.firewall.rules ||= []; return office; };
const roles = () => [["member", "Member: their own mailbox"], ...(office.role === "owner" ? [["admin", "Admin: also people, groups and firewall"], ["owner", "Owner: everything"]] : [])];
const at = n => n + "@" + state.info.domain;
const writers = {anyone: "Anyone may write to it", inside: "Only people of this server may write to it", members: "Only its members may write to it"};

async function person(p) {
  const all = roles(), [rl, role] = choose("Role", all.some(r => r[0] === p.role) ? all : [[p.role, p.role]], p.role);
  const [al, also] = input("Other addresses of this person, before the @", {value: (p.aliases || []).join(", "), placeholder: "sales, first.last"});
  const [il, inside] = check("Only mail inside " + state.info.domain, !!p.inside, "They cannot write to the outside or get mail from there.");
  await ask(at(p.name), "", [rl, al, il], "Save", async () => {
    const l = words(also.value.replaceAll("@" + state.info.domain, ""));
    if (l.join() !== (p.aliases || []).join()) await call("/api/admin", {Do: "aliases", Name: p.name, List: l});
    if (inside.checked !== !!p.inside) await call("/api/admin", {Do: "inside", Name: p.name, On: inside.checked});
    if (role.value !== p.role) await call("/api/admin", {Do: "role", Name: p.name, Role: role.value});
  });
  await again();
}

async function groupForm(g) {
  const [nl, name] = input("Address", {value: g ? g.name : "", required: true, disabled: !!g, placeholder: "team"});
  const boxes = office.people.map(p => { const [l, i] = check(p.name, g ? (g.members || []).includes(p.name) : false); return {l, i, n: p.name}; });
  const [fl, from] = choose("Who may write to it", Object.entries(writers).map(([k, v]) => [k, v]), g ? g.from : "anyone");
  const [rl, rep] = check("Members may write as this address", g ? !!g.reply : true, "Useful for addresses such as support@.");
  await ask(g ? at(g.name) : "New group", g ? "" : "One address that reaches several people. Each of them gets a copy.", [nl, el("div", {}, el("span", {className: "soft", textContent: "Members"}), el("div", {className: "pick"}, ...boxes.map(b => b.l))), fl, rl], g ? "Save" : "Create", () =>
    call("/api/admin", {Do: g ? "group" : "group-new", Group: {name: name.value.replace("@" + state.info.domain, ""), members: boxes.filter(b => b.i.checked).map(b => b.n), from: from.value, reply: rep.checked}}));
  await again();
}

const targets = () => [["", "everybody"], ...office.people.map(p => [p.name, at(p.name)]), ...office.groups.map(g => [g.name, at(g.name) + " (group)"])];

const rooms = {
  people: {name: "People", admin: true, verb: "New address", text: "Everyone with a mailbox on this server.",
    add: async () => {
      const [nl, name] = input("Address", {required: true, placeholder: "ann", maxLength: 64}), [rl, role] = choose("Role", roles(), "member");
      let made = null;
      await ask("New address", "The part before @" + state.info.domain + ". Use a-z, 0-9, - and _.", [nl, rl], "Create", async () => {
        const n = name.value.trim().toLowerCase().replace("@" + state.info.domain, "");
        made = {n, ...await call("/api/admin", {Do: "create", Name: n, Role: role.value})};
      });
      await again();
      if (made) await password(at(made.n) + " is ready", at(made.n), made.password);
    },
    draw: async () => {
      await load2();
      const mine = state.info.me.split("@")[0];
      return [table(office.people.map(p => {
        const can = office.role === "owner" || p.role === "member";
        return el("div", {className: "item" + (p.off ? " off" : "")}, avatar(p.name, at(p.name), true),
          el("div", {}, el("b", {textContent: at(p.name)}), p.name === mine ? tag("you") : null, p.role === "member" ? null : tag(p.role, "strong"), p.inside ? tag("inside only") : null, p.off ? tag("off", "bad") : null,
            el("small", {textContent: (p.aliases && p.aliases.length ? "also " + p.aliases.join(", ") + " · " : "") + (p.devices === 1 ? "1 device" : p.devices + " devices")})),
          can ? el("span", {className: "tools"}, p.off ? null : button("Edit", () => person(p)),
            p.off ? null : button("New password", async () => {
              const [l, i] = input("Name of the device", {value: "browser", required: true, maxLength: 60});
              let pw = "";
              await ask("New password for " + at(p.name), "Whoever has it can read this mailbox, so the owner of the mailbox gets a mail about it.", [l], "Make a password", async () => { pw = (await call("/api/admin", {Do: "password", Name: p.name, Device: i.value})).password; });
              if (pw) { await again(); await password("Password for " + i.value, at(p.name), pw); }
            }),
            button(p.off ? "Switch on" : "Switch off", async () => {
              if (p.off || await ask("Switch off " + at(p.name) + "?", "All its devices are signed out, and new mail is refused. The old mail stays, and you can switch it on again.", [], "Switch off", async () => {}, true)) await change({Do: "off", Name: p.name, On: !p.off});
            }),
            p.off ? el("button", {className: "danger", textContent: "Delete", onclick: guard(async () => {
              const [l, i] = input("Type " + p.name + " to confirm", {required: true});
              await ask("Delete " + at(p.name) + " for good?", "All its mail is deleted. This cannot be undone.", [l], "Delete for good", async () => {
                if (i.value.trim() !== p.name) throw new Error("The name is different.");
                await call("/api/admin", {Do: "delete", Name: p.name});
              }, true);
              await again();
            })}) : null) : null);
      }))];
    }},
  groups: {name: "Groups", admin: true, verb: "New group", text: "One address for several people, such as team@ or support@.",
    add: () => groupForm(null),
    draw: async () => {
      await load2();
      return [table(office.groups.map(g => el("div", {className: "item"}, el("span", {className: "face"}, icon("groups")),
        el("div", {}, el("b", {textContent: at(g.name)}), g.reply ? tag("members may write as it") : null, el("small", {textContent: (g.members || []).join(", ") || "Nobody is in it, so mail is refused"}), el("small", {textContent: writers[g.from]})),
        el("span", {className: "tools"}, button("Edit", () => groupForm(g)), el("button", {className: "danger", textContent: "Delete", onclick: guard(async () => {
          if (await ask("Delete " + at(g.name) + "?", "The address stops working. Its members keep the mail they have.", [], "Delete", async () => {}, true)) await change({Do: "group-delete", Name: g.name});
        })})))))];
    }},
  wall: {name: "Firewall", admin: true, verb: "New rule", text: "Decides who may reach you at all. What it lets in is still judged by the spam filter.",
    add: async () => {
      const [dl, act] = choose("What to do", [["block", "Block: never take mail from them"], ["allow", "Allow: they may write even when others may not"]], "block");
      const [wl, who] = input("Who", {required: true, placeholder: "ann@shop.com, shop.com or 203.0.113.0/24"}), [fl, target] = choose("For", targets(), ""), [nl, note] = input("Note", {maxLength: 200, placeholder: "why (optional)"});
      await ask("New rule", "An address, a whole domain with its subdomains, or a network. Blocking always wins over allowing.", [dl, wl, fl, nl], "Add", () => call("/api/admin", {Do: "rule", Rule: {do: act.value, who: who.value, for: target.value, note: note.value}}));
      await again();
    },
    draw: async () => {
      const w = (await load2()).firewall;
      const [ml, mode] = choose("Who may write to us", [["open", "Everybody, except who is blocked"], ["listed", "Only allowed senders, and people of this server"]], w.mode);
      const [ol, only] = input("Allowed senders only, for these addresses", {value: (w.only || []).join(", "), placeholder: "nobody in particular"});
      const [ul, out] = input("We may write only to these domains", {value: (w.outward || []).join(", "), placeholder: "every domain"});
      const [sl, sign] = input("Devices may sign in only from these networks", {value: (w.sign_in || []).join(", "), placeholder: "everywhere"});
      const save = guard(async e => {
        e.preventDefault();
        await call("/api/admin", {Do: "wall", Wall: {mode: mode.value, only: words(only.value), outward: words(out.value), sign_in: words(sign.value)}});
        toast("Saved. It counts from now on."); await again();
      });
      return [el("form", {className: "table choice", onsubmit: save}, ml, ol, ul, sl, el("p", {className: "soft", textContent: "You are signed in from " + office.ip + ". An allowed sender must be proven, so a forged name does not get in."}), el("div", {className: "foot"}, el("button", {className: "main", textContent: "Save"}))),
        el("h3", {textContent: "Rules"}), table(w.rules.map(r => el("div", {className: "item"}, el("div", {}, tag(r.do === "block" ? "blocked" : "allowed", r.do === "block" ? "bad" : "good"), " ", el("b", {textContent: r.who}), r.for ? " for " + r.for : "", el("small", {textContent: (r.note ? r.note + " · " : "") + (r.by || "the console") + ", " + day(r.created)})),
          button("Remove", () => change({Do: "rule-delete", ID: r.id})))))];
    }},
  record: {name: "Activity", admin: true, text: "What administrators changed, newest first. It is stored locked, and written before each change.",
    draw: async () => [table((await call("/api/admin/record") || []).map(e => el("div", {className: "item"}, el("div", {}, el("b", {textContent: e.by}), " " + e.what, el("small", {textContent: day(e.at)})))))]},
  settings: {name: "Settings", text: "Your photo, your devices, the senders you trust, and how this page looks.",
    draw: async () => {
      const [l, known] = await Promise.all([call("/api/devices"), call("/api/allowed").catch(e => e)]);
      const [tl, theme] = choose("Colours", [["", "Like this computer"], ["light", "Light"], ["dark", "Dark"]], root.dataset.theme || "");
      theme.onchange = () => { root.dataset.theme = theme.value; try { localStorage.setItem("theme", theme.value); } catch { /* only for now, then */ } };
      const pick = el("input", {type: "file", accept: "image/*", hidden: true, onchange: guard(async () => {
        if (!pick.files[0]) return;
        await call("/api/photo", {Photo: await shrink(pick.files[0])});
        photos = Date.now(); drawMe(); await again(); toast("Your photo is saved.");
      })});
      return [el("h3", {textContent: "Your photo"}), table([el("div", {className: "item photo"}, avatar(state.info.me, state.info.me, true),
          el("div", {}, el("small", {textContent: "People with a mailbox on this server see it. Gmail and other services do not."})),
          el("span", {className: "tools"}, pick, button("Choose a photo", () => pick.click()),
            button("Remove", async () => { await call("/api/photo", {}); photos = Date.now(); drawMe(); await again(); })))]),
        el("h3", {textContent: "Devices"}), table(l.map(d => el("div", {className: "item"}, el("div", {}, el("b", {textContent: d.name}), d.this ? tag("this browser") : null, d.now ? tag("signed in", "good") : null,
          el("small", {textContent: d.used ? "Last used " + day(d.used * 1000) : "Never used"})),
        button("Sign out for good", async () => {
          if (!await ask("Sign out " + d.name + "?", "Its password stops working at once.", [], "Sign out", async () => {}, true)) return;
          await call("/api/signout", {Name: d.name});
          if (d.this) return signedOut();
          await again();
        })))), el("p", {className: "tools"}, button("Add a device", async () => {
          const [dl, i] = input("Name", {required: true, placeholder: "phone", maxLength: 60});
          let pw = "";
          await ask("Add a device", "It gets its own password. If you lose it, you sign out only that one.", [dl], "Make a password", async () => { pw = (await call("/api/device", {Name: i.value})).password; });
          if (pw) { await again(); await password("Password for " + i.value, state.info.me, pw); }
        }, "write")),
        el("h3", {textContent: "Senders that never go to spam"}), ...(known instanceof Error ? [el("p", {className: "note soft", textContent: known.message})] : [table(known.map(k => { const [a, n] = k.split(" "); return el("div", {className: "item"}, el("div", {}, el("b", {textContent: a}), el("small", {textContent: n ? "when it comes from " + n : "when the sender is proven"})), button("Remove", async () => { await call("/api/allowed", {Address: a, Remove: true}); await again(); })); })),
        el("p", {className: "tools"}, button("Add a sender", async () => { const [al, a] = input("Address", {type: "email", required: true}); await ask("Trust a sender", "The spam filter stays as it is for everybody else.", [al], "Add", () => call("/api/allowed", {Address: a.value})); await again(); }, "write"))]),
        el("h3", {textContent: "Look"}), el("div", {className: "table choice"}, tl),
        el("h3", {textContent: "Keys"}), el("p", {className: "soft"}, ...[["c", "write"], ["/", "search"], ["j", "next mail"], ["k", "mail before"], ["r", "reply"], ["e", "archive"], ["Esc", "close"]].flatMap(([k, t]) => [el("kbd", {textContent: k}), " " + t + "   "]))];
    }},
};

document.addEventListener("keydown", guard(async e => {
  if (e.ctrlKey || e.metaKey || e.altKey || $("app").hidden || document.querySelector("dialog[open]") || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
  if (e.key === "Escape") { $("app").classList.remove("menu"); if (state.open) { close(); draw(); } return; }
  if (e.key === "c") { e.preventDefault(); return write(); }
  if (state.room) return;
  if (e.key === "/") { e.preventDefault(); return $("words").focus(); }
  if (state.folder === "drafts") return;
  const g = groups(), n = g.findIndex(l => l.some(m => m.uid === state.open));
  if (e.key === "j" && g[n + 1]) return show(g[n + 1][0].uid);
  if (e.key === "k" && n > 0) return show(g[n - 1][0].uid);
  if (!state.open) return;
  if (e.key === "r") { const b = [...$("view").querySelectorAll("button")].find(b => b.textContent === "Reply"); e.preventDefault(); b && b.click(); }
  if (e.key === "e" && state.folder === "INBOX") return move(n < 0 ? [state.open] : g[n].map(m => m.uid), "Archive");
}));

$("login-form").onsubmit = async e => {
  e.preventDefault();
  $("login-error").textContent = "";
  const b = e.target.querySelector("button"); b.disabled = true;
  try {
    await call("/login", {Name: $("login-name").value.trim(), Password: $("login-pass").value.trim()});
    $("login-pass").value = "";
    await start();
  } catch (e) { $("login-error").textContent = e.message; } finally { b.disabled = false; }
};
$("logout").onclick = guard(async () => { await call("/logout", {}); signedOut(); });
$("logout").append(icon("out")); $("logout").title = "Sign out"; $("logout").setAttribute("aria-label", "Sign out");
$("menu").append(icon("menu")); $("menu").setAttribute("aria-label", "Folders");
$("compose").append(icon("write"), "Write");
$("shade").onclick = () => $("app").classList.remove("menu");
$("compose").onclick = () => { $("app").classList.remove("menu"); write(); };
$("menu").onclick = () => $("app").classList.toggle("menu");
$("more").onclick = guard(() => load(false));
$("search").onsubmit = guard(async e => { e.preventDefault(); if (state.folder === "drafts") return; state.words = $("words").value.trim(); close(); await load(true); });

async function start() {
  state.folder = "INBOX"; leave();
  await folders(); close();
  $("login").hidden = true; $("app").hidden = false;
  await load(true);
}
start().catch(() => { signedOut(); call("/api/ways").then(w => { $("sso").hidden = !w.sso; }).catch(() => {}); });
setInterval(() => {
  if (state.info && !document.hidden) folders().then(() => { if (!state.words && !state.picked.size && !state.room && state.folder !== "drafts" && state.mail.length <= 50) return load(true); }).catch(() => {});
}, 30000);
