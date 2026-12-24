"use strict";
const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const money = (n) => n.toLocaleString(undefined, { maximumFractionDigits: 2 });
const kinds = { lead: "Interested", no: "Not interested", stop: "Wants no mail", away: "Automatic", other: "Unclear" };
const say = (t) => { document.getElementById("error").textContent = t; };
let last = "";

async function act(body) {
  const r = await fetch("/do", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) say((await r.json().catch(() => ({}))).error ?? "This did not work."); else say("");
  last = ""; load();
}
function funnel(r) {
  const steps = [["Written", r.written], ["Approved", r.sent], ["Delivered", r.delivered], ["Replied", r.replied], ["Leads", r.leads], ["Won", r.won]];
  const top = Math.max(1, ...steps.map((s) => s[1]));
  return el("div", {}, ...steps.map(([name, n]) => {
    const fill = el("div", { className: "fill" }); fill.style.width = `calc((100% - 50px) * ${n / top})`;
    return el("div", { className: "bar", title: `${name}: ${n}` + (r.written ? ` (${Math.round(100 * n / r.written)}% of written)` : "") },
      el("span", { textContent: name }), el("div", { className: "track" }, fill, el("span", { className: "num", textContent: n })));
  }));
}
function replies(r) {
  if (!r.replies.length) return el("p", { className: "dim", textContent: "No answers yet." });
  return el("div", { className: "scroll" }, el("table", {},
    el("tr", {}, ...["From", "Subject", "Meaning", "Sale worth"].map((t) => el("th", { textContent: t }))),
    ...r.replies.slice(0, 50).map((p) => {
      const kind = el("select", { ariaLabel: "Meaning" }, ...Object.entries(kinds).map(([k, t]) => el("option", { value: k, textContent: t, selected: k === p.kind })));
      kind.onchange = () => act({ do: "judge", reply: p.id, kind: kind.value, amount: 0 });
      const worth = el("input", { type: "number", min: 0, step: "any", ariaLabel: "Sale worth", value: p.value || "", disabled: p.kind !== "lead" });
      worth.onchange = () => act({ do: "judge", reply: p.id, kind: "lead", amount: Number(worth.value) });
      return el("tr", {}, el("td", { textContent: p.from }), el("td", { textContent: p.subject }), el("td", {}, kind), el("td", {}, worth));
    })));
}
function card(r) {
  const pause = el("button", { textContent: r.paused ? "Allow again" : "Pause" });
  pause.onclick = () => act({ do: r.paused ? "resume" : "pause", app: r.app });
  const cost = el("input", { type: "number", min: 0, step: "any", value: r.cost || "", ariaLabel: "Cost so far" });
  cost.onchange = () => act({ do: "cost", app: r.app, amount: Number(cost.value) });
  const facts = (l) => el("dl", {}, ...l.flatMap(([a, b]) => [el("dt", { textContent: a }), el("dd", {}, b)]));
  const each = (n) => (n && r.cost ? money(r.cost / n) : "–");
  return el("article", {},
    el("div", { className: "top" }, el("h2", { textContent: r.app }), el("span", { className: "dim small", textContent: `mailbox ${r.mailbox}, ${r.drafts ? "reads and drafts" : "only reads"}` }),
      ...(r.paused ? [el("span", { className: "paused", textContent: "Paused" })] : []), pause),
    el("div", { className: "two" },
      el("section", {}, el("h3", { textContent: "Results" }), funnel(r)),
      el("section", {}, el("h3", { textContent: "Money (your numbers)" }),
        facts([["Sales", money(r.value)], ["Cost so far", cost], ["Estimated profit", money(r.value - r.cost)], ["Cost per reply", each(r.replied)], ["Cost per lead", each(r.leads)]]),
        el("h3", { textContent: "Safety" }),
        facts([["Drafts that wait for you", r.open], ["Drafts you rejected", r.rejected], ["Refused requests", r.refused], ["People who want no mail", r.stops], ["Not delivered", r.failed], ["Mails read", r.reads]]))),
    el("h3", { textContent: "Answers" }), replies(r));
}
async function load() {
  if (document.activeElement && ["INPUT", "SELECT"].includes(document.activeElement.tagName)) return;
  try {
    const r = await fetch("/data"), text = await r.text();
    if (r.status === 401) return say("You are signed out. Get a new link with: ownmail dashboard");
    const d = JSON.parse(text);
    if (!r.ok) return say(d.error);
    if (text === last) return;
    last = text; say("");
    document.getElementById("apps").replaceChildren(...(d.length ? d.map(card) : [el("p", { textContent: "No agents yet. Add one with: ownmail app create NAME -draft" })]));
  } catch { say("The server is not running."); }
}
load(); setInterval(load, 5000);
