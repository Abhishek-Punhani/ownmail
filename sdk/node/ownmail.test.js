// Runs against `ownmail dev`. Set OWNMAIL_URL if it uses another port.
import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { Ownmail, OwnmailError, Sandbox } from "./index.js";

const url = process.env.OWNMAIL_URL;
const mail = new Ownmail({ url, retries: 1 }), box = new Sandbox({ url });
const hello = { from: "Shop <shop@example.test>", to: "ann@node.test", subject: "Grüße 🎉", text: "Hi" };

test("a mail is caught as it was sent", async () => {
  const sent = await mail.send({ ...hello, html: "<b>Hi</b>", attachments: [{ name: "a.txt", content: "Ä" }] });
  assert.equal(sent.recipients[0].state, "test");
  const got = await box.waitFor({ to: "ann@node.test" });
  assert.equal(got.id, sent.id);
  assert.equal(got.subject, hello.subject);
  assert.equal(got.attachments[0].content.toString(), "Ä");
  assert.equal((await mail.get(sent.id)).messageId, sent.messageId);
});
test("simulated trouble", async () => {
  const r = await mail.send({ ...hello, to: ["fail@simulate.test", "wait@simulate.test"] });
  assert.deepEqual(r.recipients.map((x) => x.state), ["failed", "waiting"]);
  assert.ok(r.recipients[1].nextTry > new Date());
});
test("the same number never makes a second mail", async () => {
  const m = { ...hello, to: "twice@node.test", idempotencyKey: "order-1-" + Date.now() };
  assert.equal((await mail.send(m)).id, (await mail.send(m)).id);
  assert.equal((await box.list({ to: "twice@node.test" })).length, 1);
  await assert.rejects(mail.send({ ...m, text: "other" }), { code: "already_exists" });
});
test("a lost answer does not make a second mail", async () => {
  let calls = 0;
  const bad = http.createServer((q, a) => { // passes the first request on, and then cuts the line
    let b = ""; q.on("data", (d) => (b += d)).on("end", async () => {
      const r = await fetch((url ?? "http://127.0.0.1:2580") + q.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: b });
      const t = await r.text();
      if (++calls === 1) return q.socket.destroy();
      a.writeHead(r.status, { "Content-Type": "application/json" }).end(t);
    });
  }).listen(0, "127.0.0.1");
  await new Promise((ok) => bad.on("listening", ok));
  await new Ownmail({ url: "http://127.0.0.1:" + bad.address().port }).send({ ...hello, to: "lost@node.test" });
  bad.close();
  assert.equal(calls, 2);
  assert.equal((await box.list({ to: "lost@node.test" })).length, 1);
});
test("mistakes are explained", async () => {
  await assert.rejects(mail.send({ ...hello, subject: "x\r\nBcc: evil@evil.test" }), { code: "invalid_argument" });
  await assert.rejects(mail.send({ ...hello, to: [] }), OwnmailError);
  assert.throws(() => new Ownmail({ key: "k", url: "http://mail.example.com" }), /https/);
  assert.throws(() => new Ownmail({ url: "https://mail.example.com", key: "" }), /OWNMAIL_KEY/);
  await assert.rejects(new Ownmail({ url: "http://127.0.0.1:9", retries: 0 }).send(hello), /ownmail dev/);
});
