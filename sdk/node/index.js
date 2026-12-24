// Send mail through your own ownmail server. No dependencies. Needs Node 18 or newer.
// The contract is proto/ownmail/v1/mail.proto, spoken as Connect: HTTP with JSON.
import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";

const LOCAL = "http://127.0.0.1:2580";
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const list = (x) => (x === undefined ? [] : Array.isArray(x) ? x : [x]);

export class OwnmailError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "OwnmailError";
    this.code = code; // such as "invalid_argument"; "unavailable" if nobody answered
  }
}

class Client {
  #key;
  #url;
  #retries;
  constructor(key, url, retries) {
    const u = new URL(url);
    this.local = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname);
    if (u.protocol !== "https:" && !this.local) throw new OwnmailError("the key would be readable on the way: use https", "invalid_argument");
    this.#key = key;
    this.#url = u.origin;
    this.#retries = retries;
  }

  async call(method, body) {
    for (let n = 0; ; n++) {
      let error = new OwnmailError(this.local ? "no server on this computer: start one with `ownmail dev`" : "the server cannot be reached", "unavailable");
      try {
        const r = await fetch(`${this.#url}/ownmail.v1.${method}`, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(60_000), body: JSON.stringify(body),
          headers: { "Content-Type": "application/json", "Connect-Protocol-Version": "1", ...(this.#key && { Authorization: "Bearer " + this.#key }) },
        });
        const answer = await r.json().catch(() => ({}));
        if (r.ok) return answer;
        error = new OwnmailError(answer.message ?? "HTTP " + r.status, answer.code ?? "unknown");
        if (r.status < 500) throw error;
      } catch (e) {
        if (e === error) throw e;
      }
      if (n >= this.#retries) throw error;
      await wait(500 * 2 ** n);
    }
  }
}

const mail = (m) => ({
  id: m.id, messageId: m.messageId, created: new Date(m.created),
  recipients: (m.recipients ?? []).map((r) => ({
    address: r.address, state: r.state.replace("STATE_", "").toLowerCase(), reason: r.reason ?? "", tries: r.tries ?? 0,
    ...(r.nextTry && { nextTry: new Date(r.nextTry) }),
  })),
});

export class Ownmail {
  #c;
  constructor({ key = process.env.OWNMAIL_KEY, url = process.env.OWNMAIL_URL ?? LOCAL, retries = 3 } = {}) {
    this.#c = new Client(key, url, retries);
    if (!key && !this.#c.local) throw new OwnmailError("no API key: set OWNMAIL_KEY", "unauthenticated");
  }

  async send({ from, to, cc, bcc, replyTo, subject, text, html, attachments, idempotencyKey = randomUUID() }) {
    const files = await Promise.all(list(attachments).map(async (a) => {
      const data = a.path ? await readFile(a.path) : Buffer.from(a.content);
      return { name: a.name ?? basename(a.path ?? ""), type: a.type ?? "application/octet-stream", content: data.toString("base64") };
    }));
    // Every try carries the same number, so a lost answer never becomes a second mail.
    const r = await this.#c.call("MailService/Send", { from, to: list(to), cc: list(cc), bcc: list(bcc), replyTo, subject, text, html, attachments: files, idempotencyKey });
    return mail(r.mail);
  }

  async get(id) {
    return mail((await this.#c.call("MailService/Get", { id })).mail);
  }
}

/** For automated tests: reads what `ownmail dev` has caught. */
export class Sandbox {
  #c;
  constructor({ url = LOCAL } = {}) {
    this.#c = new Client(undefined, url, 0);
    if (!this.#c.local) throw new OwnmailError("the sandbox is only for this computer", "invalid_argument");
  }

  async list({ to = "" } = {}) {
    const r = await this.#c.call("SandboxService/List", { to });
    return (r.mails ?? []).map((m) => ({
      ...mail(m.mail), from: m.from ?? "", subject: m.subject ?? "", text: m.text ?? "", html: m.html ?? "",
      attachments: (m.attachments ?? []).map((a) => ({ name: a.name, type: a.type, content: Buffer.from(a.content ?? "", "base64") })),
    }));
  }

  async clear() {
    await this.#c.call("SandboxService/Clear", {});
  }

  /** Waits until a mail to this address arrives, and returns the newest one. */
  async waitFor({ to, timeout = 5000 }) {
    for (const end = Date.now() + timeout; ; ) {
      const [m] = await this.list({ to });
      if (m) return m;
      if (Date.now() > end) throw new OwnmailError(`no mail to ${to} within ${timeout} ms`, "deadline_exceeded");
      await wait(50);
    }
  }
}
