export type State = "waiting" | "sent" | "failed" | "test";
export type ErrorCode = "invalid_argument" | "unauthenticated" | "permission_denied" | "not_found" | "already_exists"
  | "resource_exhausted" | "failed_precondition" | "deadline_exceeded" | "unavailable" | "internal" | "unknown" | (string & {});

export interface Recipient {
  address: string;
  state: State;
  /** Why it failed or still waits. */
  reason: string;
  tries: number;
  nextTry?: Date;
}

export interface Mail {
  id: string;
  messageId: string;
  created: Date;
  recipients: Recipient[];
}

export type Attachment =
  | { path: string; name?: string; type?: string }
  | { content: string | Uint8Array; name: string; type?: string };

export interface SendOptions {
  /** "ann@example.com" or "Ann <ann@example.com>" */
  from: string;
  to: string | string[];
  cc?: string | string[];
  bcc?: string | string[];
  replyTo?: string;
  subject?: string;
  text?: string;
  html?: string;
  attachments?: Attachment[];
  /** Use your own number, such as an order number, to never send the same mail twice within a day. */
  idempotencyKey?: string;
}

export class OwnmailError extends Error {
  code: ErrorCode;
}

export class Ownmail {
  /** Defaults: OWNMAIL_KEY, OWNMAIL_URL, or the local test server, which needs no key. */
  constructor(options?: { key?: string; url?: string; retries?: number });
  send(options: SendOptions): Promise<Mail>;
  get(id: string): Promise<Mail>;
}

export interface CaughtMail extends Mail {
  from: string;
  subject: string;
  text: string;
  html: string;
  attachments: { name: string; type: string; content: Buffer }[];
}

/** For automated tests: reads what `ownmail dev` has caught. */
export class Sandbox {
  constructor(options?: { url?: string });
  list(filter?: { to?: string }): Promise<CaughtMail[]>;
  clear(): Promise<void>;
  waitFor(filter: { to: string; timeout?: number }): Promise<CaughtMail>;
}
