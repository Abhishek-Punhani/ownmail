"""Send mail through your own ownmail server. No dependencies.

The contract is proto/ownmail/v1/mail.proto, spoken as Connect: HTTP with JSON.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Optional, Sequence, Union

LOCAL = "http://127.0.0.1:2580"


class OwnmailError(Exception):
    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code  # such as "invalid_argument"; "unavailable" if nobody answered


@dataclass(frozen=True)
class Recipient:
    address: str
    state: str  # waiting, sent, failed or test
    reason: str = ""
    tries: int = 0


@dataclass(frozen=True)
class Attachment:
    name: str
    content: bytes
    type: str = "application/octet-stream"


@dataclass(frozen=True)
class Mail:
    id: str
    message_id: str
    created: str
    recipients: list[Recipient] = field(default_factory=list)


@dataclass(frozen=True)
class CaughtMail(Mail):
    from_: str = ""
    subject: str = ""
    text: str = ""
    html: str = ""
    attachments: list[Attachment] = field(default_factory=list)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):  # the key must not follow to another server
        return None


class _Client:
    def __init__(self, key: Optional[str], url: str, retries: int):
        u = urllib.parse.urlsplit(url)
        self.local = u.hostname in ("127.0.0.1", "localhost", "::1")
        if u.scheme != "https" and not self.local:
            raise OwnmailError("the key would be readable on the way: use https", "invalid_argument")
        self._key, self._url, self._retries = key, url.rstrip("/"), retries
        self._open = urllib.request.build_opener(_NoRedirect).open

    def call(self, method: str, body: dict) -> dict:
        head = {"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
        if self._key:
            head["Authorization"] = "Bearer " + self._key
        for n in range(self._retries + 1):
            r = urllib.request.Request(self._url + "/ownmail.v1." + method, data=json.dumps(body).encode(), method="POST", headers=head)
            try:
                with self._open(r, timeout=60) as a:
                    return json.load(a)
            except urllib.error.HTTPError as e:
                try:
                    a = json.load(e)
                except ValueError:
                    a = {}
                error = OwnmailError(a.get("message", "HTTP %d" % e.code), a.get("code", "unknown"))
                if e.code < 500:
                    raise error from None
            except (OSError, ValueError):
                error = OwnmailError("no server on this computer: start one with `ownmail dev`" if self.local else "the server cannot be reached", "unavailable")
            if n < self._retries:
                time.sleep(0.5 * 2 ** n)
        raise error


def _mail(m: dict) -> dict:
    return {"id": m["id"], "message_id": m["messageId"], "created": m["created"], "recipients": [
        Recipient(r["address"], r["state"].replace("STATE_", "").lower(), r.get("reason", ""), r.get("tries", 0)) for r in m.get("recipients", [])]}


_Many = Union[str, Sequence[str]]


def _list(x: _Many) -> list:
    return [x] if isinstance(x, str) else list(x)


class Ownmail:
    """Defaults: OWNMAIL_KEY, OWNMAIL_URL, or the local test server, which needs no key."""

    def __init__(self, key: Optional[str] = None, url: Optional[str] = None, retries: int = 3):
        key = key or os.environ.get("OWNMAIL_KEY")
        self._c = _Client(key, url or os.environ.get("OWNMAIL_URL") or LOCAL, retries)
        if not key and not self._c.local:
            raise OwnmailError("no API key: set OWNMAIL_KEY", "unauthenticated")

    def send(self, *, from_: str, to: _Many, subject: str = "", text: str = "", html: str = "", cc: _Many = (), bcc: _Many = (),
             reply_to: str = "", attachments: Sequence[Attachment] = (), idempotency_key: Optional[str] = None) -> Mail:
        # Every try carries the same number, so a lost answer never becomes a second mail.
        r = self._c.call("MailService/Send", {
            "from": from_, "to": _list(to), "cc": _list(cc), "bcc": _list(bcc), "replyTo": reply_to, "subject": subject, "text": text, "html": html,
            "attachments": [{"name": a.name, "type": a.type, "content": base64.b64encode(a.content).decode()} for a in attachments],
            "idempotencyKey": idempotency_key or str(uuid.uuid4())})
        return Mail(**_mail(r["mail"]))

    def get(self, id: str) -> Mail:
        return Mail(**_mail(self._c.call("MailService/Get", {"id": id})["mail"]))


class Sandbox:
    """For automated tests: reads what `ownmail dev` has caught."""

    def __init__(self, url: str = LOCAL):
        self._c = _Client(None, url, 0)
        if not self._c.local:
            raise OwnmailError("the sandbox is only for this computer", "invalid_argument")

    def list(self, to: str = "") -> list[CaughtMail]:
        return [CaughtMail(**_mail(m["mail"]), from_=m.get("from", ""), subject=m.get("subject", ""), text=m.get("text", ""), html=m.get("html", ""),
                           attachments=[Attachment(a["name"], base64.b64decode(a.get("content", "")), a.get("type", "")) for a in m.get("attachments", [])])
                for m in self._c.call("SandboxService/List", {"to": to}).get("mails", [])]

    def clear(self) -> None:
        self._c.call("SandboxService/Clear", {})

    def wait_for(self, to: str, timeout: float = 5) -> CaughtMail:
        """Waits until a mail to this address arrives, and returns the newest one."""
        end = time.monotonic() + timeout
        while True:
            found = self.list(to)
            if found:
                return found[0]
            if time.monotonic() > end:
                raise OwnmailError("no mail to %s within %s s" % (to, timeout), "deadline_exceeded")
            time.sleep(0.05)
