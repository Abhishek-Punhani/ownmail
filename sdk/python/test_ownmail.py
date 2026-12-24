"""Runs against `ownmail dev`. Set OWNMAIL_URL if it uses another port."""
import os
import unittest

from ownmail import LOCAL, Attachment, Ownmail, OwnmailError, Sandbox

URL = os.environ.get("OWNMAIL_URL", LOCAL)
HELLO = dict(from_="Shop <shop@example.test>", subject="Grüße 🎉", text="Hi")


class Test(unittest.TestCase):
    def setUp(self):
        self.mail, self.box = Ownmail(url=URL, retries=0), Sandbox(URL)

    def test_caught(self):
        sent = self.mail.send(to="ann@py.test", attachments=[Attachment("a.bin", b"\0\xff")], **HELLO)
        got = self.box.wait_for("ann@py.test")
        self.assertEqual((got.id, got.subject, got.attachments[0].content), (sent.id, HELLO["subject"], b"\0\xff"))
        self.assertEqual(self.mail.get(sent.id).recipients[0].state, "test")

    def test_trouble(self):
        r = self.mail.send(to=["fail@simulate.test", "wait@simulate.test"], **HELLO)
        self.assertEqual([x.state for x in r.recipients], ["failed", "waiting"])

    def test_mistakes(self):
        for change in ({"to": "x"}, {"to": []}, {"to": "a@b.test", "reply_to": "a@b.test\nX: y"}):
            with self.assertRaises(OwnmailError) as e:
                self.mail.send(**HELLO, **change)
            self.assertEqual(e.exception.code, "invalid_argument")
        with self.assertRaises(OwnmailError):
            Ownmail(key="k", url="http://mail.example.com")


if __name__ == "__main__":
    unittest.main()
