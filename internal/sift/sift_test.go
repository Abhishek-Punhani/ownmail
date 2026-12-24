package sift

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ownmail/internal/content"
	"ownmail/internal/learn"
	"ownmail/internal/smtp"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

const scam = "Subject: Update required\r\nFrom: Support <a@shop.test>\r\n\r\nDear user, your mailbox password expires today. Verify your account now, download the attached document and log into your account to avoid suspension. Click the link below to verify your credentials.\r\n"

func sifter(t *testing.T, verified string) *Sifter {
	dir := t.TempDir()
	for _, u := range []string{"me", "you"} {
		os.MkdirAll(filepath.Join(dir, "mail", u, spool.Spam), 0o700)
	}
	return &Sifter{Links: content.NewChecker("example.test"), Model: learn.Default(), Dir: dir,
		Sender: func(context.Context, smtp.Envelope, io.Reader) (smtp.Judgement, error) {
			return smtp.Judgement{Verified: verified}, nil
		}}
}

func exceptions(s *Sifter) []string { k, _ := s.Exceptions("me"); return k }

func taught(s *Sifter) *learn.Model { m, _ := s.model("me"); return m }

func run(t *testing.T, s *Sifter, raw string, to ...string) smtp.Judgement {
	t.Helper()
	j, err := s.Judge(context.Background(), smtp.Envelope{To: to}, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.SplitSeq(strings.TrimSuffix(j.Header, "\r\n"), "\r\n") {
		if !strings.HasPrefix(l, "X-Ownmail-") || len(l) > 900 || strings.ContainsAny(l, "\r\n") {
			t.Errorf("odd line %q", l)
		}
		for _, r := range l {
			if r > 0x7e {
				t.Errorf("letter %U in our findings", r)
			}
		}
	}
	return j
}

func TestPolicy(t *testing.T) {
	if j := run(t, sifter(t, ""), scam, "me"); j.Folders["me"] != spool.Spam {
		t.Error("unproven spam must be put aside")
	}
	if j := run(t, sifter(t, "shop.test"), scam, "me"); j.Folders["me"] != "" || !strings.Contains(j.Header, "X-Ownmail-Spam") {
		t.Error("the model alone must only mark, not hide")
	}
	if j := run(t, sifter(t, "shop.test"), scam+"https://paypaal.com/\r\n", "me"); j.Folders["me"] != spool.Spam {
		t.Error("model and a warning together put mail aside")
	}
	hi := "From: Ann <ann@shop.test>\r\n\r\nHi, are you coming for lunch on Friday? Ann\r\n"
	if j := run(t, sifter(t, ""), hi, "me"); j.Folders["me"] != "" || j.Suspicious || strings.Contains(j.Header, "Spam") {
		t.Errorf("friendly mail: %+v", j)
	}
	if j := run(t, sifter(t, "shop.test"), hi+"https://paypa1.com/\r\n", "me"); !j.Suspicious {
		t.Error("danger counts even with a proven sender")
	}
	if j := run(t, sifter(t, ""), "From: \"x\u202e@tesla.com\" <a@b.test>\r\n\r\n<a>https://\u202ex.pаypal.com.ru/\r\n", "me"); j.Header == "" {
		t.Error("no findings")
	}
}

func TestLearn(t *testing.T) {
	home, away := "203.0.113.9", "198.51.100.7"
	other := strings.Replace(scam, "a@shop.test", "b@other.test", 1)
	for _, verified := range []string{"shop.test", ""} {
		s := sifter(t, "")
		send := func(raw, ip, proven string) string {
			s.Sender = func(context.Context, smtp.Envelope, io.Reader) (smtp.Judgement, error) {
				return smtp.Judgement{Verified: proven}, nil
			}
			j, err := s.Judge(context.Background(), smtp.Envelope{To: []string{"me", "you"}, ClientIP: ip}, strings.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if j.Suspicious {
				return "suspicious"
			}
			if j.Folders["you"] != spool.Spam && proven == "" {
				t.Error("an exception of one user must not count for another")
			}
			return j.Folders["me"]
		}
		// A warning is the second sign, so that proven mail can go to spam as well.
		text := scam + "https://paypaal.com/\r\n"
		head := "X-Ownmail-Sender: unproven shop.test\r\n"
		if verified != "" {
			head = "X-Ownmail-Sender: verified shop.test by signature\r\n"
		}
		if send(text, home, verified) != spool.Spam {
			t.Fatal("must be spam at first")
		}
		p := filepath.Join(s.Dir, "mail", "me", spool.Spam, "1.eml")
		os.WriteFile(p, []byte(head+"Received: from x.test (["+home+"])\r\n\tby us\r\nReceived: from y (["+away+"])\r\n"+text), 0o600)
		if err := s.Learn("me", p, false); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(s.Dir, "mail", "me", "1.eml")); err != nil {
			t.Error("the mail was not moved", err)
		}
		if got := send(text, home, verified); got != "" {
			t.Errorf("verified %q: the exception does not work: %q", verified, got)
		}
		if send(other, home, "") != spool.Spam {
			t.Error("the same text from someone else must still be spam")
		}
		if send(text, away, "") != spool.Spam {
			t.Error("a forger with the same address must not profit")
		}
		if send(text+"https://paypa1.com/\r\n", home, verified) != "suspicious" {
			t.Error("a danger counts in spite of the exception")
		}
		if len(taught(s).Own) != 0 {
			t.Error("good must not change the model")
		}
		if err := s.Learn("me", filepath.Join(s.Dir, "mail", "me", "1.eml"), true); err != nil {
			t.Fatal(err)
		}
		if send(text, home, verified) != spool.Spam || len(exceptions(s)) != 0 {
			t.Error("a second opinion must replace the first")
		}
	}
}

func TestExceptionList(t *testing.T) {
	s := sifter(t, "")
	text := scam + "https://paypaal.com/\r\n"
	for _, bad := range []string{"", "shop.test", "a@b.test\nx@evil.test", "Ann <a@b.test>", "\"a b\"@c.test"} {
		if s.Allow("me", bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	before, _ := taught(s).Score(learn.Text(content.Read(strings.NewReader(scam))))
	if err := s.Allow("me", "A@Shop.test"); err != nil {
		t.Fatal(err)
	}
	if run(t, s, text, "me").Folders["me"] != spool.Spam {
		t.Error("an unproven sender must not use an exception added by hand")
	}
	s.Sender = sifter(t, "shop.test").Sender
	if run(t, s, text, "me").Folders["me"] != "" {
		t.Error("the exception does not work")
	}
	if n, err := s.Remove("me", "a@shop.test"); n != 1 || err != nil {
		t.Error(n, err)
	}
	if run(t, s, text, "me").Folders["me"] != spool.Spam {
		t.Error("the filter must judge again after removal")
	}
	if after, _ := taught(s).Score(learn.Text(content.Read(strings.NewReader(scam)))); after != before {
		t.Error("the filter changed")
	}
}

// "Spam" by mistake teaches the model; "good" afterwards must take that back.
func TestTakeBack(t *testing.T) {
	s := sifter(t, "")
	hi := "From: Ann <ann@friend.test>\r\nSubject: lunch\r\n\r\nHi, are you free for lunch on Friday? Ann\r\n"
	p := filepath.Join(s.Dir, "mail", "me", "1.eml")
	os.WriteFile(p, []byte(hi), 0o600)
	if err := s.Learn("me", p, true); err != nil {
		t.Fatal(err)
	}
	if run(t, s, hi, "me").Folders["me"] != spool.Spam {
		t.Error("spam was not learned")
	}
	if err := s.Learn("me", filepath.Join(s.Dir, "mail", "me", spool.Spam, "1.eml"), false); err != nil {
		t.Fatal(err)
	}
	if run(t, s, hi, "me").Folders["me"] != "" {
		t.Error("the mistake was not taken back")
	}
}

func TestBrokenPartDoesNotStopMail(t *testing.T) {
	s := sifter(t, "")
	s.Links = nil // makes the check crash
	if j := run(t, s, "From: a@b.test\r\n\r\nx https://a.test\r\n", "me"); j.Refuse != "" || !strings.Contains(j.Header, "could not be checked") {
		t.Errorf("%+v", j)
	}
}

func TestSpeed(t *testing.T) {
	s := sifter(t, "")
	start := time.Now()
	run(t, s, "From: a@b.test\r\n\r\n"+strings.Repeat("word"+"s and other things ", 1<<17), "me")
	if d := time.Since(start); d > 3*time.Second {
		t.Error("too slow", d)
	} else {
		t.Log(d)
	}
}

// While the vault is closed, the user's lists cannot be read. Nothing may be lost by that.
func TestClosedVault(t *testing.T) {
	s := sifter(t, "")
	v, _, err := vault.Create(s.Dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	s.Vault = v
	sp, err := spool.Open(s.Dir, "mail.example.test", []string{"me"}, v)
	if err != nil {
		t.Fatal(err)
	}
	deliver := func(raw string) string {
		e := smtp.Envelope{To: []string{"me"}, ClientIP: "203.0.113.9", Helo: "x.test", From: "a@shop.test"}
		d, err := sp.Begin(e)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(d, raw)
		text, _ := d.Text()
		j, err := s.Judge(context.Background(), e, text)
		if err != nil {
			t.Fatal(err)
		}
		id, err := d.Commit(j)
		if err != nil {
			t.Fatal(err)
		}
		return id + ".eml"
	}
	in := func(name, folder string) bool {
		_, err := os.Stat(filepath.Join(s.Dir, "mail", "me", folder, name))
		return err == nil
	}
	first := deliver(scam)
	if err := s.Learn("me", filepath.Join(s.Dir, "mail", "me", spool.Spam, first), false); err != nil {
		t.Fatal(err)
	}
	hi := "From: Bob <bob@friend.test>\r\nSubject: lunch\r\n\r\nCheap watches as always, see you on Friday?\r\n"
	bobs := deliver(hi)
	if err := s.Learn("me", filepath.Join(s.Dir, "mail", "me", bobs), true); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if s.Allow("me", "x@y.test") == nil {
		t.Error("the list was replaced although it could not be read")
	}
	if _, err := s.Remove("me", "a@shop.test"); err == nil {
		t.Error("removed from a list that could not be read")
	}
	good, bad := deliver(scam), deliver(hi)
	if !in(good, spool.Spam) || !in(bad, "") {
		t.Error("while closed, the shared filter decides alone")
	}
	if err := v.Open("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if len(exceptions(s)) != 1 {
		t.Error("the exceptions are gone", exceptions(s))
	}
	if n, err := s.Recheck(); n != 2 || err != nil {
		t.Error("recheck:", n, err)
	}
	if !in(good, "") || !in(bad, spool.Spam) {
		t.Error("after opening, the user's own lists must count")
	}
	if n, err := s.Recheck(); n != 0 || err != nil {
		t.Error("second recheck:", n, err)
	}
	filepath.WalkDir(s.Dir, func(p string, e os.DirEntry, _ error) error {
		if e.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			for _, w := range []string{"shop.test", "friend.test", "Friday", "203.0.113", "password"} {
				if strings.Contains(string(b), w) {
					t.Errorf("%s can be read in %s", w, filepath.Base(p))
				}
			}
		}
		return nil
	})
}
