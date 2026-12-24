package auth

import (
	"bufio"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type oneKey map[string]string

func (o oneKey) TXT(_ context.Context, n string) ([]string, error) {
	if v, ok := o[n]; ok {
		return []string{v}, nil
	}
	return nil, ErrNotFound
}
func (oneKey) IP(context.Context, string, bool) ([]netip.Addr, error) { return nil, ErrNotFound }
func (oneKey) MX(context.Context, string) ([]string, error)           { return nil, ErrNotFound }
func (oneKey) PTR(context.Context, netip.Addr) ([]string, error)      { return nil, ErrNotFound }

// What we sign must pass our own strict check, which itself passed the official examples.
func TestSign(t *testing.T) {
	k, err := NewSignerKey()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := NewSigner("example.test", "s1", k)
	n, v, _ := s.Record()
	check := func(m string) string {
		r := bufio.NewReader(strings.NewReader(m))
		fs, err := readHeader(r)
		if err != nil {
			t.Fatal(err)
		}
		out, err := CheckDKIM(context.Background(), oneKey{n: v}, fs, r, time.Now())
		if err != nil || len(out) != 1 {
			t.Fatal(err, out)
		}
		return out[0].Result
	}
	msg := "From: Me <me@example.test>\r\nTo: a@b.test\r\nSubject: a long\r\n subject  here\r\nDate: today\r\n\r\nHello  \r\n\r\n.dot\r\n\r\n\r\n"
	seal, err := s.Sign([]byte(msg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.SplitSeq(seal, "\r\n") {
		if len(l) > 100 {
			t.Error("long line", len(l))
		}
	}
	if g := check(seal + msg); g != Pass {
		t.Fatal(g)
	}
	for name, m := range map[string]string{
		"text":           strings.Replace(msg, "Hello", "Hallo", 1),
		"subject":        strings.Replace(msg, "long", "wrong", 1),
		"added reply-to": "Reply-To: x@evil.test\r\n" + msg,
		"added cc":       "Cc: x@evil.test\r\n" + msg,
		"removed to":     strings.Replace(msg, "To: a@b.test\r\n", "", 1),
		"more text":      msg + "more\r\n",
		"content type":   "Content-Type: text/html\r\n" + msg,
	} {
		if check(seal+m) == Pass {
			t.Error("a change was not noticed:", name)
		}
	}
	for _, m := range []string{"From: a@evil.test\r\n\r\nx", "Subject: x\r\n\r\nx", "From: a@example.test\r\nFrom: b@example.test\r\n\r\nx"} {
		if _, err := s.Sign([]byte(m), time.Now()); err == nil {
			t.Error("signed", m)
		}
	}
}
