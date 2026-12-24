package imap

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

const mixed = "From: =?utf-8?q?J=C3=BCrgen?= <j@a.test>, \"Doe, Ann\" <ann@b.test>\r\nTo: team: x@c.test, y@c.test;\r\nSubject: Hi \"you\"\r\n" +
	"Content-Type: multipart/mixed; boundary=XX\r\n\r\npreamble\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\nworld\r\n--XX\r\n" +
	"Content-Type: message/rfc822\r\n\r\nSubject: inner\r\nFrom: in@d.test\r\n\r\ninner text\r\n--XX\r\nContent-Type: image/png; name=\"a.png\"\r\n" +
	"Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"a.png\"\r\n\r\nAAAA\r\n--XX--\r\nend\r\n"

func TestSections(t *testing.T) {
	p := parse([]byte(mixed))
	for s, want := range map[string]string{
		"BODY[1]": "hello\r\nworld", "BODY[2.HEADER]": "Subject: inner\r\nFrom: in@d.test\r\n\r\n", "BODY[2.TEXT]": "inner text", "BODY[2.1]": "inner text",
		"BODY[3]": "AAAA", "BODY[1.MIME]": "Content-Type: text/plain; charset=utf-8\r\n\r\n", "BODY[HEADER.FIELDS (subject X-None)]": "Subject: Hi \"you\"\r\n\r\n",
		"BODY[]": mixed, "BODY[2.HEADER.FIELDS.NOT (FROM)]": "Subject: inner\r\n\r\n",
	} {
		q := &parser{b: []byte(s)}
		i := q.item()
		if !q.done() {
			t.Fatal(s)
		}
		if b, ok := p.cut([]byte(mixed), i.sec); !ok || string(b) != want {
			t.Errorf("%s: %q", s, b)
		}
	}
	for _, s := range []string{"BODY[4]", "BODY[1.1]", "BODY[1.HEADER]", "BODY[3.TEXT]", "BODY[2.2]"} {
		q := &parser{b: []byte(s)}
		if _, ok := p.cut([]byte(mixed), q.item().sec); ok || !q.done() {
			t.Error(s, "should be missing")
		}
	}
	want := `("=?utf-8?q?J=C3=BCrgen?=" NIL "j" "a.test")("Doe, Ann" NIL "ann" "b.test")`
	if e := p.envelope(); !strings.Contains(e, want) || !strings.Contains(e, `((NIL NIL "x" "c.test")(NIL NIL "y" "c.test"))`) || !strings.Contains(e, `"Hi \"you\""`) {
		t.Error(e)
	}
	if s := p.structure(true); !strings.Contains(s, `("ATTACHMENT" ("FILENAME" "a.png"))`) || !strings.HasSuffix(s, `"MIXED" ("BOUNDARY" "XX") NIL NIL NIL)`) {
		t.Error(s)
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pat, name string
		ok        bool
	}{{"*", "INBOX", true}, {"%", "Sent", true}, {"inbox", "INBOX", true}, {"S*", "Sent", true}, {"S*", "Trash", false}, {"*sh", "Trash", true}, {"*sen", "Sent", false}, {"Se%t", "Sent", true}, {"Sentx", "Sent", false}} {
		if match(c.pat, c.name) != c.ok {
			t.Error(c)
		}
	}
}

// One answer must stay one answer, whatever a stranger writes into a header.
func wellFormed(s string) bool {
	depth, r := 0, []byte(s)
	for i := 0; i < len(r); i++ {
		switch r[i] {
		case '"':
			for i++; i < len(r) && r[i] != '"'; i++ {
				if r[i] == '\r' || r[i] == '\n' {
					return false
				}
				if r[i] == '\\' {
					i++
				}
			}
		case '{':
			e := bytes.Index(r[i:], []byte("\r\n"))
			if e < 0 {
				return false
			}
			n, _, ok := literal(r[i : i+e])
			if !ok {
				return false
			}
			i += e + 1 + n
		case '(':
			depth++
		case ')':
			depth--
		case '\r', '\n', 0:
			return false
		}
	}
	return depth == 0
}

func FuzzMail(f *testing.F) {
	f.Add([]byte(mixed))
	f.Add([]byte("Subject: a\x00\"\\\r\n {5}\r\nFrom: (((a\"<\r\nContent-Type: multipart/digest; boundary=\"\"\r\n\r\n--\r\n--\r\n"))
	f.Add([]byte("Content-Type: multipart/x; boundary=a\r\n\r\n--a\r\n--a--"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p := parse(b)
		for _, s := range []string{p.envelope(), p.structure(true), p.structure(false)} {
			if !wellFormed(s) {
				t.Fatalf("%q", s)
			}
		}
		for _, s := range []section{{}, {path: []int{1}}, {path: []int{2, 1}, what: "TEXT"}, {what: "HEADER"}, {path: []int{1}, what: "MIME"}, {what: "HEADER.FIELDS", names: []string{"a"}}} {
			p.cut(b, s)
		}
	})
}

func FuzzCommand(f *testing.F) {
	for _, s := range []string{"1 FETCH 1:*,3 (FLAGS BODY.PEEK[1.2.HEADER.FIELDS (a \"b\")]<0.5>)", "a SEARCH OR (NOT 1:2 FROM {1+}\r\nx) SINCE 1-Jan-2020", "a STORE 1 +FLAGS.SILENT (\\Seen $x)", "a LIST \"\" {3}\r\nab%"} {
		f.Add([]byte(s + "\r\n"))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := readCommand(bufio.NewReader(bytes.NewReader(b)), func([]byte) (int, int) { return 1000, 2000 }, func() error { return nil })
		if err != nil {
			return
		}
		if len(c) > 2010 {
			t.Fatal(len(c))
		}
		p := &parser{b: c}
		p.atom()
		p.need(" ")
		p.atom()
		p.need(" ")
		rest := p.b
		(&parser{b: rest}).search(limits{9, 99})(&one{Mail: &Mail{ID: "x"}, get: func(string) ([]byte, error) { return []byte(mixed), nil }})
		q := &parser{b: rest}
		q.set()
		q.need(" ")
		q.items()
		(&parser{b: rest}).flags()
		(&parser{b: rest}).text()
	})
}
