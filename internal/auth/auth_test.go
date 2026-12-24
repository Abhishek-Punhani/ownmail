package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"ownmail/internal/smtp"
)

var b64 = base64.StdEncoding.EncodeToString

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

func dkim(t *testing.T, dns DNS, msg string) []Signature {
	t.Helper()
	r := bufio.NewReader(strings.NewReader(msg))
	fs, err := readHeader(r)
	if err != nil {
		t.Fatal(err)
	}
	s, err := CheckDKIM(context.Background(), dns, fs, r, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestRFC8463 checks the signed example of the standard, made by others.
func TestRFC8463(t *testing.T) {
	b, err := os.ReadFile("testdata/rfc8463.eml")
	if err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{
		"TXT brisbane._domainkey.football.example.com": {"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="},
		"TXT test._domainkey.football.example.com":     {"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB"},
	}
	msg := crlf(string(b))
	for _, s := range dkim(t, dns, msg) {
		if s.Result != Pass {
			t.Errorf("%+v", s)
		}
	}
	for _, change := range [][2]string{{"hungry", "Hungry"}, {"dinner", "lunch"}, {"joe@", "bob@"}, {"Suzie Q", "Suzie R"}} {
		m := strings.Replace(msg, change[0], change[1], 1)
		if m == msg {
			t.Fatal("nothing changed")
		}
		s := dkim(t, dns, m)
		if len(s) != 2 || s[0].Result != Fail || s[1].Result != Fail {
			t.Errorf("%v: %+v", change, s)
		}
	}
	// "relaxed" forgives spacing, and nothing else.
	for _, s := range dkim(t, dns, strings.Replace(strings.Replace(msg, "the game.", "the   game.", 1), "Subject: Is", "subject:   Is", 1)) {
		if s.Result != Pass {
			t.Errorf("spacing: %+v", s)
		}
	}
}

type signer struct {
	domain, canon, extra, headers string
	key                           crypto.Signer
}

func (g signer) sign(msg string) string {
	alg := "rsa-sha256"
	if _, ok := g.key.(ed25519.PrivateKey); ok {
		alg = "ed25519-sha256"
	}
	_, body, _ := strings.Cut(msg, "\r\n\r\n")
	bh := newBodyHash(strings.HasSuffix(g.canon, "/relaxed"))
	bh.Write([]byte(body))
	h := g.headers
	if h == "" {
		h = "from:to:subject"
	}
	head := fmt.Sprintf("DKIM-Signature: v=1; a=%s; c=%s; d=%s; s=k; h=%s; bh=%s;%s b=", alg, g.canon, g.domain, h, b64(bh.sum()), g.extra)
	fs, _ := readHeader(bufio.NewReader(strings.NewReader(msg)))
	s := &sigTags{field: field{"DKIM-Signature", head}, signed: strings.Split(h, ":"), hCanon: strings.Split(g.canon, "/")[0]}
	opt := crypto.SignerOpts(crypto.SHA256)
	if alg != "rsa-sha256" {
		opt = crypto.Hash(0)
	}
	sig, err := g.key.Sign(rand.Reader, s.headerHash(fs), opt)
	if err != nil {
		panic(err)
	}
	return head + b64(sig) + "\r\n" + msg
}

func rsaKey(bits int) (*rsa.PrivateKey, string) {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, "v=DKIM1; p=" + b64(der)
}

func TestVerdicts(t *testing.T) {
	tesla, teslaPub := rsaKey(2048)
	evilPub, evil, _ := ed25519.GenerateKey(rand.Reader)
	dns := fakeDNS{
		"TXT tesla.test":              {"v=spf1 ip4:192.0.2.10 -all"},
		"TXT _dmarc.tesla.test":       {"v=DMARC1; p=reject; sp=quarantine; np=reject"},
		"TXT k._domainkey.tesla.test": {teslaPub},
		"TXT strict.test":             {"v=spf1 ip4:192.0.2.10 -all"},
		"TXT _dmarc.strict.test":      {"v=DMARC1; p=reject; adkim=s; aspf=s"},
		"TXT mail.strict.test":        {"v=spf1 ip4:192.0.2.10 -all"},
		"TXT _dmarc.watch.test":       {"v=DMARC1; p=none"},
		"TXT _dmarc.trial.test":       {"v=DMARC1; p=quarantine; t=y"},
		"TXT evil.test":               {"v=spf1 +all"},
		"TXT _dmarc.evil.test":        {"v=DMARC1; p=reject"},
		"TXT k._domainkey.evil.test":  {"v=DKIM1; k=ed25519; p=" + b64(evilPub)},
		"TXT small.test":              {"v=spf1 ip4:192.0.2.10 -all"},
		"TXT _dmarc.down.test":        {"TIMEOUT"},
		"TXT _dmarc.half.test":        {"v=DMARC1; p=reject"},
		"TXT k._domainkey.half.test":  {"TIMEOUT"},
		"A news.tesla.test":           {"192.0.2.99"},
		// two shops under one registry are not the same owner
		"TXT _dmarc.reg.test":      {"v=DMARC1; p=none; psd=y"},
		"TXT _dmarc.shop.reg.test": {"v=DMARC1; p=reject"},
		"TXT thief.reg.test":       {"v=spf1 ip4:203.0.113.66 -all"},
	}
	real := signer{domain: "tesla.test", canon: "relaxed/relaxed", key: tesla}
	bad := signer{domain: "evil.test", canon: "relaxed/relaxed", key: evil}
	msg := func(from string) string {
		return crlf("From: " + from + "\nTo: me@example.test\nSubject: hi\n\nhello\n")
	}
	elon := msg("Elon <elon@tesla.test>")
	const good, stranger = "192.0.2.10", "203.0.113.66"
	for _, c := range []struct{ name, ip, env, msg, want string }{
		{"real computer", good, "elon@tesla.test", elon, "verified tesla.test by network"},
		{"real seal", stranger, "list@lists.test", real.sign(elon), "verified tesla.test by signature"},
		{"seal of a subdomain", stranger, "", signer{domain: "tesla.test", canon: "simple/simple", key: tesla}.sign(msg("a@news.tesla.test")), "verified news.tesla.test by signature"},
		{"plain lie", stranger, "elon@tesla.test", elon, "suspicious"},
		{"own envelope, false letter", stranger, "x@evil.test", elon, "suspicious"},
		{"own seal, false letter", stranger, "x@evil.test", bad.sign(elon), "suspicious"},
		{"text changed after sealing", stranger, "", strings.Replace(real.sign(elon), "hello", "pay me", 1), "suspicious"},
		{"text added below", stranger, "", real.sign(elon) + "pay me\r\n", "suspicious"},
		{"partly sealed", stranger, "", signer{domain: "tesla.test", canon: "relaxed/relaxed", extra: " l=7;", key: tesla}.sign(elon) + "pay me\r\n", "suspicious"},
		{"second subject", stranger, "", "Subject: pay me\r\n" + real.sign(elon), "suspicious"},
		{"subject not sealed", stranger, "", signer{domain: "tesla.test", canon: "relaxed/relaxed", headers: "from:to", key: tesla}.sign(elon), "suspicious"},
		{"expired seal", stranger, "", signer{domain: "tesla.test", canon: "relaxed/relaxed", extra: " x=1000;", key: tesla}.sign(elon), "suspicious"},
		{"two From lines", good, "elon@tesla.test", "From: x@evil.test\r\n" + elon, "550"},
		{"From with a space", good, "elon@tesla.test", "From : x@evil.test\r\n" + elon, "550"},
		{"From with a space only", good, "elon@tesla.test", strings.Replace(elon, "From:", "From :", 1), "550"},
		{"no From", good, "elon@tesla.test", crlf("Subject: x\n\nx\n"), "550"},
		{"two authors", good, "elon@tesla.test", msg("a@tesla.test, b@evil.test"), "550"},
		{"name that looks like an address", stranger, "x@evil.test", msg(`"elon@tesla.test" <x@evil.test>`), "verified evil.test by network"},
		{"hidden comment", stranger, "x@evil.test", msg("elon@tesla.test (x@evil.test)"), "suspicious"},
		{"unreadable From", stranger, "x@evil.test", msg("elon@tesla.test <x@evil.test"), "suspicious"},
		{"existing subdomain", stranger, "", msg("a@news.tesla.test"), "suspicious"},
		{"invented subdomain", stranger, "", msg("a@nothing.tesla.test"), "suspicious"},
		{"strict: subdomain envelope", good, "a@mail.strict.test", msg("a@strict.test"), "suspicious"},
		{"strict: exact", good, "a@strict.test", msg("a@strict.test"), "verified strict.test"},
		{"owner only watches", stranger, "", msg("a@watch.test"), "unproven watch.test"},
		{"owner is testing", stranger, "", msg("a@trial.test"), "unproven trial.test"},
		{"no policy, no proof", stranger, "", msg("a@small.test"), "unproven small.test"},
		{"no policy, right computer", good, "a@small.test", msg("a@small.test"), "verified small.test"},
		{"neighbour in the same registry", stranger, "a@thief.reg.test", msg("a@shop.reg.test"), "suspicious"},
		{"policy cannot be read now", stranger, "", msg("a@down.test"), "451"},
		{"key cannot be read now", stranger, "", signer{domain: "half.test", canon: "relaxed/relaxed", key: tesla}.sign(msg("a@half.test")), "451"},
		{"claims our own verdict", stranger, "", "X-Ownmail-Sender: verified tesla.test\r\n" + elon, "suspicious"},
	} {
		j, err := (&Judge{Host: "mail.example.test", DNS: dns}).Judge(context.Background(), smtp.Envelope{ClientIP: c.ip, From: c.env, Helo: "x.test"}, strings.NewReader(c.msg))
		got := j.Refuse
		if got == "" {
			got = j.Note
		}
		if err != nil || !strings.HasPrefix(got, c.want) || j.Suspicious != (c.want == "suspicious") {
			t.Errorf("%s: got %q %v, want %q\n%s", c.name, got, err, c.want, j.Header)
		}
	}
}

func TestKeys(t *testing.T) {
	k, pub := rsaKey(1024)
	msg := crlf("From: a@k.test\nTo: b\nSubject: c\n\nx\n")
	signed := signer{domain: "k.test", canon: "simple/relaxed", key: k}.sign(msg)
	p := strings.TrimPrefix(pub, "v=DKIM1; p=")
	for rec, want := range map[string]string{
		pub:                                 Pass,
		"p=" + p:                            Pass,
		"v=DKIM1; k=rsa; h=sha256; p=" + p:  Pass,
		"v=DKIM1; p=":                       PermError, // withdrawn
		"v=DKIM1; h=sha1; p=" + p:           PermError,
		"v=DKIM1; s=tlsrpt; p=" + p:         PermError,
		"v=DKIM1; k=ed25519; p=" + p:        PermError,
		"p=" + p + "; v=DKIM1":              PermError,
		"v=DKIM1; p=AAAA":                   PermError,
		"v=DKIM1; k=ed25519; p=" + b64(nil): PermError,
	} {
		if s := dkim(t, fakeDNS{"TXT k._domainkey.k.test": {rec}}, signed); s[0].Result != want {
			t.Errorf("%.40s: %+v", rec, s)
		}
	}
	if s := dkim(t, fakeDNS{}, signed); s[0].Result != PermError {
		t.Error(s)
	}
	if s := dkim(t, fakeDNS{"TXT k._domainkey.k.test": {pub}}, strings.Repeat(strings.SplitN(signed, "\r\n", 2)[0]+"\r\n", 50)+msg); len(s) != maxSignatures {
		t.Error("too much work for one mail:", len(s))
	}
	if s := dkim(t, fakeDNS{}, strings.Replace(signed, "rsa-sha256", "rsa-sha1", 1)); s[0].Result != PermError {
		t.Error("SHA-1", s)
	}
}

// TestTreeWalk follows the examples in RFC 9989, appendix B.4, and the eight-query limit.
func TestTreeWalk(t *testing.T) {
	c := &counter{DNS: fakeDNS{"TXT _dmarc.example.com": {"v=DMARC1; p=none"}, "TXT _dmarc.com": {"v=DMARC1; p=none; psd=y"}}}
	for d, want := range map[string]string{"mail.example.com": "example.com", "example.com": "example.com", "a.b.c.d.e.f.g.h.i.j.mail.example.com": "example.com", "other.com": "other.com", "a.other.com": "other.com", "x.test": "x.test"} {
		c.n = 0
		found, err := walk(context.Background(), c, d)
		if org, _, _ := organization(d, found); org != want || err != nil || c.n > 8 {
			t.Errorf("%s: %s after %d queries, %v", d, org, c.n, err)
		}
	}
}

type counter struct {
	DNS
	n int
}

func (c *counter) TXT(ctx context.Context, n string) ([]string, error) {
	c.n++
	return c.DNS.TXT(ctx, n)
}

// A second, simpler version of the rules, to compare with the streaming one.
func slowBody(s string, relaxed bool) string {
	if relaxed {
		s = regexp.MustCompile(`[ \t]+`).ReplaceAllString(s, " ")
		s = strings.ReplaceAll(s, " \r\n", "\r\n")
	}
	for strings.HasSuffix(s, "\r\n") {
		s = strings.TrimSuffix(s, "\r\n")
	}
	if s == "" && relaxed {
		return ""
	}
	return s + "\r\n"
}

func FuzzBody(f *testing.F) {
	f.Add("a \t b \n\n c\n\n\n", true)
	f.Add("", false)
	f.Fuzz(func(t *testing.T, s string, relaxed bool) {
		s = crlf(strings.ReplaceAll(s, "\r", ""))
		if s != "" && !strings.HasSuffix(s, "\r\n") {
			s += "\r\n"
		}
		b := newBodyHash(relaxed)
		for p := []byte(s); len(p) > 0; { // in uneven pieces, as from a network
			n := min(len(p), 1+len(p)%7)
			b.Write(p[:n])
			p = p[n:]
		}
		sum, want := b.sum(), slowBody(s, relaxed)
		if h := sha256.Sum256([]byte(want)); !bytes.Equal(sum, h[:]) || b.n != int64(len(want)) {
			t.Fatalf("%q relaxed=%v", s, relaxed)
		}
	})
}

// Nothing that a stranger writes may crash the checks or break out of our report.
func FuzzJudge(f *testing.F) {
	b, _ := os.ReadFile("testdata/rfc8463.eml")
	f.Add(crlf(string(b)), "v=spf1 a:%{l1r-}.x.test mx/24//64 redirect=_s.%{d}", "v=DMARC1; p=reject; sp=none", "a@b.test", "h.test")
	f.Fuzz(func(t *testing.T, msg, spf, policy, from, helo string) {
		if strings.ContainsAny(from+helo, "\r\n") {
			return // the front door refuses these
		}
		dns := anyDNS{spf, policy}
		j, err := (&Judge{Host: "mail.example.test", DNS: dns}).Judge(context.Background(), smtp.Envelope{ClientIP: "192.0.2.1", From: from, Helo: helo}, strings.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		if j.Refuse == "" {
			l := strings.Split(j.Header, "\r\n")
			if len(l) < 5 || l[0] != "Authentication-Results: mail.example.test;" || l[len(l)-1] != "" || !strings.HasPrefix(l[len(l)-2], "X-Ownmail-Sender: ") || strings.ContainsAny(strings.Join(l, ""), "\r\n\x00") {
				t.Fatalf("%q", j.Header)
			}
			for _, x := range l[1 : len(l)-2] {
				if x[0] != '\t' {
					t.Fatalf("%q", j.Header)
				}
			}
		}
	})
}

// anyDNS answers every question with the attacker's text.
type anyDNS struct{ spf, policy string }

func (a anyDNS) TXT(_ context.Context, n string) ([]string, error) {
	if strings.HasPrefix(n, "_dmarc.") {
		return []string{a.policy}, nil
	}
	return []string{a.spf, "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}, nil
}

func (a anyDNS) IP(_ context.Context, _ string, v6 bool) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
}
func (a anyDNS) MX(context.Context, string) ([]string, error) {
	return []string{"a..b", "mx.x.test"}, nil
}
func (a anyDNS) PTR(context.Context, netip.Addr) ([]string, error) {
	return []string{a.policy, "h.x.test"}, nil
}

// TestRFC6376 checks the example of the original standard, in the strict "simple" form.
// The printed text differs from what was signed: the signature fits only with six spaces
// before continued lines and one space after "game.".
func TestRFC6376(t *testing.T) {
	b, err := os.ReadFile("testdata/rfc6376.eml")
	if err != nil {
		t.Fatal(err)
	}
	dns := fakeDNS{"TXT brisbane._domainkey.example.com": {"v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB"}}
	if s := dkim(t, dns, crlf(string(b))); len(s) != 1 || s[0].Result != Pass {
		t.Errorf("%+v", s)
	}
}
