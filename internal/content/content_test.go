package content

import (
	"strings"
	"testing"
	"time"
)

func codes(fs []Finding) string {
	var o []string
	for _, f := range fs {
		o = append(o, []string{"note:", "warn:", "danger:"}[f.Level]+f.Code)
	}
	return strings.Join(o, " ")
}

func TestLinks(t *testing.T) {
	c := NewChecker("mybox-mail.test")
	for _, x := range []struct{ name, body, proven, want string }{
		{"honest link", `<a href="https://www.paypal.com/x">paypal.com</a>`, "", ""},
		{"honest button", `<a href="https://shop.test/x">Open your order</a>`, "", ""},
		{"honest country site", `<a href="https://www.amazon.co.uk/x">amazon.co.uk</a>`, "", ""},
		{"text lies about a brand", `<a href="https://evil.ru/x">https://www.paypal.com/login</a>`, "", "danger:link-lies"},
		{"text lies", `<a href="https://evil.ru/x">smallshop.test</a>`, "", "warn:link-lies"},
		{"click counter of the proven sender", `<a href="https://click.mailer.test/x">news.shop.test</a>`, "shop.test", "note:link-lies"},
		{"at sign", `<a href="https://paypal.com@evil.ru/">Go</a>`, "", "danger:link-hides-target"},
		{"backslashes", `<a href="https:\\paypal.com@evil.ru\a">Go</a>`, "", "danger:link-hides-target"},
		{"line break in address", "<a href=\"ht\ntps://pay\tpal.com.evil.ru/\">Go</a>", "", "danger:link-imitates"},
		{"entity in address", `<a href="https&#58;//paypa1.com">Go</a>`, "", "danger:link-imitates"},
		{"digit for letter", `<a href="https://paypa1.com">Go</a>`, "", "danger:link-imitates"},
		{"cyrillic", `<a href="https://pаypal.com">Go</a>`, "", "danger:link-imitates"},
		{"punycode", `<a href="https://xn--pypal-4ve.com">Go</a>`, "", "danger:link-imitates"},
		{"rn for m", `<a href="https://rnicrosoft.com">Go</a>`, "", "danger:link-imitates"},
		{"brand in front", `<a href="https://paypal.com.secure.ru/">Go</a>`, "", "danger:link-imitates"},
		{"typing mistake", `<a href="https://paypaal.com/">Go</a>`, "", "warn:link-imitates"},
		{"brand with dash", `<a href="https://paypal-login.com/">Go</a>`, "", "warn:link-imitates"},
		{"your own name", `<a href="https://mybux-mail.test/">Go</a>`, "", "warn:link-imitates"},
		{"bare number", `<a href="http://2130706433/">Go</a>`, "", "warn:link-to-number"},
		{"hex number", `<a href="http://0x7f.1/">Go</a>`, "", "warn:link-to-number"},
		{"code", `<a href=" java&#10;script:alert(1)">Go</a>`, "", "warn:link-runs-code"},
		{"forwarder", `<a href="https://google.com/url?q=https%3A%2F%2Fevil.ru">Go</a>`, "", "note:link-forwards"},
		{"shortener", `<a href="https://bit.ly/abc">Go</a>`, "", "note:link-shortened"},
		{"two href", `<a href="https://evil.ru" href="https://paypal.com">paypal.com</a>`, "", "danger:link-lies"},
		{"no quotes", `<a href=https://evil.ru>paypal.com</a>`, "", "danger:link-lies"},
		{"split words", `<a href="https://evil.ru">pay<b>pal</b>.com</a>`, "", "danger:link-lies"},
		{"invisible letter in text", "<a href=\"https://evil.ru\">pay\u200bpal.com</a>", "", "danger:link-lies"},
		{"form", `<form action="https://evil.ru"><input name=pw></form>`, "", "warn:form"},
		{"picture map", `<map><area href="https://paypa1.com"></map>`, "", "danger:link-imitates"},
		{"base", `<base href="https://evil.ru/"><a href="/login">paypal.com</a>`, "", "danger:link-lies"},
		{"scheme-relative", `<a href="//evil.ru/login">paypal.com</a>`, "", "danger:link-lies"},
	} {
		raw := "From: A <a@shop.test>\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + x.body
		if got := codes(c.Check(Read(strings.NewReader(raw)), x.proven)); got != x.want {
			t.Errorf("%s: got %q, want %q", x.name, got, x.want)
		}
	}
}

func TestSenderAndFiles(t *testing.T) {
	c := NewChecker("example.test")
	for _, x := range []struct{ name, raw, want string }{
		{"address as name", "From: \"elon@tesla.com\" <x@evil.ru>\r\n\r\nhi", "danger:name-is-other-address"},
		{"own address as name", "From: \"x@mail.evil.ru\" <x@evil.ru>\r\n\r\nhi", ""},
		{"encoded name", "From: =?utf-8?b?ZWxvbkB0ZXNsYS5jb20=?= <x@evil.ru>\r\n\r\nhi", "danger:name-is-other-address"},
		{"lookalike sender", "From: Elon <x@tes1a.com>\r\n\r\nhi", "danger:sender-imitates"},
		{"program", "From: a@b.test\r\nContent-Type: application/pdf; name=\"bill.pdf.exe\"\r\n\r\nx", "danger:file-is-program"},
		{"reversed name", "From: a@b.test\r\nContent-Type: application/x; name=\"=?utf-8?q?bill=E2=80=AEfdp.exe?=\"\r\n\r\nx", "danger:file-name-reversed"},
		{"attached page", "From: a@b.test\r\nContent-Type: text/html; name=\"scan.html\"\r\n\r\n<form action='https://paypa1.com'>", "danger:link-imitates warn:file-can-act warn:form"},
		{"plain text link", "From: a@b.test\r\n\r\nsee https://paypa1.com/x.", "danger:link-imitates"},
		{"base64", "From: a@b.test\r\nContent-Transfer-Encoding: base64\r\n\r\naHR0cHM6Ly9w\r\nYXlwYTEuY29t", "danger:link-imitates"},
		{"honest", "From: Ann <ann@b.test>\r\nContent-Type: application/pdf; name=\"bill.pdf\"\r\n\r\nx", ""},
	} {
		if got := codes(c.Check(Read(strings.NewReader(x.raw)), "")); got != x.want {
			t.Errorf("%s: got %q, want %q", x.name, got, x.want)
		}
	}
}

func TestHidden(t *testing.T) {
	m := Read(strings.NewReader("Content-Type: text/html\r\n\r\n<p>Hello <span style='display:none'>secret <b>words</b></span>you</p><script>bad</script>"))
	if strings.Contains(m.Text, "secret") || strings.Contains(m.Text, "bad") || !strings.Contains(m.Hidden, "secret words") || !strings.Contains(m.Text, "you") {
		t.Errorf("text %q hidden %q", m.Text, m.Hidden)
	}
}

// Whatever a stranger writes must be read in little time.
func TestHostileSize(t *testing.T) {
	c := NewChecker("example.test")
	n := 3 << 20
	for name, s := range map[string]string{
		"tags": strings.Repeat("<a href=x>", n/10), "open": strings.Repeat("<", n), "scripts": strings.Repeat("<script>", n/8),
		"comments": strings.Repeat("<!--", n/4), "nested": strings.Repeat("<div hidden>", n/12), "close": strings.Repeat("<b>", 1000) + strings.Repeat("</i>", n/4),
		"quotes": strings.Repeat(`<a href="`, n/9), "links": strings.Repeat("http://a.b ", n/11), "https": "https://a.b/" + strings.Repeat("http", n/4), "puny": "https://xn--" + strings.Repeat("a9", n/2) + ".com",
	} {
		start := time.Now()
		c.Check(Read(strings.NewReader("Content-Type: text/html\r\n\r\n"+s)), "")
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
	deep := ""
	for range 200 {
		deep += "Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\n"
	}
	if m := Read(strings.NewReader(deep)); !m.Truncated {
		t.Error("deep nesting was not noticed")
	}
}

func FuzzContent(f *testing.F) {
	f.Add("From: a@b.test\r\nContent-Type: text/html\r\n\r\n<a href='https://xn--pypal-4ve.com'>x</a>")
	f.Add("Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\nContent-Type: text/html; charset=utf-16\r\n\r\n<a>\r\n--a--")
	c := NewChecker("example.test")
	f.Fuzz(func(t *testing.T, s string) {
		for _, x := range c.Check(Read(strings.NewReader(s)), "b.test") {
			if len(x.Text) > 4000 {
				t.Error("huge finding")
			}
		}
	})
}
