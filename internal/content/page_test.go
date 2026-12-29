package content

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var open = Look{Links: true, Pictures: true, Inline: func(s string) string {
	if s == "logo" {
		return "data:image/png;base64,AAAA"
	}
	return "javascript:alert(1)"
}}

// Whatever comes in, only this may come out.
var allowedOut = regexp.MustCompile(`^(?:[^<>]|<style>[^<]*</style>|</?[a-z0-9]+(?: [a-z]+="[^"<>]*")*>)*$`)
var badOut = regexp.MustCompile(`(?i)<(script|iframe|object|embed|svg|math|form|input|meta|link|base|button|video|audio|template)|<[^>]* (on[a-z]+|srcdoc|srcset|action|formaction|background|xlink)=`)
var quoted = regexp.MustCompile(`"[^"]*"`)

// Links go to the web, pictures come from the web or stand in the mail itself.
var badLink = regexp.MustCompile(`<[^>]* href="(?:[^h]|h[^t])|<[^>]* src="(?:[^hd]|http:|data:[^i]|data:image/svg)`)

func safe(t *testing.T, in string) string {
	t.Helper()
	out, _ := Page(in, open)
	bare := quoted.ReplaceAllString(out, `""`) // a value is only text; names of attributes count
	if !allowedOut.MatchString(out) || badOut.MatchString(bare) || badLink.MatchString(out) {
		t.Errorf("%.200q\n gave %.300q", in, out)
	}
	return out
}

func TestPageHostile(t *testing.T) {
	for _, s := range []string{
		`<script>alert(1)</script>`, `<SCRIPT/x>alert(1)</sCript >`, `<scr<script>ipt>alert(1)</script>`, `<img src=x onerror=alert(1)>`,
		`<img/src="x"/onerror=alert(1)//`, `<svg onload=alert(1)><a xlink:href="javascript:alert(1)">x</a></svg>`, `<svg><style><img src=x onerror=alert(1)></style></svg>`,
		`<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">`, `<a href="javascript:alert(1)">x</a>`, `<a href=" &#106;avascript:alert(1)">x</a>`,
		"<a href=\"java\tscript:alert(1)\">x</a>", `<a href="data:text/html,<script>alert(1)</script>">x</a>`, `<base href="javascript:/"><a href="alert(1)">x</a>`,
		`<iframe srcdoc="<script>alert(1)</script>"></iframe>`, `<form action="http://evil.test"><input name=p><button formaction=x>go</button></form>`, `<meta http-equiv=refresh content="0;url=http://evil.test">`,
		`<style></style><script>alert(1)</script></style>`, `<style>a{}</sty<b>le><img src=x onerror=alert(1)></style>`, `<style>`, `<div style="x&quot; onclick=&quot;alert(1)">x</div>`, `<div title='"><script>alert(1)</script>'>`,
		`<img src="cid:other">`, `<img src="data:image/svg+xml;base64,PHN2Zz4=">`, `<img src="data:text/html;base64,AAAA">`, `<noscript><p title="</noscript><img src=x onerror=alert(1)>"></noscript>`,
		`<textarea><img src=x onerror=alert(1)></textarea>`, `<plaintext><script>`, `<!--><script>alert(1)</script>-->`, `<!-- <b>`, `<a href="http://a.test/&quot;onmouseover=&quot;x">x</a>`, `</div></body></html><script>`, `<`, `<a`, `<a href=`, `<a href="`,
		"<\x00script>alert(1)</script>", `<table background="http://spy.test/x">`, `<link rel=stylesheet href=http://spy.test/x>`,
	} {
		safe(t, s)
	}
}

func TestPageKeeps(t *testing.T) {
	out := safe(t, `<html><head><title>T</title><style>.a{color:red}</style></head><body bgcolor="#eee"><table width="600"><tr><td class="a" style="padding:4px">Hi &amp; <b>you</b> &lt;3</td></tr></table>
<a href="https://shop.test/x?a=1&amp;b=2">Activate</a><img src="cid:logo" alt="Logo"><img src="https://shop.test/p.png"></body></html>`)
	for _, w := range []string{`<style>.a{color:red}</style>`, `bgcolor="#eee"`, `width="600"`, `style="padding:4px"`, `Hi &amp; <b>you</b> &lt;3`, `href="https://shop.test/x?a=1&amp;b=2"`, `rel="noopener noreferrer nofollow"`, `src="data:image/png;base64,AAAA"`, `src="https://shop.test/p.png"`} {
		if !strings.Contains(out, w) {
			t.Errorf("%s is missing in %s", w, out)
		}
	}
	if strings.Contains(out, ">T<") || strings.Contains(out, "T</title") {
		t.Error("the title is shown")
	}
	out, far := Page(`<a href="https://x.test/">x</a><img src="https://x.test/p.png">`, Look{})
	if !far || strings.Contains(out, "href") || strings.Contains(out, "src=") || !strings.Contains(out, `title="https://x.test/"`) {
		t.Error("switched off, but:", out)
	}
}

func TestPageFast(t *testing.T) {
	for _, s := range []string{"<script>", "<style>", "<", "<!--", "<a href='", "</", "<b x=\"", "&", "<div style=x>"} {
		long := strings.Repeat(s, (1<<20)/len(s))
		at := time.Now()
		Page(long, Look{Links: true, Pictures: true})
		if d := time.Since(at); d > 3*time.Second {
			t.Errorf("%q takes %v", s, d)
		}
		safe(t, long[:1<<16])
	}
}

func FuzzPage(f *testing.F) {
	f.Add(`<a href="x">b</a><style>x</style><img src=cid:logo onerror=x>`)
	f.Add(`<div style="a&quot;b"><!-- x --><scr<script>ipt>`)
	f.Fuzz(func(t *testing.T, s string) { safe(t, strings.ToValidUTF8(s, "")) })
}
