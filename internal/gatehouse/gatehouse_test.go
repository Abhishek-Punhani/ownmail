package gatehouse

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type world struct {
	t        *testing.T
	core     string // address of the mail server's half
	gate     string
	link     string
	passes   *Passes
	calls    atomic.Int64 // requests that reached the mailbox page
	last     atomic.Pointer[http.Request]
	blockedN atomic.Pointer[string]
}

const host = "mail.example.test"

func build(t *testing.T) *world {
	w := &world{t: t, link: t.TempDir(), passes: &Passes{Dir: t.TempDir()}}
	home := t.TempDir()
	if err := Pair(home, w.link); err != nil {
		t.Fatal(err)
	}
	c, err := tls.LoadX509KeyPair(filepath.Join(home, "core.crt"), filepath.Join(home, "core.key")) // any pair will do for the page
	if err != nil {
		t.Fatal(err)
	}
	none := ""
	w.blockedN.Store(&none)
	in := &Inside{Passes: w.passes, Host: host, Cert: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &c, nil },
		MaySignIn: func(ip string) bool { return ip != *w.blockedN.Load() },
		App: http.HandlerFunc(func(o http.ResponseWriter, r *http.Request) {
			w.calls.Add(1)
			w.last.Store(r)
			io.WriteString(o, "MAIL")
		})}
	tc, err := CoreTLS(home)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	s := &http.Server{Handler: in}
	go s.Serve(tls.NewListener(l, tc))
	w.core = l.Addr().String()
	g, err := New(w.link, w.core, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g.Delay = 0
	ctx, stop := context.WithCancel(context.Background())
	gl, _ := net.Listen("tcp", "127.0.0.1:0")
	w.gate = gl.Addr().String()
	go g.Serve(ctx, gl)
	t.Cleanup(func() { stop(); s.Close() })
	for range 100 {
		if _, c := g.name(); c != nil {
			return w
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the gate got no certificate")
	return nil
}

func (w *world) do(method, path, body string, head ...string) (int, string, *http.Response) {
	w.t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	r, err := http.NewRequest(method, "https://"+w.gate+path, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	r.Host = host
	for i := 0; i < len(head); i += 2 {
		if head[i] == "Host" {
			r.Host = head[i+1]
		}
		r.Header.Add(head[i], head[i+1])
	}
	p, err := c.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer p.Body.Close()
	b, _ := io.ReadAll(p.Body)
	return p.StatusCode, string(b), p
}

func (w *world) enter(name, password string) (int, string) {
	code, _, p := w.do("POST", "/gate/in", url.Values{"name": {name}, "password": {password}}.Encode(), "Content-Type", "application/x-www-form-urlencoded", "Origin", "https://"+host)
	for _, c := range p.Cookies() {
		if c.Name == cookie {
			return code, c.Name + "=" + c.Value
		}
	}
	return code, ""
}

func TestGate(t *testing.T) {
	w := build(t)
	pw, err := w.passes.Add("ann")
	if err != nil {
		t.Fatal(err)
	}
	// Strangers: whatever they ask for, nothing reaches the mailbox page.
	for _, p := range []string{"/", "/app.js", "/api/list", "/login", "/sso", "/gate/x", "/%2e%2e/api/mail", "//api/list", "/anything"} {
		for _, m := range []string{"GET", "POST", "PUT", "OPTIONS"} {
			code, body, _ := w.do(m, p, "", "Ownmail-Guest", "1", "Ownmail-Visitor", "127.0.0.1", "Cookie", cookie+"=a.99999999999.b.c")
			if code != 401 || strings.Contains(body, "MAIL") || strings.Contains(strings.ToLower(body), "ownmail") {
				t.Error(m, p, code, body)
			}
		}
	}
	for _, x := range [][2]string{{"ann", "wrong"}, {"ann", ""}, {"bob", pw}, {"", pw}, {strings.Repeat("a", 5000), pw}} {
		if code, c := w.enter(x[0], x[1]); code == 303 || c != "" {
			t.Error("came in with", x[0], x[1])
		}
	}
	if code, _, _ := w.do("POST", "/gate/in", url.Values{"name": {"ann"}, "password": {pw}}.Encode(), "Content-Type", "application/x-www-form-urlencoded", "Origin", "https://evil.test"); code != 403 {
		t.Error("a foreign website could sign a browser in:", code)
	}
	if code, _, _ := w.do("GET", "/", "", "Host", "evil.test"); code != http.StatusMisdirectedRequest {
		t.Error("another name:", code)
	}
	if n := w.calls.Load(); n != 0 {
		t.Fatal(n, "requests of strangers reached the page")
	}
	// Ann.
	code, c := w.enter("Ann", strings.ToUpper(pw))
	if code != 303 || c == "" {
		t.Fatal("ann:", code)
	}
	code, body, _ := w.do("GET", "/api/list?folder=INBOX", "", "Cookie", c+"; __Host-ownmail=abc", "Ownmail-Visitor", "8.8.8.8", "Ownmail-Guest", "x", "Connection", "Ownmail-Visitor, Ownmail-Guest", "X-Forwarded-For", "9.9.9.9")
	r := w.last.Load()
	if code != 200 || body != "MAIL" || r.Host != host || r.URL.RawQuery != "folder=INBOX" {
		t.Fatal(code, body)
	}
	if r.RemoteAddr != "127.0.0.1:0" || r.Header.Get("Cookie") != "__Host-ownmail=abc" || r.Header.Get("X-Forwarded-For") == "9.9.9.9" || r.Header.Get(guest) != "" {
		t.Error("the page saw", r.RemoteAddr, r.Header)
	}
	// Changed cookies.
	v := strings.TrimPrefix(c, cookie+"=")
	f := strings.Split(v, ".")
	for _, x := range []string{v[:len(v)-1], f[0] + ".99999999999." + f[2] + "." + f[3], "other." + strings.Join(f[1:], "."), "", "...", "."} {
		if code, _, _ := w.do("GET", "/", "", "Cookie", cookie+"="+x); code != 401 {
			t.Error("changed cookie passed:", x)
		}
	}
	// Taking the pass away ends the open browser, and a new pass of the same name does not revive it.
	if err := w.passes.Remove("ann"); err != nil {
		t.Fatal(err)
	}
	n := w.calls.Load()
	code, _, p := w.do("GET", "/api/list", "", "Cookie", c)
	if code != 401 || p.Header.Get(state) != "" || w.calls.Load() != n {
		t.Error("after the removal:", code)
	}
	w.passes.Add("ann")
	if code, _, _ := w.do("GET", "/", "", "Cookie", c); code != 401 {
		t.Error("the old browser came back with a new pass")
	}
	// The firewall's networks count at the gate already.
	pw, _ = w.passes.Add("bob")
	ip := "127.0.0.1"
	w.blockedN.Store(&ip)
	if code, _ := w.enter("bob", pw); code != 401 {
		t.Error("a closed network came in:", code)
	}
}

func TestExpired(t *testing.T) {
	w := build(t)
	pw, _ := w.passes.Add("ann")
	g, err := New(w.link, w.core, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	g.renew(context.Background())
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go g.Serve(ctx, l)
	w.gate = l.Addr().String()
	_, c := w.enter("ann", pw)
	if code, _, _ := w.do("GET", "/", "", "Cookie", c); c == "" || code != 401 {
		t.Error("an old cookie passed", c, code)
	}
}

// TestAround skips the gate and speaks to the mail server directly.
func TestAround(t *testing.T) {
	w := build(t)
	other := t.TempDir()
	Pair(t.TempDir(), other)
	try := func(c *tls.Config) error {
		h := &http.Client{Transport: &http.Transport{TLSClientConfig: c}, Timeout: 5 * time.Second}
		r, _ := http.NewRequest("GET", "https://"+w.core+"/", nil)
		r.Header.Set(visitor, "127.0.0.1")
		p, err := h.Do(r)
		if err == nil {
			p.Body.Close()
		}
		return err
	}
	if try(&tls.Config{InsecureSkipVerify: true}) == nil {
		t.Error("came in without a certificate")
	}
	wrong, err := gateTLS(other, forMail)
	if err != nil {
		t.Fatal(err)
	}
	wrong.VerifyConnection = nil
	if try(wrong) == nil {
		t.Error("came in with a foreign certificate")
	}
	// The public half of the right certificate, with another key.
	b, _ := os.ReadFile(filepath.Join(w.link, "gate.crt"))
	k, _ := tls.LoadX509KeyPair(filepath.Join(other, "gate.crt"), filepath.Join(other, "gate.key"))
	right, _ := gateTLS(w.link, forMail)
	k.Certificate = right.Certificates[0].Certificate
	if try(&tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{k}}) == nil || len(b) == 0 {
		t.Error("came in with a copied certificate")
	}
	// A false mail server learns nothing from the gate: it is refused before the password is sent.
	fake := t.TempDir()
	Pair(fake, t.TempDir())
	fc, _ := CoreTLS(fake)
	fc.VerifyConnection = nil
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	var got atomic.Int64
	go http.Serve(tls.NewListener(l, fc), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.Add(1) }))
	g, _ := New(w.link, l.Addr().String(), time.Hour)
	if _, _, err := g.question(context.Background(), question{Do: "enter", Name: "ann", Password: "secret"}); err == nil || got.Load() != 0 {
		t.Error("the gate spoke to a false mail server")
	}
	if w.calls.Load() != 0 {
		t.Error("something came through")
	}
}

// TestTaken: somebody controls the gate and has its key. This is what they can ask.
func TestTaken(t *testing.T) {
	w := build(t)
	w.passes.Add("ann")
	c, _ := gateTLS(w.link, forAsk)
	h := &http.Client{Transport: &http.Transport{TLSClientConfig: c}}
	for _, b := range []string{`{"Do":"list"}`, `{"Do":"passes"}`, `{"Do":"enter","Name":"ann","Password":"x","IP":"1.2.3.4"}`, `{"Do":"enter","IP":"no"}`, `{}`, `[]`, `{"Do":"cert","Path":"/etc/passwd"}`} {
		p, err := h.Post("https://"+w.core+"/api/mail", "application/json", strings.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		x, _ := io.ReadAll(p.Body)
		if p.StatusCode == 200 {
			t.Error(b, "was answered:", string(x))
		}
	}
	if w.calls.Load() != 0 {
		t.Error("the private door led to the page")
	}
}

func FuzzCookie(f *testing.F) {
	d := f.TempDir()
	Pair(f.TempDir(), d)
	g, err := New(d, "127.0.0.1:1", time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("a.99999999999.b.c")
	f.Fuzz(func(t *testing.T, s string) {
		r := &http.Request{Header: http.Header{"Cookie": {cookie + "=" + s}}}
		if id, ok := g.pass(r); ok {
			t.Fatal("made-up cookie passed", id)
		}
	})
}
