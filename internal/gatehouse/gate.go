package gatehouse

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// Gate faces the internet. It keeps nothing: the certificate and every answer about a
// password come from the mail server.
type Gate struct {
	to    string
	stay  time.Duration
	key   []byte // signs our cookies
	ask   *http.Client
	proxy *httputil.ReverseProxy
	Delay time.Duration
	Every time.Duration // how often to look for a newer certificate

	mu    sync.Mutex
	host  string
	cert  *tls.Certificate
	doors map[string]int
	busy  int
}

const (
	cookie   = "__Host-gate"
	maxDoors = 5  // tries at the same time, for each network
	maxBusy  = 50 // and for everybody together
)

//go:embed page.html
var pageText string

var page = template.Must(template.New("page").Parse(pageText))

func New(dir, to string, stay time.Duration) (*Gate, error) {
	g := &Gate{to: to, stay: stay, Delay: time.Second, Every: 15 * time.Second, doors: map[string]int{}}
	b, err := os.ReadFile(filepath.Join(dir, "gate.key"))
	if err != nil {
		return nil, err
	}
	if g.key, err = hkdf.Key(sha256.New, b, nil, "ownmail gate cookie", 32); err != nil {
		return nil, err
	}
	road := func(purpose string) (*http.Transport, error) {
		c, err := gateTLS(dir, purpose)
		return &http.Transport{TLSClientConfig: c, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: time.Minute, MaxIdleConnsPerHost: 20,
			ResponseHeaderTimeout: 2 * time.Minute, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}, err
	}
	private, err := road(forAsk)
	if err != nil {
		return nil, err
	}
	g.ask = &http.Client{Transport: private, Timeout: 10 * time.Second}
	open, err := road(forMail)
	if err != nil {
		return nil, err
	}
	g.proxy = &httputil.ReverseProxy{Transport: open, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(&url.URL{Scheme: "https", Host: to})
			p.Out.Host = p.In.Host
			for n := range p.Out.Header {
				if strings.HasPrefix(strings.ToLower(n), "ownmail") {
					delete(p.Out.Header, n)
				}
			}
			var left []string
			for _, c := range p.In.Cookies() {
				if c.Name != cookie {
					left = append(left, c.Name+"="+c.Value)
				}
			}
			p.Out.Header.Del("Cookie")
			if len(left) > 0 {
				p.Out.Header.Set("Cookie", strings.Join(left, "; "))
			}
			id, _ := g.pass(p.In)
			p.Out.Header.Set(guest, id)
			p.Out.Header.Set(visitor, address(p.In))
		},
		ModifyResponse: func(r *http.Response) error {
			gone := r.Header.Get(state) == "out"
			r.Header.Del(state)
			if gone {
				return errGone
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errGone) {
				http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
				g.stop(w, r, "")
				return
			}
			slog.Warn("gate: the mailbox does not answer", "why", err)
			g.show(w, http.StatusBadGateway, "The mailbox is not answering now. Try again in a minute.")
		}}
	return g, nil
}

var errGone = errors.New("the pass is gone")

func address(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().WithZone("").String()
}

func network(r *http.Request) string {
	a, err := netip.ParseAddr(address(r))
	if err != nil {
		return ""
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

func (g *Gate) mac(s string) string {
	h := hmac.New(sha256.New, g.key)
	h.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// pass reads our cookie. Whether the pass still exists is for the mail server to say.
func (g *Gate) pass(r *http.Request) (id string, ok bool) {
	c, err := r.Cookie(cookie)
	if err != nil {
		return "", false
	}
	i := strings.LastIndexByte(c.Value, '.')
	if i < 0 || !hmac.Equal([]byte(c.Value[i+1:]), []byte(g.mac(c.Value[:i]))) {
		return "", false
	}
	f := strings.Split(c.Value[:i], ".")
	if len(f) != 3 {
		return "", false
	}
	end, err := strconv.ParseInt(f[1], 10, 64)
	return f[0], err == nil && time.Now().Unix() < end
}

func (g *Gate) question(ctx context.Context, q question) (a reply, code int, err error) {
	b, _ := json.Marshal(q)
	r, err := http.NewRequestWithContext(ctx, "POST", "https://"+g.to+"/", bytes.NewReader(b))
	if err != nil {
		return a, 0, err
	}
	p, err := g.ask.Do(r)
	if err != nil {
		return a, 0, err
	}
	defer p.Body.Close()
	if p.StatusCode != http.StatusOK {
		return a, p.StatusCode, errors.New("refused")
	}
	return a, p.StatusCode, json.NewDecoder(io.LimitReader(p.Body, 1<<20)).Decode(&a)
}

func (g *Gate) fetch(ctx context.Context, proof bool) (*tls.Certificate, string, error) {
	a, _, err := g.question(ctx, question{Do: "cert", Proof: proof})
	if err != nil {
		return nil, "", err
	}
	k, err := x509.ParsePKCS8PrivateKey(a.Key)
	return &tls.Certificate{Certificate: a.Chain, PrivateKey: k}, a.Host, err
}

func (g *Gate) renew(ctx context.Context) error {
	c, host, err := g.fetch(ctx, false)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.cert, g.host = c, host
	g.mu.Unlock()
	return nil
}

func (g *Gate) name() (string, *tls.Certificate) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.host, g.cert
}

// certificate never waits for the mail server on behalf of a stranger, except for the proof
// that Let's Encrypt asks for.
func (g *Gate) certificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host, c := g.name()
	if c == nil {
		return nil, errors.New("no certificate yet")
	}
	if slices.Contains(h.SupportedProtos, acme.ALPNProto) {
		if len(h.SupportedProtos) != 1 || !strings.EqualFold(h.ServerName, host) {
			return nil, errors.New("not our name")
		}
		if !g.enter("acme") {
			return nil, errors.New("busy")
		}
		defer g.leave("acme")
		c, _, err := g.fetch(h.Context(), true)
		return c, err
	}
	return c, nil
}

func (g *Gate) enter(from string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.doors[from] >= maxDoors || g.busy >= maxBusy {
		return false
	}
	g.doors[from]++
	g.busy++
	return true
}

func (g *Gate) leave(from string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.busy--
	if g.doors[from]--; g.doors[from] <= 0 {
		delete(g.doors, from)
	}
}

func (g *Gate) show(w http.ResponseWriter, code int, note string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin") // with "no-referrer", browsers hide the origin of the form
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	w.WriteHeader(code)
	page.Execute(w, note)
}

// stop answers visitors without a pass. Every path gets the same answer, so nobody learns
// which paths exist.
func (g *Gate) stop(w http.ResponseWriter, r *http.Request, note string) {
	if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"The gate has closed. Reload this page and enter again.","gate":true}`)
		return
	}
	g.show(w, http.StatusUnauthorized, note)
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _ := g.name()
	name := r.Host
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	if host == "" || !strings.EqualFold(name, host) {
		http.Error(w, "This server has another name.", http.StatusMisdirectedRequest)
		return
	}
	switch {
	case r.URL.Path == "/gate/in" && r.Method == "POST":
		g.signIn(w, r)
	case r.URL.Path == "/gate/out" && r.Method == "POST":
		if r.Header.Get("Origin") == "https://"+r.Host {
			http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		if _, ok := g.pass(r); !ok {
			g.stop(w, r, "")
			return
		}
		g.proxy.ServeHTTP(w, r)
	}
}

func (g *Gate) signIn(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) {
		g.show(w, http.StatusForbidden, "Use the form on this page.")
		return
	}
	from := network(r)
	if !g.enter(from) {
		g.show(w, http.StatusTooManyRequests, "Too many tries. Wait a moment.")
		return
	}
	defer g.leave(from)
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.ParseForm() != nil {
		g.show(w, http.StatusBadRequest, "This form is not usable.")
		return
	}
	a, code, err := g.question(r.Context(), question{Do: "enter", Name: r.PostForm.Get("name"), Password: r.PostForm.Get("password"), IP: address(r)})
	if code == http.StatusForbidden || code == http.StatusBadRequest {
		select {
		case <-time.After(g.Delay):
		case <-r.Context().Done():
		}
		g.show(w, http.StatusUnauthorized, "This name and password do not open the gate.")
		return
	} else if err != nil || a.Pass == "" {
		slog.Warn("gate: the mailbox does not answer", "why", err)
		g.show(w, http.StatusBadGateway, "The mailbox is not answering now. Try again in a minute.")
		return
	}
	var n [9]byte
	rand.Read(n[:])
	v := a.Pass + "." + strconv.FormatInt(time.Now().Add(g.stay).Unix(), 10) + "." + hex.EncodeToString(n[:])
	// Lax, not Strict: a company's sign-in service sends people back from another website.
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: v + "." + g.mac(v), Path: "/", MaxAge: int(g.stay / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Serve runs until ctx ends. It starts without the mail server and waits for it.
func (g *Gate) Serve(ctx context.Context, l net.Listener) error {
	go func() {
		said := false
		for {
			wait := g.Every
			if err := g.renew(ctx); err != nil {
				if _, c := g.name(); c == nil {
					wait = min(wait, time.Second)
				}
				if !said {
					slog.Warn("gate: waiting for the mail server", "why", err)
				}
				said = true
			} else if said {
				slog.Info("gate: the mail server answers")
				said = false
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
	s := &http.Server{Handler: g, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute,
		MaxHeaderBytes: 16 << 10, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	context.AfterFunc(ctx, func() { s.Close() })
	t := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: g.certificate, NextProtos: []string{"h2", "http/1.1", acme.ALPNProto}}
	if err := s.Serve(tls.NewListener(l, t)); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}
