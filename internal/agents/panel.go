package agents

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"ownmail/internal/vault"
)

// Panel is the web page. It is only for this computer, and only for who got a link from
// the command line: other programs and websites can reach the port too.
type Panel struct {
	Desk *Desk

	mu    sync.Mutex
	links map[string]time.Time // each works once
	in    map[string]time.Time
}

func random() string {
	var b [32]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Link makes a way in that works once, within a minute.
func (p *Panel) Link() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.links == nil {
		p.links, p.in = map[string]time.Time{}, map[string]time.Time{}
	}
	t := random()
	p.links[t] = time.Now().Add(time.Minute)
	return t
}

//go:embed panel.html panel.js
var files embed.FS

const cookie = "ownmail_panel"

func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /enter", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("t")
		p.mu.Lock()
		until, ok := p.links[t]
		delete(p.links, t)
		id := ""
		if ok && time.Now().Before(until) {
			id = random()
			p.in[id] = time.Now().Add(12 * time.Hour)
		}
		p.mu.Unlock()
		if id == "" {
			http.Error(w, "This link was used or is too old. Get a new one with: ownmail dashboard", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	page := func(name, kind string) http.HandlerFunc {
		return p.only(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			http.ServeFileFS(w, r, files, name)
		})
	}
	mux.HandleFunc("GET /{$}", page("panel.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /panel.js", page("panel.js", "text/javascript"))
	mux.HandleFunc("GET /data", p.only(func(w http.ResponseWriter, r *http.Request) {
		l, err := p.Desk.Reports()
		answer(w, l, err)
	}))
	mux.HandleFunc("POST /do", p.only(func(w http.ResponseWriter, r *http.Request) {
		// A form on another website cannot send JSON or our origin.
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "http://"+r.Host {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		var q struct {
			Do, App, Reply, Kind string
			Amount               float64
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if err := d.Decode(&q); err != nil {
			http.Error(w, "unusable request", http.StatusBadRequest)
			return
		}
		err := errors.New("unknown action")
		switch q.Do {
		case "pause", "resume":
			err = p.Desk.Book.Pause(q.App, q.Do == "pause")
		case "judge":
			err = p.Desk.Judge(q.Reply, q.Kind, q.Amount)
		case "cost":
			err = p.Desk.SetCost(q.App, q.Amount)
		}
		answer(w, map[string]bool{"ok": err == nil}, err)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if host, _, err := net.SplitHostPort(r.Host); err != nil || host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "only for this computer", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (p *Panel) only(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookie)
		p.mu.Lock()
		ok := err == nil && time.Now().Before(p.in[c.Value])
		p.mu.Unlock()
		if !ok {
			http.Error(w, "Get a link with: ownmail dashboard", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func answer(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code, text := http.StatusBadRequest, err.Error()
		if errors.Is(err, vault.ErrClosed) {
			code, text = http.StatusServiceUnavailable, "The vault is closed. Open it with: ownmail open"
		} else {
			slog.Warn("dashboard", "why", err)
		}
		w.WriteHeader(code)
		v = map[string]string{"error": text}
	}
	json.NewEncoder(w).Encode(v)
}
