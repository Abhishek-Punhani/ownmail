// Package webmail is the mailbox in a browser. A browser signs in as a device: its password
// unlocks the key of one mailbox, and it can be signed out from elsewhere. The page gets
// text. The design of a mail is written anew without code and shown in a sealed frame.
package webmail

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"ownmail/internal/device"
	"ownmail/internal/gate"
	"ownmail/internal/imap"
	"ownmail/internal/office"
	"ownmail/internal/outbox"
	"ownmail/internal/sso"
	"ownmail/internal/vault"
)

type Server struct {
	Book   *device.Book
	Mail   *imap.Server
	Queue  *outbox.Queue
	Gate   *gate.Gate
	Host   string // the name in the address bar
	Secure bool   // encrypted; otherwise only for this computer
	Daily  int    // recipients in 24 hours, for each device
	By     string // put before the device's name in the queue
	Delay  time.Duration
	SSO    *sso.Door      // may be nil
	Office *office.Office // may be nil: one mailbox, no administration

	mu    sync.Mutex
	in    map[[32]byte]*session // by the hash of the cookie: a look into memory gives no way in
	doors map[string]int
}

type session struct {
	dev   *device.Session
	box   *imap.Mailbox
	used  time.Time
	since time.Time
	big   sync.Mutex // one large request at a time
	sent  map[string]bool
	most  time.Duration

	proved time.Time // when the password was typed last
}

const (
	idle     = 12 * time.Hour
	longest  = 30 * 24 * time.Hour
	longSSO  = 8 * time.Hour // the company may have closed the account meanwhile
	maxIn    = 1000
	maxDoors = 5
	page     = 50
)

//go:embed app.html app.css app.js icon.svg
var files embed.FS

func (s *Server) cookie() string {
	if s.Secure {
		return "__Host-ownmail" // browsers accept this name only from this very host, encrypted
	}
	return "ownmail"
}

func (s *Server) Handler() http.Handler {
	s.in, s.doors = map[[32]byte]*session{}, map[string]int{}
	if s.Delay == 0 {
		s.Delay = time.Second
	}
	mux := http.NewServeMux()
	for path, f := range map[string][2]string{"/{$}": {"app.html", "text/html; charset=utf-8"}, "/app.css": {"app.css", "text/css; charset=utf-8"}, "/app.js": {"app.js", "text/javascript; charset=utf-8"}, "/icon.svg": {"icon.svg", "image/svg+xml"}} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			b, _ := files.ReadFile(f[0])
			w.Header().Set("Content-Type", f[1])
			w.Write(b)
		})
	}
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /api/ways", func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]bool{"sso": s.SSO != nil && s.SSO.On()}, nil)
	})
	if s.SSO != nil {
		mux.HandleFunc("GET /sso", s.ssoStart)
		mux.HandleFunc("GET /sso/back", s.ssoBack)
	}
	mux.HandleFunc("POST /logout", s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		s.drop(func(o *session) bool { return o == x })
		http.SetCookie(w, &http.Cookie{Name: s.cookie(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode})
		answer(w, true, nil)
	}))
	mux.HandleFunc("GET /api/folders", s.only(s.folders))
	mux.HandleFunc("GET /api/list", s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		q := r.URL.Query()
		l, next, err := x.box.List(q.Get("folder"), number(q.Get("before")), page, "")
		answer(w, map[string]any{"mail": l, "next": next}, err)
	}))
	// Words that people look for are private. In an address they would end up in logs.
	mux.HandleFunc("POST /api/search", s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		var q struct {
			Folder, Words string
			Before        uint32
		}
		if !read(w, r, 4096, &q) {
			return
		}
		x.big.Lock()
		defer x.big.Unlock()
		l, next, err := x.box.List(q.Folder, q.Before, page, q.Words)
		answer(w, map[string]any{"mail": l, "next": next}, err)
	}))
	mux.HandleFunc("GET /api/mail", s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		q := r.URL.Query()
		l, err := x.box.Get(q.Get("folder"), number(q.Get("uid")))
		answer(w, l, err)
	}))
	mux.HandleFunc("GET /api/talk", s.only(func(w http.ResponseWriter, r *http.Request, x *session) {
		x.big.Lock()
		defer x.big.Unlock()
		q := r.URL.Query()
		l, err := x.box.Talk(q.Get("folder"), number(q.Get("uid")))
		answer(w, l, err)
	}))
	mux.HandleFunc("GET /api/page", s.only(s.page))
	mux.HandleFunc("GET /api/file", s.only(s.file))
	mux.HandleFunc("GET /api/photo", s.only(s.photo))
	mux.HandleFunc("POST /api/photo", s.only(s.setPhoto))
	mux.HandleFunc("POST /api/do", s.only(s.do))
	mux.HandleFunc("POST /api/send", s.only(s.send))
	mux.HandleFunc("GET /api/drafts", s.only(s.drafts))
	mux.HandleFunc("POST /api/decide", s.only(s.decide))
	mux.HandleFunc("GET /api/devices", s.only(s.devices))
	mux.HandleFunc("POST /api/signout", s.only(s.signout))
	mux.HandleFunc("POST /api/prove", s.only(s.unlock))
	mux.HandleFunc("POST /api/device", s.sure(s.addDevice))
	mux.HandleFunc("GET /api/allowed", s.only(s.allowed))
	mux.HandleFunc("POST /api/allowed", s.only(s.allow))
	mux.HandleFunc("GET /api/admin", s.only(s.admin))
	mux.HandleFunc("GET /api/admin/record", s.only(s.record))
	mux.HandleFunc("POST /api/admin", s.sure(s.manage))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if s.Secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !s.known(r) {
			http.Error(w, "This server has another name.", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && !s.ours(r) {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// known refuses other names. Otherwise a strange website could let its own name point to
// this computer, and the browser would take the two for one.
func (s *Server) known(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if strings.EqualFold(host, s.Host) {
		return true
	}
	a, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if a == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(a.String())
	return err == nil && ap.Addr().Unmap().IsLoopback() && (host == "localhost" || host == "127.0.0.1")
}

// ours: a form or script of another website cannot send JSON with our origin.
func (s *Server) ours(r *http.Request) bool {
	scheme := "http://"
	if s.Secure {
		scheme = "https://"
	}
	kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	return kind == "application/json" && strings.EqualFold(r.Header.Get("Origin"), scheme+r.Host)
}

func number(s string) uint32 { n, _ := strconv.ParseUint(s, 10, 32); return uint32(n) }

func read(w http.ResponseWriter, r *http.Request, most int64, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, most))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			fail(w, http.StatusRequestEntityTooLarge, "This is too large to send.")
		} else {
			fail(w, http.StatusBadRequest, "This request is not usable.")
		}
		return false
	}
	return true
}

func fail(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": text})
}

func answer(w http.ResponseWriter, v any, err error) {
	var in outbox.ErrInput
	var p office.Problem
	var d *device.Problem
	switch {
	case errors.As(err, &p):
		fail(w, http.StatusBadRequest, p.Error())
	case errors.As(err, &d):
		fail(w, http.StatusBadRequest, "Please "+d.Error()+".")
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	case errors.Is(err, imap.ErrFolder), errors.Is(err, imap.ErrGone):
		fail(w, http.StatusNotFound, "This is not here any more.")
	case errors.As(err, &in):
		fail(w, http.StatusBadRequest, string(in))
	case errors.Is(err, outbox.ErrOff):
		fail(w, http.StatusConflict, "Sending is switched off on this server.")
	case errors.Is(err, outbox.ErrLimit):
		fail(w, http.StatusTooManyRequests, "The daily limit of this device is reached.")
	case errors.Is(err, vault.ErrClosed):
		fail(w, http.StatusServiceUnavailable, "The vault on the server is closed. You can read, but not send, until somebody opens it.")
	default:
		slog.Error("mailbox page", "why", err)
		fail(w, http.StatusInternalServerError, "The server could not do this. Its log says why.")
	}
}

func source(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// door lets a few people of one network try a password at the same time.
func (s *Server) door(w http.ResponseWriter, r *http.Request) bool {
	src := source(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doors[src] >= maxDoors {
		fail(w, http.StatusTooManyRequests, "Too many tries. Wait a moment.")
		return false
	}
	s.doors[src]++
	return true
}

func (s *Server) leave(r *http.Request) {
	src := source(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doors[src]--; s.doors[src] <= 0 {
		delete(s.doors, src)
	}
}

func (s *Server) wait(r *http.Request) {
	select {
	case <-time.After(s.Delay):
	case <-r.Context().Done():
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var q struct{ Name, Password string }
	if !read(w, r, 2048, &q) {
		return
	}
	if !s.near(w, r) || !s.door(w, r) {
		return
	}
	defer s.leave(r)
	d, err := s.enter(w, longest, func(end func()) (*device.Session, error) { return s.Book.Login(q.Name, q.Password, end) })
	if errors.Is(err, device.ErrDenied) {
		s.wait(r)
		fail(w, http.StatusUnauthorized, "This address and password do not fit together.")
		return
	} else if err != nil {
		answer(w, nil, err)
		return
	}
	if d == nil {
		fail(w, http.StatusServiceUnavailable, "Try again in a moment.")
		return
	}
	answer(w, true, nil)
}

// enter starts a session and gives the browser its cookie. d is nil if there is no room, or
// if the device was signed out in this very moment.
func (s *Server) enter(w http.ResponseWriter, most time.Duration, in func(end func()) (*device.Session, error)) (d *device.Session, err error) {
	var b [32]byte
	rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	key := sha256.Sum256([]byte(id))
	out := false
	d, err = in(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		out = true
		delete(s.in, key)
	})
	if err != nil {
		return nil, err
	}
	x := &session{used: time.Now(), since: time.Now(), sent: map[string]bool{}, most: most, dev: d, box: s.Mail.Mailbox(d)}
	s.mu.Lock()
	ok := !out && len(s.in) < maxIn
	if ok {
		s.in[key] = x
	}
	s.mu.Unlock()
	if !ok {
		d.End()
		return nil, nil
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: id, Path: "/", HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode})
	return d, nil
}

func (s *Server) back(r *http.Request) string {
	scheme := "http://"
	if s.Secure {
		scheme = "https://"
	}
	return scheme + r.Host + "/sso/back"
}

// ssoCookie is Lax, not Strict: the browser must bring it when the sign-in service sends the
// person back to us. It holds only the number of a waiting sign-in.
func (s *Server) ssoCookie(v string, age int) *http.Cookie {
	return &http.Cookie{Name: s.cookie() + "-sso", Value: v, Path: "/", MaxAge: age, HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteLaxMode}
}

func (s *Server) ssoStart(w http.ResponseWriter, r *http.Request) {
	if !s.near(w, r) {
		return
	}
	to, id, err := s.SSO.Start(r.Context(), s.back(r))
	if err != nil {
		slog.Warn("sign-in service", "why", err)
		http.Error(w, "The sign-in service cannot be used now. Maybe the vault is closed. Use a device password.", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, s.ssoCookie(id, 600))
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) ssoBack(w http.ResponseWriter, r *http.Request) {
	if !s.near(w, r) {
		return
	}
	id := ""
	if c, err := r.Cookie(s.cookie() + "-sso"); err == nil {
		id = c.Value
	}
	http.SetCookie(w, s.ssoCookie("", -1))
	q := r.URL.Query()
	user, subject, err := s.SSO.Finish(r.Context(), id, q.Get("state"), q.Get("code"), s.back(r))
	if err != nil {
		slog.Warn("sign-in refused", "why", err)
		http.Error(w, "The sign-in did not work. Go back and try again.", http.StatusForbidden)
		return
	}
	if user == "" {
		http.Error(w, "You are signed in at your company, but no mailbox is linked to you.\nThe owner of this server can link one with:\n\n  ownmail sso link MAILBOX '"+subject+"'", http.StatusForbidden)
		return
	}
	d, err := s.enter(w, longSSO, func(end func()) (*device.Session, error) { return s.Book.Admit(user, sso.ID, "company sign-in", end) })
	if err != nil || d == nil {
		http.Error(w, "The mailbox cannot be opened now. Maybe the vault is closed.", http.StatusServiceUnavailable)
		return
	}
	// The link may have been removed while we were busy.
	if now, _ := s.SSO.Linked(subject); now != user {
		s.Book.Cut(user, sso.ID)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// drop ends sessions. The device book must not be asked while s.mu is held.
func (s *Server) drop(which func(*session) bool) {
	var l []*session
	s.mu.Lock()
	for k, x := range s.in {
		if which(x) {
			delete(s.in, k)
			l = append(l, x)
		}
	}
	s.mu.Unlock()
	for _, x := range l {
		x.dev.End()
	}
}

// Sweep forgets browsers that were not used for long.
func (s *Server) Sweep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.drop(func(x *session) bool { return time.Since(x.used) > idle || time.Since(x.since) > x.most })
		}
	}
}

func (s *Server) only(next func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.near(w, r) { // also browsers that were signed in before the rule
			return
		}
		var x *session
		if c, err := r.Cookie(s.cookie()); err == nil {
			s.mu.Lock()
			if x = s.in[sha256.Sum256([]byte(c.Value))]; x != nil {
				if now := time.Now(); now.Sub(x.used) > idle || now.Sub(x.since) > x.most {
					x = nil
				} else {
					x.used = now
				}
			}
			s.mu.Unlock()
		}
		if x == nil {
			fail(w, http.StatusUnauthorized, "Please sign in.")
			return
		}
		next(w, r, x)
	}
}

func (s *Server) folders(w http.ResponseWriter, r *http.Request, x *session) {
	l, err := x.box.Folders()
	n := 0
	if ds, e := s.Gate.Drafts(); e == nil {
		for _, d := range ds {
			if d.User == x.dev.User {
				n++
			}
		}
	}
	from := []string{x.dev.User + "@" + s.Book.Domain}
	if s.Office != nil {
		from = s.Office.Addresses(x.dev.User)
	}
	answer(w, map[string]any{"from": from, "admin": s.isAdmin(x), "domain": s.Book.Domain, "me": x.dev.User + "@" + s.Book.Domain, "device": x.dev.Name, "folders": l, "drafts": n,
		"sending": s.Queue.Way() != nil, "open": s.Queue.Vault.IsOpen()}, err)
}

// page gives the design of a mail to a frame of our own page. Four walls stand around it: it
// was written anew without code, the browser may not run code in it, it counts as a website
// of its own without our cookie, and it may load nothing, or only pictures.
func (s *Server) page(w http.ResponseWriter, r *http.Request, x *session) {
	site, dest := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Sec-Fetch-Dest")
	if site != "" && site != "same-origin" || dest != "" && dest != "iframe" {
		fail(w, http.StatusForbidden, "refused")
		return
	}
	q := r.URL.Query()
	pictures := q.Get("pictures") == "1"
	b, err := x.box.Page(q.Get("folder"), number(q.Get("uid")), pictures)
	if err != nil {
		answer(w, nil, err)
		return
	}
	img := "img-src data:"
	if pictures {
		img += " https:"
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "+img+"; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-popups allow-popups-to-escape-sandbox")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>html{color-scheme:light;background:#fff}body{margin:16px;color:#222;font:15px/1.55 system-ui,sans-serif;overflow-wrap:anywhere}img{max-width:100%;height:auto}pre{white-space:pre-wrap;font:inherit}@media(max-width:600px){body{margin:8px}table{width:auto!important;max-width:100%!important}td,th{width:auto!important;min-width:0!important}}</style><body>`+b)
}

func (s *Server) file(w http.ResponseWriter, r *http.Request, x *session) {
	// Only our own page may start a download; a link in a mail or on a website may not.
	if v := r.Header.Get("Sec-Fetch-Site"); v != "" && v != "same-origin" {
		fail(w, http.StatusForbidden, "refused")
		return
	}
	q := r.URL.Query()
	n, err := strconv.Atoi(q.Get("n"))
	if err != nil {
		n = -1
	}
	name, b, err := x.box.File(q.Get("folder"), number(q.Get("uid")), n)
	if err != nil {
		answer(w, nil, err)
		return
	}
	// Never shown, always saved: an attached web page would otherwise run with our rights.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}

func (s *Server) do(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct {
		Do, Folder, To string
		UIDs           []uint32
	}
	if !read(w, r, 64<<10, &q) {
		return
	}
	if len(q.UIDs) == 0 || len(q.UIDs) > 1000 {
		fail(w, http.StatusBadRequest, "Choose between 1 and 1000 mails.")
		return
	}
	var now []uint32
	err := error(imap.ErrFolder)
	switch q.Do {
	case "seen", "unseen":
		err = x.box.Mark(q.Folder, q.UIDs, "seen", q.Do == "seen")
	case "star", "unstar":
		err = x.box.Mark(q.Folder, q.UIDs, "star", q.Do == "star")
	case "move":
		now, err = x.box.Move(q.Folder, q.To, q.UIDs)
	case "erase":
		err = x.box.Erase(q.Folder, q.UIDs)
	}
	answer(w, map[string]any{"uids": now}, err)
}

var (
	once      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	messageID = regexp.MustCompile(`^<[!-;=?-~]{3,240}>$`)
)

func (s *Server) send(w http.ResponseWriter, r *http.Request, x *session) {
	x.big.Lock()
	defer x.big.Unlock()
	var q struct {
		From          string
		To, Cc, Bcc   []string
		Subject, Text string
		Files         []outbox.File
		Folder        string // of the mail that is answered
		UID           uint32
		Once          string // the same mail sent twice, after a bad connection, goes out once
	}
	if !read(w, r, 26<<20, &q) {
		return
	}
	if !once.MatchString(q.Once) {
		fail(w, http.StatusBadRequest, "This request is not usable.")
		return
	}
	from, ok := s.from(x, q.From)
	if !ok {
		fail(w, http.StatusForbidden, "You may not write as "+q.From+".")
		return
	}
	m := &outbox.Mail{From: from, To: q.To, Cc: q.Cc, Bcc: q.Bcc, Subject: q.Subject, Text: q.Text, Attachments: q.Files}
	if q.UID != 0 {
		if l, err := x.box.Get(q.Folder, q.UID); err == nil && messageID.MatchString(l.ID) {
			m.InReplyTo, m.Before = l.ID, l.Refs
		}
	}
	i, err := s.Queue.Add(m, outbox.Who{Name: s.By + x.dev.User + "/" + x.dev.Name, Daily: s.Daily}, "web-"+q.Once)
	if err != nil {
		answer(w, nil, err)
		return
	}
	kept := x.sent[q.Once]
	if !kept {
		if t, err := s.Queue.Text(i.ID); err == nil {
			err = x.box.Keep(t)
			t.Close()
			kept = err == nil
			if err != nil {
				slog.Error("cannot keep a copy of a sent mail", "why", err)
			}
		}
		if len(x.sent) > 10000 {
			clear(x.sent)
		}
		x.sent[q.Once] = kept
	}
	answer(w, map[string]any{"id": i.ID, "kept": kept}, nil)
}

type draft struct {
	Code    string `json:"code"`
	App     string `json:"app"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
	Proven  bool   `json:"proven"`
	Created int64  `json:"created"`
}

func (s *Server) mine(x *session) (out []draft, err error) {
	l, err := s.Gate.Drafts()
	for _, d := range l {
		if d.User == x.dev.User {
			out = append(out, draft{d.Code(), d.App, d.To, d.Subject, d.Text, d.Proven, d.Created.Unix()})
		}
	}
	return out, err
}

func (s *Server) drafts(w http.ResponseWriter, r *http.Request, x *session) {
	l, err := s.mine(x)
	answer(w, l, err)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct {
		Code string
		Send bool
	}
	if !read(w, r, 1024, &q) {
		return
	}
	l, err := s.mine(x)
	if err != nil {
		answer(w, nil, err)
		return
	}
	for _, d := range l {
		if d.Code == q.Code { // the code stands for this very text
			_, err := s.Gate.Decide(q.Code, q.Send)
			answer(w, true, err)
			return
		}
	}
	fail(w, http.StatusNotFound, "This draft has changed or is gone. Look again.")
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request, x *session) {
	l, now, err := s.Book.List(x.dev.User)
	type one struct {
		Name    string `json:"name"`
		Created int64  `json:"created"`
		Used    int64  `json:"used"`
		Now     int    `json:"now"`
		This    bool   `json:"this"`
	}
	out := []one{}
	for _, d := range l {
		o := one{Name: d.Name, Created: d.Created.Unix(), Now: now[d.ID], This: d.ID == x.dev.ID}
		if !d.Used.IsZero() {
			o.Used = d.Used.Unix()
		}
		out = append(out, o)
	}
	answer(w, out, err)
}

func (s *Server) signout(w http.ResponseWriter, r *http.Request, x *session) {
	var q struct{ Name string }
	if !read(w, r, 1024, &q) {
		return
	}
	if err := s.Book.Remove(x.dev.User, q.Name); err != nil {
		fail(w, http.StatusNotFound, "There is no such device.")
		return
	}
	answer(w, true, nil)
}
