package smtp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"ownmail/internal/meter"
)

// Envelope is what the caller claims. Nothing in it has been verified.
type Envelope struct {
	ClientIP string
	Helo     string
	From     string
	To       []string // mailbox names, without domain
	Rcpt     []string // the addresses that the caller named; one group can be many mailboxes
	TLS      string   // empty when the mail came in the clear
}

// Judgement says what to do with a message after looking at its sender.
type Judgement struct {
	Refuse     string            // a reply such as "550 ..."; empty to accept
	Suspicious bool              // keep it apart from normal mail
	Header     string            // our findings, put on top of the message
	Note       string            // the same in short, for the log
	Verified   string            // the sender's domain, if it is proven
	Folders    map[string]string // per user; no entry means the inbox
	Later      bool              // the vault was closed: judge again when it is open
	Author     string            // the address in the From line, as claimed
}

// Way is where an address leads, if the Route function of the Config decides.
type Way struct {
	Local  bool     // our domain
	Boxes  []string // mailbox names
	Refuse string   // a reply such as "550 ..."; empty to accept
	Rule   string   // one mail has one answer, so recipients with other rules need another mail
}

// Draft is a message being received. Commit returns only when it would survive a power cut.
type Draft interface {
	io.Writer
	Text() (io.Reader, error) // what was received so far, from the start
	Commit(Judgement) (id string, err error)
	Abort()
}

type Store interface {
	Begin(Envelope) (Draft, error)
}

type Config struct {
	Host   string // our name, as in the MX record
	Domain string // the only domain we take mail for
	Users  []string
	TLS    *tls.Config
	Route  func(ip, from, addr string) Way                               // nil: Users are all there is
	Admit  func(ip string) bool                                          // nil: everybody may connect
	Check  func(context.Context, Envelope, io.Reader) (Judgement, error) // nil: believe everyone

	MaxSize    int64
	MaxRcpt    int
	MaxConns   int // in total
	MaxPerIP   int
	MaxErrors  int           // then we hang up
	Idle       time.Duration // silence
	MaxSession time.Duration
	Trace      func(who, line string) // shows the conversation, for learning and debugging

	// Login makes this the door for the owners' own devices: nothing works without a
	// password, mail may go to anyone, and it is handed to Account.Submit, not to the Store.
	Login func(name, password string, end func()) (*Account, error)
	Delay time.Duration // after a wrong password; default one second
}

func (c *Config) defaults() {
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	def(&c.MaxRcpt, 100) // RFC 5321, 4.5.3.1.8: no fewer
	def(&c.MaxConns, 200)
	def(&c.MaxPerIP, 10)
	def(&c.MaxErrors, 8)
	if c.MaxSize == 0 {
		c.MaxSize = 25 << 20
	}
	if c.Idle == 0 {
		c.Idle = 5 * time.Minute // RFC 5321, 4.5.3.2.7
	}
	if c.MaxSession == 0 {
		c.MaxSession = 15 * time.Minute
	}
	if c.Delay == 0 {
		c.Delay = time.Second
	}
	c.Domain = strings.ToLower(c.Domain)
}

// Account is a device that has signed in.
type Account struct {
	Submit func(to []string, text []byte) (reply string)
	End    func()
}

type Server struct {
	cfg   Config
	store Store
	users map[string]bool

	mu    sync.Mutex
	conns map[net.Conn]string // connection → who counts for it
	perIP map[string]int
	wg    sync.WaitGroup
}

func New(cfg Config, store Store) (*Server, error) {
	cfg.defaults()
	if !validDomain(cfg.Host) || !validDomain(cfg.Domain) {
		return nil, errors.New("host and domain must be plain domain names")
	}
	s := &Server{cfg: cfg, store: store, users: map[string]bool{}, conns: map[net.Conn]string{}, perIP: map[string]int{}}
	for _, u := range cfg.Users {
		u = strings.ToLower(strings.TrimSpace(u))
		// The name becomes a folder, so it is held to a stricter rule than addresses are.
		if u == "" || strings.Trim(u, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" || len(u) > 64 {
			return nil, errors.New("user names may contain only a-z, 0-9, - and _: " + u)
		}
		s.users[u] = true
	}
	if len(s.users) == 0 {
		return nil, errors.New("at least one user is needed")
	}
	return s, nil
}

// source groups callers. One person easily controls 2^64 IPv6 addresses, so a whole /64
// counts as one.
func source(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	ip := ap.Addr().Unmap()
	if ip.Is6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

func (s *Server) admit(c net.Conn) bool {
	src := source(c.RemoteAddr())
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) >= s.cfg.MaxConns || s.perIP[src] >= s.cfg.MaxPerIP {
		return false
	}
	s.conns[c] = src
	s.perIP[src]++
	return true
}

func (s *Server) release(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.conns[c]
	delete(s.conns, c)
	if s.perIP[src]--; s.perIP[src] <= 0 {
		delete(s.perIP, src)
	}
}

// Serve takes calls until ctx ends, then lets running conversations finish for a while.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			slog.Warn("accept failed", "err", err) // for example too many open files
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.admit(c) {
			c.SetWriteDeadline(time.Now().Add(time.Second))
			io.WriteString(c, "421 4.7.0 Too many connections, try again later\r\n")
			c.Close()
			continue
		}
		if host, _, _ := net.SplitHostPort(c.RemoteAddr().String()); s.cfg.Admit != nil && !s.cfg.Admit(host) {
			meter.Add("ownmail.firewall.refused", "door", "connection")
			s.release(c)
			c.SetWriteDeadline(time.Now().Add(time.Second))
			if s.cfg.Login == nil { // devices expect encryption, not words
				io.WriteString(c, "554 5.7.1 This network may not connect\r\n")
			}
			c.Close()
			continue
		}
		s.wg.Go(func() {
			defer s.release(c)
			defer c.Close()
			defer func() { // a bug met by one caller must not end the service for all
				if p := recover(); p != nil {
					slog.Error("conversation crashed", "panic", p)
				}
			}()
			newSession(s, c).run()
		})
	}
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		s.mu.Lock()
		for c := range s.conns {
			c.Close() // no "250" was sent, so the sender will try again
		}
		s.mu.Unlock()
		<-done
	}
	return nil
}

func (s *Server) route(ip, from, addr string) Way {
	if s.cfg.Route != nil {
		return s.cfg.Route(ip, from, addr)
	}
	box, local := s.mailbox(addr)
	w := Way{Local: local, Boxes: []string{box}}
	if box == "" {
		w.Refuse = "550 5.1.1 No such user"
	}
	return w
}

// mailbox finds who a recipient address belongs to.
func (s *Server) mailbox(addr string) (name string, local bool) {
	addr = strings.ToLower(addr)
	user, domain, has := strings.Cut(addr, "@")
	if has && domain != s.cfg.Domain {
		return "", false
	}
	user, _, _ = strings.Cut(user, "+") // me+shop@ belongs to me
	if user == "postmaster" || user == "abuse" {
		if !s.users[user] {
			return strings.ToLower(strings.TrimSpace(s.cfg.Users[0])), true // these must always exist
		}
	}
	if !s.users[user] {
		return "", true
	}
	return user, true
}
