package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"ownmail/internal/meter"
)

// session is one conversation. Its fields are the state machine: what has been said so far
// decides what may be said next.
type session struct {
	s     *Server
	conn  *clockConn
	r     *bufio.Reader
	ip    string
	tls   string
	helo  string
	esmtp bool

	hasFrom bool
	from    string
	to      []string
	rcpts   []string // as the caller wrote them
	rule    string

	errors int
	closed bool

	who  *Account
	gone atomic.Bool // signed out from elsewhere
}

func newSession(s *Server, c net.Conn) *session {
	cc := &clockConn{Conn: c, idle: s.cfg.Idle, end: time.Now().Add(s.cfg.MaxSession)}
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	return &session{s: s, conn: cc, r: bufio.NewReader(cc), ip: host}
}

func (x *session) trace(who, line string) {
	if x.s.cfg.Trace != nil {
		x.s.cfg.Trace(who, line)
	}
}

func (x *session) reply(lines ...string) {
	x.trace("us", strings.Join(lines, "\n"))
	if _, err := x.conn.Write([]byte(strings.Join(lines, "\r\n") + "\r\n")); err != nil {
		x.closed = true
	}
}

// refuse is a reply that counts against the caller.
func (x *session) refuse(line string) {
	x.reply(line)
	if x.errors++; x.errors >= x.s.cfg.MaxErrors {
		x.hangUp("421 4.7.0 Too many errors")
	}
}

func (x *session) hangUp(line string) {
	if !x.closed {
		x.reply(line)
		x.closed = true
	}
}

func (x *session) reset() { x.hasFrom, x.from, x.to, x.rcpts, x.rule = false, "", nil, nil, "" }

// goodbye closes the line politely. Closing while the caller's text is still unread makes
// the system drop our last reply too, so a little of it is read and thrown away.
func (x *session) goodbye() {
	if c, ok := x.conn.Conn.(interface{ CloseWrite() error }); ok {
		x.conn.SetWriteDeadline(time.Now().Add(time.Second))
		c.CloseWrite()
		x.conn.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, x.conn.Conn, 256<<10)
	}
	x.conn.Close()
}

func (x *session) run() {
	defer func() { x.goodbye() }()
	defer func() {
		if x.who != nil {
			x.who.End()
		}
	}()
	if c, ok := x.conn.Conn.(*tls.Conn); ok { // encrypted from the first byte
		x.conn.idle = min(x.conn.idle, time.Minute)
		c.SetDeadline(time.Now().Add(30 * time.Second))
		if err := c.Handshake(); err != nil {
			x.closed = true
			return
		}
		x.tls = tls.VersionName(c.ConnectionState().Version)
	}
	x.reply("220 " + x.s.cfg.Host + " ESMTP")
	for !x.closed {
		line, err := readLine(x.r)
		switch {
		case errors.Is(err, errBareNewline):
			x.hangUp("500 5.5.2 Lines must end with CR LF")
			return
		case errors.Is(err, errLineTooLong):
			x.hangUp("500 5.5.2 Line too long")
			return
		case err != nil:
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				x.hangUp("421 4.4.2 Timeout")
			}
			return
		}
		if x.gone.Load() {
			return // also what was already sent to us counts no more
		}
		x.trace("them", line)
		x.command(line)
	}
}

func (x *session) command(line string) {
	verb, arg, _ := strings.Cut(line, " ")
	verb = strings.ToUpper(verb)
	// "MAIL FROM:" and "RCPT TO:" are two words, and case does not matter.
	path := func(prefix string) (string, bool) {
		if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
			return "", false
		}
		return arg[len(prefix):], true
	}
	if x.s.cfg.Login != nil && x.who == nil && slices.Contains([]string{"MAIL", "RCPT", "DATA"}, verb) {
		x.refuse("530 5.7.0 Sign in first")
		return
	}
	switch verb {
	case "AUTH":
		x.auth(arg)
	case "EHLO", "HELO":
		x.hello(verb == "EHLO", strings.TrimSpace(arg))
	case "MAIL":
		if p, ok := path("FROM:"); ok {
			x.mail(p)
		} else {
			x.refuse("501 5.5.4 Say MAIL FROM:<address>")
		}
	case "RCPT":
		if p, ok := path("TO:"); ok {
			x.rcpt(p)
		} else {
			x.refuse("501 5.5.4 Say RCPT TO:<address>")
		}
	case "DATA":
		x.data(arg)
	case "STARTTLS":
		x.startTLS(arg)
	case "RSET":
		x.reset()
		x.reply("250 2.0.0 Forgotten")
	case "NOOP":
		x.reply("250 2.0.0 OK")
	case "VRFY", "EXPN":
		// Answering would hand spammers a list of valid addresses.
		x.refuse("252 2.5.2 Will not say; send mail and see")
	case "QUIT":
		x.hangUp("221 2.0.0 Bye")
	case "GET", "POST", "PUT", "HEAD", "OPTIONS", "CONNECT":
		// A web page can make a browser send HTTP here, hiding SMTP commands in the body.
		x.hangUp("421 4.7.0 This is not a web server")
	default:
		x.refuse("500 5.5.1 Unknown command")
	}
}

func (x *session) hello(esmtp bool, name string) {
	if name == "" || len(name) > 255 || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("()<>\\\"", r) }) {
		x.refuse("501 5.5.4 Say your host name")
		return
	}
	x.reset()
	x.helo, x.esmtp = name, esmtp
	if !esmtp {
		x.reply("250 " + x.s.cfg.Host)
		return
	}
	l := []string{"250-" + x.s.cfg.Host, "250-PIPELINING", "250-ENHANCEDSTATUSCODES"}
	if x.s.cfg.Login == nil {
		l = append(l, "250-8BITMIME") // not every server that we send to has it
	} else if x.tls != "" {
		l = append(l, "250-AUTH PLAIN LOGIN")
	}
	if x.s.cfg.TLS != nil && x.tls == "" {
		l = append(l, "250-STARTTLS")
	}
	x.reply(append(l, fmt.Sprintf("250 SIZE %d", x.s.cfg.MaxSize))...)
}

func (x *session) mail(path string) {
	addr, params, err := parsePath(path)
	switch size, ok := checkMailParams(params); {
	case x.helo == "":
		x.refuse("503 5.5.1 Say hello first")
	case x.hasFrom:
		x.refuse("503 5.5.1 There is a sender already")
	case err != nil:
		x.refuse("501 5.1.7 That is not an address")
	case !ok:
		x.refuse("555 5.5.4 Unknown parameter")
	case size > x.s.cfg.MaxSize:
		x.refuse("552 5.3.4 Message too big")
	default:
		x.hasFrom, x.from = true, addr
		x.reply("250 2.1.0 OK")
	}
}

func (x *session) rcpt(path string) {
	addr, params, err := parsePath(path)
	switch {
	case !x.hasFrom:
		x.refuse("503 5.5.1 Say MAIL FROM first")
		return
	case err != nil || addr == "":
		x.refuse("501 5.1.3 That is not an address")
		return
	case len(params) > 0:
		x.refuse("555 5.5.4 Unknown parameter")
		return
	case max(len(x.to), len(x.rcpts)) >= x.s.cfg.MaxRcpt:
		x.reply("452 4.5.3 Too many recipients; send the rest separately")
		return
	}
	if x.s.cfg.Login != nil {
		if !validAddress(addr) {
			x.refuse("501 5.1.3 That is not a full address")
			return
		}
		if !slices.Contains(x.to, addr) {
			x.to = append(x.to, addr)
		}
		x.reply("250 2.1.5 OK")
		return
	}
	w := x.s.route(x.ip, x.from, addr)
	switch {
	case !w.Local:
		// Passing mail on for strangers would make this an open relay.
		x.refuse("550 5.7.1 We do not deliver for that domain")
	case w.Refuse != "":
		x.refuse(w.Refuse)
	case len(x.rcpts) > 0 && w.Rule != x.rule:
		x.reply("452 4.5.3 This recipient has other rules; send it separately")
	default:
		x.rule = w.Rule
		x.rcpts = append(x.rcpts, addr)
		for _, box := range w.Boxes {
			if !slices.Contains(x.to, box) {
				x.to = append(x.to, box)
			}
		}
		x.reply("250 2.1.5 OK")
	}
}

func (x *session) data(arg string) {
	switch {
	case arg != "":
		x.refuse("501 5.5.4 DATA takes no argument")
		return
	case len(x.to) == 0:
		x.refuse("503 5.5.1 Say who it is for first")
		return
	case x.r.Buffered() > 0:
		// A real client waits for our 354. Who does not may be hiding commands in the text.
		x.hangUp("503 5.5.0 You spoke before I answered")
		return
	}
	if x.s.cfg.Login != nil {
		x.submit()
		return
	}
	env := Envelope{ClientIP: x.ip, Helo: x.helo, From: x.from, To: x.to, Rcpt: x.rcpts, TLS: x.tls}
	d, err := x.s.store.Begin(env)
	if err != nil {
		slog.Error("cannot store mail", "err", err)
		x.reply("451 4.3.0 Cannot store mail now, try again later")
		x.reset()
		return
	}
	defer d.Abort() // does nothing after a commit
	x.reply("354 Go ahead, end with a line that holds only a dot")
	start := time.Now()
	err = readData(x.r, d, x.s.cfg.MaxSize)
	switch {
	case errors.Is(err, errTooBig):
		x.refuse("552 5.3.4 Message too big")
		x.reset()
		return
	case errors.Is(err, errBareNewline):
		meter.Add("ownmail.mail.received", "result", "refused")
		slog.Warn("refused broken line endings", "ip", x.ip)
		x.hangUp("554 5.5.2 Lines must end with CR LF")
		return
	case err != nil:
		slog.Info("message not received completely", "ip", x.ip, "err", err)
		x.hangUp("451 4.3.0 Message not received")
		return
	}
	var j Judgement
	if x.s.cfg.Check != nil {
		text, err := d.Text()
		if err == nil {
			j, err = x.s.cfg.Check(context.Background(), env, text)
		}
		if err != nil {
			slog.Error("cannot check mail", "err", err)
			j = Judgement{Refuse: "451 4.3.0 Cannot check mail now, try again later"}
		}
		if j.Refuse != "" {
			meter.Add("ownmail.mail.received", "result", "refused")
			slog.Info("mail refused", "ip", x.ip, "reply", j.Refuse)
			x.refuse(j.Refuse)
			x.reset()
			return
		}
		x.trace("us", "(sender: "+j.Note+")")
	}
	id, err := d.Commit(j)
	if errors.Is(err, ErrLoop) {
		x.refuse("554 5.4.6 This mail is going in circles")
	} else if err != nil {
		slog.Error("cannot store mail", "err", err)
		x.reply("451 4.3.0 Cannot store mail now, try again later")
	} else {
		// Not in the log: who wrote to whom. The mail is locked; the log is not.
		meter.Add("ownmail.mail.received", "result", "accepted")
		slog.Info("mail accepted", "id", id, "ip", x.ip, "tls", x.tls, "took", time.Since(start).Round(time.Millisecond))
		x.trace("us", "(message saved as "+id+")")
		x.reply("250 2.0.0 Safely stored as " + id)
	}
	x.reset()
}

// ErrLoop is returned by a Store when a message has passed too many servers.
var ErrLoop = errors.New("mail loop")

func (x *session) startTLS(arg string) {
	switch {
	case x.s.cfg.TLS == nil || x.tls != "":
		x.refuse("503 5.5.1 Not available")
		return
	case arg != "":
		x.refuse("501 5.5.4 STARTTLS takes no argument")
		return
	case x.r.Buffered() > 0:
		// Text sent in the clear before encryption started could come from someone in the
		// middle. It must never be read as if it came through the encrypted line.
		x.hangUp("503 5.5.0 You spoke before I answered")
		return
	}
	x.reply("220 2.0.0 Go ahead")
	c := tls.Server(x.conn, x.s.cfg.TLS)
	if err := c.Handshake(); err != nil {
		slog.Info("TLS failed", "ip", x.ip, "err", err)
		x.closed = true
		return
	}
	st := c.ConnectionState()
	x.tls = tls.VersionName(st.Version) + " " + st.CurveID.String()
	x.conn = &clockConn{Conn: c, idle: x.conn.idle, end: x.conn.end}
	x.r = bufio.NewReader(x.conn)
	x.helo = "" // forget everything said in the clear
	x.reset()
	x.trace("us", "(the line is encrypted now: "+x.tls+")")
}
