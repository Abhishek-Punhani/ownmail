package imap

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ownmail/internal/device"
	"ownmail/internal/meter"
	"ownmail/internal/sift"
	"ownmail/internal/vault"
)

type Server struct {
	Dir   string // the folder that holds "mail"
	Book  *device.Book
	Sift  *sift.Sifter
	TLS   *tls.Config
	Delay time.Duration        // after a wrong password; default one second
	Admit func(ip string) bool // nil: everybody may connect

	locks locks
	mu    sync.Mutex
	conns map[net.Conn]string
	perIP map[string]int
	wg    sync.WaitGroup
}

const (
	maxConns   = 500
	maxPerIP   = 50 // a whole family behind one address, several connections each
	maxPerUser = 40
	loginTime  = time.Minute
	idleTime   = 35 * time.Minute // RFC 9051 wants at least 30
	writeTime  = 2 * time.Minute
)

func source(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// Serve takes calls until ctx ends. l gets encryption here: there is no way in without it.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	conf := s.TLS.Clone()
	conf.NextProtos = []string{"imap"} // a browser that is tricked into calling here offers "http/1.1" and fails
	defer context.AfterFunc(ctx, func() { l.Close() })()
	s.conns, s.perIP = map[net.Conn]string{}, map[string]int{}
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			slog.Warn("accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if host, _, _ := net.SplitHostPort(c.RemoteAddr().String()); s.Admit != nil && !s.Admit(host) {
			meter.Add("ownmail.firewall.refused", "door", "imap")
			c.Close()
			continue
		}
		src := source(c.RemoteAddr())
		s.mu.Lock()
		if len(s.conns) >= maxConns || s.perIP[src] >= maxPerIP {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = src
		s.perIP[src]++
		s.mu.Unlock()
		s.wg.Go(func() {
			defer func() {
				c.Close()
				s.mu.Lock()
				defer s.mu.Unlock()
				delete(s.conns, c)
				if s.perIP[src]--; s.perIP[src] <= 0 {
					delete(s.perIP, src)
				}
			}()
			defer func() {
				if p := recover(); p != nil {
					slog.Error("a device's conversation crashed", "panic", p)
				}
			}()
			s.talk(c, tls.Server(c, conf))
		})
	}
	s.mu.Lock()
	for c := range s.conns {
		c.Close() // everything that was confirmed is on the disk
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

type session struct {
	s    *Server
	conn net.Conn // the line under the encryption
	r    *bufio.Reader
	w    *bufio.Writer
	dev  *device.Session
	gone atomic.Bool // signed out from elsewhere
	bye  bool
	box  *box

	open     bool // a folder is selected
	folder   string
	readOnly bool
	valid    uint32
	list     []Mail    // what the app believes; position + 1 is the number it uses
	seen     time.Time // state of the folder when list was made
	cache    *one
}

type timed struct{ net.Conn }

func (t timed) Write(p []byte) (int, error) {
	t.SetWriteDeadline(time.Now().Add(writeTime))
	return t.Conn.Write(p)
}

func (s *Server) talk(raw net.Conn, c *tls.Conn) {
	raw.SetDeadline(time.Now().Add(loginTime))
	if err := c.Handshake(); err != nil {
		return
	}
	x := &session{s: s, conn: raw, r: bufio.NewReaderSize(c, 16<<10), w: bufio.NewWriterSize(timed{c}, 32<<10)}
	defer func() {
		if x.dev != nil {
			x.dev.End()
		}
	}()
	x.say("* OK [CAPABILITY %s] ready", caps)
	errs := 0
	for !x.bye {
		if x.w.Flush() != nil {
			return
		}
		if x.dev != nil {
			raw.SetReadDeadline(time.Now().Add(idleTime))
		}
		cmd, err := readCommand(x.r, x.limits, func() error { x.say("+ go on"); return x.w.Flush() })
		if x.gone.Load() {
			return // also what was already sent to us counts no more
		}
		switch {
		case err == errTooBig:
			tag, _, _ := strings.Cut(string(cmd[:min(len(cmd), 100)]), " ")
			if clean(tag) {
				x.say("%s NO [TOOBIG] this is too big", tag)
			}
			continue
		case err == errLine:
			x.say("* BYE this is not a line that I accept")
			x.w.Flush()
			return
		case err != nil:
			return
		}
		if !x.command(cmd) {
			if errs++; errs > 20 || x.dev == nil && errs > 3 {
				x.say("* BYE too many mistakes")
				x.bye = true
			}
		}
	}
	x.w.Flush()
}

func clean(tag string) bool {
	return tag != "" && len(tag) <= 64 && !strings.ContainsFunc(tag, func(r rune) bool { return r > 0x7e || !isAtom(byte(r)) || r == '+' })
}

// limits: strangers get little. Only an upload may be as large as a mail.
func (x *session) limits(cmd []byte) (line, literals int) {
	if x.dev == nil {
		return 2048, 4096
	}
	if _, rest, ok := strings.Cut(string(cmd[:min(len(cmd), 100)]), " "); ok && len(rest) > 7 && strings.EqualFold(rest[:7], "APPEND ") {
		return maxLine, maxMail + maxLine
	}
	return maxLine, 2 * maxLine
}

func (x *session) say(f string, a ...any) { fmt.Fprintf(x.w, f+"\r\n", a...) }

const caps = "IMAP4rev1 LITERAL+ SASL-IR AUTH=PLAIN ID IDLE NAMESPACE UIDPLUS MOVE SPECIAL-USE UNSELECT CHILDREN"

// problem is an answer of the form NO, shown to the person.
type problem string

func (p problem) Error() string { return string(p) }

var errBad = errors.New("I do not understand this")

// command answers one command. false: it was a mistake of the app, not a refusal.
func (x *session) command(cmd []byte) bool {
	p := &parser{b: cmd}
	tag := p.atom()
	p.need(" ")
	verb := strings.ToUpper(p.atom())
	if p.bad || !clean(tag) {
		x.say("* BAD I do not understand this")
		return false
	}
	uid := false
	if verb == "UID" {
		p.need(" ")
		verb, uid = strings.ToUpper(p.atom()), true
		if !slices.Contains([]string{"FETCH", "STORE", "SEARCH", "COPY", "MOVE", "EXPUNGE"}, verb) {
			p.fail()
		}
	}
	args := len(p.b) > 0
	if args {
		p.need(" ")
	}
	ok, err := x.do(verb, uid, p)
	if err == nil && x.open && (uid || !slices.Contains([]string{"FETCH", "STORE", "SEARCH"}, verb)) {
		err = x.sync()
	}
	switch {
	case err == nil:
		if ok == "" {
			ok = "done"
		}
		x.say("%s OK %s", tag, ok)
	case err == errBad:
		x.say("%s BAD %s", tag, err)
		return false
	case errors.Is(err, os.ErrNotExist):
		x.say("%s NO [EXPUNGEISSUED] another device moved or deleted this", tag)
	case errors.Is(err, vault.ErrClosed):
		x.say("%s NO [UNAVAILABLE] this mail arrived in a special moment; open the vault on the server once", tag)
	default:
		var pr problem
		if errors.As(err, &pr) {
			x.say("%s NO %s", tag, pr)
			return !strings.HasPrefix(string(pr), "[AUTHENTICATIONFAILED]")
		}
		slog.Error("cannot answer a device", "command", verb, "why", err)
		x.say("%s NO [SERVERBUG] something went wrong here", tag)
	}
	return true
}

func (x *session) do(verb string, uid bool, p *parser) (string, error) {
	switch verb {
	case "CAPABILITY":
		x.say("* CAPABILITY %s", caps)
		return "", end(p)
	case "NOOP", "CHECK":
		return "", end(p)
	case "LOGOUT":
		x.say("* BYE see you")
		x.bye = true
		return "", nil
	case "ID":
		x.say(`* ID ("name" "ownmail")`)
		return "", nil // what the app says about itself is not kept
	case "LOGIN":
		user := p.text()
		p.need(" ")
		pass := p.text()
		if !p.done() || x.dev != nil {
			return "", errBad
		}
		return x.login(user, pass)
	case "AUTHENTICATE":
		return x.authenticate(p)
	}
	if x.dev == nil {
		return "", errBad
	}
	switch verb {
	case "NAMESPACE":
		x.say(`* NAMESPACE (("" "/")) NIL NIL`)
		return "", end(p)
	case "LIST", "LSUB":
		return "", x.names(verb, p)
	case "SUBSCRIBE", "UNSUBSCRIBE":
		p.text()
		return "", end(p)
	case "CREATE", "DELETE", "RENAME":
		return "", problem("[CANNOT] the folders of this server are fixed")
	case "STATUS":
		return "", x.status(p)
	case "SELECT", "EXAMINE":
		return x.choose(p, verb == "EXAMINE")
	case "APPEND":
		return x.upload(p)
	case "IDLE":
		if !p.done() {
			return "", errBad
		}
		return "", x.idle()
	}
	if !x.open {
		return "", errBad
	}
	switch verb {
	case "CLOSE", "UNSELECT":
		if !p.done() {
			return "", errBad
		}
		var err error
		if verb == "CLOSE" && !x.readOnly {
			err = x.box.expunge(x.folder, nil)
		}
		x.open, x.list, x.cache = false, nil, nil
		return "", err
	case "EXPUNGE":
		var set []span
		if uid {
			set = p.set()
		}
		if !p.done() {
			return "", errBad
		}
		if x.readOnly {
			return "", problem("[READ-ONLY] this folder was opened for reading only")
		}
		var which map[uint32]bool
		if uid {
			which = x.pick(set, true)
		}
		return "", x.box.expunge(x.folder, which)
	case "FETCH":
		return "", x.fetch(uid, p)
	case "STORE":
		return "", x.store(uid, p)
	case "COPY", "MOVE":
		return x.transfer(uid, verb == "MOVE", p)
	case "SEARCH":
		return "", x.search(uid, p)
	}
	return "", errBad
}

func end(p *parser) error {
	if !p.done() {
		return errBad
	}
	return nil
}

func (x *session) login(user, pass string) (string, error) {
	d, err := x.s.Book.Login(user, pass, func() { x.gone.Store(true); x.conn.Close() })
	if err == device.ErrDenied {
		wait := x.s.Delay
		if wait == 0 {
			wait = time.Second
		}
		time.Sleep(wait)
		slog.Warn("a device was refused", "ip", source(x.conn.RemoteAddr()))
		return "", problem("[AUTHENTICATIONFAILED] wrong name or password")
	} else if err != nil {
		return "", err
	}
	if x.s.Book.Count(d.User) > maxPerUser {
		d.End()
		return "", problem("[LIMIT] too many connections for this mailbox")
	}
	x.dev = d
	x.conn.SetDeadline(time.Time{})
	x.box = &box{root: x.s.Dir, user: d.User, v: d.Vault, sift: x.s.Sift, lock: x.s.locks.of(d.User)}
	return "[CAPABILITY " + caps + "] welcome", nil
}

func (x *session) authenticate(p *parser) (string, error) {
	kind := strings.ToUpper(p.atom())
	first := ""
	if p.try(" ") {
		first = string(p.b)
		p.b = nil
	}
	if !p.done() || x.dev != nil {
		return "", errBad
	}
	if kind != "PLAIN" {
		return "", problem("[CANNOT] only PLAIN is possible here")
	}
	if first == "" {
		x.say("+ ")
		if err := x.w.Flush(); err != nil {
			return "", err
		}
		l, err := readLine(x.r, 2048)
		if err != nil {
			x.bye = true
			return "", errBad
		}
		first = string(l)
	}
	b, err := base64.StdEncoding.DecodeString(first)
	f := strings.Split(string(b), "\x00")
	if err != nil || len(f) != 3 || f[0] != "" && f[0] != f[1] {
		return "", errBad
	}
	return x.login(f[1], f[2])
}

// match compares a folder name with a pattern, in which * and % stand for anything. There
// are no folders inside folders, so both mean the same.
func match(pat, name string) bool {
	parts := strings.FieldsFunc(strings.ReplaceAll(pat, "%", "*"), func(r rune) bool { return r == '*' })
	star := strings.ContainsAny(pat, "*%")
	if !star {
		return strings.EqualFold(pat, name)
	}
	n := strings.ToLower(name)
	for i, s := range parts {
		s = strings.ToLower(s)
		k := strings.Index(n, s)
		if k < 0 || i == 0 && k > 0 && !strings.ContainsAny(pat[:1], "*%") {
			return false
		}
		n = n[k+len(s):]
	}
	return n == "" || strings.ContainsAny(pat[len(pat)-1:], "*%") || len(parts) > 0 && strings.HasSuffix(strings.ToLower(name), strings.ToLower(parts[len(parts)-1]))
}

func (x *session) names(verb string, p *parser) error {
	special := false
	if p.try("(") {
		special = p.try("SPECIAL-USE")
		p.need(") ")
	}
	ref := p.text()
	p.need(" ")
	pat := p.words(func(c byte) bool { return isAtom(c) || c == ']' || c == '*' || c == '%' })
	if p.try(" RETURN (") {
		for !p.bad && !p.try(")") {
			p.atom()
			p.try(" ")
		}
	}
	if !p.done() || len(pat) > 200 {
		return errBad
	}
	if pat == "" {
		x.say(`* %s (\Noselect) "/" ""`, verb)
		return nil
	}
	for _, f := range folders {
		if special && f.use == "" || !match(ref+pat, f.name) {
			continue
		}
		a := `\HasNoChildren`
		if f.use != "" {
			a += " " + f.use
		}
		x.say(`* %s (%s) "/" %s`, verb, a, f.name)
	}
	return nil
}

func (p *parser) folder() (string, error) {
	n := p.text()
	if p.bad {
		return "", errBad
	}
	d, ok := folder(n)
	if !ok {
		return "", problem("[TRYCREATE] there is no such folder")
	}
	return d, nil
}

func (x *session) status(p *parser) error {
	name := p.text()
	p.need(" (")
	var want []string
	for !p.bad && !p.try(")") {
		want = append(want, strings.ToUpper(p.atom()))
		p.try(" ")
	}
	if !p.done() || len(want) == 0 || len(want) > 20 {
		return errBad
	}
	d, ok := folder(name)
	if !ok {
		return problem("[NONEXISTENT] there is no such folder")
	}
	i, err := x.box.open(d)
	if err != nil {
		return err
	}
	var out []string
	for _, w := range want {
		var n int64
		switch w {
		case "MESSAGES":
			n = int64(len(i.Mail))
		case "UNSEEN":
			for k := range i.Mail {
				if !i.Mail[k].has(`\Seen`) {
					n++
				}
			}
		case "UIDNEXT":
			n = int64(i.Next)
		case "UIDVALIDITY":
			n = int64(i.Valid)
		case "RECENT":
		case "SIZE":
			for _, m := range i.Mail {
				n += m.size
			}
		default:
			return errBad
		}
		out = append(out, fmt.Sprintf("%s %d", w, n))
	}
	x.say("* STATUS %s (%s)", quote(name), strings.Join(out, " "))
	return nil
}

func (x *session) choose(p *parser, readOnly bool) (string, error) {
	x.open, x.list, x.cache = false, nil, nil // also when this fails
	d, err := p.folder()
	if err != nil {
		return "", err
	}
	if p.try(" (") { // options of extensions that we do not have
		return "", errBad
	}
	if !p.done() {
		return "", errBad
	}
	seen, err := x.box.changed(d)
	if err != nil {
		return "", err
	}
	i, err := x.box.open(d)
	if err != nil {
		return "", err
	}
	x.open, x.folder, x.readOnly, x.valid, x.list, x.seen = true, d, readOnly, i.Valid, i.Mail, settled(seen)
	all := strings.Join(known, " ")
	x.say("* FLAGS (%s)", all)
	x.say("* %d EXISTS", len(x.list))
	x.say("* 0 RECENT")
	for k := range x.list {
		if !x.list[k].has(`\Seen`) {
			x.say("* OK [UNSEEN %d] first unread", k+1)
			break
		}
	}
	x.say("* OK [UIDVALIDITY %d] numbers are valid", i.Valid)
	x.say("* OK [UIDNEXT %d] next number", i.Next)
	if readOnly {
		x.say("* OK [PERMANENTFLAGS ()] nothing can be changed")
		return "[READ-ONLY] opened", nil
	}
	x.say(`* OK [PERMANENTFLAGS (%s \*)] flags are kept`, all)
	return "[READ-WRITE] opened", nil
}

// sync tells the app what other devices did, and what arrived.
func (x *session) sync() error {
	at, err := x.box.changed(x.folder)
	if err != nil || at.Equal(x.seen) {
		return err
	}
	i, err := x.box.open(x.folder)
	if err != nil {
		return err
	}
	if i.Valid != x.valid {
		x.say("* BYE the numbers of this folder changed, please come back")
		x.bye = true
		return nil
	}
	now := map[uint32]*Mail{}
	for k := range i.Mail {
		now[i.Mail[k].UID] = &i.Mail[k]
	}
	kept, last := x.list[:0:0], uint32(0)
	for _, m := range x.list {
		last = m.UID
		n := now[m.UID]
		if n == nil {
			x.say("* %d EXPUNGE", len(kept)+1)
			continue
		}
		kept = append(kept, *n)
		if !slices.Equal(n.Flags, m.Flags) {
			x.say("* %d FETCH (UID %d FLAGS (%s))", len(kept), n.UID, strings.Join(n.Flags, " "))
		}
	}
	had := len(kept)
	for _, m := range i.Mail {
		if m.UID > last {
			kept = append(kept, m)
		}
	}
	if len(kept) > had {
		x.say("* %d EXISTS", len(kept))
	}
	x.list, x.seen = kept, settled(at)
	return nil
}

// settled: file times move in steps. A change in the same step as our look would stay
// unseen, so a very fresh time does not count and the next look is a full one.
func settled(t time.Time) time.Time {
	if time.Since(t) < 100*time.Millisecond {
		return time.Time{}
	}
	return t
}

// pick finds the mails that the app means.
func (x *session) pick(set []span, uid bool) map[uint32]bool {
	out := map[uint32]bool{}
	if len(x.list) == 0 {
		return out
	}
	last := uint32(len(x.list))
	if uid {
		last = x.list[len(x.list)-1].UID
	}
	for k, m := range x.list {
		n := uint32(k + 1)
		if uid {
			n = m.UID
		}
		if within(set, n, last) {
			out[m.UID] = true
		}
	}
	return out
}

// exist tells whether all numbers exist. For UIDs that does not matter.
func (x *session) exist(set []span, uid bool) bool {
	return uid || !slices.ContainsFunc(set, func(s span) bool {
		if len(x.list) == 0 { // "1:*" in an empty folder means "all", as apps use it
			return s.from != 0 && s.to != 0
		}
		return int(s.from) > len(x.list) || int(s.to) > len(x.list)
	})
}

func (x *session) one(k int) *one {
	if x.cache != nil && x.cache.ID == x.list[k].ID {
		x.cache.Mail, x.cache.seq = &x.list[k], uint32(k+1)
		return x.cache
	}
	folder := x.folder
	return &one{Mail: &x.list[k], seq: uint32(k + 1), get: func(id string) ([]byte, error) { return x.box.read(folder, id) }}
}

func (x *session) fetch(uid bool, p *parser) error {
	set := p.set()
	p.need(" ")
	items := p.items()
	if !p.done() || !x.exist(set, uid) {
		return errBad
	}
	if uid && !slices.ContainsFunc(items, func(i item) bool { return i.kind == "UID" }) {
		items = append([]item{{kind: "UID"}}, items...)
	}
	which := x.pick(set, uid)
	marks := !x.readOnly && slices.ContainsFunc(items, func(i item) bool {
		return i.kind == "BODY[]" && !i.peek || i.kind == "RFC822" || i.kind == "RFC822.TEXT"
	})
	var missing error
	for k := range x.list {
		if x.gone.Load() {
			x.bye = true
			return nil
		}
		m := &x.list[k]
		if !which[m.UID] {
			continue
		}
		o := x.one(k)
		var out []string
		for _, i := range items {
			s, err := x.show(o, i)
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, vault.ErrDamaged) || errors.Is(err, vault.ErrClosed) {
				missing, out = err, nil // the others can still be shown
				break
			} else if err != nil {
				return err
			}
			out = append(out, s)
		}
		if out == nil {
			continue
		}
		if o.raw != nil {
			x.cache = o // apps often ask for a large mail in pieces
		}
		if marks && !m.has(`\Seen`) {
			now, err := x.box.flag(x.folder, map[uint32]bool{m.UID: true}, func(f []string) []string { return append(f, `\Seen`) })
			if err != nil {
				return err
			}
			if f, ok := now[m.UID]; ok {
				m.Flags = f
				out = append(out, "FLAGS ("+strings.Join(f, " ")+")")
			}
		}
		x.w.WriteString(fmt.Sprintf("* %d FETCH (%s)\r\n", k+1, strings.Join(out, " ")))
	}
	if errors.Is(missing, vault.ErrDamaged) {
		return problem("[CORRUPTION] a mail is damaged on the server's disk")
	}
	return missing
}

func (x *session) show(o *one, i item) (string, error) {
	switch i.kind {
	case "FLAGS":
		return "FLAGS (" + strings.Join(o.Flags, " ") + ")", nil
	case "UID":
		return fmt.Sprintf("UID %d", o.UID), nil
	case "INTERNALDATE":
		return `INTERNALDATE "` + o.date().Format("02-Jan-2006 15:04:05 -0700") + `"`, nil
	case "RFC822.SIZE":
		return fmt.Sprintf("RFC822.SIZE %d", o.size), nil
	}
	if !o.load() {
		return "", o.err
	}
	switch i.kind {
	case "ENVELOPE":
		return "ENVELOPE " + o.p.envelope(), nil
	case "BODY":
		return "BODY " + o.p.structure(false), nil
	case "BODYSTRUCTURE":
		return "BODYSTRUCTURE " + o.p.structure(true), nil
	}
	name, sec := i.kind, i.sec
	switch i.kind {
	case "BODY[]":
		name = "BODY[" + sec.String() + "]"
	case "RFC822.HEADER":
		sec.what = "HEADER"
	case "RFC822.TEXT":
		sec.what = "TEXT"
	}
	b, ok := o.p.cut(o.raw, sec)
	if i.partial {
		name += fmt.Sprintf("<%d>", i.from)
		b = b[min(int(i.from), len(b)):]
		b = b[:min(int(i.n), len(b))]
	}
	if !ok {
		return name + " NIL", nil
	}
	s := string(b)
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "\x80")
	}
	return fmt.Sprintf("%s {%d}\r\n%s", name, len(s), s), nil
}

func (x *session) store(uid bool, p *parser) error {
	set := p.set()
	p.need(" ")
	how := byte('=')
	if p.try("+") {
		how = '+'
	} else if p.try("-") {
		how = '-'
	}
	p.need("FLAGS")
	silent := p.try(".SILENT")
	p.need(" ")
	fs := p.flags()
	if !p.done() || !x.exist(set, uid) {
		return errBad
	}
	if x.readOnly {
		return problem("[READ-ONLY] this folder was opened for reading only")
	}
	in := func(l []string, f string) bool {
		return slices.ContainsFunc(l, func(o string) bool { return strings.EqualFold(o, f) })
	}
	now, err := x.box.flag(x.folder, x.pick(set, uid), func(old []string) []string {
		switch how {
		case '-':
			return slices.DeleteFunc(old, func(f string) bool { return in(fs, f) })
		case '+':
			for _, f := range fs {
				if !in(old, f) {
					old = append(old, f)
				}
			}
			return old
		}
		return slices.Clone(fs)
	})
	if err != nil {
		return err
	}
	for k := range x.list {
		m := &x.list[k]
		if f, ok := now[m.UID]; ok {
			m.Flags = f
			if !silent {
				u := ""
				if uid {
					u = fmt.Sprintf("UID %d ", m.UID)
				}
				x.say("* %d FETCH (%sFLAGS (%s))", k+1, u, strings.Join(f, " "))
			}
		}
	}
	return nil
}

func numbers(l []uint32) string {
	var out []string
	for i := 0; i < len(l); {
		j := i
		for j+1 < len(l) && l[j+1] == l[j]+1 {
			j++
		}
		if j > i {
			out = append(out, fmt.Sprintf("%d:%d", l[i], l[j]))
		} else {
			out = append(out, fmt.Sprint(l[i]))
		}
		i = j + 1
	}
	return strings.Join(out, ",")
}

func (x *session) transfer(uid, move bool, p *parser) (string, error) {
	set := p.set()
	p.need(" ")
	to, err := p.folder()
	if err != nil {
		return "", err
	}
	if !p.done() || !x.exist(set, uid) {
		return "", errBad
	}
	switch {
	case move && x.readOnly:
		return "", problem("[READ-ONLY] this folder was opened for reading only")
	case to == "suspicious":
		return "", problem("[CANNOT] only the server puts mail there")
	case move && to == x.folder:
		return "nothing to do", nil
	}
	valid, old, new, err := x.box.transfer(x.folder, to, x.pick(set, uid), move)
	if err != nil {
		return "", err
	}
	if len(old) == 0 {
		return "nothing to do", nil
	}
	code := fmt.Sprintf("[COPYUID %d %s %s]", valid, numbers(old), numbers(new))
	if move {
		x.say("* OK %s moved", code)
		return "", nil
	}
	return code + " copied", nil
}

func (x *session) search(uid bool, p *parser) error {
	if p.try("CHARSET ") {
		if c := strings.ToUpper(p.text()); c != "UTF-8" && c != "US-ASCII" {
			return problem("[BADCHARSET (UTF-8 US-ASCII)] use UTF-8")
		}
		p.need(" ")
	}
	l := limits{lastSeq: uint32(len(x.list))}
	if len(x.list) > 0 {
		l.lastUID = x.list[len(x.list)-1].UID
	}
	t := p.search(l)
	if !p.done() {
		return errBad
	}
	x.w.WriteString("* SEARCH")
	for k := range x.list {
		if x.gone.Load() {
			x.bye = true
			break
		}
		if o := x.one(k); t(o) {
			n := o.seq
			if uid {
				n = o.UID
			}
			fmt.Fprintf(x.w, " %d", n)
		}
	}
	x.w.WriteString("\r\n")
	return nil
}

func (x *session) upload(p *parser) (string, error) {
	to, err := p.folder()
	if err != nil {
		return "", err
	}
	p.need(" ")
	var fs []string
	if len(p.b) > 0 && p.b[0] == '(' {
		fs = p.flags()
		p.need(" ")
	}
	at := time.Now()
	if len(p.b) > 0 && p.b[0] == '"' {
		t, err := time.Parse("_2-Jan-2006 15:04:05 -0700", p.text())
		if err != nil || t.Year() < 1970 || t.Year() > 9999 {
			return "", errBad
		}
		at = t
		p.need(" ")
	}
	if len(p.b) == 0 || p.b[0] != '{' {
		return "", errBad
	}
	text := p.text()
	if !p.done() || text == "" {
		return "", errBad
	}
	if to == "spam" || to == "suspicious" {
		return "", problem("[CANNOT] only the filter puts mail there, or you by moving it")
	}
	valid, uid, err := x.box.add(to, strings.NewReader(text), fs, at)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("[APPENDUID %d %d] stored", valid, uid), nil
}

// idle waits and tells the app about news as they happen.
func (x *session) idle() error {
	x.cache = nil
	x.say("+ waiting")
	if err := x.w.Flush(); err != nil {
		x.bye = true
		return nil
	}
	said := make(chan error, 1)
	go func() { _, err := x.r.Peek(1); said <- err }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-said:
			if err != nil {
				x.bye = true
				return nil
			}
			l, err := readLine(x.r, 100)
			if err != nil || !strings.EqualFold(string(l), "DONE") {
				x.bye = err != nil
				return errBad
			}
			return nil
		case <-tick.C:
			if x.open && !x.bye {
				if err := x.sync(); err != nil {
					return x.leave(said, err)
				}
				if x.bye {
					x.w.Flush()
					return x.leave(said, nil)
				}
			}
			if x.w.Flush() != nil {
				return x.leave(said, nil)
			}
		}
	}
}

// leave ends the connection, because the reader beside us still waits on it.
func (x *session) leave(said chan error, err error) error {
	x.bye = true
	x.w.Flush()
	x.conn.Close()
	<-said
	return err
}
