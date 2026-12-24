package imap

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxLine  = 64 << 10 // a phone may name many mails in one line
	maxFlags = 32
	maxMail  = 35 << 20
)

var (
	errLine   = errors.New("line too long or badly ended")
	errTooBig = errors.New("too big")
)

// readLine takes lines that end in CR LF and nothing else, as the front door does.
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var l []byte
	for {
		b, err := r.ReadSlice('\n')
		if len(l)+len(b) > max {
			return nil, errLine
		}
		l = append(l, b...)
		if err == bufio.ErrBufferFull {
			continue
		} else if err != nil {
			return nil, err
		}
		t, ok := bytes.CutSuffix(l, []byte("\r\n"))
		if !ok || bytes.ContainsAny(t, "\r\x00") {
			return nil, errLine
		}
		return t, nil
	}
}

// literal finds the announcement of raw bytes at the end of a line: {12} or {12+}. With the
// plus, the app does not wait for our permission.
func literal(l []byte) (n int, wait, ok bool) {
	i := bytes.LastIndexByte(l, '{')
	if i < 0 || !bytes.HasSuffix(l, []byte("}")) {
		return 0, false, false
	}
	s, plus := strings.CutSuffix(string(l[i+1:len(l)-1]), "+")
	if s == "" || len(s) > 10 || strings.Trim(s, "0123456789") != "" {
		return 0, false, false
	}
	n, err := strconv.Atoi(s)
	return n, !plus, err == nil
}

// readCommand reads a command with all its literals. They stay in the text as {n}, a line
// break and n bytes. ask is called before each one that waits for permission.
func readCommand(r *bufio.Reader, max func(line []byte) (first, literals int), ask func() error) (cmd []byte, err error) {
	first, _ := max(nil)
	for {
		l, err := readLine(r, first)
		if err != nil {
			return nil, err
		}
		cmd = append(cmd, l...)
		n, wait, ok := literal(l)
		if !ok {
			return cmd, nil
		}
		if _, most := max(cmd); len(cmd)+n > most {
			if wait {
				return cmd, errTooBig // it is not sent, so the talk can go on
			}
			return nil, errLine
		}
		if wait {
			if err := ask(); err != nil {
				return nil, err
			}
		}
		cmd = append(cmd, '\r', '\n')
		at := len(cmd)
		cmd = slices.Grow(cmd, n)[:at+n]
		if _, err := io.ReadFull(r, cmd[at:]); err != nil {
			return nil, err
		}
	}
}

// parser reads the parts of a command. After a mistake, bad stays set and everything else
// returns nothing, so that one check at the end is enough.
type parser struct {
	b    []byte
	bad  bool
	deep int
}

func (p *parser) fail() { p.bad, p.b = true, nil }

func (p *parser) try(s string) bool {
	if len(p.b) >= len(s) && strings.EqualFold(string(p.b[:len(s)]), s) {
		p.b = p.b[len(s):]
		return true
	}
	return false
}

func (p *parser) need(s string) {
	if !p.try(s) {
		p.fail()
	}
}

func (p *parser) done() bool { return !p.bad && len(p.b) == 0 }

func (p *parser) run(ok func(c byte) bool) string {
	i := 0
	for i < len(p.b) && ok(p.b[i]) {
		i++
	}
	s := string(p.b[:i])
	if i == 0 {
		p.fail()
		return ""
	}
	p.b = p.b[i:]
	return s
}

func isAtom(c byte) bool { return c > ' ' && c < 0x7f && !strings.ContainsRune(`(){%*"\]`, rune(c)) }

func (p *parser) atom() string { return p.run(isAtom) }

func (p *parser) number() uint32 {
	s := p.run(func(c byte) bool { return c >= '0' && c <= '9' })
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		p.fail()
	}
	return uint32(n)
}

// text reads a word, a quoted text or a literal.
func (p *parser) text() string { return p.words(func(c byte) bool { return isAtom(c) || c == ']' }) }

func (p *parser) words(ok func(byte) bool) string {
	if p.try(`"`) {
		var b strings.Builder
		for i := 0; i < len(p.b); i++ {
			switch c := p.b[i]; {
			case c == '"':
				p.b = p.b[i+1:]
				return b.String()
			case c == '\\' && i+1 < len(p.b):
				i++
				b.WriteByte(p.b[i])
			case c == '\r' || c == '\n':
				p.fail()
				return ""
			default:
				b.WriteByte(c)
			}
		}
		p.fail()
		return ""
	}
	if bytes.HasPrefix(p.b, []byte("{")) {
		i := bytes.Index(p.b, []byte("\r\n"))
		if i < 0 {
			p.fail()
			return ""
		}
		n, _, ok := literal(p.b[:i])
		if !ok || i+2+n > len(p.b) {
			p.fail()
			return ""
		}
		s := string(p.b[i+2 : i+2+n])
		p.b = p.b[i+2+n:]
		return s
	}
	return p.run(ok)
}

type span struct{ from, to uint32 } // 0 stands for *, the last one

func (p *parser) set() (l []span) {
	one := func() uint32 {
		if p.try("*") {
			return 0
		}
		n := p.number()
		if n == 0 {
			p.fail()
		}
		return n
	}
	for !p.bad {
		s := span{}
		s.from = one()
		s.to = s.from
		if p.try(":") {
			s.to = one()
		}
		l = append(l, s)
		if !p.try(",") {
			break
		}
	}
	return l
}

func within(l []span, n, last uint32) bool {
	for _, s := range l {
		a, b := s.from, s.to
		if a == 0 {
			a = last
		}
		if b == 0 {
			b = last
		}
		if min(a, b) <= n && n <= max(a, b) {
			return true
		}
	}
	return false
}

var known = []string{`\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`}

func (p *parser) flag() string {
	if p.try(`\`) {
		n := `\` + p.atom()
		for _, k := range known {
			if strings.EqualFold(k, n) {
				return k
			}
		}
		if strings.EqualFold(n, `\Recent`) {
			return "" // only we may set it, and we do not use it
		}
		p.fail()
		return ""
	}
	f := p.atom()
	if len(f) > 64 {
		p.fail()
	}
	return f
}

func (p *parser) flags() (l []string) {
	add := func(f string) {
		if f != "" && !slices.ContainsFunc(l, func(o string) bool { return strings.EqualFold(o, f) }) {
			l = append(l, f)
		}
	}
	list := p.try("(")
	if list && p.try(")") {
		return nil
	}
	add(p.flag())
	for !p.bad && p.try(" ") {
		add(p.flag())
	}
	if list {
		p.need(")")
	}
	if len(l) > maxFlags {
		p.fail()
	}
	return l
}

func (p *parser) day() time.Time {
	t, err := time.Parse("2-Jan-2006", p.text())
	if err != nil {
		p.fail()
	}
	return t
}

type item struct {
	kind    string
	sec     section
	peek    bool
	partial bool
	from, n uint32
}

func (p *parser) items() (l []item) {
	macro := func(names ...string) (l []item) {
		for _, n := range names {
			l = append(l, item{kind: n})
		}
		return l
	}
	for _, m := range []struct {
		name string
		l    []item
	}{{"ALL", macro("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE")}, {"FAST", macro("FLAGS", "INTERNALDATE", "RFC822.SIZE")},
		{"FULL", macro("FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY")}} {
		if strings.EqualFold(string(p.b), m.name) {
			p.b = nil
			return m.l
		}
	}
	list := p.try("(")
	for !p.bad {
		l = append(l, p.item())
		if len(l) > 100 {
			p.fail()
		}
		if !list || !p.try(" ") {
			break
		}
	}
	if list {
		p.need(")")
	}
	return l
}

func (p *parser) item() item {
	i := item{kind: strings.ToUpper(p.run(func(c byte) bool { return isAtom(c) && c != '[' }))}
	switch i.kind {
	case "FLAGS", "UID", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODYSTRUCTURE", "RFC822", "RFC822.HEADER", "RFC822.TEXT":
		return i
	case "BODY", "BODY.PEEK":
	default:
		p.fail()
		return i
	}
	i.peek = i.kind == "BODY.PEEK"
	if !p.try("[") {
		if i.peek {
			p.fail()
		}
		return i
	}
	i.kind = "BODY[]"
	for len(p.b) > 0 && p.b[0] >= '1' && p.b[0] <= '9' {
		i.sec.path = append(i.sec.path, int(p.number()))
		if !p.try(".") {
			break
		}
	}
	if !p.try("]") {
		i.sec.what = strings.ToUpper(p.run(func(c byte) bool { return isAtom(c) }))
		switch i.sec.what {
		case "HEADER", "TEXT":
		case "MIME":
			if len(i.sec.path) == 0 {
				p.fail()
			}
		case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
			p.need(" (")
			for !p.bad {
				n := p.text()
				if n == "" || strings.ContainsFunc(n, func(r rune) bool { return r <= ' ' || r > '~' || r == ':' }) {
					p.fail()
				}
				i.sec.names = append(i.sec.names, n)
				if !p.try(" ") {
					break
				}
			}
			p.need(")")
		default:
			p.fail()
		}
		p.need("]")
	}
	if len(i.sec.path) > maxDepth+1 {
		p.fail()
	}
	if p.try("<") {
		i.partial = true
		i.from = p.number()
		p.need(".")
		i.n = p.number()
		p.need(">")
	}
	return i
}
