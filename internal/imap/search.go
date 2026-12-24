package imap

import (
	"bytes"
	"mime"
	"net/textproto"
	"strings"
	"time"

	"ownmail/internal/content"
)

// one is a mail that a search or a fetch looks at. Its text is read only if it is needed.
type one struct {
	*Mail
	seq  uint32
	raw  []byte
	p    *part
	get  func(id string) ([]byte, error)
	err  error
	text string
	read bool
}

func (o *one) load() bool {
	if o.raw == nil && o.err == nil {
		if o.raw, o.err = o.get(o.ID); o.err == nil {
			o.p = parse(o.raw)
		}
	}
	return o.err == nil
}

var words = mime.WordDecoder{}

func (o *one) header(name string) (string, bool) {
	if !o.load() {
		return "", false
	}
	for _, f := range fields(o.p.head) {
		if strings.EqualFold(f.name, name) {
			v := f.value()
			if d, err := words.DecodeHeader(v); err == nil {
				v = d
			}
			return strings.ToLower(v), true
		}
	}
	return "", false
}

func (o *one) body() string {
	if !o.read && o.load() {
		o.text, o.read = strings.ToLower(content.Read(bytes.NewReader(o.raw)).Text), true
	}
	return o.text
}

func (o *one) sent() time.Time {
	v, _ := o.header("Date")
	for _, f := range []string{"mon, 2 jan 2006", "2 jan 2006"} {
		if p := strings.Fields(v); len(p) >= len(strings.Fields(f)) {
			if t, err := time.Parse(f, textproto.TrimString(strings.Join(p[:len(strings.Fields(f))], " "))); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

type test func(*one) bool

type limits struct{ lastSeq, lastUID uint32 }

// search reads the conditions of a SEARCH. All of them must be true.
func (p *parser) search(l limits) test {
	var all []test
	for !p.bad {
		all = append(all, p.key(l))
		if len(all) > 200 {
			p.fail()
		}
		if !p.try(" ") {
			break
		}
	}
	return func(o *one) bool {
		for _, t := range all {
			if !t(o) {
				return false
			}
		}
		return true
	}
}

func (p *parser) key(l limits) test {
	never := func(*one) bool { return false }
	if p.deep++; p.deep > 200 {
		p.fail()
	}
	if p.bad || len(p.b) == 0 {
		p.fail()
		return never
	}
	if p.try("(") {
		t := p.search(l)
		p.need(")")
		return t
	}
	if c := p.b[0]; c == '*' || c >= '0' && c <= '9' {
		s := p.set()
		return func(o *one) bool { return within(s, o.seq, l.lastSeq) }
	}
	k := strings.ToUpper(p.atom())
	arg := func() string { p.need(" "); return strings.ToLower(p.text()) }
	day := func() time.Time { p.need(" "); return p.day() }
	num := func() int64 { p.need(" "); return int64(p.number()) }
	head := func(name string) test {
		s := arg()
		return func(o *one) bool { v, ok := o.header(name); return ok && strings.Contains(v, s) }
	}
	when := func(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
	flag := func(f string, want bool) test { return func(o *one) bool { return o.has(f) == want } }
	switch k {
	case "ALL", "OLD":
		return func(*one) bool { return true }
	case "NEW", "RECENT":
		return never
	case "ANSWERED", "DELETED", "DRAFT", "FLAGGED", "SEEN":
		return flag(`\`+k, true)
	case "UNANSWERED", "UNDELETED", "UNDRAFT", "UNFLAGGED", "UNSEEN":
		return flag(`\`+k[2:], false)
	case "KEYWORD":
		return flag(arg(), true)
	case "UNKEYWORD":
		return flag(arg(), false)
	case "FROM", "TO", "CC", "BCC", "SUBJECT":
		return head(k)
	case "HEADER":
		return head(arg())
	case "BODY":
		s := arg()
		return func(o *one) bool { return strings.Contains(o.body(), s) }
	case "TEXT":
		s := arg()
		return func(o *one) bool {
			if strings.Contains(o.body(), s) {
				return true
			}
			for _, n := range []string{"From", "To", "Cc", "Subject"} {
				if v, _ := o.header(n); strings.Contains(v, s) {
					return true
				}
			}
			return false
		}
	case "BEFORE":
		d := day()
		return func(o *one) bool { return when(o.date()).Before(d) }
	case "ON":
		d := day()
		return func(o *one) bool { return when(o.date()).Equal(d) }
	case "SINCE":
		d := day()
		return func(o *one) bool { return !when(o.date()).Before(d) }
	case "SENTBEFORE":
		d := day()
		return func(o *one) bool { t := o.sent(); return !t.IsZero() && t.Before(d) }
	case "SENTON":
		d := day()
		return func(o *one) bool { return o.sent().Equal(d) }
	case "SENTSINCE":
		d := day()
		return func(o *one) bool { return !o.sent().Before(d) }
	case "LARGER":
		n := num()
		return func(o *one) bool { return o.size > n }
	case "SMALLER":
		n := num()
		return func(o *one) bool { return o.size < n }
	case "UID":
		p.need(" ")
		s := p.set()
		return func(o *one) bool { return within(s, o.UID, l.lastUID) }
	case "NOT":
		p.need(" ")
		t := p.key(l)
		return func(o *one) bool { return !t(o) }
	case "OR":
		p.need(" ")
		a := p.key(l)
		p.need(" ")
		b := p.key(l)
		return func(o *one) bool { return a(o) || b(o) }
	}
	p.fail()
	return never
}
