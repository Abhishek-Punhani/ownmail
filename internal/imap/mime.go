package imap

import (
	"bytes"
	"fmt"
	"mime"
	"slices"
	"strings"
)

// part is a piece of a message. All fields point into the same text, nothing is copied.
type part struct {
	head, body []byte // head ends with the empty line
	typ, sub   string
	params     map[string]string
	kids       []*part // of a multipart
	msg        *part   // the mail inside a message/rfc822
}

const (
	maxDepth = 10
	maxParts = 1000
)

func parse(b []byte) *part {
	n := 0
	return parsePart(b, 0, &n, false)
}

func parsePart(b []byte, depth int, n *int, digest bool) *part {
	*n++
	p := &part{}
	if bytes.HasPrefix(b, []byte("\r\n")) {
		p.head, p.body = b[:2], b[2:]
	} else if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		p.head, p.body = b[:i+4], b[i+4:]
	} else {
		p.head = b
	}
	p.typ, p.sub = "text", "plain"
	if digest {
		p.typ, p.sub = "message", "rfc822"
	}
	if v := p.get("Content-Type"); v != "" {
		t, params, err := mime.ParseMediaType(v)
		if a, s, ok := strings.Cut(t, "/"); ok && a != "" && s != "" && (err == nil || err == mime.ErrInvalidMediaParameter) {
			p.typ, p.sub, p.params = a, s, params
		}
	}
	switch {
	case p.typ == "multipart":
		if depth < maxDepth && p.params["boundary"] != "" {
			for _, k := range split(p.body, p.params["boundary"], maxParts-*n) {
				p.kids = append(p.kids, parsePart(k, depth+1, n, p.sub == "digest"))
			}
		}
		if len(p.kids) == 0 { // broken, or too deep: show it as text
			p.typ, p.sub, p.params = "text", "plain", nil
		}
	case p.typ == "message" && p.sub == "rfc822":
		if e := strings.ToLower(p.get("Content-Transfer-Encoding")); depth < maxDepth && *n < maxParts && e != "base64" && e != "quoted-printable" {
			p.msg = parsePart(p.body, depth+1, n, false)
		} else {
			p.typ, p.sub = "application", "octet-stream"
		}
	}
	return p
}

// split cuts a multipart at its boundary lines. The line break before one belongs to it.
func split(b []byte, boundary string, most int) (out [][]byte) {
	mark := []byte("--" + boundary)
	start := -1
	for at := 0; at < len(b); {
		end := bytes.IndexByte(b[at:], '\n')
		if end < 0 {
			end = len(b)
		} else {
			end += at + 1
		}
		if rest, ok := bytes.CutPrefix(b[at:end], mark); ok {
			rest, last := bytes.CutPrefix(rest, []byte("--"))
			if len(bytes.TrimRight(rest, " \t\r\n")) == 0 {
				if start >= 0 {
					out = append(out, b[start:max(start, at-2)])
				}
				start = end
				if last || len(out) >= most {
					return out
				}
			}
		}
		at = end
	}
	if start >= 0 && start < len(b) {
		out = append(out, b[start:]) // the end is missing
	}
	return out
}

type field struct{ name, raw string } // raw includes the line breaks

func fields(head []byte) (out []field) {
	for len(head) > 0 {
		end := bytes.IndexByte(head, '\n') + 1
		if end == 0 {
			end = len(head)
		}
		l := string(head[:end])
		head = head[end:]
		if strings.TrimRight(l, "\r\n") == "" {
			break
		}
		if (l[0] == ' ' || l[0] == '\t') && len(out) > 0 {
			out[len(out)-1].raw += l
			continue
		}
		name, _, _ := strings.Cut(l, ":")
		out = append(out, field{strings.TrimSpace(name), l})
	}
	return out
}

func (f field) value() string {
	_, v, _ := strings.Cut(f.raw, ":")
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v))
}

func (p *part) get(name string) string {
	for _, f := range fields(p.head) {
		if strings.EqualFold(f.name, name) {
			return f.value()
		}
	}
	return ""
}

// quote writes a text so that it cannot break out of its place: quoted if it is plain,
// otherwise as a literal with its length in front.
func quote(s string) string {
	if len(s) < 1000 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
	}
	s = strings.ReplaceAll(s, "\x00", "\x80") // NUL is not allowed
	return fmt.Sprintf("{%d}\r\n%s", len(s), s)
}

func orNil(s string) string {
	if s == "" {
		return "NIL"
	}
	return quote(s)
}

// address is as written: encoded names stay encoded, the app decodes them.
type address struct{ name, box, host string }

// addresses reads a list without ever failing, because an app must show even broken mail.
func addresses(s string) (out []address) {
	var name, addr strings.Builder
	angle, quoted, comment, seen := false, false, 0, false
	end := func() {
		n, a := strings.TrimSpace(name.String()), strings.TrimSpace(addr.String())
		if !seen {
			n, a = "", n
		}
		if a != "" || n != "" {
			box, host := a, ""
			if i := strings.LastIndexByte(a, '@'); i >= 0 {
				box, host = a[:i], a[i+1:]
			}
			out = append(out, address{n, box, host})
		}
		name.Reset()
		addr.Reset()
		angle, seen = false, false
	}
	for i := 0; i < len(s) && len(out) < 1000; i++ {
		c := s[i]
		to := &name
		if angle {
			to = &addr
		}
		switch {
		case c == '\\' && (quoted || comment > 0) && i+1 < len(s):
			i++
			if comment == 0 {
				to.WriteByte(s[i])
			}
		case comment > 0:
			if c == '(' {
				comment++
			} else if c == ')' {
				comment--
			}
		case c == '"':
			quoted = !quoted
		case quoted:
			to.WriteByte(c)
		case c == '(':
			comment++
		case c == '<':
			angle, seen = true, true
		case c == '>':
			angle = false
		case c == ',' || c == ';':
			end()
		case c == ':' && !angle && !strings.Contains(name.String(), "@"):
			name.Reset() // the name of a group
		default:
			to.WriteByte(c)
		}
	}
	end()
	return out
}

func (p *part) envelope() string {
	fs := fields(p.head)
	get := func(name string) string {
		for _, f := range fs {
			if strings.EqualFold(f.name, name) {
				return f.value()
			}
		}
		return ""
	}
	list := func(names ...string) string {
		for _, n := range names {
			if l := addresses(get(n)); len(l) > 0 {
				var b strings.Builder
				for _, a := range l {
					b.WriteString("(" + orNil(a.name) + " NIL " + quote(a.box) + " " + quote(a.host) + ")")
				}
				return "(" + b.String() + ")"
			}
		}
		return "NIL"
	}
	return "(" + strings.Join([]string{orNil(get("Date")), orNil(get("Subject")), list("From"), list("Sender", "From"), list("Reply-To", "From"),
		list("To"), list("Cc"), list("Bcc"), orNil(get("In-Reply-To")), orNil(get("Message-ID"))}, " ") + ")"
}

func paramList(m map[string]string) string {
	if len(m) == 0 {
		return "NIL"
	}
	var ks, out []string
	for k := range m {
		ks = append(ks, k)
	}
	slices.Sort(ks)
	for _, k := range ks {
		out = append(out, quote(strings.ToUpper(k)), quote(m[k]))
	}
	return "(" + strings.Join(out, " ") + ")"
}

// structure describes the parts, so that a phone can fetch the text without the photos.
func (p *part) structure(ext bool) string {
	tail := ""
	if ext {
		disp := "NIL"
		if v := p.get("Content-Disposition"); v != "" {
			if d, m, err := mime.ParseMediaType(v); d != "" && (err == nil || err == mime.ErrInvalidMediaParameter) {
				disp = "(" + quote(strings.ToUpper(d)) + " " + paramList(m) + ")"
			}
		}
		tail = " " + disp + " NIL NIL"
	}
	if len(p.kids) > 0 {
		s := "("
		for _, k := range p.kids {
			s += k.structure(ext)
		}
		s += " " + quote(strings.ToUpper(p.sub))
		if ext {
			s += " " + paramList(p.params) + tail
		}
		return s + ")"
	}
	enc := strings.ToUpper(p.get("Content-Transfer-Encoding"))
	if enc == "" {
		enc = "7BIT"
	}
	s := "(" + strings.Join([]string{quote(strings.ToUpper(p.typ)), quote(strings.ToUpper(p.sub)), paramList(p.params), orNil(p.get("Content-ID")),
		orNil(p.get("Content-Description")), quote(enc), fmt.Sprint(len(p.body))}, " ")
	if p.msg != nil {
		s += " " + p.msg.envelope() + " " + p.msg.structure(ext)
	}
	if p.msg != nil || p.typ == "text" {
		s += fmt.Sprintf(" %d", bytes.Count(p.body, []byte("\n")))
	}
	if ext {
		s += " NIL" + tail
	}
	return s + ")"
}

// section is what stands between the brackets of BODY[...].
type section struct {
	path  []int
	what  string // "", HEADER, HEADER.FIELDS, HEADER.FIELDS.NOT, TEXT or MIME
	names []string
}

func (s section) String() string {
	var l []string
	for _, n := range s.path {
		l = append(l, fmt.Sprint(n))
	}
	if s.what != "" {
		l = append(l, s.what)
	}
	o := strings.Join(l, ".")
	if len(s.names) > 0 {
		var q []string
		for _, n := range s.names {
			q = append(q, quote(n))
		}
		o += " (" + strings.Join(q, " ") + ")"
	}
	return o
}

// cut finds the bytes of a section. raw is the whole message p was read from.
func (p *part) cut(raw []byte, s section) ([]byte, bool) {
	mail := true // p is a whole mail, not a part of one
	for _, n := range s.path {
		if !mail && p.msg != nil {
			p, mail = p.msg, true
		}
		switch {
		case len(p.kids) > 0:
			if n > len(p.kids) {
				return nil, false
			}
			p, mail = p.kids[n-1], false
		case mail && n == 1:
			mail = false
		default:
			return nil, false
		}
	}
	switch s.what {
	case "":
		if len(s.path) == 0 {
			return raw, true
		}
		return p.body, true
	case "MIME":
		return p.head, len(s.path) > 0
	}
	if !mail {
		if p.msg == nil {
			return nil, false
		}
		p = p.msg
	}
	switch s.what {
	case "TEXT":
		return p.body, true
	case "HEADER":
		return p.head, true
	}
	var b bytes.Buffer
	for _, f := range fields(p.head) {
		in := slices.ContainsFunc(s.names, func(n string) bool { return strings.EqualFold(n, f.name) })
		if in == (s.what == "HEADER.FIELDS") {
			b.WriteString(f.raw)
		}
	}
	b.WriteString("\r\n")
	return b.Bytes(), true
}
