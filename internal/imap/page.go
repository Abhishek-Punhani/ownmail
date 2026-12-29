package imap

import (
	"encoding/base64"
	"html"
	"mime"
	"net/http"
	"strings"

	"ownmail/internal/content"
)

const (
	maxPage   = 1 << 20 // of HTML in one part
	maxInline = 6 << 20 // of pictures that came with the mail
)

// readable: text for people, not a file.
func (p *part) readable() bool {
	d, params, _ := mime.ParseMediaType(p.get("Content-Disposition"))
	return len(p.kids) == 0 && p.msg == nil && p.typ == "text" && d != "attachment" && params["filename"] == "" && p.params["name"] == ""
}

func (p *part) hasPage() bool {
	for _, k := range p.kids {
		if k.hasPage() {
			return true
		}
	}
	return p.readable() && p.sub == "html"
}

func (p *part) string() string {
	b := p.data()
	return content.Decode(b[:min(len(b), maxPage)], p.params["charset"])
}

// shown lists the parts to show, in order. Of versions of the same text it takes one: the
// designed one, or the plain one.
func (p *part) shown(design bool) (out []*part) {
	if p.typ == "multipart" && p.sub == "alternative" {
		var other []*part
		for i := range p.kids {
			k := p.kids[i]
			if design {
				k = p.kids[len(p.kids)-1-i] // the sender puts the richest last
			}
			l := k.shown(design)
			if len(l) == 0 || strings.TrimSpace(l[0].string()) == "" {
				continue
			}
			if k.hasPage() == design {
				return l
			}
			if other == nil {
				other = l
			}
		}
		return other
	}
	for _, k := range p.kids {
		out = append(out, k.shown(design)...)
	}
	if p.readable() {
		out = append(out, p)
	}
	return out
}

// reading is the text for people, each part once.
func (p *part) reading() string {
	var b strings.Builder
	for _, k := range p.shown(false) {
		s := k.string()
		if k.sub == "html" {
			s = content.Plain(s)
		}
		b.WriteString(s + "\n")
	}
	return b.String()
}

// careful: the filter or the sender checks found something, or it lies in Spam.
func (l *Letter) careful(folder string) bool {
	if l.Mark == "suspicious" || strings.EqualFold(folder, "Spam") || strings.EqualFold(folder, "Suspicious") {
		return true
	}
	for _, r := range l.Remarks {
		if !strings.HasPrefix(r, "note") {
			return true
		}
	}
	return false
}

// Page gives the design of a mail, written anew without anything that could run. Links work
// only in mail that raised no doubts.
func (m *Mailbox) Page(name string, uid uint32, pictures bool) (string, error) {
	_, _, raw, err := m.find(name, uid)
	if err != nil {
		return "", err
	}
	p := parse(raw)
	l := m.letter(p, raw)
	careful := l.careful(name)
	s, _ := page(p, content.Look{Links: !careful, Pictures: pictures && !careful})
	return s, nil
}

func page(p *part, look content.Look) (string, bool) {
	left := maxInline
	files := attached(p)
	look.Inline = func(cid string) string {
		for _, f := range files {
			if strings.Trim(f.get("Content-Id"), "<> ") != cid || cid == "" {
				continue
			}
			b := f.data()
			t := http.DetectContentType(b) // what it is, not what it claims to be
			if len(b) > left || t != "image/png" && t != "image/jpeg" && t != "image/gif" && t != "image/webp" {
				return ""
			}
			left -= len(b)
			return "data:" + t + ";base64," + base64.StdEncoding.EncodeToString(b)
		}
		return ""
	}
	var b strings.Builder
	far := false
	for _, k := range p.shown(true) {
		if k.sub != "html" {
			b.WriteString("<pre>" + html.EscapeString(k.string()) + "</pre>")
			continue
		}
		s, f := content.Page(k.string(), look)
		far = far || f
		// Each part stands in its own box, whatever it leaves open.
		b.WriteString("<div>" + s + "</div>")
	}
	return b.String(), far
}
