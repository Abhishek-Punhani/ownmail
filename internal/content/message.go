// Package content looks at what an email says: its text, its links and its attachments.
// It never opens, loads or runs anything. Everything here was written by a stranger.
package content

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxText  = 256 << 10 // per message; people do not write more
	maxParts = 100
	maxDepth = 8
	maxLinks = 500
)

type Link struct {
	Shown string // what the reader sees
	URL   string // where it goes
}

type Message struct {
	Subject           string
	FromName, From    string
	ReplyTo           string
	Text              string // what a reader would see
	Hidden            string // what is there but cannot be seen
	Links             []Link
	Files             []string // names of attachments
	HTML, Form        bool
	List              bool // sent to many, and says so
	Truncated, Broken bool

	parts, size int
}

// Read takes a message apart. Broken messages give whatever could be read.
func Read(r io.Reader) *Message {
	m := &Message{}
	br := bufio.NewReaderSize(r, 32<<10)
	msg, err := mail.ReadMessage(br)
	if err != nil {
		m.Broken = true
		m.addText(br, false)
		return m
	}
	h := msg.Header
	m.Subject = decode(h.Get("Subject"))
	m.FromName, m.From = address(h.Get("From"))
	_, m.ReplyTo = address(h.Get("Reply-To"))
	m.List = h.Get("List-Unsubscribe") != "" || h.Get("List-Id") != ""
	m.part(textproto.MIMEHeader(h), msg.Body, 0)
	return m
}

func address(s string) (name, addr string) {
	if s == "" {
		return "", ""
	}
	a, err := (&mail.AddressParser{WordDecoder: words}).Parse(s)
	if err != nil {
		return decode(s), ""
	}
	return a.Name, strings.ToLower(a.Address)
}

var words = &mime.WordDecoder{CharsetReader: func(cs string, r io.Reader) (io.Reader, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxText))
	return strings.NewReader(toUTF8(b, cs)), err
}}

func decode(s string) string {
	d, err := words.DecodeHeader(s)
	if err != nil {
		d = s
	}
	return strings.ToValidUTF8(d, "\uFFFD")
}

func (m *Message) part(h textproto.MIMEHeader, body io.Reader, depth int) {
	if m.parts++; m.parts > maxParts || depth > maxDepth {
		m.Truncated = true
		return
	}
	typ, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil && typ == "" {
		typ = "text/plain"
	}
	disp, dp, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dp["filename"]
	if name == "" {
		name = params["name"]
	}
	if strings.HasPrefix(typ, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err != nil {
				m.Broken = m.Broken || err != io.EOF
				return
			}
			m.part(p.Header, p, depth+1)
			if m.parts > maxParts {
				return
			}
		}
	}
	body = decodeTransfer(h.Get("Content-Transfer-Encoding"), body)
	if typ == "message/rfc822" {
		if inner, err := mail.ReadMessage(bufio.NewReader(body)); err == nil {
			m.part(textproto.MIMEHeader(inner.Header), inner.Body, depth+1)
		}
		return
	}
	if disp == "attachment" || name != "" || !strings.HasPrefix(typ, "text/") {
		if name == "" {
			name = "unnamed." + strings.TrimPrefix(typ[strings.IndexByte(typ, '/')+1:], "x-")
		}
		m.Files = append(m.Files, decode(name))
		// An attached web page is read too: it is a popular hiding place.
		if n := strings.ToLower(name); !strings.HasSuffix(n, ".html") && !strings.HasSuffix(n, ".htm") && typ != "text/html" {
			return
		}
		typ = "text/html"
	}
	m.addPart(body, params["charset"], typ == "text/html")
}

func decodeTransfer(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &onlyBase64{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// onlyBase64 drops spaces and stray characters, as mail apps do.
type onlyBase64 struct{ r io.Reader }

func (o *onlyBase64) Read(p []byte) (int, error) {
	for {
		n, err := o.r.Read(p)
		k := 0
		for _, c := range p[:n] {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
				p[k] = c
				k++
			}
		}
		if k > 0 || err != nil {
			return k, err
		}
	}
}

func (m *Message) addText(r io.Reader, html bool) { m.addPart(r, "", html) }

func (m *Message) addPart(r io.Reader, charset string, html bool) {
	left := maxText - m.size
	b, err := io.ReadAll(io.LimitReader(r, int64(left)+1))
	if len(b) > left {
		b, m.Truncated = b[:left], true
	}
	m.Broken = m.Broken || err != nil
	m.size += len(b)
	s := toUTF8(b, charset)
	if html {
		m.HTML = true
		m.readHTML(s)
		return
	}
	m.Text += s + "\n"
	m.bareLinks(s)
}

// toUTF8 knows the common alphabets of western mail. Others keep their plain letters.
func toUTF8(b []byte, charset string) string {
	switch cs := strings.ToLower(charset); {
	case strings.HasPrefix(cs, "utf-16"):
		big := cs != "utf-16le"
		if bytes.HasPrefix(b, []byte{0xff, 0xfe}) {
			big = false
		}
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			hi, lo := b[i], b[i+1]
			if !big {
				hi, lo = lo, hi
			}
			u = append(u, uint16(hi)<<8|uint16(lo))
		}
		return string(utf16.Decode(u))
	case utf8.Valid(b):
		return string(b)
	case cs == "utf-8":
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
		if c >= 0x80 && c < 0xa0 {
			r[i] = cp1252[c-0x80]
		}
	}
	return string(r)
}

var cp1252 = [32]rune{'€', 0xfffd, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0xfffd, 'Ž', 0xfffd,
	0xfffd, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0xfffd, 'ž', 'Ÿ'}
