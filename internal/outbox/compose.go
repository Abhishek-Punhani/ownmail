// Package outbox sends mail: it writes the message, keeps it safe until it is delivered, and
// talks to other mail servers.
package outbox

import (
	"bytes"
	"encoding/base64"

	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"ownmail/internal/smtp"
)

const (
	maxRcpts = 50
	maxSize  = 18 << 20 // of the content; base64 makes it a third larger, and many refuse over 25 MB
)

type File struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content []byte `json:"content"` // base64 in JSON
}

// Mail is what an application wants to send.
type Mail struct {
	From        string   `json:"from"`
	To          []string `json:"to"`
	Cc          []string `json:"cc"`
	Bcc         []string `json:"bcc"`
	ReplyTo     string   `json:"reply_to"`
	Subject     string   `json:"subject"`
	Text        string   `json:"text"`
	HTML        string   `json:"html"`
	Attachments []File   `json:"attachments"`
	InReplyTo   string   `json:"-"` // set by us only
	Before      []string `json:"-"` // Message-IDs of the conversation before that mail
}

var onlyID = regexp.MustCompile(`^<[!-;=?-~]{3,240}>$`)

// ErrInput marks mistakes of the caller; the text may be shown to them.
type ErrInput string

func (e ErrInput) Error() string { return string(e) }

func parse(s string) (*mail.Address, error) {
	// A line break would let the caller write header lines of their own.
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) || !utf8.ValidString(s) {
		return nil, ErrInput("an address contains control characters")
	}
	a, err := mail.ParseAddress(s)
	if err != nil || !smtp.ValidAddress(a.Address) || !strings.Contains(a.Address[strings.LastIndexByte(a.Address, '@'):], ".") {
		return nil, ErrInput("this is not a usable address: " + clip(s, 80))
	}
	return a, nil
}

func parseAll(list []string) (out []*mail.Address, err error) {
	for _, s := range list {
		a, err := parse(s)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// clip makes foreign text safe to show and to log.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n] + "..."
	}
	return s
}

// fold breaks a long header line at spaces. Lines over 998 characters are not allowed.
func fold(name, value string) string {
	line, out := name+":", ""
	for _, w := range strings.Split(value, " ") {
		if len(line)+1+len(w) > 76 && strings.TrimSpace(line) != "" && line != name+":" {
			out, line = out+line+"\r\n", ""
		}
		line += " " + w
	}
	return out + line + "\r\n"
}

// build writes the message. Everything is plain ASCII, so that no server on the way has a
// reason to change it, which would break the seal.
func (m *Mail) build(messageID string, now time.Time) (msg []byte, from string, rcpts []string, err error) {
	f, err := parse(m.From)
	if err != nil {
		return nil, "", nil, err
	}
	to, err := parseAll(m.To)
	if err != nil {
		return nil, "", nil, err
	}
	cc, err := parseAll(m.Cc)
	if err != nil {
		return nil, "", nil, err
	}
	bcc, err := parseAll(m.Bcc)
	if err != nil {
		return nil, "", nil, err
	}
	seen := map[string]bool{}
	for _, l := range [][]*mail.Address{to, cc, bcc} {
		for _, a := range l {
			if k := strings.ToLower(a.Address); !seen[k] {
				seen[k] = true
				rcpts = append(rcpts, a.Address)
			}
		}
	}
	size := len(m.Text) + len(m.HTML)
	for _, a := range m.Attachments {
		size += len(a.Content)
	}
	switch {
	case len(rcpts) == 0:
		return nil, "", nil, ErrInput("nobody to send to")
	case len(rcpts) > maxRcpts:
		return nil, "", nil, ErrInput(fmt.Sprintf("at most %d recipients for one mail", maxRcpts))
	case size > maxSize:
		return nil, "", nil, ErrInput("the mail is too big (18 MB at most)")
	case len(m.Subject) > 900 || !utf8.ValidString(m.Subject) || strings.ContainsFunc(m.Subject, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return nil, "", nil, ErrInput("the subject is too long or contains control characters")
	case strings.TrimSpace(m.Text) == "" && strings.TrimSpace(m.HTML) == "" && len(m.Attachments) == 0:
		return nil, "", nil, ErrInput("the mail is empty")
	case !utf8.ValidString(m.Text) || !utf8.ValidString(m.HTML):
		return nil, "", nil, ErrInput("the text is not UTF-8")
	}
	var b bytes.Buffer
	list := func(name string, l []*mail.Address) {
		if len(l) > 0 {
			var s []string
			for _, a := range l {
				s = append(s, a.String())
			}
			b.WriteString(fold(name, strings.Join(s, ", ")))
		}
	}
	list("From", []*mail.Address{f})
	list("To", to)
	list("Cc", cc) // Bcc is deliberately not written
	if m.ReplyTo != "" {
		r, err := parse(m.ReplyTo)
		if err != nil {
			return nil, "", nil, err
		}
		list("Reply-To", []*mail.Address{r})
	}
	b.WriteString(fold("Subject", mime.QEncoding.Encode("utf-8", m.Subject)))
	b.WriteString("Date: " + now.Format("Mon, 02 Jan 2006 15:04:05 -0700") + "\r\nMessage-ID: " + messageID + "\r\n")
	if m.InReplyTo != "" {
		b.WriteString("In-Reply-To: " + m.InReplyTo + "\r\nReferences: ")
		// The first one names the conversation, the last ones survive a missing mail.
		l := m.Before
		if len(l) > 20 {
			l = append(l[:1:1], l[len(l)-19:]...)
		}
		for _, id := range l {
			if id != m.InReplyTo && onlyID.MatchString(id) {
				b.WriteString(id + "\r\n ")
			}
		}
		b.WriteString(m.InReplyTo + "\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	if err := m.body(&b); err != nil {
		return nil, "", nil, err
	}
	return b.Bytes(), f.Address, rcpts, nil
}

func (m *Mail) body(b *bytes.Buffer) error {
	head := func(h textproto.MIMEHeader) {
		for _, k := range []string{"Content-Type", "Content-Transfer-Encoding", "Content-Disposition"} {
			if v := h.Get(k); v != "" {
				b.WriteString(k + ": " + v + "\r\n")
			}
		}
		b.WriteString("\r\n")
	}
	text := func(kind string) textproto.MIMEHeader {
		return textproto.MIMEHeader{"Content-Type": {kind + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
	}
	words := func(w io.Writer, s string) error {
		q := quotedprintable.NewWriter(w)
		s = strings.NewReplacer("\r\n", "\r\n", "\r", "\r\n", "\n", "\r\n").Replace(s)
		if !strings.HasSuffix(s, "\r\n") {
			s += "\r\n"
		}
		io.WriteString(q, s)
		return q.Close()
	}
	both := func(outer func(textproto.MIMEHeader) (io.Writer, error)) error {
		if m.Text == "" || m.HTML == "" {
			kind, s := "text/plain", m.Text
			if m.Text == "" && m.HTML != "" {
				kind, s = "text/html", m.HTML
			}
			w, err := outer(text(kind))
			if err != nil {
				return err
			}
			return words(w, s)
		}
		var in bytes.Buffer
		mw := multipart.NewWriter(&in)
		w, err := outer(textproto.MIMEHeader{"Content-Type": {"multipart/alternative; boundary=" + mw.Boundary()}})
		if err != nil {
			return err
		}
		for _, p := range [][2]string{{"text/plain", m.Text}, {"text/html", m.HTML}} { // the best one comes last
			pw, err := mw.CreatePart(text(p[0]))
			if err != nil {
				return err
			}
			if err := words(pw, p[1]); err != nil {
				return err
			}
		}
		if err := mw.Close(); err != nil {
			return err
		}
		_, err = w.Write(in.Bytes())
		return err
	}
	if len(m.Attachments) == 0 {
		return both(func(h textproto.MIMEHeader) (io.Writer, error) { head(h); return b, nil })
	}
	mw := multipart.NewWriter(b)
	head(textproto.MIMEHeader{"Content-Type": {"multipart/mixed; boundary=" + mw.Boundary()}})
	if err := both(mw.CreatePart); err != nil {
		return err
	}
	for _, a := range m.Attachments {
		name := path.Base(strings.ReplaceAll(a.Name, "\\", "/"))
		typ, _, err := mime.ParseMediaType(a.Type)
		if err != nil || strings.HasPrefix(typ, "multipart/") || strings.HasPrefix(typ, "message/") {
			typ = "application/octet-stream"
		}
		disp := mime.FormatMediaType("attachment", map[string]string{"filename": name})
		if a.Name == "" || disp == "" || len(name) > 200 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return ErrInput("an attachment has no usable name")
		}
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {typ}, "Content-Transfer-Encoding": {"base64"}, "Content-Disposition": {disp}})
		if err != nil {
			return err
		}
		for c := a.Content; len(c) > 0; {
			n := min(57, len(c))
			io.WriteString(w, base64.StdEncoding.EncodeToString(c[:n])+"\r\n")
			c = c[n:]
		}
	}
	return mw.Close()
}

// Address gives the bare address in "Name <a@b.c>", or nothing if it is not usable.
func Address(s string) string {
	a, err := parse(s)
	if err != nil {
		return ""
	}
	return a.Address
}
