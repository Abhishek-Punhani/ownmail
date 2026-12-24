// Package sift decides where an accepted message goes. It joins three witnesses: the sender
// checks, fixed rules about links and files, and the learned model.
package sift

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"ownmail/internal/content"
	"ownmail/internal/learn"
	"ownmail/internal/smtp"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

type Sifter struct {
	Sender func(context.Context, smtp.Envelope, io.Reader) (smtp.Judgement, error) // may be nil
	Links  *content.Checker
	Model  *learn.Model
	Dir    string       // the folder that holds "mail"
	Vault  *vault.Vault // nil: nothing is locked

	mu sync.Mutex // one change of the user's lists at a time
}

// Judge has the form that the smtp package expects.
func (s *Sifter) Judge(ctx context.Context, e smtp.Envelope, r io.Reader) (smtp.Judgement, error) {
	j := smtp.Judgement{}
	if s.Sender != nil {
		var err error
		if j, err = s.Sender(ctx, e, r); err != nil || j.Refuse != "" {
			return j, err
		}
		again, ok := r.(io.Seeker)
		if !ok {
			return j, errors.New("the message can be read only once")
		}
		if _, err := again.Seek(0, io.SeekStart); err != nil {
			return j, err
		}
	}
	s.look(e, r, &j)
	return j, nil
}

// look must never stop honest mail: if it fails, the mail arrives with a remark.
func (s *Sifter) look(e smtp.Envelope, r io.Reader, j *smtp.Judgement) {
	before := *j
	defer func() {
		if p := recover(); p != nil {
			slog.Error("content check failed", "why", p)
			*j = before
			j.Header += "X-Ownmail-Content: warning the content could not be checked\r\n"
		}
	}()
	m := content.Read(r)
	j.Author = m.From
	found := s.Links.Check(m, j.Verified)
	words := learn.Text(m)
	j.Header += "X-Ownmail-Kind: " + content.Kind(m, words) + "\r\n"
	second := j.Verified == "" // a second sign besides the model's opinion
	for _, f := range found {
		j.Header += "X-Ownmail-Content: " + []string{"note", "warning", "danger"}[f.Level] + " " + ascii(f.Text) + "\r\n"
		second = second || f.Level >= content.Warning
		if f.Level == content.Danger && !j.Suspicious {
			j.Suspicious = true
			j.Note += "; suspicious: " + ascii(f.Text)
		}
	}
	// The user's own lists are locked, too. While the vault is closed, the shared filter
	// decides alone, and Recheck looks again later.
	j.Later = !s.Vault.IsOpen()
	j.Folders = map[string]string{}
	for _, u := range e.To {
		spam, why := s.decide(u, words, m.From, e.ClientIP, j.Verified != "")
		if spam && len(e.To) == 1 { // the opinion is personal; the others need not know it
			j.Header += "X-Ownmail-Spam: " + ascii(why) + "\r\n"
		}
		if spam && second {
			j.Folders[u] = spool.Spam
		}
	}
}

// decide asks the model, with what this user taught it, and the exceptions.
func (s *Sifter) decide(user string, words []string, from, ip string, verified bool) (bool, string) {
	m, err := s.model(user)
	if err != nil && err != vault.ErrClosed {
		slog.Error("cannot read what was learned", "user", user, "why", err)
	}
	known, err := s.Exceptions(user)
	if err != nil && err != vault.ErrClosed {
		slog.Error("cannot read the exceptions", "user", user, "why", err)
	}
	p, why := m.Score(words)
	if p <= m.Threshold || excepted(known, from, ip, verified) {
		return false, ""
	}
	var w []string
	for _, r := range why {
		w = append(w, r.Word)
	}
	return true, strings.Join(w, ", ")
}

// Recheck judges mail again that came while the vault was closed.
func (s *Sifter) Recheck() (moved int, err error) {
	if s.Vault == nil {
		return 0, nil
	}
	if !s.Vault.IsOpen() {
		return 0, vault.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	marks, err := filepath.Glob(filepath.Join(s.Dir, spool.Later, "*", "*"))
	if err != nil {
		return 0, err
	}
	sp := s.spool()
	for _, mark := range marks {
		user := filepath.Base(filepath.Dir(mark))
		for _, now := range []string{"", spool.Spam} {
			path := s.file(user, filepath.Join(now, filepath.Base(mark)+".eml"))
			b, err := s.read(path)
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return moved, err
			}
			m := content.Read(bytes.NewReader(b))
			h, err := mail.ReadMessage(bytes.NewReader(b))
			if err != nil {
				break
			}
			verified, ip := origin(h.Header)
			second := !verified || slices.ContainsFunc(h.Header["X-Ownmail-Content"], func(l string) bool { return !strings.HasPrefix(l, "note") })
			want := ""
			if spam, _ := s.decide(user, learn.Text(m), m.From, ip, verified); spam && second {
				want = spool.Spam
			}
			if want != now {
				if err := sp.Move(user, path, want); err != nil {
					return moved, err
				}
				moved++
			}
			break
		}
		if err := os.Remove(mark); err != nil {
			return moved, err
		}
	}
	return moved, nil
}

func (s *Sifter) spool() *spool.Spool { return &spool.Spool{Dir: s.Dir, Vault: s.Vault} }

func (s *Sifter) read(path string) ([]byte, error) {
	f, err := s.spool().Read(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// origin reads our own findings from a stored message.
func origin(h mail.Header) (verified bool, ip string) {
	if g := stamp.FindStringSubmatch(h.Get("Received")); g != nil {
		ip = g[1]
	}
	return strings.HasPrefix(h.Get("X-Ownmail-Sender"), "verified "), ip
}

// ascii keeps strangers from writing lines, colours or odd letters into our findings.
func ascii(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() > 200 {
			b.WriteString("...")
			break
		}
		if r >= ' ' && r < 0x7f {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "{U+%04X}", r)
		}
	}
	return b.String()
}

func (s *Sifter) file(user, name string) string { return filepath.Join(s.Dir, "mail", user, name) }

// model adds what this user taught it. With an error, it is the shared model alone.
func (s *Sifter) model(user string) (*learn.Model, error) {
	m := *s.Model
	b, err := s.Vault.ReadSmall(s.file(user, "learned.txt"), "mail/"+user+"/learned.txt")
	if err != nil || len(b) == 0 {
		return &m, err
	}
	own, err := learn.Load(bytes.NewReader(b))
	if err == nil {
		m.Own = own.W
	}
	return &m, err
}

// Exceptions lists the senders whose mail never goes to spam, one per line: "ann@shop.test"
// counts when the sender is proven, "bob@old.test 203.0.113.0/24" when the mail comes from
// that network.
func (s *Sifter) Exceptions(user string) ([]string, error) {
	b, err := s.Vault.ReadSmall(s.file(user, "known.txt"), "mail/"+user+"/known.txt")
	return strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' }), err
}

func (s *Sifter) keep(user string, known []string) error {
	return s.Vault.WriteSmall(s.file(user, "known.txt"), "mail/"+user+"/known.txt", func(w io.Writer) error {
		_, err := io.WriteString(w, strings.Join(known, "\n")+"\n")
		return err
	})
}

// Allow adds an address by hand. It counts only when the sender is proven, because no mail
// is at hand that would show the right network.
func (s *Sifter) Allow(user, addr string) error {
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Name != "" || strings.ContainsFunc(a.Address, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("this is not an email address")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	line := strings.ToLower(a.Address)
	known, err := s.Exceptions(user)
	if err != nil || slices.Contains(known, line) { // never write a list that could not be read
		return err
	}
	return s.keep(user, append(known, line))
}

// Remove ends all exceptions of an address and tells how many there were.
func (s *Sifter) Remove(user, addr string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	known, err := s.Exceptions(user)
	if err != nil {
		return 0, err
	}
	n := len(known)
	known = slices.DeleteFunc(known, func(l string) bool {
		a, _, _ := strings.Cut(l, " ")
		return strings.EqualFold(a, addr)
	})
	if len(known) == n {
		return 0, nil
	}
	return n - len(known), s.keep(user, known)
}

func excepted(k []string, from, ip string, verified bool) bool {
	if from == "" {
		return false
	}
	n := network(ip)
	return verified && slices.Contains(k, from) || n != "" && slices.Contains(k, from+" "+n)
}

// network gives the neighbourhood of an address, because senders often have several.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	bits := 24
	if a = a.Unmap(); a.Is6() {
		bits = 64
	}
	n, _ := a.WithZone("").Prefix(bits)
	return n.String()
}

// Our own stamp is the first Received line; the names in it were checked on arrival.
var stamp = regexp.MustCompile(`^from \S+ \(\[([0-9A-Fa-f:.]+)\]\)`)

// Learn takes the user's word for one message and moves it.
//
// "Good" makes an exception for this sender and leaves the model alone, so that spam from
// others is caught as before. "Spam" ends the exception and teaches the model.
func (s *Sifter) Learn(user, path string, bad bool) error {
	if err := s.Teach(s.Vault, user, path, bad); err != nil {
		return err
	}
	folder := ""
	if bad {
		folder = spool.Spam
	}
	return s.spool().Move(user, path, folder)
}

// Teach is Learn without moving the message. v may be the view that a signed-in device has,
// so that it works while the vault is closed.
func (s *Sifter) Teach(v *vault.Vault, user, path string, bad bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return (&Sifter{Model: s.Model, Dir: s.Dir, Vault: v}).teach(user, path, bad)
}

func (s *Sifter) teach(user, path string, bad bool) error {
	b, err := s.read(path)
	if err != nil {
		return err
	}
	m, err := s.model(user)
	if err != nil {
		return err
	}
	known, err := s.Exceptions(user)
	if err != nil {
		return err
	}
	msg := content.Read(bytes.NewReader(b))
	words := learn.Text(msg)
	shared, _ := s.Model.Score(words)
	// If only an earlier "spam" of this user makes the mail look bad, that is taken back.
	if bad || shared <= m.Threshold {
		m.Correct(words, bad)
	}
	if len(m.Own) > 0 {
		if err := s.Vault.WriteSmall(s.file(user, "learned.txt"), "mail/"+user+"/learned.txt", (&learn.Model{W: m.Own}).Save); err != nil {
			return err
		}
	}
	known = slices.DeleteFunc(known, func(l string) bool {
		a, _, _ := strings.Cut(l, " ")
		return bad && a == msg.From
	})
	if h, err := mail.ReadMessage(bytes.NewReader(b)); err == nil && !bad && msg.From != "" && !strings.ContainsAny(msg.From, " \t\r\n") {
		line := ""
		if verified, ip := origin(h.Header); verified {
			line = msg.From
		} else if n := network(ip); n != "" {
			line = msg.From + " " + n
		}
		if line != "" && !slices.Contains(known, line) {
			known = append(known, line)
		}
	}
	return s.keep(user, known)
}
