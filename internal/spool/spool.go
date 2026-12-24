// Package spool keeps mail on disk. Its one promise: once Commit returns, the message
// survives a crash or a power cut.
package spool

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ownmail/internal/smtp"
	"ownmail/internal/vault"
)

// Suspicious is the folder for mail that seems to be forged.
const Suspicious = "suspicious"

// Spam is the folder for unwanted mail.
const Spam = "spam"

const maxHops = 100 // RFC 5321, 6.3

// Later is the folder with marks for mail that came while the vault was closed.
const Later = "later"

type Spool struct {
	Dir, Host string
	Vault     *vault.Vault // nil: mail is not locked
}

// Open makes the folders and clears drafts left by a crash. Their senders never got a
// "250", so they still have the mail and will send it again.
func Open(dir, host string, users []string, v *vault.Vault) (*Spool, error) {
	if err := os.MkdirAll(filepath.Join(dir, "tmp"), 0o700); err != nil {
		return nil, err
	}
	old, err := filepath.Glob(filepath.Join(dir, "tmp", "*.draft"))
	if err != nil {
		return nil, err
	}
	for _, f := range old {
		os.Remove(f)
	}
	for _, u := range users {
		if err := Make(dir, u); err != nil {
			return nil, err
		}
	}
	return &Spool{dir, host, v}, syncDir(dir)
}

// Make makes the folders of one mailbox.
func Make(dir, u string) error {
	if err := os.MkdirAll(filepath.Join(dir, Later, u), 0o700); err != nil {
		return err
	}
	for _, f := range append([]string{Suspicious, Spam}, More...) {
		if err := os.MkdirAll(filepath.Join(dir, "mail", u, f), 0o700); err != nil {
			return err
		}
	}
	for _, d := range []string{filepath.Join("mail", u), "mail", Later, ""} {
		if err := syncDir(filepath.Join(dir, d)); err != nil {
			return err
		}
	}
	return nil
}

type draft struct {
	s     *Spool
	id    string
	path  string
	f     *os.File
	text  *vault.Scratch
	to    []string
	trace string
}

func (s *Spool) Begin(e smtp.Envelope) (smtp.Draft, error) {
	now := time.Now().UTC()
	d := &draft{s: s, id: NewID(now), to: e.To}
	d.path = filepath.Join(s.Dir, "tmp", d.id+".draft")
	f, err := os.OpenFile(d.path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	d.f = f
	if d.text, err = vault.NewScratch(f); err != nil {
		d.Abort()
		return nil, err
	}
	// Our stamp, on top of those of earlier servers. The values in it were checked by the
	// smtp package and cannot contain line breaks. Recipients are not listed, because that
	// would tell each of them about the others.
	how := "without encryption"
	if e.TLS != "" {
		how = e.TLS
	}
	d.trace = fmt.Sprintf("Return-Path: <%s>\r\nReceived: from %s ([%s])\r\n\tby %s with ESMTP id %s\r\n\t(%s);\r\n\t%s\r\n",
		e.From, e.Helo, e.ClientIP, s.Host, d.id, how, now.Format("Mon, 02 Jan 2006 15:04:05 -0700"))
	return d, nil
}

func (d *draft) Write(p []byte) (int, error) { return d.text.Write(p) }

func (d *draft) Text() (io.Reader, error) { return d.text.Reader(), nil }

func (d *draft) final(user string) string {
	return strings.TrimSuffix(d.path, "draft") + user + ".final.draft"
}

func (d *draft) Abort() {
	if d.f != nil {
		d.f.Close()
		os.Remove(d.path)
		for _, u := range d.to {
			os.Remove(d.final(u))
		}
		d.f = nil
	}
}

// Commit makes the message durable, in this order: contents to disk, a name in every
// mailbox, the names to disk. A crash in between can leave a copy that the sender will send
// again. It can never lose one, because the "250" comes after the last step.
//
// Every recipient gets a file of their own, locked for their name and this message.
func (d *draft) Commit(j smtp.Judgement) (string, error) {
	if d.f == nil {
		return "", errors.New("draft is closed")
	}
	defer d.Abort()
	for _, u := range d.to {
		if err := d.finish(u, j.Header); err != nil {
			return "", err
		}
	}
	var done []string
	undo := func(err error) (string, error) {
		for _, p := range done {
			os.Remove(p)
		}
		return "", err
	}
	for _, u := range d.to {
		dir := filepath.Join(d.s.Dir, "mail", u)
		if j.Suspicious {
			dir = filepath.Join(dir, Suspicious)
		} else if j.Folders[u] == Spam {
			dir = filepath.Join(dir, Spam)
		}
		if j.Later && !j.Suspicious { // the mark comes first: without mail it does no harm
			m := filepath.Join(d.s.Dir, Later, u)
			if err := os.WriteFile(filepath.Join(m, d.id), nil, 0o600); err != nil {
				return undo(err)
			}
			if err := syncDir(m); err != nil {
				return undo(err)
			}
		}
		p := filepath.Join(dir, d.id+".eml")
		if err := os.Link(d.final(u), p); err != nil { // fails rather than replacing a file
			return undo(err)
		}
		done = append(done, p)
		if err := syncDir(dir); err != nil {
			return undo(err)
		}
	}
	return d.id, nil
}

// finish writes our findings and then the message. Lines that pretend to be our findings
// are left out; otherwise a stranger could write "verified" on their own mail.
func (d *draft) finish(user, findings string) error {
	text, err := d.Text()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(d.final(user), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	lock, err := d.s.Vault.Lock(f, "mail/"+user+"/"+d.id)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(lock, 32<<10)
	w.WriteString(findings + d.trace)
	if err := clean(w, text); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	return f.Sync()
}

// gone: a phone or a command may move a mail while we walk through the folders.
func gone(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// clean copies a message without the header lines that only we may write.
func clean(w *bufio.Writer, text io.Reader) error {
	r := bufio.NewReaderSize(text, 32<<10)
	hops, drop := 0, false
	for start := true; ; {
		l, err := r.ReadSlice('\n') // a very long line comes in pieces
		if start && len(l) > 0 && l[0] != ' ' && l[0] != '\t' {
			name, _, _ := bytes.Cut(l, []byte(":"))
			n := strings.ToLower(strings.TrimSpace(string(name)))
			drop = n == "authentication-results" || n == "return-path" || strings.HasPrefix(n, "x-ownmail-")
			if n == "received" {
				hops++
			}
		}
		if !drop {
			w.Write(l)
		}
		if start && len(bytes.TrimRight(l, "\r\n")) == 0 || err == io.EOF {
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			return err
		}
		start = err == nil
	}
	if hops > maxHops {
		return smtp.ErrLoop
	}
	if _, err := io.Copy(w, r); err != nil {
		return err
	}
	return nil
}

// Folders of a mailbox, besides the inbox, Spam and Suspicious.
var More = []string{"sent", "drafts", "trash", "archive"}

// NewID names a message. Names sort by time.
func NewID(t time.Time) string {
	var b [8]byte
	rand.Read(b[:])
	return t.UTC().Format(IDForm) + "-" + hex.EncodeToString(b[:])
}

const IDForm = "20060102T150405.000000"

// Put stores a message that did not come through the front door: a draft, a copy of sent
// mail, or a notice from us. It is on the disk when Put returns.
func (s *Spool) Put(user, folder, id string, text io.Reader) error {
	dir := filepath.Join(s.Dir, "mail", user, folder)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return s.Vault.WriteSmall(filepath.Join(dir, id+".eml"), "mail/"+user+"/"+id, func(l io.Writer) error {
		w := bufio.NewWriterSize(l, 32<<10)
		if err := clean(w, text); err != nil {
			return err
		}
		return w.Flush()
	})
}

func syncDir(p string) error {
	d, err := os.Open(p)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// what names the content of a mailbox file for the vault.
func (s *Spool) what(path string) (string, error) {
	r, err := filepath.Rel(filepath.Join(s.Dir, "mail"), path)
	if err != nil {
		return "", err
	}
	user, _, _ := strings.Cut(filepath.ToSlash(r), "/")
	return "mail/" + user + "/" + strings.TrimSuffix(filepath.Base(path), ".eml"), nil
}

// Read opens a stored message.
func (s *Spool) Read(path string) (io.ReadCloser, error) {
	w, err := s.what(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	r, err := s.Vault.Unlock(f, w)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{r, f}, nil
}

// LockOld locks files from the time before the vault, and gives each mailbox file the key of
// its mailbox. Each one is read back and compared before it replaces the original.
func (s *Spool) LockOld() (n int, err error) {
	if s.Vault == nil || !s.Vault.IsOpen() {
		return 0, vault.ErrClosed
	}
	err = filepath.WalkDir(filepath.Join(s.Dir, "mail"), func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			return nil
		}
		if old, err := vault.NeedsBox(path); !old || err != nil {
			return gone(err)
		}
		locked, err := vault.IsLocked(path)
		if err != nil {
			return gone(err)
		}
		what, err := s.what(path)
		if err != nil {
			return err
		}
		var old []byte
		if locked {
			old, err = s.Vault.ReadSmall(path, what)
			if errors.Is(err, vault.ErrDamaged) { // one bad file must not keep the rest from you
				slog.Warn("a stored file is damaged", "file", filepath.Base(path))
				return nil
			}
		} else {
			old, err = os.ReadFile(path)
		}
		if err != nil {
			return gone(err)
		}
		var b bytes.Buffer
		l, err := s.Vault.Lock(&b, what)
		if err != nil {
			return err
		}
		l.Write(old)
		if err := l.Close(); err != nil {
			return err
		}
		r, err := s.Vault.Unlock(bytes.NewReader(b.Bytes()), what)
		if err != nil {
			return err
		}
		if again, err := io.ReadAll(r); err != nil || !bytes.Equal(again, old) {
			return fmt.Errorf("%s could not be read back; it stays as it was", filepath.Base(path))
		}
		n++
		return vault.Replace(path, func(w io.Writer) error { _, err := w.Write(b.Bytes()); return err })
	})
	return n, err
}

// Move puts a message into another folder of the same user ("" is the inbox).
func (s *Spool) Move(user, path, folder string) error {
	dir := filepath.Join(s.Dir, "mail", user, folder)
	to := filepath.Join(dir, filepath.Base(path))
	if to == path {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Link(path, to); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return os.Remove(path)
}

// List returns the message files of a user, newest first.
func (s *Spool) List(user string) ([]string, error) {
	dir := filepath.Join(s.Dir, "mail", user)
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for i := len(es) - 1; i >= 0; i-- {
		if strings.HasSuffix(es[i].Name(), ".eml") {
			out = append(out, filepath.Join(dir, es[i].Name()))
		}
	}
	return out, nil
}
