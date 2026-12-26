// Package office keeps what an administrator decides: who has a mailbox, which other names
// and groups exist, and who may write to whom. Every door of the server asks it, for every
// mail and every sign-in, so a change counts at once and needs no restart.
//
// The list is readable on the disk, because mail must find its mailbox while the vault is
// closed. It carries a seal that only the open vault can make, so that a change made behind
// our back is noticed when the vault opens.
package office

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ownmail/internal/vault"
)

const (
	Owner  = "owner"  // everything
	Admin  = "admin"  // everything except owners and admins
	Member = "member" // their own mailbox
)

type Person struct {
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	Aliases []string  `json:"aliases,omitempty"`
	Off     bool      `json:"off,omitempty"`    // no sign-in and no new mail; the old mail stays
	Inside  bool      `json:"inside,omitempty"` // exchanges mail only with this domain
	Created time.Time `json:"created"`
}

// Who may write to a group.
const (
	Anyone  = "anyone"
	Inside  = "inside"  // people of this server
	Members = "members" // people of the group
)

type Group struct {
	Name    string    `json:"name"`
	Members []string  `json:"members"`
	From    string    `json:"from"`
	Reply   bool      `json:"reply,omitempty"` // members may write as the group
	Created time.Time `json:"created"`
}

type state struct {
	People []Person `json:"people"`
	Groups []Group  `json:"groups"`
	Wall   Wall     `json:"firewall"`
	Seeded []string `json:"seeded"` // names from the settings, so a deleted one does not come back
}

// Hands do the work outside the list. Each may be nil.
type Hands struct {
	Prepare func(name string) error                   // folders and a key for a new mailbox
	Cut     func(name string) error                   // end its sessions
	Wipe    func(name string) error                   // delete everything it has; may be repeated
	Device  func(name, device string) (string, error) // make a password
	Notice  func(name, subject, text string)          // a mail from the server
}

type file struct {
	State json.RawMessage `json:"state"`
	Seal  []byte          `json:"seal,omitempty"`
}

type Office struct {
	Dir    string
	Domain string
	Vault  *vault.Vault // nil: everything is readable, for tests
	Hands  Hands

	mu  sync.Mutex // one change at a time
	now atomic.Pointer[state]
}

// Problem is an error that the administrator can understand and solve.
type Problem string

func (p Problem) Error() string { return string(p) }

func (o *Office) path() string { return filepath.Join(o.Dir, "office.json") }

// Load reads the list. seed holds the names from the settings: new ones become mailboxes,
// and the very first is the owner.
func (o *Office) Load(seed []string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	s, _, err := o.read()
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return fmt.Errorf("office.json cannot be used: %w", err)
	}
	was := len(s.Seeded)
	for _, n := range seed {
		n = tidy(n)
		if slices.Contains(s.Seeded, n) {
			continue
		}
		s.Seeded = append(s.Seeded, n)
		if s.taken(n) != "" {
			continue
		}
		p := Person{Name: n, Role: Member, Created: time.Now().UTC().Truncate(time.Second)}
		if len(s.People) == 0 {
			p.Role = Owner
		}
		s.People = append(s.People, p)
	}
	if err := s.check(); err != nil {
		return err
	}
	if len(s.Seeded) != was {
		if err := o.save(s); err != nil {
			return err
		}
	}
	o.now.Store(s)
	return nil
}

func (o *Office) read() (*state, []byte, error) {
	s := &state{Wall: Wall{Mode: Open}}
	b, err := os.ReadFile(o.path())
	if err != nil {
		return s, nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return s, nil, err
	}
	d := json.NewDecoder(bytes.NewReader(f.State))
	d.DisallowUnknownFields()
	return s, f.Seal, d.Decode(s)
}

func (o *Office) seal(text []byte) ([]byte, error) {
	if o.Vault == nil {
		return nil, nil
	}
	k, err := o.Vault.Secret("office")
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, k)
	h.Write(text)
	return h.Sum(nil), nil
}

func (o *Office) save(s *state) error {
	text, err := json.Marshal(s)
	if err != nil {
		return err
	}
	seal, err := o.seal(text)
	if err != nil && err != vault.ErrClosed { // closed: only at the start, for the first names
		return err
	}
	return vault.Replace(o.path(), func(w io.Writer) error { return json.NewEncoder(w).Encode(file{text, seal}) })
}

// Sealed compares the list with its seal, once the vault is open, and seals it again. The
// remark is empty if all is well. A list without a seal is normal after a new name came from
// the settings, but somebody could also have cut the seal off, so it is mentioned as well.
func (o *Office) Sealed() (remark string, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s, have, err := o.read()
	if err != nil {
		return "", err
	}
	text, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	want, err := o.seal(text)
	if err != nil || hmac.Equal(have, want) {
		return "", err
	}
	var strong []string
	for _, p := range s.People {
		if p.Role != Member {
			strong = append(strong, p.Name+" ("+p.Role+")")
		}
	}
	remark = "the list of mailboxes was changed outside the server"
	if len(have) == 0 {
		remark = "the list of mailboxes got names from the settings"
	}
	remark += "; it now has " + fmt.Sprint(len(s.People)) + " mailboxes; with more rights: " + strings.Join(strong, ", ")
	if err := o.note(Actor{Name: "the server"}, remark); err != nil {
		return remark, err
	}
	return remark, o.save(s)
}

func (o *Office) get() *state {
	if s := o.now.Load(); s != nil {
		return s
	}
	return &state{Wall: Wall{Mode: Open}}
}

// Actor is who asks for a change. The console belongs to whoever runs the server.
type Actor struct {
	Name    string
	Console bool
}

// change is the only way to alter the list. The record is written first: a crash can leave
// a record of something that did not happen, but never a change without a record.
func (o *Office) change(by Actor, what string, do func(s *state, role string) error) error {
	return o.changeAnd(by, what, do, nil)
}

// changeAnd also does work on the disk, after the record and before the new list counts. If
// it fails or the power goes, the old list stays, and the administrator can try again.
func (o *Office) changeAnd(by Actor, what string, do func(s *state, role string) error, act func() error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.Vault.IsOpen() {
		return vault.ErrClosed
	}
	b, err := json.Marshal(o.get())
	if err != nil {
		return err
	}
	s := &state{}
	if err := json.Unmarshal(b, s); err != nil {
		return err
	}
	role := Owner
	if !by.Console {
		if role = s.role(by.Name); role != Owner && role != Admin {
			return Problem("Only an administrator can do this.")
		}
	}
	if err := do(s, role); err != nil {
		return err
	}
	if err := s.check(); err != nil {
		return err
	}
	if err := o.note(by, what); err != nil {
		return err
	}
	if act != nil {
		if err := act(); err != nil {
			return err
		}
	}
	if err := o.save(s); err != nil {
		return err
	}
	o.now.Store(s)
	return nil
}

// Entry is one line of the record.
type Entry struct {
	At   time.Time `json:"at"`
	By   string    `json:"by"`
	What string    `json:"what"`
}

func (o *Office) book(month string) (path, what string) {
	return filepath.Join(o.Dir, "audit", month), "audit/" + month
}

// Note adds a line to the record. Each month has a locked file of its own.
func (o *Office) Note(by Actor, what string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.note(by, what)
}

func (o *Office) note(by Actor, what string) error {
	now := time.Now().UTC()
	name := by.Name
	if by.Console {
		name = "the console"
	}
	path, id := o.book(now.Format("2006-01"))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	old, err := o.Vault.ReadSmall(path, id)
	if err != nil {
		return err // never replace a record that we cannot read
	}
	line, err := json.Marshal(Entry{now.Truncate(time.Second), name, what})
	if err != nil {
		return err
	}
	return o.Vault.WriteSmall(path, id, func(w io.Writer) error {
		_, err := w.Write(append(append(old, line...), '\n'))
		return err
	})
}

// Record returns the newest entries first.
func (o *Office) Record(max int) (out []Entry, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	months, err := os.ReadDir(filepath.Join(o.Dir, "audit"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	for i := len(months) - 1; i >= 0 && len(out) < max; i-- {
		if _, e := time.Parse("2006-01", months[i].Name()); e != nil {
			continue
		}
		path, id := o.book(months[i].Name())
		b, err := o.Vault.ReadSmall(path, id)
		if err != nil {
			return nil, err
		}
		var l []Entry
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			var e Entry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				l = append(l, e)
			}
		}
		slices.Reverse(l)
		out = append(out, l...)
	}
	return out[:min(len(out), max)], err
}

func tidy(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
