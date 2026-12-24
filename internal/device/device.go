// Package device lets phones and laptops sign in. Each device has a password of its own,
// made by us. It is not compared with a stored one: it unlocks the key of the mailbox, and
// a wrong password unlocks nothing. So the files tell a thief no password, and signing out
// a device means deleting its copy of the key.
package device

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"ownmail/internal/meter"
	"ownmail/internal/vault"
)

const maxDevices = 20

// Problem is a mistake that the person can correct.
type Problem struct{ text string }

func (p *Problem) Error() string { return p.text }

var ErrDenied = errors.New("wrong name or password")

// Device is stored readable, except for the key: it is needed while the vault is closed.
type Device struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Used    time.Time `json:"used,omitzero"` // to the hour
	Locked  []byte    `json:"locked"`        // the mailbox key, locked with the password
}

type Book struct {
	Dir    string
	Domain string
	Users  []string
	Active func(user string) bool // may this person sign in now; nil: ask Users
	Vault  *vault.Vault
	Tell   func(event string, data map[string]any) // may be nil

	mu   sync.Mutex
	live map[*Session]bool
}

// Session is a device that is signed in now.
type Session struct {
	User  string
	ID    string
	Name  string
	Vault *vault.Vault // opens this mailbox only
	end   func()
	b     *Book
}

func (b *Book) active(user string) bool {
	if b.Active != nil {
		return b.Active(user)
	}
	return slices.Contains(b.Users, user)
}

func (b *Book) path(user string) string { return filepath.Join(b.Dir, "devices", user+".json") }

func (b *Book) read(user string) (l []Device, err error) {
	d, err := os.ReadFile(b.path(user))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return l, json.Unmarshal(d, &l)
}

func (b *Book) write(user string, l []Device) error {
	if err := os.MkdirAll(filepath.Join(b.Dir, "devices"), 0o700); err != nil {
		return err
	}
	return vault.Replace(b.path(user), func(w io.Writer) error {
		e := json.NewEncoder(w)
		e.SetIndent("", " ")
		return e.Encode(l)
	})
}

var letters = base32.NewEncoding("abcdefghijkmnpqrstuvwxyz23456789").WithPadding(base32.NoPadding) // without l, o, 0 and 1

// lock turns a password into a key. A slow hash is for passwords that people invent; this
// one has 120 random bits, and nobody can try them all.
func lock(password string) (cipher.AEAD, error) {
	password = strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, password)
	k, err := hkdf.Key(sha256.New, []byte(password), nil, "ownmail device 1", 32)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(c)
}

// Add makes a password. It is shown once.
func (b *Book) Add(user, name string) (password string, err error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 60 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", &Problem{"give the device a short name, such as phone"}
	}
	secret, err := b.Vault.BoxSecret(user)
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	l, err := b.read(user)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(l, func(d Device) bool { return strings.EqualFold(d.Name, name) }) {
		return "", &Problem{"there is a device with this name already"}
	}
	if len(l) >= maxDevices {
		return "", &Problem{"this mailbox has 20 devices; remove one first"}
	}
	var r [15]byte
	rand.Read(r[:])
	s := letters.EncodeToString(r[:])
	for i := 0; i < len(s); i += 4 {
		password += "-" + s[i:i+4]
	}
	password = password[1:]
	g, err := lock(password)
	if err != nil {
		return "", err
	}
	var id [8]byte
	rand.Read(id[:])
	d := Device{ID: hex.EncodeToString(id[:]), Name: name, Created: time.Now().UTC().Truncate(time.Second)}
	d.Locked = g.Seal(nil, nil, secret, []byte(user+"/"+d.ID))
	if err := b.write(user, append(l, d)); err != nil {
		return "", err
	}
	b.tell("device.added", user, name)
	return password, nil
}

// List shows the devices of a mailbox, and how many connections each has now.
func (b *Book) List(user string) (l []Device, now map[string]int, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now = map[string]int{}
	for s := range b.live {
		if s.User == user {
			now[s.ID]++
		}
	}
	l, err = b.read(user)
	return l, now, err
}

// Remove signs a device out: its key is deleted and its connections are cut.
func (b *Book) Remove(user, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	l, err := b.read(user)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(l, func(d Device) bool { return strings.EqualFold(d.Name, name) })
	if i < 0 {
		return errors.New("there is no device " + name)
	}
	id := l[i].ID
	if err := b.write(user, slices.Delete(l, i, i+1)); err != nil {
		return err
	}
	for s := range b.live {
		if s.User == user && s.ID == id {
			s.end()
		}
	}
	b.tell("device.removed", user, name)
	return nil
}

func (b *Book) tell(event, user, name string) {
	if b.Tell != nil {
		b.Tell(event, map[string]any{"mailbox": user, "device": name})
	}
}

// Admit signs somebody in who was proven in another way, by the company's sign-in service.
// There is no password that could unlock a key, so this works only while the vault is open.
func (b *Book) Admit(user, id, name string, end func()) (*Session, error) {
	if !b.active(user) {
		return nil, ErrDenied
	}
	secret, err := b.Vault.BoxSecret(user)
	if err != nil {
		return nil, err
	}
	v, err := vault.View(user, secret)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active(user) { // switched off while we were busy
		return nil, ErrDenied
	}
	s := &Session{User: user, ID: id, Name: name, Vault: v, end: end, b: b}
	if b.live == nil {
		b.live = map[*Session]bool{}
	}
	b.live[s] = true
	return s, nil
}

// Cut ends all sessions of a mailbox that came in with this id.
func (b *Book) Cut(user, id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.live {
		if s.User == user && s.ID == id {
			s.end()
		}
	}
}

// CutAll ends every session of a mailbox. With forget, its passwords stop working, too.
func (b *Book) CutAll(user string, forget bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.live {
		if s.User == user {
			s.end()
		}
	}
	if !forget {
		return nil
	}
	if err := os.Remove(b.path(user)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Login checks a name and a password. end is called when the device is signed out, and must
// cut the connection. Holding the lock all the time means that a device cannot slip in
// while it is being removed.
func (b *Book) Login(name, password string, end func()) (*Session, error) {
	s, err := b.login(name, password, end)
	if err != nil {
		meter.Add("ownmail.device.logins", "result", "refused")
		if errors.Is(err, ErrDenied) {
			b.tell("device.refused", "", "")
		}
		return nil, err
	}
	meter.Add("ownmail.device.logins", "result", "ok")
	return s, nil
}

func (b *Book) login(name, password string, end func()) (*Session, error) {
	user, domain, has := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "@")
	if has && domain != b.Domain || !b.active(user) || len(password) > 200 {
		return nil, ErrDenied
	}
	g, err := lock(password)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active(user) { // switched off while we were busy
		return nil, ErrDenied
	}
	l, err := b.read(user)
	if err != nil {
		return nil, err
	}
	for i := range l {
		d := &l[i]
		secret, err := g.Open(nil, nil, d.Locked, []byte(user+"/"+d.ID))
		if err != nil {
			continue
		}
		v, err := vault.View(user, secret)
		if err != nil {
			return nil, err
		}
		if now := time.Now().UTC().Truncate(time.Hour); now.After(d.Used) {
			d.Used = now
			if err := b.write(user, l); err != nil { // not worth refusing the owner for
				slog.Warn("cannot note the use of a device", "why", err)
			}
		}
		s := &Session{User: user, ID: d.ID, Name: d.Name, Vault: v, end: end, b: b}
		if b.live == nil {
			b.live = map[*Session]bool{}
		}
		b.live[s] = true
		return s, nil
	}
	return nil, ErrDenied
}

// End forgets a session when its connection ends.
func (s *Session) End() {
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	delete(s.b.live, s)
}

// Count tells how many connections a mailbox has.
func (b *Book) Count(user string) (n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.live {
		if s.User == user {
			n++
		}
	}
	return n
}
