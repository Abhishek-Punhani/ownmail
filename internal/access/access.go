// Package access knows who may use the server from a program: API keys, which can only
// send, and apps, which can read one mailbox within strict limits.
package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ownmail/internal/vault"
)

// Key is for sending. Only a fingerprint is stored, so our files cannot give the key away.
type Key struct {
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Test    bool      `json:"test"`
	From    []string  `json:"from"` // the addresses it may use
	Daily   int       `json:"daily"`
	Created time.Time `json:"created"`
}

// App is an AI program. It proves itself with a private key that we never see.
type App struct {
	Name    string    `json:"name"`
	Public  []byte    `json:"public"`
	User    string    `json:"user"`  // the one mailbox it may read
	Draft   bool      `json:"draft"` // may write answers for a person to approve
	Paused  bool      `json:"paused,omitempty"`
	Daily   int       `json:"daily"` // requests in 24 hours
	Created time.Time `json:"created"`
}

type Book struct {
	Dir   string
	Vault *vault.Vault

	mu    sync.Mutex
	since time.Time            // when this server began to take requests
	seen  map[string]time.Time // numbers of recent requests
	count map[string][]time.Time
}

type file struct {
	Keys []Key `json:"keys"`
	Apps []App `json:"apps"`
}

var nameForm = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

var ErrDenied = errors.New("access denied")

func (b *Book) path() string { return filepath.Join(b.Dir, "access") }

func (b *Book) read() (f file, err error) {
	d, err := b.Vault.ReadSmall(b.path(), "access")
	if err != nil || len(d) == 0 {
		return f, err
	}
	return f, json.Unmarshal(d, &f)
}

func (b *Book) change(do func(*file) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, err := b.read()
	if err != nil {
		return err
	}
	if err := do(&f); err != nil {
		return err
	}
	return b.Vault.WriteSmall(b.path(), "access", func(w io.Writer) error { return json.NewEncoder(w).Encode(f) })
}

func (f *file) taken(name string) error {
	if !nameForm.MatchString(name) {
		return errors.New("names may contain a-z, 0-9, - and _")
	}
	if slices.ContainsFunc(f.Keys, func(k Key) bool { return k.Name == name }) || slices.ContainsFunc(f.Apps, func(a App) bool { return a.Name == name }) {
		return errors.New("this name is taken")
	}
	return nil
}

// AddKey returns the key itself, once.
func (b *Book) AddKey(k Key) (string, error) {
	var r [32]byte
	rand.Read(r[:])
	secret := "om_live_"
	if k.Test {
		secret = "om_test_"
	}
	secret += base64.RawURLEncoding.EncodeToString(r[:])
	k.Hash, k.Created = hash(secret), time.Now()
	return secret, b.change(func(f *file) error {
		if err := f.taken(k.Name); err != nil {
			return err
		}
		f.Keys = append(f.Keys, k)
		return nil
	})
}

// A slow hash as for passwords is not needed: the key is random and cannot be guessed.
func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (b *Book) AddApp(a App) error {
	if len(a.Public) != ed25519.PublicKeySize {
		return errors.New("this is not a public key")
	}
	a.Created = time.Now()
	return b.change(func(f *file) error {
		if err := f.taken(a.Name); err != nil {
			return err
		}
		f.Apps = append(f.Apps, a)
		return nil
	})
}

// Remove ends a key or an app. It counts from the next request on.
func (b *Book) Remove(name string) error {
	return b.change(func(f *file) error {
		n := len(f.Keys) + len(f.Apps)
		f.Keys = slices.DeleteFunc(f.Keys, func(k Key) bool { return k.Name == name })
		f.Apps = slices.DeleteFunc(f.Apps, func(a App) bool { return a.Name == name })
		if len(f.Keys)+len(f.Apps) == n {
			return errors.New("there is no " + name)
		}
		return nil
	})
}

// Pause stops an app from its next request on, until it is allowed again.
func (b *Book) Pause(name string, on bool) error {
	return b.change(func(f *file) error {
		i := slices.IndexFunc(f.Apps, func(a App) bool { return a.Name == name })
		if i < 0 {
			return errors.New("there is no app " + name)
		}
		f.Apps[i].Paused = on
		return nil
	})
}

func (b *Book) List() ([]Key, []App, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f, err := b.read()
	return f.Keys, f.Apps, err
}

// ByKey finds the owner of an API key.
func (b *Book) ByKey(r *http.Request) (Key, error) {
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	keys, _, err := b.List()
	if err != nil {
		return Key{}, err
	}
	h := hash(strings.TrimSpace(secret))
	for _, k := range keys {
		if ok && subtle.ConstantTimeCompare([]byte(h), []byte(k.Hash)) == 1 {
			return k, nil
		}
	}
	return Key{}, ErrDenied
}

const window = 2 * time.Minute

// signed is what an app signs. It covers the whole request, so nothing can be changed, and
// begins with a fixed text, so the signature is of no use anywhere else.
func signed(name, method, path, at, once string, body []byte) []byte {
	h := sha256.Sum256(body)
	return []byte(strings.Join([]string{"ownmail-app-v1", name, method, path, at, once, hex.EncodeToString(h[:])}, "\n"))
}

// SignRequest is the app's side.
func SignRequest(r *http.Request, name string, key ed25519.PrivateKey, body []byte) {
	var n [16]byte
	rand.Read(n[:])
	at, once := strconv.FormatInt(time.Now().Unix(), 10), hex.EncodeToString(n[:])
	r.Header.Set("Ownmail-App", name)
	r.Header.Set("Ownmail-Time", at)
	r.Header.Set("Ownmail-Once", once)
	r.Header.Set("Ownmail-Signature", base64.StdEncoding.EncodeToString(ed25519.Sign(key, signed(name, r.Method, r.URL.Path, at, once, body))))
}

// ByApp checks the signature of a request, that it is fresh, and that it was not used before.
func (b *Book) ByApp(r *http.Request, body []byte) (App, error) {
	_, apps, err := b.List()
	if err != nil {
		return App{}, err
	}
	h := r.Header.Get
	name, at, once := h("Ownmail-App"), h("Ownmail-Time"), h("Ownmail-Once")
	i := slices.IndexFunc(apps, func(a App) bool { return a.Name == name })
	sig, e1 := base64.StdEncoding.DecodeString(h("Ownmail-Signature"))
	sec, e2 := strconv.ParseInt(at, 10, 64)
	now := time.Now()
	if i < 0 || e1 != nil || e2 != nil || len(once) != 32 || len(apps[i].Public) != ed25519.PublicKeySize ||
		!ed25519.Verify(apps[i].Public, signed(name, r.Method, r.URL.Path, at, once, body), sig) {
		return App{}, ErrDenied
	}
	if d := now.Sub(time.Unix(sec, 0)); d > window || d < -window {
		return App{}, errors.New("access denied: the clocks differ, or the request is old")
	}
	if apps[i].Paused {
		return App{}, errors.New("access denied: this app is paused")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.seen == nil {
		b.seen, b.count = map[string]time.Time{}, map[string][]time.Time{}
	}
	for k, t := range b.seen {
		if now.Sub(t) > 2*window {
			delete(b.seen, k)
		}
	}
	if b.since.IsZero() {
		b.since = now.Truncate(time.Second)
	}
	// What was used before a restart is forgotten, so older requests are not accepted.
	if time.Unix(sec, 0).Before(b.since) {
		return App{}, errors.New("access denied: this request is older than the server's start, try again")
	}
	if _, twice := b.seen[name+once]; twice {
		return App{}, errors.New("access denied: this request was used before")
	}
	b.seen[name+once] = now
	// The count starts again when the server restarts.
	l := slices.DeleteFunc(b.count[name], func(t time.Time) bool { return now.Sub(t) > 24*time.Hour })
	if a := apps[i]; a.Daily > 0 && len(l) >= a.Daily {
		b.count[name] = l
		return App{}, errors.New("the daily limit of this app is reached")
	}
	b.count[name] = append(l, now)
	return apps[i], nil
}
