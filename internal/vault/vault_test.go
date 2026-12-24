package vault

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pass = "correct horse battery"

func locked(t *testing.T, v *Vault, text []byte, what string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := v.Lock(&b, what)
	if err != nil {
		t.Fatal(err)
	}
	for len(text) > 0 { // in odd pieces
		n := min(len(text), 1+rand.IntN(100000))
		if _, err := w.Write(text[:n]); err != nil {
			t.Fatal(err)
		}
		text = text[n:]
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func unlock(v *Vault, b []byte, what string) ([]byte, error) {
	r, err := v.Unlock(bytes.NewReader(b), what)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func random(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	v, _, err := Create(t.TempDir(), pass)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 5*chunk + 77} {
		text := random(n)
		got, err := unlock(v, locked(t, v, text, "a"), "a")
		if err != nil || !bytes.Equal(got, text) {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}

func TestTampering(t *testing.T) {
	v, _, _ := Create(t.TempDir(), pass)
	text := random(2*chunk + 500)
	b := locked(t, v, text, "mail/me/1")
	bad := func(name string, c []byte, what string) {
		t.Helper()
		if got, err := unlock(v, c, what); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		} else if !bytes.HasPrefix(text, got) {
			t.Errorf("%s: wrong text was given out", name)
		}
	}
	bad("other user", b, "mail/you/1")
	bad("other message", b, "mail/me/2")
	bad("not locked", text, "mail/me/1")
	bad("something added", append(bytes.Clone(b), 0), "mail/me/1")
	head, full := len(magic)+encSize, chunk+overAll
	for _, cut := range []int{0, 5, head - 1, head, head + 3, head + full - 1, head + full, head + 2*full, len(b) - 1} {
		bad("cut", b[:cut], "mail/me/1")
	}
	swap := slicesConcat(b[:head], b[head+full:head+2*full], b[head:head+full], b[head+2*full:])
	bad("pieces swapped", swap, "mail/me/1")
	bad("piece left out", slicesConcat(b[:head], b[head+full:]), "mail/me/1")
	for range 300 {
		c := bytes.Clone(b)
		c[rand.IntN(len(c))] ^= 1 << rand.IntN(8)
		bad("one bit", c, "mail/me/1")
	}
	w, _, _ := Create(t.TempDir(), pass)
	if _, err := unlock(w, b, "mail/me/1"); !errors.Is(err, ErrDamaged) {
		t.Error("another vault with the same passphrase opened it")
	}
}

func slicesConcat(p ...[]byte) []byte { return bytes.Join(p, nil) }

func TestOpenAndClose(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Create(dir, "short"); err == nil {
		t.Error("a short passphrase was accepted")
	}
	v, _, err := Create(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Create(dir, pass); err == nil {
		t.Error("a vault was overwritten")
	}
	v, err = Load(dir)
	if err != nil || v.IsOpen() {
		t.Fatal("must be closed after loading", err)
	}
	b := locked(t, v, []byte("arrives while closed"), "x")
	if _, err := unlock(v, b, "x"); err != ErrClosed {
		t.Error(err)
	}
	if err := v.Open("wrong horse battery"); err != ErrPassphrase || v.IsOpen() {
		t.Error("wrong passphrase:", err)
	}
	if err := v.Open(pass); err != nil {
		t.Fatal(err)
	}
	if got, err := unlock(v, b, "x"); string(got) != "arrives while closed" {
		t.Error(err)
	}
	v.Close()
	if _, err := unlock(v, b, "x"); err != ErrClosed {
		t.Error("readable after closing")
	}
	if v.ChangePassphrase("wrong horse battery", "another long one") == nil {
		t.Error("changed with a wrong passphrase")
	}
	if err := v.ChangePassphrase(pass, "another long one"); err != nil {
		t.Fatal(err)
	}
	if v, _ = Load(dir); v.Open(pass) == nil || v.Open("another long one") != nil {
		t.Error("the new passphrase must replace the old one")
	}
}

func TestVaultFileChanged(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	Create(dir, pass)
	Create(other, pass)
	a, _ := Load(dir)
	b, _ := Load(other)
	for name, change := range map[string]func(*Vault){
		"public key of an attacker": func(v *Vault) { v.f.Public = b.f.Public },
		"fewer rounds":              func(v *Vault) { v.f.Time = 1 },
		"huge memory":               func(v *Vault) { v.f.Memory = 1 << 31 },
		"no memory":                 func(v *Vault) { v.f.Memory = 0 },
		"no salt":                   func(v *Vault) { v.f.Salt = nil },
		"locked key":                func(v *Vault) { v.f.Locked = b.f.Locked },
		"no key":                    func(v *Vault) { v.f.Locked = nil },
	} {
		c := &Vault{f: a.f}
		change(c)
		if _, err := c.f.unlock(pass); err == nil {
			t.Error(name, "was not noticed")
		}
	}
}

func TestRecovery(t *testing.T) {
	dir := t.TempDir()
	v, key, err := Create(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	b := locked(t, v, []byte("hello"), "x")
	raw, _ := os.ReadFile(filepath.Join(dir, name))
	if strings.Contains(string(raw), key[:9]) {
		t.Error("the recovery key is on disk")
	}
	os.Remove(filepath.Join(dir, name)) // everything but the paper is lost
	v, err = Recover(dir, " "+strings.ToLower(strings.ReplaceAll(key, "-", " "))+"\n", "a new long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unlock(v, b, "x"); string(got) != "hello" {
		t.Error(err)
	}
	for i := range key { // every single wrong letter is noticed
		if key[i] == '-' {
			continue
		}
		c := []byte(key)
		c[i] = "AB"[map[bool]int{true: 1, false: 0}[c[i] == 'A']]
		if _, err := decodeRecovery(string(c)); err == nil {
			t.Error("typing mistake at", i)
		}
	}
	_, foreign, _ := Create(t.TempDir(), pass)
	if _, err := Recover(dir, foreign, pass); err == nil {
		t.Error("the key of another vault replaced this one")
	}
}

func TestScratch(t *testing.T) {
	for _, n := range []int{0, 1, chunk, 3*chunk + 9} {
		f, _ := os.Create(filepath.Join(t.TempDir(), "s"))
		s, err := NewScratch(f)
		if err != nil {
			t.Fatal(err)
		}
		text := bytes.Repeat([]byte("secret words "), n/13+1)[:n]
		s.Write(text)
		r := s.Reader()
		for range 2 {
			if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, text) {
				t.Error(n, err)
			}
			r.Seek(0, io.SeekStart)
		}
		if raw, _ := os.ReadFile(f.Name()); bytes.Contains(raw, []byte("secret")) {
			t.Error("readable on disk")
		}
		f.Close()
	}
}

func FuzzUnlock(f *testing.F) {
	v, _, _ := Create(f.TempDir(), pass)
	var b bytes.Buffer
	w, _ := v.Lock(&b, "x")
	w.Write([]byte("hello"))
	w.Close()
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, c []byte) {
		if got, err := unlock(v, c, "x"); err == nil && (string(got) != "hello" || !bytes.Equal(c, b.Bytes())) {
			t.Errorf("a changed file was accepted: %q", got)
		}
	})
}
