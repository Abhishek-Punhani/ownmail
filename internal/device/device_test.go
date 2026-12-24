package device

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ownmail/internal/vault"
)

func TestDevices(t *testing.T) {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b := &Book{Dir: dir, Domain: "example.test", Users: []string{"ann", "bob"}, Vault: v}
	pw, err := b.Add("ann", "phone")
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := b.Add("ann", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Add("ann", "Phone"); err == nil {
		t.Error("two devices with one name")
	}
	if _, err := b.Add("ann", "a\nb"); err == nil {
		t.Error("line break in a name")
	}
	v.Close()
	if _, err := b.Add("ann", "third"); err == nil {
		t.Error("added while the vault is closed")
	}
	cut := 0
	s, err := b.Login("Ann@Example.test", strings.ToUpper(strings.ReplaceAll(pw, "-", " ")), func() { cut++ })
	if err != nil {
		t.Fatal("the vault is closed, but a device must work:", err)
	}
	if s.User != "ann" || s.Name != "phone" {
		t.Error(s.User, s.Name)
	}
	other, err := b.Login("ann", laptop, func() { t.Error("the wrong device was cut off") })
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]string{{"bob", pw}, {"ann", pw[1:]}, {"ann", ""}, {"ann@evil.test", pw}, {"../ann", pw}, {"", pw}, {"ann", "correct horse battery"}, {"ann", strings.Repeat("a", 1<<20)}} {
		if _, err := b.Login(x[0], x[1], nil); err == nil {
			t.Error("signed in as", x[0])
		}
	}
	// The key of one mailbox, moved into the file of another.
	d, _ := os.ReadFile(filepath.Join(dir, "devices", "ann.json"))
	if bytes.Contains(d, []byte(pw)) || bytes.Contains(d, []byte(strings.ReplaceAll(pw, "-", ""))) {
		t.Error("the password is stored")
	}
	os.WriteFile(filepath.Join(dir, "devices", "bob.json"), d, 0o600)
	if _, err := b.Login("bob", pw, nil); err == nil {
		t.Error("ann's device opened bob's mailbox")
	}
	if err := b.Remove("ann", "phone"); err != nil {
		t.Fatal(err)
	}
	if cut != 1 {
		t.Error("the connection stayed")
	}
	if _, err := b.Login("ann", pw, nil); err == nil {
		t.Error("signed in after removal")
	}
	s.End()
	if _, now, _ := b.List("ann"); len(now) != 1 {
		t.Error(now)
	}
	other.End()
}

// A device that signs in at the very moment of its removal must not stay.
func TestRemoveRace(t *testing.T) {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b := &Book{Dir: dir, Users: []string{"ann"}, Vault: v}
	for range 30 {
		pw, err := b.Add("ann", "phone")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		in, cut := 0, 0
		for range 8 {
			wg.Go(func() {
				if _, err := b.Login("ann", pw, func() { mu.Lock(); cut++; mu.Unlock() }); err == nil {
					mu.Lock()
					in++
					mu.Unlock()
				}
			})
		}
		wg.Go(func() { b.Remove("ann", "phone") })
		wg.Wait()
		if in != cut {
			t.Fatalf("%d signed in, %d cut off", in, cut)
		}
		b.live = nil
	}
}
