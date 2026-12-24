package vault

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func seal(t *testing.T, v *Vault, what, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := v.Lock(&b, what)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, text)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func open(v *Vault, b []byte, what string) (string, error) {
	r, err := v.Unlock(bytes.NewReader(b), what)
	if err != nil {
		return "", err
	}
	x, err := io.ReadAll(r)
	return string(x), err
}

func TestMailboxKeys(t *testing.T) {
	dir := t.TempDir()
	v, recovery, err := Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	early := seal(t, &Vault{path: v.path, pub: v.pub}, "mail/ann/1", "early") // before the first opening
	if _, err := v.Boxes([]string{"ann", "bob"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Boxes([]string{"../x"}); err == nil {
		t.Error("strange mailbox name")
	}
	v.Close()
	ann, bob := seal(t, v, "mail/ann/1", "for ann"), seal(t, v, "mail/bob/1", "for bob")
	other := seal(t, v, "out/1", "queue")
	if _, err := open(v, ann, "mail/ann/1"); !errors.Is(err, ErrClosed) {
		t.Error("read while closed", err)
	}
	if err := v.Open("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	s, err := v.BoxSecret("ann")
	if err != nil {
		t.Fatal(err)
	}
	view, err := View("ann", s)
	if err != nil {
		t.Fatal(err)
	}
	if x, err := open(view, ann, "mail/ann/1"); x != "for ann" {
		t.Error(x, err)
	}
	for what, b := range map[string][]byte{"mail/bob/1": bob, "out/1": other, "mail/ann/2": ann, "mail/ann/1": bob} {
		if x, err := open(view, b, what); err == nil {
			t.Error("a device read", what, x)
		}
	}
	for _, what := range []string{"mail/bob/2", "out/2", "mail/ann"} {
		if _, err := view.Lock(io.Discard, what); err == nil {
			t.Error("a device wrote", what)
		}
	}
	if _, err := view.BoxSecret("bob"); err == nil {
		t.Error("a device got the key of another mailbox")
	}
	if x, err := open(v, seal(t, view, "mail/ann/3", "by phone"), "mail/ann/3"); x != "by phone" {
		t.Error("the vault cannot read what a device wrote", err)
	}

	// The recovery key alone must be enough.
	new := t.TempDir()
	r, err := Recover(new, recovery, "another passphrase")
	if err != nil {
		t.Fatal(err)
	}
	for text, b := range map[string][]byte{"for ann": ann, "early": early} {
		if x, err := open(r, b, "mail/ann/1"); x != text {
			t.Error("after recovery", x, err)
		}
	}

	// Somebody exchanges the public key on the disk.
	eve, _ := kem().GenerateKey()
	os.WriteFile(filepath.Join(dir, "keys", "ann.pub"), eve.PublicKey().Bytes(), 0o600)
	if c, err := v.Boxes([]string{"ann", "bob"}); err != nil || len(c) != 1 || c[0] != "ann" {
		t.Error("the exchange was not noticed", c, err)
	}
	if c, _ := v.Boxes([]string{"ann", "bob"}); len(c) != 0 {
		t.Error("not repaired")
	}
}

func TestTextSize(t *testing.T) {
	dir := t.TempDir()
	v, _, err := Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 100, chunk - 1, chunk, chunk + 1, 2 * chunk, 5*chunk + 7} {
		b := seal(t, v, "mail/ann/1", string(make([]byte, n)))
		if got := v.TextSize(int64(len(b))); got != int64(n) {
			t.Errorf("%d bytes: %d", n, got)
		}
	}
}
