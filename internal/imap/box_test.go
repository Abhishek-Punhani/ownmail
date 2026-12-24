package imap

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmail/internal/learn"
	"ownmail/internal/sift"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

func testBox(t testing.TB) (*box, *vault.Vault, *sift.Sifter) {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Open(dir, "h.test", []string{"me"}, v); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Boxes([]string{"me"}); err != nil {
		t.Fatal(err)
	}
	s, _ := v.BoxSecret("me")
	view, err := vault.View("me", s)
	if err != nil {
		t.Fatal(err)
	}
	sf := &sift.Sifter{Model: learn.Default(), Dir: dir, Vault: v}
	return &box{root: dir, user: "me", v: view, sift: sf, lock: new(sync.Mutex)}, v, sf
}

func stored(from string) string {
	return "X-Ownmail-Sender: verified " + from[strings.Index(from, "@")+1:] + "\r\nFrom: <" + from + ">\r\nSubject: offer\r\n\r\nWinner! Claim your free prize money now\r\n"
}

func put(t testing.TB, b *box, folder, id, text string) {
	t.Helper()
	if err := b.v.WriteSmall(b.file(folder, id), "mail/me/"+id, func(w io.Writer) error { _, err := io.WriteString(w, text); return err }); err != nil {
		t.Fatal(err)
	}
}

// Moving on a phone must mean the same as the owner's commands, also while the vault is
// closed, and nothing more.
func TestTeachByMoving(t *testing.T) {
	b, v, sf := testBox(t)
	v.Close()
	id, id2 := spool.NewID(time.Now()), spool.NewID(time.Now())
	put(t, b, "spam", id, stored("ann@shop.test"))
	put(t, b, "suspicious", id2, stored("eve@bank.test"))
	mark := filepath.Join(b.root, spool.Later, "me", id)
	os.WriteFile(mark, nil, 0o600)
	move := func(from, to string) {
		t.Helper()
		x, err := b.open(from)
		if err != nil {
			t.Fatal(err)
		}
		if _, old, _, err := b.transfer(from, to, map[uint32]bool{x.Mail[0].UID: true}, true); err != nil || len(old) != 1 {
			t.Fatal(old, err)
		}
	}
	list := func() []string {
		l, err := (&sift.Sifter{Dir: b.root, Vault: b.v, Model: sf.Model}).Exceptions("me")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	move("spam", "trash")
	move("trash", "")
	if l := list(); len(l) != 0 {
		t.Error("deleting spam made an exception", l)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the filter would still move this mail against the owner's will")
	}
	move("", "spam")
	move("spam", "")
	if l := list(); !slices.Equal(l, []string{"ann@shop.test"}) {
		t.Error(l)
	}
	move("suspicious", "")
	if l := list(); len(l) != 1 {
		t.Error("a forged mail made an exception", l)
	}
}

// Mail from the time of one key for all.
func TestOldMailGetsMailboxKey(t *testing.T) {
	b, v, _ := testBox(t)
	id := spool.NewID(time.Now())
	os.Remove(filepath.Join(b.root, "keys", "me.pub"))
	old, err := vault.Load(b.root) // closed and without a mailbox key: locks the old way
	if err != nil {
		t.Fatal(err)
	}
	if err := old.WriteSmall(b.file("", id), "mail/me/"+id, func(w io.Writer) error { _, err := io.WriteString(w, "old mail"); return err }); err != nil {
		t.Fatal(err)
	}
	if _, err := b.read("", id); err != vault.ErrClosed {
		t.Fatal("the device should not read this yet:", err)
	}
	if err := v.Open("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if n, err := (&spool.Spool{Dir: b.root, Vault: v}).LockOld(); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if x, err := b.read("", id); string(x) != "old mail" {
		t.Error(x, err)
	}
}

func TestDamagedIndex(t *testing.T) {
	b, _, _ := testBox(t)
	put(t, b, "", spool.NewID(time.Now()), "a")
	x, err := b.open("")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(b.dir(""), ".index")
	d, _ := os.ReadFile(p)
	d[len(d)-1] ^= 1
	os.WriteFile(p, d, 0o600)
	time.Sleep(1100 * time.Millisecond)
	y, err := b.open("")
	if err != nil || len(y.Mail) != 1 || y.Valid <= x.Valid {
		t.Error("numbers must become invalid, mail must stay", x.Valid, y, err)
	}
}

func TestLargeBox(t *testing.T) {
	b, _, _ := testBox(t)
	var one bytes.Buffer
	l, _ := b.v.Lock(&one, "mail/me/x")
	io.WriteString(l, "x")
	l.Close()
	for i := range 10000 {
		os.WriteFile(b.file("", fmt.Sprintf("20260101T%06d.000000-%016x", i, i)), one.Bytes(), 0o600)
	}
	at := time.Now()
	if x, err := b.open(""); err != nil || len(x.Mail) != 10000 {
		t.Fatal(err)
	}
	first := time.Since(at)
	at = time.Now()
	b.open("")
	again := time.Since(at)
	at = time.Now()
	b.flag("", map[uint32]bool{5: true}, func([]string) []string { return []string{`\Seen`} })
	t.Logf("10000 mails: first open %v, again %v, one flag %v", first, again, time.Since(at))
}

func TestEmptyFolder(t *testing.T) {
	x := &session{}
	for s, ok := range map[string]bool{"1:*": true, "*": true, "1": false, "1:2": false} {
		if x.exist((&parser{b: []byte(s)}).set(), false) != ok {
			t.Error(s)
		}
	}
	x.list = make([]Mail, 2)
	for s, ok := range map[string]bool{"1:*": true, "2": true, "3": false, "1:3": false} {
		if x.exist((&parser{b: []byte(s)}).set(), false) != ok {
			t.Error(s)
		}
	}
}
