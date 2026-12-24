package backup

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/sha256"

	"ownmail/internal/vault"
)

// The example from Amazon's own documentation of Signature Version 4.
func TestAmazonExample(t *testing.T) {
	b := &Bucket{Region: "us-east-1", Key: "AKIAIOSFODNN7EXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	r, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	r.Header.Set("Range", "bytes=0-9")
	sum := sha256.Sum256(nil)
	b.sign(r, hex.EncodeToString(sum[:]), time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if a := r.Header.Get("Authorization"); !strings.HasSuffix(a, "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") {
		t.Error(a)
	}
}

type fake struct {
	mu   sync.Mutex
	m    map[string][]byte
	puts int
	fail int // answer 503 so many times
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		w.WriteHeader(503)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/copies/")
	switch {
	case !strings.Contains(r.Header.Get("Authorization"), "Credential=id/"):
		w.WriteHeader(403)
	case r.Method == "PUT":
		f.m[name], _ = io.ReadAll(r.Body)
		f.puts++
	case name == "":
		type c struct{ Key string }
		var l struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			IsTruncated           bool
			NextContinuationToken string
			Contents              []c
		}
		var ks []string
		for k := range f.m {
			if strings.HasPrefix(k, r.FormValue("prefix")) && k > r.FormValue("continuation-token") {
				ks = append(ks, k)
			}
		}
		slices.Sort(ks)
		if len(ks) > 2 { // small pages
			ks, l.IsTruncated, l.NextContinuationToken = ks[:2], true, ks[1]
		}
		for _, k := range ks {
			l.Contents = append(l.Contents, c{k})
		}
		xml.NewEncoder(w).Encode(l)
	case f.m[name] == nil:
		w.WriteHeader(404)
	default:
		w.Write(f.m[name])
	}
}

func TestBackup(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	write := func(rel, text string) {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"1", "2", "3", "4", "5"} {
		write("mail/me/new/"+n+".eml", "secretword "+n)
	}
	write("settings.json", `{"domain":"private.example"}`)
	write("outbox/x.wait", "")
	f := &fake{m: map[string][]byte{}, fail: 1}
	srv := httptest.NewServer(f)
	defer srv.Close()
	b := &Bucket{URL: srv.URL, Name: "copies", Region: "auto", Key: "id", Secret: "s"}
	s := &Store{Dir: dir, Vault: v}
	if s.Set(ctx, &Bucket{URL: "http://192.0.2.1", Name: "copies", Region: "a", Key: "id", Secret: "s"}) == nil {
		t.Error("took an address without encryption")
	}
	if err := s.Set(ctx, b); err != nil {
		t.Fatal(err)
	}
	if note, err := s.Run(ctx); err != nil || !strings.HasPrefix(note, "6 files are safe, 6") {
		t.Fatal(note, err)
	}
	for k, x := range f.m {
		if k != vaultName && (bytes.Contains(x, []byte("secretword")) || bytes.Contains(x, []byte("private.example")) || bytes.Contains(x, []byte("mail/me"))) {
			t.Error("readable in the bucket:", k)
		}
	}
	before := f.puts
	os.Rename(filepath.Join(dir, "mail/me/new/1.eml"), filepath.Join(dir, "mail/me/1.eml"))
	write("mail/me/new/6.eml", "secretword 6")
	time.Sleep(2 * time.Millisecond)
	if note, err := s.Run(ctx); err != nil || !strings.HasPrefix(note, "7 files are safe, 1") || f.puts != before+3 {
		t.Fatal(note, err, f.puts-before)
	}
	pass := func() (string, error) { return "correct horse battery", nil }
	to := filepath.Join(t.TempDir(), "back")
	n, _, err := Restore(ctx, b, to, "", pass)
	if err != nil || n != 7 {
		t.Fatal(n, err)
	}
	for rel, want := range map[string]string{"mail/me/1.eml": "secretword 1", "mail/me/new/6.eml": "secretword 6", "settings.json": `{"domain":"private.example"}`} {
		if got, _ := os.ReadFile(filepath.Join(to, rel)); string(got) != want {
			t.Errorf("%s: %q", rel, got)
		}
	}
	if _, err := os.Stat(filepath.Join(to, "outbox")); err == nil {
		t.Error("waiting mail came back and would be sent again")
	}
	if _, _, err := Restore(ctx, b, to, "", pass); err == nil {
		t.Error("wrote over an existing folder")
	}
	if _, _, err := Restore(ctx, b, filepath.Join(t.TempDir(), "x"), "", func() (string, error) { return "wrong", nil }); err == nil {
		t.Error("a wrong passphrase worked")
	}
	// Somebody who controls the bucket changes, swaps, removes or invents pieces.
	var bs, ss []string
	for k := range f.m {
		if strings.HasPrefix(k, blobs) {
			bs = append(bs, k)
		} else if strings.HasPrefix(k, snaps) {
			ss = append(ss, k)
		}
	}
	slices.Sort(ss)
	last := ss[len(ss)-1]
	for name, attack := range map[string]func(m map[string][]byte){
		"changed":     func(m map[string][]byte) { x := slices.Clone(m[bs[0]]); x[20] ^= 1; m[bs[0]] = x },
		"swapped":     func(m map[string][]byte) { m[bs[0]], m[bs[1]] = m[bs[1]], m[bs[0]] },
		"removed":     func(m map[string][]byte) { delete(m, bs[2]) },
		"list forged": func(m map[string][]byte) { m[snaps+"99990101T000000.000Z"] = []byte("{}") },
		"list renamed, to pass off an old backup as new": func(m map[string][]byte) { m[snaps+"99990101T000000.000Z"] = m[ss[0]] },
		"list cut": func(m map[string][]byte) { m[last] = m[last][:30] },
	} {
		old := f.m
		f.m = map[string][]byte{}
		for k, x := range old {
			f.m[k] = x
		}
		attack(f.m)
		dir := filepath.Join(t.TempDir(), "x")
		if _, _, err := Restore(ctx, b, dir, "", pass); err == nil {
			t.Error(name, "was not noticed")
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error(name, "left half a mailbox behind")
		}
		f.m = old
	}
	v.Close()
	if _, err := s.Run(ctx); err == nil {
		t.Error("the vault is closed")
	}
}
