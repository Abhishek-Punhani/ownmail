// Package backup keeps a locked copy of everything in a bucket. The company behind the
// bucket sees how many pieces there are and how large, and nothing else: names, folders and
// contents are locked with a key that only the open vault has. The same key signs them, so
// a changed or invented piece is refused.
package backup

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/vault"
)

type Store struct {
	Dir   string
	Vault *vault.Vault

	mu   sync.Mutex // one backup at a time
	note sync.Mutex
	last string // what happened last, for a person
}

func (s *Store) path() string { return filepath.Join(s.Dir, "backup") }

func (s *Store) Bucket() (*Bucket, error) {
	x, err := s.Vault.ReadSmall(s.path(), "backup")
	if err != nil {
		return nil, err
	}
	if len(x) == 0 {
		return nil, os.ErrNotExist
	}
	b := &Bucket{}
	return b, json.Unmarshal(x, b)
}

func (s *Store) Set(ctx context.Context, b *Bucket) error {
	if err := b.check(); err != nil {
		return err
	}
	if _, err := b.list(ctx, "ownmail/snap/"); err != nil {
		return err
	}
	return s.Vault.WriteSmall(s.path(), "backup", func(w io.Writer) error { return json.NewEncoder(w).Encode(b) })
}

func (s *Store) Off() error { return os.Remove(s.path()) }

// Last tells what the latest backup did.
func (s *Store) Last() string {
	s.note.Lock()
	defer s.note.Unlock()
	return s.last
}

type entry struct {
	Path string `json:"path"`
	Blob string `json:"blob"`
	Size int64  `json:"size"`
}

type snapshot struct {
	Name  string  `json:"name"`
	Files []entry `json:"files"`
}

type box struct {
	names []byte
	lock  cipher.AEAD
}

func open(v *vault.Vault) (*box, error) {
	names, err := v.Secret("backup names 1")
	if err != nil {
		return nil, err
	}
	k, err := v.Secret("backup 1")
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCMWithRandomNonce(c)
	return &box{names, g}, err
}

func (x *box) name(b []byte) string { return hex.EncodeToString(mac(x.names, string(b))) }

// left out: marks of the running server, and mail that waits to be sent. After a restore
// it would go out a second time.
func skip(rel string) bool {
	top, _, _ := strings.Cut(rel, "/")
	return top == "outbox" || top == "hooks.waiting" || top == "backup" || top == "vault.json" || top == "tmp" || top == "acme" || strings.HasPrefix(path.Base(rel), ".new-") || strings.HasSuffix(rel, ".sock") || strings.Contains(rel, "/tmp/")
}

func files(dir string) (out []string, err error) {
	err = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // moved while we look
		} else if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if rel = filepath.ToSlash(rel); e.Type().IsRegular() && !skip(rel) {
			out = append(out, rel)
		}
		return nil
	})
	return out, err
}

const vaultName, blobs, snaps = "ownmail/vault.json", "ownmail/blob/", "ownmail/snap/"

// Run uploads what is new, and then a list of everything. Without that list the backup does
// not exist, so a broken upload changes nothing.
func (s *Store) Run(ctx context.Context) (note string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		s.note.Lock()
		defer s.note.Unlock()
		s.last = time.Now().Format("2006-01-02 15:04") + ": " + note
		if err != nil {
			s.last = time.Now().Format("2006-01-02 15:04") + ": failed, " + err.Error()
		}
	}()
	b, err := s.Bucket()
	if err != nil {
		return "", err
	}
	x, err := open(s.Vault)
	if err != nil {
		return "", err
	}
	have := map[string]bool{}
	l, err := b.list(ctx, blobs)
	if err != nil {
		return "", err
	}
	for _, n := range l {
		have[strings.TrimPrefix(n, blobs)] = true
	}
	done := map[string]entry{}
	sent := 0
	for round := 0; ; round++ { // a mail can move to another folder while we work
		l, err := files(s.Dir)
		if err != nil {
			return "", err
		}
		more := false
		for _, rel := range l {
			if _, ok := done[rel]; ok {
				continue
			}
			t, err := os.ReadFile(filepath.Join(s.Dir, filepath.FromSlash(rel)))
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return "", err
			}
			n := x.name(t)
			if !have[n] {
				if _, err := b.do(ctx, "PUT", blobs+n, nil, x.lock.Seal(nil, nil, t, []byte("blob/"+n))); err != nil {
					return "", err
				}
				have[n] = true
				sent++
			}
			done[rel], more = entry{rel, n, int64(len(t))}, true
		}
		if !more || round == 10 {
			// A mail that moved was perhaps seen in both places. The place where it is now counts.
			now := map[string]bool{}
			for _, rel := range l {
				now[rel] = true
			}
			at := map[string]bool{}
			for rel := range done {
				if now[rel] {
					at[path.Base(rel)] = true
				}
			}
			for rel := range done {
				if !now[rel] && at[path.Base(rel)] {
					delete(done, rel)
				}
			}
			break
		}
	}
	v, err := os.ReadFile(filepath.Join(s.Dir, "vault.json"))
	if err != nil {
		return "", err
	}
	if _, err := b.do(ctx, "PUT", vaultName, nil, v); err != nil { // locked by the passphrase
		return "", err
	}
	snap := snapshot{Name: time.Now().UTC().Format("20060102T150405.000Z")}
	for _, e := range done {
		snap.Files = append(snap.Files, e)
	}
	slices.SortFunc(snap.Files, func(a, b entry) int { return strings.Compare(a.Path, b.Path) })
	t, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	if _, err := b.do(ctx, "PUT", snaps+snap.Name, nil, x.lock.Seal(nil, nil, t, []byte("snap/"+snap.Name))); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d files are safe, %d of them were new", len(done), sent), nil
}

// Every runs a backup from time to time while the vault is open.
func (s *Store) Every(ctx context.Context, pause time.Duration, failed func(error)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var last time.Time
	for {
		if _, err := os.Stat(s.path()); err == nil && s.Vault != nil && s.Vault.IsOpen() && time.Since(last) > pause {
			last = time.Now()
			if _, err := s.Run(ctx); err != nil && ctx.Err() == nil {
				failed(err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Restore writes the newest backup, or the one named at, into a new folder. Nothing is used
// before it was checked, and nothing that exists is overwritten.
func Restore(ctx context.Context, b *Bucket, dir, at string, passphrase func() (string, error)) (n int, name string, err error) {
	if err := b.check(); err != nil {
		return 0, "", err
	}
	if es, err := os.ReadDir(dir); err == nil && len(es) > 0 {
		return 0, "", errors.New("the folder is not empty; restore into a new one")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, "", err
	}
	l, err := b.list(ctx, snaps)
	if err != nil {
		return 0, "", err
	}
	if len(l) == 0 {
		return 0, "", errors.New("there is no backup in this bucket")
	}
	name = strings.TrimPrefix(l[len(l)-1], snaps)
	if at != "" {
		if !slices.Contains(l, snaps+at) {
			return 0, "", errors.New("there is no backup with this name; the newest is " + name)
		}
		name = at
	}
	vf, err := b.do(ctx, "GET", vaultName, nil, nil)
	if err != nil {
		return 0, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, "", err
	}
	write := func(rel string, t []byte) error {
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return errors.New("the backup names a file outside the folder")
		}
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return vault.Replace(p, func(w io.Writer) error { _, err := w.Write(t); return err })
	}
	defer func() {
		if err != nil { // half a mailbox must not look like a whole one
			os.Rename(dir, dir+".unfinished")
		}
	}()
	if err := write("vault.json", vf); err != nil {
		return 0, "", err
	}
	v, err := vault.Load(dir)
	if err != nil {
		return 0, "", err
	}
	p, err := passphrase()
	if err != nil {
		return 0, "", err
	}
	if err := v.Open(p); err != nil {
		return 0, "", err
	}
	defer v.Close()
	x, err := open(v)
	if err != nil {
		return 0, "", err
	}
	c, err := b.do(ctx, "GET", snaps+name, nil, nil)
	if err != nil {
		return 0, "", err
	}
	t, err := x.lock.Open(nil, nil, c, []byte("snap/"+name))
	var s snapshot
	if err != nil || json.Unmarshal(t, &s) != nil || s.Name != name {
		return 0, "", errors.New("the list of the backup was changed or damaged")
	}
	for _, e := range s.Files {
		c, err := b.do(ctx, "GET", blobs+e.Blob, nil, nil)
		if err != nil {
			return n, name, fmt.Errorf("%s: %w", e.Path, err)
		}
		t, err := x.lock.Open(nil, nil, c, []byte("blob/"+e.Blob))
		if err != nil || x.name(t) != e.Blob {
			return n, name, errors.New(e.Path + " was changed or damaged in the bucket")
		}
		if err := write(e.Path, t); err != nil {
			return n, name, err
		}
		n++
	}
	return n, name, nil
}
