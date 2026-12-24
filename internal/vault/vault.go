// Package vault locks everything that is kept on disk. Locking needs only the public key,
// so mail can arrive at any time. Unlocking needs the private key, which is in memory only
// while the vault is open.
//
// The locks are not our own invention: HPKE (RFC 9180) with a hybrid of ML-KEM-768, which is
// built on lattices, and X25519. An attacker has to break both.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

var (
	ErrClosed     = errors.New("the vault is closed")
	ErrPassphrase = errors.New("wrong passphrase, or the vault file was changed")
	ErrDamaged    = errors.New("this file is damaged, cut short or was swapped")
)

const (
	magic   = "ownmail-locked-1\n"
	chunk   = 64 << 10
	overAll = 16 // bytes that AES-GCM adds to every chunk
	encSize = 1120
	name    = "vault.json"

	MinPassphrase = 12
)

func kem() hpke.KEM   { return hpke.MLKEM768X25519() }
func kdf() hpke.KDF   { return hpke.HKDFSHA256() }
func aead() hpke.AEAD { return hpke.AES256GCM() }

// file is what lies on disk. Nothing in it is secret without the passphrase.
type file struct {
	Version int
	Public  []byte
	Salt    []byte
	Time    uint32 // rounds of Argon2id
	Memory  uint32 // KiB
	Threads uint8
	Locked  []byte // the private key, locked with the passphrase
}

type Vault struct {
	path string
	pub  hpke.PublicKey

	mu   sync.RWMutex
	f    file
	priv hpke.PrivateKey // nil while closed

	view  string                     // not empty: opens only this mailbox
	boxes map[string]hpke.PrivateKey // keys of mailboxes, as far as they were needed
}

// Create makes a new key pair. The recovery key is returned once and stored nowhere.
func Create(dir, passphrase string) (*Vault, string, error) {
	path := filepath.Join(dir, name)
	if _, err := os.Lstat(path); err == nil {
		return nil, "", errors.New("there is already a vault here")
	}
	priv, err := kem().GenerateKey()
	if err != nil {
		return nil, "", err
	}
	v := &Vault{path: path}
	if err := v.set(priv, passphrase); err != nil {
		return nil, "", err
	}
	b, err := priv.Bytes()
	if err != nil {
		return nil, "", err
	}
	return v, encodeRecovery(b), nil
}

func Load(dir string) (*Vault, error) {
	v := &Vault{path: filepath.Join(dir, name)}
	b, err := os.ReadFile(v.path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &v.f); err != nil || v.f.Version != 1 {
		return nil, errors.New("the vault file cannot be read")
	}
	v.pub, err = kem().NewPublicKey(v.f.Public)
	return v, err
}

// Recover makes a new vault file from the recovery key, even if the old one is lost.
func Recover(dir, recovery, passphrase string) (*Vault, error) {
	b, err := decodeRecovery(recovery)
	if err != nil {
		return nil, err
	}
	priv, err := kem().NewPrivateKey(b)
	if err != nil {
		return nil, err
	}
	if old, err := Load(dir); err == nil && !bytes.Equal(old.f.Public, priv.PublicKey().Bytes()) {
		return nil, errors.New("this recovery key belongs to another vault")
	}
	v := &Vault{path: filepath.Join(dir, name)}
	return v, v.set(priv, passphrase)
}

// set locks the private key with a passphrase and writes the vault file. The vault is open
// afterwards.
func (v *Vault) set(priv hpke.PrivateKey, passphrase string) error {
	if utf8.RuneCountInString(passphrase) < MinPassphrase {
		return fmt.Errorf("the passphrase needs at least %d characters; four or more random words are good", MinPassphrase)
	}
	secret, err := priv.Bytes()
	if err != nil {
		return err
	}
	// The second recommended setting of RFC 9106: 64 MiB of memory for every guess.
	f := file{Version: 1, Public: priv.PublicKey().Bytes(), Salt: make([]byte, 16), Time: 3, Memory: 64 << 10, Threads: 4}
	rand.Read(f.Salt)
	g, err := f.lock(passphrase)
	if err != nil {
		return err
	}
	f.Locked = g.Seal(nil, nil, secret, f.bound())
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := Replace(v.path, func(w io.Writer) error { _, err := w.Write(append(b, '\n')); return err }); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.f, v.pub, v.priv, v.boxes = f, priv.PublicKey(), priv, nil
	return nil
}

func (f *file) lock(passphrase string) (cipher.AEAD, error) {
	// The numbers come from disk: without limits, a changed file could use up all memory.
	if f.Time < 1 || f.Time > 20 || f.Memory < 8<<10 || f.Memory > 1<<20 || f.Threads < 1 || f.Threads > 16 || len(f.Salt) != 16 {
		return nil, ErrPassphrase
	}
	c, err := aes.NewCipher(argon2.IDKey([]byte(passphrase), f.Salt, f.Time, f.Memory, f.Threads, 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(c)
}

// bound ties the public key and the settings to the locked key, so that none of them can
// be exchanged without being noticed when the vault is opened.
func (f *file) bound() []byte {
	c := *f
	c.Locked = nil
	b, _ := json.Marshal(c)
	return b
}

func (f *file) unlock(passphrase string) (hpke.PrivateKey, error) {
	g, err := f.lock(passphrase)
	if err != nil {
		return nil, err
	}
	b, err := g.Open(nil, nil, f.Locked, f.bound())
	if err != nil {
		return nil, ErrPassphrase
	}
	priv, err := kem().NewPrivateKey(b)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), f.Public) {
		return nil, ErrPassphrase
	}
	return priv, nil
}

// Open reads the vault file again, because the passphrase may have been changed since.
func (v *Vault) Open(passphrase string) error {
	now, err := Load(filepath.Dir(v.path))
	if err != nil {
		return err
	}
	if !bytes.Equal(now.f.Public, v.pub.Bytes()) {
		return errors.New("the vault file belongs to other keys than at the start")
	}
	priv, err := now.f.unlock(passphrase)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.priv = priv
	return nil
}

// Close forgets the private key. Go frees the memory later, so traces can stay in memory
// for a while.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.priv, v.boxes = nil, nil
}

func (v *Vault) key() hpke.PrivateKey {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.priv
}

// IsOpen is also true for no vault at all: then nothing is locked.
func (v *Vault) IsOpen() bool { return v == nil || v.view != "" || v.key() != nil }

func (v *Vault) ChangePassphrase(old, new string) error {
	v.mu.RLock()
	f := v.f
	v.mu.RUnlock()
	priv, err := f.unlock(old)
	if err != nil {
		return err
	}
	return v.set(priv, new)
}

// Lock returns a writer that locks what is written to it. what describes the content, for
// example "mail/me/123"; it must be the same when unlocking, so that files cannot be
// swapped. Close must be called: it marks the end, so that a missing end is noticed.
func (v *Vault) Lock(w io.Writer, what string) (io.WriteCloser, error) {
	if v == nil {
		return plain{w}, nil
	}
	magic := magic
	v.mu.RLock()
	pub := v.pub
	v.mu.RUnlock()
	if v.view != "" && boxOf(what) != v.view {
		return nil, ErrClosed
	}
	if p := v.boxPublic(boxOf(what)); p != nil {
		pub, magic = p, magicBox
	}
	enc, s, err := hpke.NewSender(pub, kdf(), aead(), []byte(magic+what))
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, magic); err != nil {
		return nil, err
	}
	if _, err := w.Write(enc); err != nil {
		return nil, err
	}
	return &locker{w: w, seal: s.Seal, buf: make([]byte, 0, chunk)}, nil
}

type plain struct{ io.Writer }

func (plain) Close() error { return nil }

type locker struct {
	w    io.Writer
	seal func(aad, text []byte) ([]byte, error)
	buf  []byte
	err  error
}

func (l *locker) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 && l.err == nil {
		if len(l.buf) == chunk {
			l.flush("more")
		}
		k := min(len(p), chunk-len(l.buf))
		l.buf = append(l.buf, p[:k]...)
		p = p[k:]
	}
	if l.err != nil {
		return 0, l.err
	}
	return n, nil
}

func (l *locker) flush(kind string) {
	if l.err != nil {
		return
	}
	var c []byte
	if c, l.err = l.seal([]byte(kind), l.buf); l.err == nil {
		_, l.err = l.w.Write(c)
	}
	l.buf = l.buf[:0]
}

func (l *locker) Close() error {
	l.flush("last")
	if l.err != nil {
		return l.err
	}
	l.err = errors.New("already closed")
	return nil
}

// Unlock returns a reader for what Lock wrote. Every piece is checked before it is given
// out, and a file that was cut short ends with ErrDamaged instead of a normal end.
func (v *Vault) Unlock(r io.Reader, what string) (io.Reader, error) {
	if v == nil {
		return r, nil
	}
	if !v.IsOpen() {
		return nil, ErrClosed
	}
	head := make([]byte, len(magic)+encSize)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, ErrDamaged
	}
	var priv hpke.PrivateKey
	kind := string(head[:len(magic)])
	switch kind {
	case magic:
		priv = v.key()
	case magicBox:
		var err error
		if priv, err = v.boxKey(boxOf(what)); err != nil {
			return nil, err
		}
	default:
		return nil, ErrDamaged
	}
	if priv == nil {
		return nil, ErrClosed
	}
	c, err := hpke.NewRecipient(head[len(magic):], priv, kdf(), aead(), []byte(kind+what))
	if err != nil {
		return nil, ErrDamaged
	}
	return &unlocker{r: r, open: c.Open, buf: make([]byte, chunk+overAll+1)}, nil
}

type unlocker struct {
	r    io.Reader
	open func(aad, sealed []byte) ([]byte, error)
	buf  []byte // one piece and the first byte of the next
	have int
	out  []byte
	err  error
}

func (u *unlocker) Read(p []byte) (int, error) {
	for len(u.out) == 0 {
		if u.err != nil {
			return 0, u.err
		}
		n, err := io.ReadFull(u.r, u.buf[u.have:])
		n += u.have
		kind := "more"
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			kind, u.err = "last", io.EOF
		} else if err != nil {
			u.err = err
			return 0, err
		} else {
			n--
		}
		text, err := u.open([]byte(kind), u.buf[:n])
		if err != nil {
			u.err = ErrDamaged
			return 0, u.err
		}
		u.out = text
		if kind == "more" {
			u.buf[0], u.have = u.buf[n], 1
		}
	}
	n := copy(p, u.out)
	u.out = u.out[n:]
	return n, nil
}

// IsLocked tells whether a file was written by Lock.
func IsLocked(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b := make([]byte, len(magic))
	_, err = io.ReadFull(f, b)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return false, nil
	}
	return string(b) == magic || string(b) == magicBox, err
}

// ReadSmall reads a small locked file. A missing file is empty.
func (v *Vault) ReadSmall(path, what string) ([]byte, error) {
	if !v.IsOpen() {
		return nil, ErrClosed
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := v.Unlock(f, what)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// WriteSmall replaces a small locked file.
func (v *Vault) WriteSmall(path, what string, write func(io.Writer) error) error {
	return Replace(path, func(w io.Writer) error {
		l, err := v.Lock(w, what)
		if err != nil {
			return err
		}
		if err := write(l); err != nil {
			return err
		}
		return l.Close()
	})
}

// Replace writes a new file and then swaps it in, so that a crash leaves the old or the new
// one, never half of one.
func Replace(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// The recovery key is the private key itself, written so that a person can copy it, with a
// checksum against typing mistakes.
var letters = base32.StdEncoding.WithPadding(base32.NoPadding)

func encodeRecovery(b []byte) string {
	sum := sha256.Sum256(append([]byte("ownmail recovery"), b...))
	return group(append(bytes.Clone(b), sum[:3]...))
}

func decodeRecovery(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, strings.ToUpper(s))
	// 0, 1 and 8 are never used; people write them for O, I and B.
	b, err := letters.DecodeString(strings.NewReplacer("0", "O", "1", "I", "8", "B").Replace(s))
	if err != nil || len(b) != 35 || encodeRecovery(b[:32]) != group(b) {
		return nil, errors.New("this recovery key has a typing mistake")
	}
	return b[:32], nil
}

func group(b []byte) string {
	s := letters.EncodeToString(b)
	var g []string
	for ; len(s) > 4; s = s[4:] {
		g = append(g, s[:4])
	}
	return strings.Join(append(g, s), "-")
}

// Scratch keeps a message while it arrives. The disk sees only locked pieces, and their key
// exists only in memory: after a crash nobody can read them, not even we.
type Scratch struct {
	F   *os.File
	g   cipher.AEAD
	buf []byte
	n   uint64
}

func NewScratch(f *os.File) (*Scratch, error) {
	key := make([]byte, 32)
	rand.Read(key)
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(c)
	return &Scratch{F: f, g: g, buf: make([]byte, 0, chunk)}, err
}

// Every piece has its own number. The key is used for one message only, so no number is
// ever used twice with it.
func nonce(n uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4, 12), n) }

func (s *Scratch) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		k := min(len(p), chunk-len(s.buf))
		s.buf = append(s.buf, p[:k]...)
		p = p[k:]
		if len(s.buf) == chunk {
			if _, err := s.F.Write(s.g.Seal(nil, nonce(s.n), s.buf, nil)); err != nil {
				return 0, err
			}
			s.n++
			s.buf = s.buf[:0]
		}
	}
	return n, nil
}

// Reader reads from the start. The last, incomplete piece is still in memory. Writing must
// be over.
func (s *Scratch) Reader() *ScratchReader { return &ScratchReader{s: s} }

type ScratchReader struct {
	s   *Scratch
	n   uint64
	out []byte
}

func (r *ScratchReader) Read(p []byte) (int, error) {
	if len(r.out) == 0 {
		switch {
		case r.n < r.s.n:
			b := make([]byte, chunk+overAll)
			if _, err := r.s.F.ReadAt(b, int64(r.n)*int64(len(b))); err != nil {
				return 0, err
			}
			var err error
			if r.out, err = r.s.g.Open(b[:0], nonce(r.n), b, nil); err != nil {
				return 0, ErrDamaged
			}
		case r.n == r.s.n && len(r.s.buf) > 0:
			r.out = r.s.buf
		default:
			return 0, io.EOF
		}
		r.n++
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// Seek can only go back to the start.
func (r *ScratchReader) Seek(off int64, whence int) (int64, error) {
	if off != 0 || whence != io.SeekStart {
		return 0, errors.New("only the start can be found")
	}
	r.n, r.out = 0, nil
	return 0, nil
}
