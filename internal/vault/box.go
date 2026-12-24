package vault

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Every mailbox has a key pair of its own. The private one is calculated from the vault's
// private key, so the recovery key still brings back everything, and no further secret has
// to be kept. The public one lies in a file, so that mail can be locked while the vault is
// closed.
//
// A view is a vault that knows the key of a single mailbox. A phone that signs in gets one.
// It cannot open anything else, whatever mistakes the rest of the program makes.

const magicBox = "ownmail-locked-2\n" // as long as magic

// boxOf names the mailbox that a content belongs to, or "".
func boxOf(what string) string {
	rest, ok := strings.CutPrefix(what, "mail/")
	if !ok {
		return ""
	}
	user, _, ok := strings.Cut(rest, "/")
	if !ok || user == "" || strings.Trim(user, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return ""
	}
	return user
}

func (v *Vault) boxFile(user string) string {
	return filepath.Join(filepath.Dir(v.path), "keys", user+".pub")
}

// boxKey returns the private key of a mailbox, if this vault may have it.
func (v *Vault) boxKey(user string) (hpke.PrivateKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k := v.boxes[user]; k != nil {
		return k, nil
	}
	if v.priv == nil || user == "" {
		return nil, ErrClosed
	}
	secret, err := v.priv.Bytes()
	if err != nil {
		return nil, err
	}
	// The 1 is a number for later: a second key for the same mailbox would get a 2.
	seed, err := hkdf.Key(sha256.New, secret, nil, "ownmail mailbox 1/"+user, 32)
	if err != nil {
		return nil, err
	}
	k, err := kem().NewPrivateKey(seed)
	if err != nil {
		return nil, err
	}
	if v.boxes == nil {
		v.boxes = map[string]hpke.PrivateKey{}
	}
	v.boxes[user] = k
	return k, nil
}

// boxPublic returns nil if the mailbox has no key yet. That is so until the vault was opened
// once; mail that arrives earlier is locked for the vault and moved to the new key later.
func (v *Vault) boxPublic(user string) hpke.PublicKey {
	if user == "" {
		return nil
	}
	if k, err := v.boxKey(user); err == nil {
		return k.PublicKey()
	}
	b, err := os.ReadFile(v.boxFile(user))
	if err != nil {
		return nil
	}
	k, err := kem().NewPublicKey(b)
	if err != nil {
		return nil
	}
	return k
}

// Boxes writes the public keys of these mailboxes. It returns the mailboxes whose file was
// changed by somebody else: mail that came since then was locked for them, not for us.
func (v *Vault) Boxes(users []string) (changed []string, err error) {
	if v == nil {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Join(filepath.Dir(v.path), "keys"), 0o700); err != nil {
		return nil, err
	}
	for _, u := range users {
		if boxOf("mail/"+u+"/") != u {
			return changed, errors.New("this is not the name of a mailbox")
		}
		k, err := v.boxKey(u)
		if err != nil {
			return changed, err
		}
		want := k.PublicKey().Bytes()
		have, err := os.ReadFile(v.boxFile(u))
		if err == nil && bytes.Equal(have, want) {
			continue
		} else if err == nil {
			changed = append(changed, u)
		} else if !errors.Is(err, os.ErrNotExist) {
			return changed, err
		}
		if err := Replace(v.boxFile(u), func(w io.Writer) error { _, err := w.Write(want); return err }); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// BoxSecret is the private key of one mailbox, to be locked again for a device.
func (v *Vault) BoxSecret(user string) ([]byte, error) {
	if v == nil {
		return nil, errors.New("this needs a vault")
	}
	k, err := v.boxKey(user)
	if err != nil {
		return nil, err
	}
	return k.Bytes()
}

// Secret derives a key for another purpose. Only the open vault can do it.
func (v *Vault) Secret(purpose string) ([]byte, error) {
	if v == nil {
		return nil, errors.New("this needs a vault")
	}
	k := v.key()
	if k == nil {
		return nil, ErrClosed
	}
	b, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, b, nil, "ownmail purpose/"+purpose, 32)
}

// View makes a vault that opens one mailbox and nothing else.
func View(user string, secret []byte) (*Vault, error) {
	k, err := kem().NewPrivateKey(secret)
	if err != nil {
		return nil, err
	}
	return &Vault{view: user, boxes: map[string]hpke.PrivateKey{user: k}}, nil
}

// NeedsBox tells whether a file is still locked for the whole vault.
func NeedsBox(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	b := make([]byte, len(magic))
	if _, err := io.ReadFull(f, b); err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false, err
	}
	return string(b) != magicBox, nil
}

// TextSize calculates how long the content of a locked file is, without unlocking it. An
// attacker who changes the length of the file changes this number, so what is read must
// still be compared with it.
func (v *Vault) TextSize(file int64) int64 {
	if v == nil {
		return file
	}
	n := file - int64(len(magic)+encSize)
	if n < overAll {
		return 0
	}
	return n - overAll*((n+chunk+overAll-1)/(chunk+overAll))
}
