// Package imap lets mail apps on phones and laptops read a mailbox. A device that signed in
// gets a vault that opens this one mailbox, so a mistake in this package cannot show it the
// mail of others.
package imap

import (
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

	"ownmail/internal/sift"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

// folders as mail apps see them. The set is fixed.
var folders = []struct{ name, dir, use string }{
	{"INBOX", "", ""}, {"Sent", "sent", `\Sent`}, {"Drafts", "drafts", `\Drafts`}, {"Archive", "archive", `\Archive`},
	{"Trash", "trash", `\Trash`}, {"Spam", spool.Spam, `\Junk`}, {"Suspicious", spool.Suspicious, ""},
}

func folder(name string) (dir string, ok bool) {
	for _, f := range folders {
		if strings.EqualFold(f.name, name) {
			return f.dir, true
		}
	}
	return "", false
}

// Mail is one line of a folder's index. The number never changes and is never used again,
// so that a phone knows what it has seen already.
type Mail struct {
	UID   uint32   `json:"u"`
	ID    string   `json:"i"`
	Flags []string `json:"f,omitempty"`
	size  int64
}

func (m *Mail) has(flag string) bool {
	return slices.ContainsFunc(m.Flags, func(f string) bool { return strings.EqualFold(f, flag) })
}

func (m *Mail) date() time.Time {
	s, _, _ := strings.Cut(m.ID, "-")
	t, _ := time.Parse(spool.IDForm, s)
	return t
}

type index struct {
	Valid uint32 `json:"valid"` // if this changes, phones forget all numbers and start again
	Next  uint32 `json:"next"`
	Mail  []Mail `json:"mail"`
}

// locks: one change of a mailbox at a time, whichever device makes it.
type locks struct {
	mu sync.Mutex
	m  map[string]*sync.Mutex
}

func (l *locks) of(user string) *sync.Mutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*sync.Mutex{}
	}
	if l.m[user] == nil {
		l.m[user] = new(sync.Mutex)
	}
	return l.m[user]
}

// box is a mailbox as one device sees it.
type box struct {
	root, user string
	v          *vault.Vault
	sift       *sift.Sifter
	lock       *sync.Mutex
}

func (b *box) dir(folder string) string { return filepath.Join(b.root, "mail", b.user, folder) }
func (b *box) spool() *spool.Spool      { return &spool.Spool{Dir: b.root, Vault: b.v} }
func (b *box) file(folder, id string) string {
	return filepath.Join(b.dir(folder), id+".eml")
}
func (b *box) what(folder string) string { return "mail/" + b.user + "/index/" + folder }

// changed is cheap to ask: the time of the folder changes with every new, moved or deleted
// file, and also when the index is replaced.
func (b *box) changed(folder string) (time.Time, error) {
	i, err := os.Stat(b.dir(folder))
	if err != nil {
		return time.Time{}, err
	}
	return i.ModTime(), nil
}

// load compares the index with the files. The files are the truth: mail arrives and is
// moved without the index knowing. The caller holds the lock.
func (b *box) load(folder string) (*index, error) {
	es, err := os.ReadDir(b.dir(folder)) // sorted by name, that is by time
	if err != nil {
		return nil, err
	}
	x := &index{}
	d, err := b.v.ReadSmall(filepath.Join(b.dir(folder), ".index"), b.what(folder))
	if err != nil && !errors.Is(err, vault.ErrDamaged) {
		return nil, err
	}
	if err != nil || len(d) == 0 || json.Unmarshal(d, x) != nil || x.Valid == 0 || x.Next == 0 {
		if err != nil {
			slog.Warn("the index of a folder is damaged and is made again", "why", err)
		}
		x = &index{Valid: uint32(time.Now().Unix()), Next: 1}
	}
	have := map[string]int64{}
	var order []string
	for _, e := range es {
		id, ok := strings.CutSuffix(e.Name(), ".eml")
		if !ok {
			continue
		}
		i, err := e.Info()
		if err != nil {
			continue // moved a moment ago
		}
		have[id] = b.v.TextSize(i.Size())
		order = append(order, id)
	}
	n := len(x.Mail)
	x.Mail = slices.DeleteFunc(x.Mail, func(m Mail) bool { _, ok := have[m.ID]; return !ok })
	changed := len(x.Mail) != n || len(d) == 0
	for i := range x.Mail {
		x.Mail[i].size = have[x.Mail[i].ID]
		delete(have, x.Mail[i].ID)
	}
	for _, id := range order {
		if size, ok := have[id]; ok {
			x.add(Mail{ID: id, size: size})
			changed = true
		}
	}
	if changed {
		return x, b.save(folder, x)
	}
	return x, nil
}

func (x *index) add(m Mail) uint32 {
	m.UID = x.Next
	x.Next++
	x.Mail = append(x.Mail, m)
	return m.UID
}

func (b *box) save(folder string, x *index) error {
	return b.v.WriteSmall(filepath.Join(b.dir(folder), ".index"), b.what(folder), func(w io.Writer) error { return json.NewEncoder(w).Encode(x) })
}

func (b *box) open(folder string) (*index, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	return b.load(folder)
}

// flag changes flags. change gets the old ones and returns the new ones.
func (b *box) flag(folder string, uids map[uint32]bool, change func([]string) []string) (now map[uint32][]string, err error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	x, err := b.load(folder)
	if err != nil {
		return nil, err
	}
	now, dirty := map[uint32][]string{}, false
	for i := range x.Mail {
		m := &x.Mail[i]
		if uids[m.UID] {
			f := change(slices.Clone(m.Flags))
			if len(f) > maxFlags {
				f = f[:maxFlags]
			}
			dirty = dirty || !slices.Equal(f, m.Flags)
			m.Flags, now[m.UID] = f, f
		}
	}
	if dirty {
		err = b.save(folder, x)
	}
	return now, err
}

// expunge deletes for good what carries the flag \Deleted. uids may be nil: all of them.
func (b *box) expunge(folder string, uids map[uint32]bool) error {
	b.lock.Lock()
	defer b.lock.Unlock()
	x, err := b.load(folder)
	if err != nil {
		return err
	}
	for _, m := range x.Mail {
		if m.has(`\Deleted`) && (uids == nil || uids[m.UID]) {
			if err := os.Remove(b.file(folder, m.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	_, err = b.load(folder)
	return err
}

// add stores an uploaded message.
func (b *box) add(folder string, text io.Reader, flags []string, at time.Time) (valid, uid uint32, err error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	id := spool.NewID(at)
	if err := b.spool().Put(b.user, folder, id, text); err != nil {
		return 0, 0, err
	}
	x, err := b.load(folder)
	if err != nil {
		return 0, 0, err
	}
	for i := range x.Mail {
		if x.Mail[i].ID == id {
			x.Mail[i].Flags, uid = flags, x.Mail[i].UID
		}
	}
	if len(flags) > 0 {
		err = b.save(folder, x)
	}
	return x.Valid, uid, err
}

// transfer copies or moves. Moving a mail into or out of Spam means the same as "ownmail
// learn": spam teaches the filter, and good mail makes an exception for its sender only.
func (b *box) transfer(from, to string, uids map[uint32]bool, move bool) (valid uint32, old, new []uint32, err error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	src, err := b.load(from)
	if err != nil {
		return 0, nil, nil, err
	}
	if _, err := b.load(to); err != nil { // numbers for everything that came before
		return 0, nil, nil, err
	}
	names := map[string]Mail{}
	var order []string
	for _, m := range src.Mail {
		if !uids[m.UID] {
			continue
		}
		path := b.file(from, m.ID)
		bad := to == spool.Spam && (from == "" || from == spool.Suspicious || from == "archive")
		if good := from == spool.Spam && (to == "" || to == "archive"); bad || good {
			if err := b.sift.Teach(b.v, b.user, path, bad); err != nil {
				return 0, nil, nil, err
			}
		}
		// The owner has decided. The filter must not look at this mail once more.
		os.Remove(filepath.Join(b.root, spool.Later, b.user, m.ID))
		id := m.ID
		if move {
			// First the new name, then the old one goes: a crash leaves two, never none.
			if err := os.Link(path, b.file(to, id)); err != nil && !errors.Is(err, os.ErrExist) {
				return 0, nil, nil, err
			}
		} else {
			id = spool.NewID(m.date())
			r, err := b.spool().Read(path)
			if err != nil {
				return 0, nil, nil, err
			}
			err = b.v.WriteSmall(b.file(to, id), "mail/"+b.user+"/"+id, func(w io.Writer) error { _, err := io.Copy(w, r); return err })
			r.Close()
			if err != nil {
				return 0, nil, nil, err
			}
		}
		names[id] = m
		order = append(order, id)
	}
	dst, err := b.load(to)
	if err != nil {
		return 0, nil, nil, err
	}
	at := map[string]int{}
	for i, m := range dst.Mail {
		at[m.ID] = i
	}
	for _, id := range order {
		i, ok := at[id]
		if !ok {
			continue
		}
		dst.Mail[i].Flags = names[id].Flags
		old, new = append(old, names[id].UID), append(new, dst.Mail[i].UID)
	}
	if err := b.save(to, dst); err != nil { // also writes the new names to the disk
		return 0, nil, nil, err
	}
	if move {
		for _, id := range order {
			if err := os.Remove(b.file(from, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return 0, nil, nil, err
			}
		}
		if _, err := b.load(from); err != nil {
			return 0, nil, nil, err
		}
	}
	return dst.Valid, old, new, nil
}

// read gives the whole text of a mail. The size of mail is limited when it arrives.
func (b *box) read(folder, id string) ([]byte, error) {
	r, err := b.spool().Read(b.file(folder, id))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// lost tells whether a mail is not in this folder any more.
func (b *box) lost(folder, id string) bool {
	_, err := os.Stat(b.file(folder, id))
	return errors.Is(err, os.ErrNotExist)
}
