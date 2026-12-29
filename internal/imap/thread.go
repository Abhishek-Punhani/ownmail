package imap

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A conversation is held together by numbers: every mail has a Message-ID, and an answer
// names those of the mails before it. Anybody can write such numbers, so the subject has to
// match as well, and every mail in a conversation keeps its own sender check.

var (
	idForm  = regexp.MustCompile(`<[^<>\s]{3,250}>`)
	answers = regexp.MustCompile(`(?i)^\s*((re|fw|fwd|aw|wg|sv|antw|tr|rv)(\[\d+\])?\s*:\s*)+`)
)

const maxRefs = 100

// about is the subject without "Re:" and the like.
func about(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(answers.ReplaceAllString(s, "")), " "))
}

// links reads the number of a mail and those it answers, the first of the conversation first.
func links(p *part) (id string, refs []string) {
	id = idForm.FindString(p.get("Message-ID"))
	refs = idForm.FindAllString(p.get("References"), maxRefs)
	if a := idForm.FindString(p.get("In-Reply-To")); a != "" && !slices.Contains(refs, a) {
		refs = append(refs, a)
	}
	return id, refs
}

func (l *Line) tie(p *part) {
	l.id, l.refs = links(p)
	root := l.id
	if len(l.refs) > 0 {
		root = l.refs[0]
	}
	if root == "" {
		return
	}
	h := sha256.Sum256([]byte(root + "\x00" + about(l.Subject)))
	l.Thread = hex.EncodeToString(h[:8])
}

// Placed is a mail of a conversation, which may lie in another folder.
type Placed struct {
	Line
	Folder string `json:"folder"`
}

// talks are the folders that conversations are gathered from. What the filter put aside
// stays aside: a forged answer must not slip into a real conversation.
var talks = []string{"INBOX", "Sent", "Archive"}

// Talk gives the conversation of a mail, the oldest first. It looks for a short while only;
// in a very big mailbox older mails may be missing.
func (m *Mailbox) Talk(name string, uid uint32) ([]Placed, error) {
	type item struct {
		Placed
		at string
	}
	var all []item
	var start *item
	end := time.Now().Add(2 * time.Second)
	for _, f := range talks {
		dir, _ := folder(f)
		x, err := m.b.open(dir)
		if err != nil {
			return nil, err
		}
		slices.SortStableFunc(x.Mail, func(a, b Mail) int { return strings.Compare(b.ID, a.ID) })
		for _, e := range x.Mail {
			wanted := strings.EqualFold(f, name) && e.UID == uid
			if !wanted && time.Now().After(end) {
				continue
			}
			l, _, err := m.line(dir, e)
			if err != nil {
				continue // damaged, or moved a moment ago
			}
			all = append(all, item{Placed{l, f}, e.ID})
			if wanted {
				c := all[len(all)-1]
				start = &c
			}
		}
	}
	if start == nil {
		return nil, nil // a folder without conversations
	}
	subject := about(start.Subject)
	known := map[string]bool{}
	learn := func(l *Line) {
		if l.id != "" {
			known[l.id] = true
		}
		for _, r := range l.refs {
			known[r] = true
		}
	}
	learn(&start.Line)
	in := []item{*start} // the names of mails begin with their time, so they sort by age
	rest := slices.DeleteFunc(all, func(a item) bool {
		return a.Folder == start.Folder && a.UID == start.UID || about(a.Subject) != subject
	})
	for more := true; more && len(in) < 200; {
		more = false
		rest = slices.DeleteFunc(rest, func(a item) bool {
			if !known[a.id] && !slices.ContainsFunc(a.refs, func(r string) bool { return known[r] }) || len(in) >= 200 {
				return false
			}
			learn(&a.Line)
			in, more = append(in, a), true
			return true
		})
	}
	slices.SortStableFunc(in, func(a, b item) int { return strings.Compare(a.at, b.at) })
	out := make([]Placed, len(in))
	for i := range in {
		out[i] = in[i].Placed
	}
	return out, nil
}
