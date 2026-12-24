package imap

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/content"
	"ownmail/internal/device"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

// Mailbox is what the web page uses. It works on the same folders, numbers and locks as
// the mail apps, and it has the key of this one mailbox only.
type Mailbox struct {
	b     *box
	mu    sync.Mutex
	lines map[string]*Line // what was read already; it never changes
}

func (s *Server) Mailbox(d *device.Session) *Mailbox {
	return &Mailbox{b: &box{root: s.Dir, user: d.User, v: d.Vault, sift: s.Sift, lock: s.locks.of(d.User)}, lines: map[string]*Line{}}
}

var (
	ErrFolder = errors.New("there is no such folder")
	ErrGone   = errors.New("this mail is not here any more")
)

const maxLines = 20000

var gaps = regexp.MustCompile(`[ \t]*\n([ \t]*\n){2,}`) // left over from HTML

type Folder struct {
	Name   string `json:"name"`
	All    int    `json:"all"`
	Unread int    `json:"unread"`
}

// Line is a mail in a list.
type Line struct {
	UID     uint32 `json:"uid"`
	Date    int64  `json:"date"`
	Name    string `json:"name"`
	From    string `json:"from"`
	To      string `json:"to"`
	Subject string `json:"subject"`
	Snippet string `json:"snippet"`
	Mark    string `json:"mark"` // verified, suspicious or ""
	Kind    string `json:"kind"`
	Files   bool   `json:"files"`
	Seen    bool   `json:"seen"`
	Star    bool   `json:"star"`
	Thread  string `json:"thread"` // the same for mails of one conversation

	id   string
	refs []string
}

type Link struct {
	Shown string `json:"shown"`
	URL   string `json:"url"`
}

type Attached struct {
	Name string `json:"name"`
	Size int    `json:"size"`
}

// Letter is one mail, opened. It holds text only; Page gives the design, cleaned.
type Letter struct {
	Line
	Cc       string     `json:"cc"`
	Reply    string     `json:"reply"` // where an answer goes
	ID       string     `json:"-"`
	Refs     []string   `json:"-"` // the mails before it
	Proof    string     `json:"proof"`
	Remarks  []string   `json:"remarks"`
	Text     string     `json:"text"`
	Hidden   bool       `json:"hidden"`   // it holds text that people cannot see
	HTML     bool       `json:"html"`     // it has a design, too
	Pictures bool       `json:"pictures"` // the design wants pictures from elsewhere
	Careful  bool       `json:"careful"`  // show the text first, and no links to click
	Cut      bool       `json:"cut"`
	Links    []Link     `json:"links"`
	Attached []Attached `json:"attached"`
}

func (m *Mailbox) Folders() (out []Folder, err error) {
	for _, f := range folders {
		x, err := m.b.open(f.dir)
		if err != nil {
			return nil, err
		}
		n := Folder{Name: f.name, All: len(x.Mail)}
		for i := range x.Mail {
			if !x.Mail[i].has(`\Seen`) {
				n.Unread++
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func decoded(s string) string {
	if d, err := words.DecodeHeader(s); err == nil {
		s = d
	}
	return tidy(s)
}

// tidy removes characters that change how the text around them looks.
func tidy(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r < ' ' || r >= 0x7f && r < 0xa0 || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0xfeff:
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func person(v string) (name, addr string) {
	if l := addresses(v); len(l) > 0 {
		addr = l[0].box
		if l[0].host != "" {
			addr += "@" + l[0].host
		}
		return clip(decoded(l[0].name), 100), clip(tidy(addr), 254)
	}
	return "", ""
}

func people(v string) string {
	var out []string
	for _, a := range addresses(v) {
		s := a.box
		if a.host != "" {
			s += "@" + a.host
		}
		out = append(out, s)
	}
	return clip(tidy(strings.Join(out, ", ")), 1000)
}

func describe(p *part, m *content.Message) *Line {
	l := &Line{Subject: clip(decoded(p.get("Subject")), 300), To: people(p.get("To")), Kind: clip(tidy(p.get("X-Ownmail-Kind")), 20), Files: len(m.Files) > 0}
	l.Name, l.From = person(p.get("From"))
	l.Snippet = clip(strings.Join(strings.Fields(tidy(clip(m.Text, 600))), " "), 160)
	// The first one is ours: copies in the message itself were removed when it came.
	switch s := p.get("X-Ownmail-Sender"); {
	case strings.HasPrefix(s, "verified "):
		l.Mark = "verified"
	case strings.HasPrefix(s, "suspicious"):
		l.Mark = "suspicious"
	}
	l.tie(p)
	return l
}

// line describes one mail. It gives the text, too, if it had to be read.
func (m *Mailbox) line(folder string, x Mail) (l Line, text string, err error) {
	m.mu.Lock()
	have := m.lines[x.ID]
	m.mu.Unlock()
	if have == nil {
		raw, err := m.b.read(folder, x.ID)
		if err != nil {
			return l, "", err
		}
		c := content.Read(bytes.NewReader(raw))
		have, text = describe(parse(raw), c), c.Text
		m.mu.Lock()
		if len(m.lines) >= maxLines {
			clear(m.lines)
		}
		m.lines[x.ID] = have
		m.mu.Unlock()
	}
	l = *have
	l.UID, l.Date, l.Seen, l.Star = x.UID, x.date().Unix(), x.has(`\Seen`), x.has(`\Flagged`)
	return l, text, nil
}

// List gives the newest mail first, below the number before (0: from the top). With words,
// it looks through the mail for them, but only for a while: next tells where to go on.
func (m *Mailbox) List(name string, before uint32, most int, words string) (out []Line, next uint32, err error) {
	dir, ok := folder(name)
	if !ok {
		return nil, 0, ErrFolder
	}
	x, err := m.b.open(dir)
	if err != nil {
		return nil, 0, err
	}
	// By time, not by number: a mail that was moved here gets a new number.
	slices.SortStableFunc(x.Mail, func(a, b Mail) int { return strings.Compare(b.ID, a.ID) })
	if before != 0 {
		i := slices.IndexFunc(x.Mail, func(a Mail) bool { return a.UID == before })
		if i < 0 {
			return nil, 0, ErrGone
		}
		x.Mail = x.Mail[i+1:]
	}
	want := strings.Fields(strings.ToLower(clip(words, 200)))
	end := time.Now().Add(2 * time.Second)
	for i, e := range x.Mail {
		if len(out) >= most || i > 0 && time.Now().After(end) {
			return out, x.Mail[i-1].UID, nil
		}
		l, text, err := m.line(dir, e)
		if err != nil {
			if m.b.lost(dir, e.ID) {
				continue // moved a moment ago
			}
			l = Line{UID: e.UID, Date: e.date().Unix(), Subject: "(This mail is damaged and cannot be opened)", Seen: true}
		} else if len(want) > 0 {
			head := strings.ToLower(strings.Join([]string{l.Name, l.From, l.To, l.Subject}, " "))
			left := slices.DeleteFunc(slices.Clone(want), func(w string) bool { return strings.Contains(head, w) })
			if len(left) > 0 && text == "" {
				raw, err := m.b.read(dir, e.ID)
				if err != nil {
					continue
				}
				text = content.Read(bytes.NewReader(raw)).Text
			}
			text = strings.ToLower(text)
			if slices.ContainsFunc(left, func(w string) bool { return !strings.Contains(text, w) }) {
				continue
			}
		}
		out = append(out, l)
	}
	return out, 0, nil
}

func (m *Mailbox) find(name string, uid uint32) (dir string, e Mail, raw []byte, err error) {
	dir, ok := folder(name)
	if !ok {
		return "", e, nil, ErrFolder
	}
	x, err := m.b.open(dir)
	if err != nil {
		return "", e, nil, err
	}
	i := slices.IndexFunc(x.Mail, func(a Mail) bool { return a.UID == uid })
	if i < 0 {
		return "", e, nil, ErrGone
	}
	raw, err = m.b.read(dir, x.Mail[i].ID)
	return dir, x.Mail[i], raw, err
}

func (m *Mailbox) Get(name string, uid uint32) (*Letter, error) {
	_, e, raw, err := m.find(name, uid)
	if err != nil {
		return nil, err
	}
	p := parse(raw)
	l := m.letter(p, raw)
	l.UID, l.Date, l.Seen, l.Star = e.UID, e.date().Unix(), e.has(`\Seen`), e.has(`\Flagged`)
	l.HTML, l.Careful = p.hasPage(), l.careful(name)
	if l.HTML {
		_, l.Pictures = page(p, content.Look{})
	}
	return l, nil
}

func (m *Mailbox) letter(p *part, raw []byte) *Letter {
	c := content.Read(bytes.NewReader(raw))
	l := &Letter{Line: *describe(p, c), Cc: people(p.get("Cc")), Text: strings.Trim(gaps.ReplaceAllString(tidy(p.reading()), "\n\n"), "\n"), Hidden: strings.TrimSpace(c.Hidden) != "",
		Cut: c.Truncated || c.Broken, Proof: clip(tidy(p.get("X-Ownmail-Sender")), 300)}
	if _, l.Reply = person(p.get("Reply-To")); l.Reply == "" {
		l.Reply = l.From
	}
	l.ID, l.Refs = l.id, l.refs
	for _, f := range fields(p.head) {
		if strings.EqualFold(f.name, "X-Ownmail-Content") {
			l.Remarks = append(l.Remarks, clip(tidy(f.value()), 300))
		}
	}
	for _, a := range c.Links {
		if len(l.Links) == 100 {
			break
		}
		l.Links = append(l.Links, Link{clip(strings.TrimSpace(tidy(a.Shown)), 200), clip(tidy(a.URL), 2000)})
	}
	for _, f := range attached(p) {
		l.Attached = append(l.Attached, Attached{f.name(), len(f.data())})
	}
	return l
}

// File gives an attachment, as it was sent.
func (m *Mailbox) File(name string, uid uint32, n int) (string, []byte, error) {
	_, _, raw, err := m.find(name, uid)
	if err != nil {
		return "", nil, err
	}
	l := attached(parse(raw))
	if n < 0 || n >= len(l) {
		return "", nil, ErrGone
	}
	return l[n].name(), l[n].data(), nil
}

// attached lists the parts that are files, not the text that is shown.
func attached(p *part) (out []*part) {
	for _, k := range p.kids {
		out = append(out, attached(k)...)
	}
	if len(p.kids) > 0 {
		return out
	}
	d, params, _ := mime.ParseMediaType(p.get("Content-Disposition"))
	if d == "attachment" || params["filename"] != "" || p.params["name"] != "" || p.typ != "text" {
		out = append(out, p)
	}
	return out
}

func (p *part) name() string {
	_, params, _ := mime.ParseMediaType(p.get("Content-Disposition"))
	n := params["filename"]
	if n == "" {
		n = p.params["name"]
	}
	n = strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, decoded(n))
	if n = strings.Trim(n, ". "); n == "" {
		n = "unnamed"
		if p.msg != nil {
			n = "mail.eml"
		}
	}
	return clip(n, 150)
}

func (p *part) data() []byte {
	var r io.Reader = bytes.NewReader(p.body)
	switch strings.ToLower(p.get("Content-Transfer-Encoding")) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, r) // ignores line breaks
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	b, _ := io.ReadAll(r) // a broken file is given as far as it goes
	return b
}

func set(uids []uint32) map[uint32]bool {
	s := map[uint32]bool{}
	for _, u := range uids {
		s[u] = true
	}
	return s
}

// Mark sets or removes "read" or "star".
func (m *Mailbox) Mark(name string, uids []uint32, what string, on bool) error {
	dir, ok := folder(name)
	flag := map[string]string{"seen": `\Seen`, "star": `\Flagged`}[what]
	if !ok || flag == "" {
		return ErrFolder
	}
	_, err := m.b.flag(dir, set(uids), func(f []string) []string {
		f = slices.DeleteFunc(f, func(s string) bool { return strings.EqualFold(s, flag) })
		if on {
			f = append(f, flag)
		}
		return f
	})
	return err
}

// Move answers with the new numbers, so that a move can be taken back.
func (m *Mailbox) Move(from, to string, uids []uint32) ([]uint32, error) {
	a, ok := folder(from)
	b, ok2 := folder(to)
	if !ok || !ok2 || a == b {
		return nil, ErrFolder
	}
	_, _, now, err := m.b.transfer(a, b, set(uids), true)
	return now, err
}

// Erase deletes for good. Only what is in the trash or in Spam can go this way.
func (m *Mailbox) Erase(name string, uids []uint32) error {
	dir, ok := folder(name)
	if !ok || dir != "trash" && dir != spool.Spam {
		return ErrFolder
	}
	if _, err := m.b.flag(dir, set(uids), func(f []string) []string { return append(f, `\Deleted`) }); err != nil {
		return err
	}
	return m.b.expunge(dir, set(uids))
}

// Keep stores a copy of a mail that was sent.
func (m *Mailbox) Keep(text io.Reader) error {
	_, _, err := m.b.add("sent", text, []string{`\Seen`}, time.Now())
	return err
}

// Owner is the mailbox for the owner's own commands, while the vault is open.
func (s *Server) Owner(user string, v *vault.Vault) *Mailbox {
	return &Mailbox{b: &box{root: s.Dir, user: user, v: v, sift: s.Sift, lock: s.locks.of(user)}, lines: map[string]*Line{}}
}

// Old is a mail from another system.
type Old struct {
	Folder string // as mail apps call it
	Seen   bool
	At     time.Time
	Text   []byte
}

// Import takes mail from another system. Each gets a name that depends on its content, so
// importing the same file again, for example after a crash, brings nothing twice. It teaches
// the spam filter nothing: the decisions of another system are not yours.
func (m *Mailbox) Import(next func() (*Old, error)) (n, twice int, err error) {
	have := map[string]bool{}
	for _, f := range folders {
		x, err := m.b.open(f.dir)
		if err != nil {
			return 0, 0, err
		}
		for _, e := range x.Mail {
			have[e.ID] = true
		}
	}
	seen := map[string]map[string]bool{}
	defer func() {
		m.b.lock.Lock()
		defer m.b.lock.Unlock()
		for dir, ids := range seen {
			x, e := m.b.load(dir)
			for i := range x.Mail {
				if ids[x.Mail[i].ID] {
					x.Mail[i].Flags = []string{`\Seen`}
				}
			}
			if e == nil {
				e = m.b.save(dir, x)
			}
			if err == nil {
				err = e
			}
		}
	}()
	for {
		o, err := next()
		if err == io.EOF {
			return n, twice, nil
		} else if err != nil {
			return n, twice, err
		}
		dir, ok := folder(o.Folder)
		if !ok {
			return n, twice, ErrFolder
		}
		sum := sha256.Sum256(o.Text)
		id := o.At.UTC().Format(spool.IDForm) + "-" + hex.EncodeToString(sum[:8])
		if have[id] {
			twice++
			continue
		}
		m.b.lock.Lock()
		err = m.b.spool().Put(m.b.user, dir, id, bytes.NewReader(o.Text))
		m.b.lock.Unlock()
		if err != nil {
			return n, twice, err
		}
		have[id] = true
		n++
		if o.Seen {
			if seen[dir] == nil {
				seen[dir] = map[string]bool{}
			}
			seen[dir][id] = true
		}
	}
}
