// Package agents works out what each AI app achieved: which of its mails were answered,
// and what the answers say.
package agents

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/access"
	"ownmail/internal/content"
	"ownmail/internal/gate"
	"ownmail/internal/outbox"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

// What an answer means.
const (
	Lead  = "lead"  // wants to know more, or to buy
	No    = "no"    // not interested
	Stop  = "stop"  // wants no more mail
	Away  = "away"  // written by a machine: out of office, or not delivered
	Other = "other" // cannot tell
)

var Kinds = []string{Lead, No, Stop, Away, Other}

type Desk struct {
	Dir   string
	Vault *vault.Vault
	Book  *access.Book
	Queue *outbox.Queue
	Gate  *gate.Gate

	Tell func(event string, data map[string]any) // may be nil

	mu   sync.Mutex
	seen map[string]*seen // what was read already; gone when the server ends
}

type seen struct {
	refs          []string
	from, subject string
	kind          string
	at            time.Time
}

// notes are what a person told us.
type notes struct {
	Kinds map[string]string  `json:"kinds"` // answer: what it really means
	Value map[string]float64 `json:"value"` // answer: what the sale was worth
	Cost  map[string]float64 `json:"cost"`  // app: what it has cost so far
	Freed map[string]bool    `json:"freed"` // answers whose sender may be written to again
	Told  map[string]bool    `json:"told"`  // answers that were announced
}

type Reply struct {
	ID      string    `json:"id"`
	From    string    `json:"from"`
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	ByHand  bool      `json:"by_hand"`
	Value   float64   `json:"value"`
}

type Report struct {
	App       string  `json:"app"`
	Mailbox   string  `json:"mailbox"`
	Drafts    bool    `json:"drafts"`
	Paused    bool    `json:"paused"`
	Written   int     `json:"written"` // drafts, whatever became of them
	Open      int     `json:"open"`    // drafts that wait for a person
	Rejected  int     `json:"rejected"`
	Sent      int     `json:"sent"`      // approved
	Delivered int     `json:"delivered"` // taken by the other server
	Failed    int     `json:"failed"`
	Replied   int     `json:"replied"` // mails that a person answered
	Leads     int     `json:"leads"`
	Won       int     `json:"won"`
	Stops     int     `json:"stops"`
	Reads     int     `json:"reads"`
	Refused   int     `json:"refused"`
	Value     float64 `json:"value"`
	Cost      float64 `json:"cost"`
	Replies   []Reply `json:"replies"`
}

// Reports brings everything together. A mail counts as an answer only if it names one of
// our message numbers, which nobody can guess who did not get the mail.
func (d *Desk) Reports() ([]*Report, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, apps, err := d.Book.List()
	if err != nil {
		return nil, err
	}
	n, err := d.notes()
	if err != nil {
		return nil, err
	}
	items, err := d.Queue.List(1 << 30)
	if err != nil {
		return nil, err
	}
	out, of := []*Report{}, map[string]*Report{}
	for _, a := range apps {
		r := &Report{App: a.Name, Mailbox: a.User, Drafts: a.Draft, Paused: a.Paused, Cost: n.Cost[a.Name], Replies: []Reply{}}
		out, of[a.Name] = append(out, r), r
	}
	if err := d.count(of); err != nil {
		return nil, err
	}
	ds, err := d.Gate.Drafts()
	if err != nil {
		return nil, err
	}
	for _, x := range ds {
		if r := of[x.App]; r != nil {
			r.Open++
		}
	}
	sent := map[string]*outbox.Item{}
	for _, i := range items {
		r := of[i.By]
		if r == nil {
			continue
		}
		sent[i.MessageID] = i
		r.Sent++
		if slices.ContainsFunc(i.Rcpts, func(p outbox.Rcpt) bool { return p.State == outbox.Sent }) {
			r.Delivered++
		} else if !slices.ContainsFunc(i.Rcpts, func(p outbox.Rcpt) bool { return p.State == outbox.Waiting }) {
			r.Failed++
		}
	}
	if len(sent) == 0 {
		return out, nil
	}
	var news []Reply
	var by []string
	answered, leads, won, stopped := map[string]bool{}, map[string]bool{}, map[string]bool{}, []string{}
	for _, a := range apps {
		r := of[a.Name]
		if err := d.read(a.User); err != nil {
			return nil, err
		}
		for id, s := range d.seen {
			box, mailID, _ := strings.Cut(id, "/")
			if box != a.User {
				continue
			}
			k := slices.IndexFunc(s.refs, func(m string) bool { return sent[m] != nil && sent[m].By == a.Name })
			if k < 0 {
				continue
			}
			to := sent[s.refs[k]]
			p := Reply{ID: mailID, From: s.from, Subject: s.subject, At: s.at, Kind: s.kind, Value: n.Value[mailID]}
			if h := n.Kinds[mailID]; h != "" {
				p.Kind, p.ByHand = h, true
			}
			r.Replies = append(r.Replies, p)
			if !n.Told[mailID] {
				news = append(news, p)
				by = append(by, a.Name)
				n.Told[mailID] = true
			}
			if p.Kind == Away {
				continue
			}
			if !answered[to.ID] { // several answers to one mail are one conversation
				answered[to.ID] = true
				r.Replied++
			}
			switch p.Kind {
			case Lead:
				if !leads[to.ID] {
					leads[to.ID] = true
					r.Leads++
				}
				if p.Value > 0 {
					if !won[to.ID] {
						won[to.ID] = true
						r.Won++
					}
					r.Value += p.Value
				}
			case Stop:
				r.Stops++
				// Only the person who got the mail can end it for this address.
				if !n.Freed[mailID] && slices.ContainsFunc(to.Rcpts, func(x outbox.Rcpt) bool { return strings.EqualFold(x.To, s.from) }) {
					stopped = append(stopped, strings.ToLower(s.from))
				}
			}
		}
		slices.SortFunc(r.Replies, func(a, b Reply) int { return b.At.Compare(a.At) })
	}
	if len(news) > 0 {
		if err := d.keep(n); err != nil { // first remembered, so nothing is announced twice
			return nil, err
		}
		for i, p := range news {
			event := "reply.other"
			if p.Kind == Lead {
				event = "reply.lead"
			}
			if d.Tell != nil && p.Kind != Away {
				d.Tell(event, map[string]any{"app": by[i], "id": p.ID, "kind": p.Kind})
			}
		}
	}
	if len(stopped) > 0 {
		have, err := d.Queue.Blocked()
		if err != nil {
			return nil, err
		}
		for _, s := range stopped {
			if !slices.Contains(have, s) {
				if err := d.Queue.Block(s); err != nil {
					return nil, err
				}
				have = append(have, s)
			}
		}
	}
	return out, nil
}

// count reads the log of the apps.
func (d *Desk) count(of map[string]*Report) error {
	f, err := os.Open(filepath.Join(d.Dir, "apps.log"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	in := bufio.NewScanner(f)
	for in.Scan() {
		w := strings.Fields(in.Text())
		if len(w) < 4 || of[w[1]] == nil {
			continue
		}
		r := of[w[1]]
		switch {
		case w[3] == "refused":
			r.Refused++
		case w[2] == "read_mail":
			r.Reads++
		case w[2] == "draft_reply":
			r.Written++
		case w[2] == "draft" && w[3] == "rejected":
			r.Rejected++
		}
	}
	return in.Err()
}

var ids = regexp.MustCompile(`<[^<>\s]{3,250}>`)

// read looks at the mail that is new since the last time. Answers can land in any folder.
func (d *Desk) read(user string) error {
	if d.seen == nil {
		d.seen = map[string]*seen{}
	}
	s := &spool.Spool{Dir: d.Dir, Vault: d.Vault}
	files, err := s.List(user)
	if err != nil {
		return err
	}
	more, err := filepath.Glob(filepath.Join(d.Dir, "mail", user, "*", "*.eml"))
	if err != nil {
		return err
	}
	for _, p := range append(files, more...) {
		id := user + "/" + strings.TrimSuffix(filepath.Base(p), ".eml")
		if d.seen[id] != nil {
			continue
		}
		f, err := s.Read(p)
		if errors.Is(err, vault.ErrClosed) {
			return err
		} else if err != nil {
			continue // moved a moment ago, or damaged
		}
		b, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			continue
		}
		d.seen[id] = look(string(b), filepath.Base(p))
	}
	return nil
}

func look(msg, name string) *seen {
	m := content.Read(strings.NewReader(msg))
	s := &seen{from: m.From, subject: m.Subject, kind: Other}
	if len(name) >= 15 {
		s.at, _ = time.Parse("20060102T150405", name[:15])
	}
	auto := false
	if h, err := mail.ReadMessage(strings.NewReader(msg)); err == nil {
		s.refs = ids.FindAllString(h.Header.Get("In-Reply-To")+" "+h.Header.Get("References"), 100)
		a := strings.ToLower(h.Header.Get("Auto-Submitted"))
		auto = a != "" && a != "no" || h.Header.Get("X-Autoreply") != "" || strings.HasPrefix(strings.ToLower(h.Header.Get("Content-Type")), "multipart/report")
	}
	if auto {
		s.kind = Away
	} else {
		s.kind = Meaning(m.Subject, m.Text)
	}
	return s
}

var (
	away  = regexp.MustCompile(`(?i)\b(out of (the )?office|automatic reply|auto-?reply|on (annual |parental )?leave until|on vacation until|abwesenheits\w*)\b`)
	stop  = regexp.MustCompile(`(?i)\b(unsubscribe|remove me|take me off|stop (emailing|e-mailing|mailing|writing|contacting|sending)|(do not|don'?t|never) (contact|email|e-mail|write( to)?|mail) (me|us)|no more (e-?mails?|messages))\b|^\W*stop\W*$`)
	no    = regexp.MustCompile(`(?i)\b(not interested|no interest|no,? thank(s| you)|not (a fit|for us|right now|at this time)|we('ll| will)? pass|already have (a|one|someone)|too expensive|decided against|don'?t need)\b`)
	lead  = regexp.MustCompile(`(?i)\b(interested|sounds (good|great)|tell me more|more (details|information|info)|how much|price|pricing|quote|cost|demo|book a|schedule|call me|let'?s (talk|meet|do it|go)|we('d| would)? (like|love) to|i('d| would) (like|love) to|(want|ready) to (buy|order|try)|send (me|us|over)|sign (me|us) up|go ahead|i'?ll take|we'?ll take)\b`)
	quote = regexp.MustCompile(`(?im)^(on .{5,200}wrote:|am .{5,200}schrieb.*:|-{2,} ?original message ?-{2,}|_{8,}|from: .+)\s*$`)
)

// Meaning sorts an answer by its words. It looks only at what the person wrote, not at our
// own text below it. The order matters: a wish to be left alone wins over everything.
func Meaning(subject, text string) string {
	if at := quote.FindStringIndex(text); at != nil {
		text = text[:at[0]]
	}
	var own []string
	for l := range strings.SplitSeq(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), ">") {
			own = append(own, l)
		}
	}
	text = strings.ReplaceAll(strings.TrimSpace(strings.Join(own, "\n")), "’", "'")
	switch {
	case away.MatchString(subject + "\n" + text):
		return Away
	case stop.MatchString(text):
		return Stop
	case no.MatchString(text):
		return No
	case lead.MatchString(text):
		return Lead
	}
	return Other
}

func (d *Desk) path() string { return filepath.Join(d.Dir, "agents") }

func (d *Desk) notes() (n notes, err error) {
	b, err := d.Vault.ReadSmall(d.path(), "agents")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return n, err
	}
	if len(b) > 0 {
		err = json.Unmarshal(b, &n)
	} else {
		err = nil
	}
	if n.Kinds == nil {
		n.Kinds = map[string]string{}
	}
	if n.Value == nil {
		n.Value = map[string]float64{}
	}
	if n.Cost == nil {
		n.Cost = map[string]float64{}
	}
	if n.Told == nil {
		n.Told = map[string]bool{}
	}
	if n.Freed == nil {
		n.Freed = map[string]bool{}
	}
	return n, err
}

func (d *Desk) change(do func(*notes)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	n, err := d.notes()
	if err != nil {
		return err
	}
	do(&n)
	return d.keep(n)
}

func (d *Desk) keep(n notes) error {
	return d.Vault.WriteSmall(d.path(), "agents", func(w io.Writer) error { return json.NewEncoder(w).Encode(n) })
}

const most = 1e9

// Judge records what a person says about an answer.
func (d *Desk) Judge(reply, kind string, value float64) error {
	if !slices.Contains(Kinds, kind) || !(value >= 0 && value <= most) || value > 0 && kind != Lead {
		return errors.New("this does not fit together")
	}
	d.mu.Lock()
	var s *seen
	for id, x := range d.seen {
		if strings.HasSuffix(id, "/"+reply) {
			s = x
		}
	}
	d.mu.Unlock()
	if s == nil {
		return errors.New("there is no such answer")
	}
	was := s.kind
	err := d.change(func(n *notes) {
		if h := n.Kinds[reply]; h != "" {
			was = h
		}
		n.Kinds[reply], n.Freed[reply] = kind, kind != Stop
		delete(n.Value, reply)
		if value > 0 {
			n.Value[reply] = value
		}
	})
	if err == nil && was == Stop && kind != Stop { // it was our mistake, so we undo our block
		err = d.Queue.Unblock(strings.ToLower(s.from))
	}
	return err
}

func (d *Desk) SetCost(app string, cost float64) error {
	if !(cost >= 0 && cost <= most) {
		return errors.New("this is not a possible cost")
	}
	_, apps, err := d.Book.List()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(apps, func(a access.App) bool { return a.Name == app }) {
		return errors.New("there is no such app")
	}
	return d.change(func(n *notes) { n.Cost[app] = cost })
}

// Own is what an app may know about itself: numbers, no names.
func (d *Desk) Own(app string) (any, error) {
	l, err := d.Reports()
	if err != nil {
		return nil, err
	}
	for _, r := range l {
		if r.App == app {
			return map[string]int{"written": r.Written, "waiting_for_approval": r.Open, "rejected": r.Rejected, "sent": r.Sent, "delivered": r.Delivered, "failed": r.Failed, "replied": r.Replied, "leads": r.Leads}, nil
		}
	}
	return nil, errors.New("no such app")
}
