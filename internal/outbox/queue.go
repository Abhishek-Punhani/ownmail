package outbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/auth"
	"ownmail/internal/meter"
	"ownmail/internal/vault"
)

// States of one recipient.
const (
	Waiting = "waiting"
	Sent    = "sent"
	Failed  = "failed"
	Test    = "test" // written and signed, but never sent
)

type Rcpt struct {
	To    string    `json:"to"`
	State string    `json:"state"`
	Why   string    `json:"why,omitempty"`
	How   string    `json:"how,omitempty"` // encryption on the way
	Tries int       `json:"tries"`
	Next  time.Time `json:"next,omitzero"`
	Done  time.Time `json:"done,omitzero"`
}

// Item is one mail with the fate of every copy.
type Item struct {
	ID        string    `json:"id"`
	By        string    `json:"by"` // the key, app or person that sent it
	From      string    `json:"from"`
	Subject   string    `json:"subject"`
	MessageID string    `json:"message_id"`
	Created   time.Time `json:"created"`
	Rcpts     []Rcpt    `json:"recipients"`

	Idem string `json:"idem,omitempty"` // the caller's own number for this request
	Sum  string `json:"sum,omitempty"`  // what they asked for, to notice a reused number
	Size int64  `json:"size"`
}

func (i *Item) clone() *Item {
	c := *i
	c.Rcpts = slices.Clone(i.Rcpts)
	return &c
}

func (i *Item) waiting() bool {
	return slices.ContainsFunc(i.Rcpts, func(r Rcpt) bool { return r.State == Waiting })
}

// Who is asking, and what they may do.
type Who struct {
	Name  string
	Test  bool
	Daily int // recipients in 24 hours
}

var (
	ErrOff     = errors.New("sending is switched off; start the server with -send or -relay")
	ErrLimit   = errors.New("the daily limit of this key is reached")
	ErrReused  = errors.New("this Idempotency-Key was used for a different mail")
	ErrUnknown = errors.New("there is no such mail")
)

// The waiting times grow, so that a server in trouble is not hit harder. RFC 5321 asks for
// four to five days before giving up.
var pauses = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour}

const giveUp = 4 * 24 * time.Hour

// Queue keeps outgoing mail. Each mail is three files: the locked message, a mark that says
// "not finished", and the locked state. The state is written last: a mail exists once it
// is there.
type Queue struct {
	Dir    string // the folder that holds "outbox"
	Host   string
	Vault  *vault.Vault
	Client *Client // nil: sending is off, only tests work. Set it before Run; later, call Use
	Sign   func(msg []byte) (string, error)
	Tell   func(event string, data map[string]any) // may be nil
	Allow  func(from string, to []string) error    // may be nil; the firewall for outgoing mail
	Bounce func(i *Item, r Rcpt)                   // may be nil; a copy failed for good

	way     sync.RWMutex // guards Client
	mu      sync.Mutex
	loaded  bool
	items   map[string]*Item // not finished, or from the last day
	blocked map[string]bool
	busy    map[string]bool // "id/number", being sent now
	perHost map[string]int
	wake    chan struct{} // something finished or arrived: look again at once
	wg      sync.WaitGroup
}

func (q *Queue) path(name string) string { return filepath.Join(q.Dir, "outbox", name) }

// Use changes how mail leaves while the queue runs. Mail that is being sent now goes on the
// old way; what waits takes the new one.
func (q *Queue) Use(c *Client) {
	q.way.Lock()
	q.Client = c
	q.way.Unlock()
	q.nudge()
}

// Way is how mail leaves now; nil if sending is off.
func (q *Queue) Way() *Client {
	q.way.RLock()
	defer q.way.RUnlock()
	return q.Client
}

// load reads what is unfinished or recent. The caller holds the lock.
func (q *Queue) load() error {
	if !q.Vault.IsOpen() {
		q.loaded, q.items, q.blocked = false, nil, nil // nothing readable stays behind
		return vault.ErrClosed
	}
	if q.loaded {
		return nil
	}
	if err := os.MkdirAll(q.path(""), 0o700); err != nil {
		return err
	}
	es, err := os.ReadDir(q.path(""))
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, e := range es {
		have[e.Name()] = true
	}
	items := map[string]*Item{}
	since := time.Now().UTC().Add(-24 * time.Hour).Format(stampForm)
	for name := range have {
		id, kind, _ := strings.Cut(name, ".")
		switch {
		case !idForm.MatchString(id):
		case kind != "json" && !have[id+".json"]: // a crash before "accepted"
			os.Remove(q.path(name))
		case kind == "wait" || kind == "json" && id > since:
			i, err := q.read(id)
			if err != nil { // one damaged file must not stop the others
				slog.Error("cannot read a sent mail", "id", id, "why", err)
				continue
			}
			items[id] = i
		}
	}
	b, err := q.Vault.ReadSmall(q.path("blocked"), "out/blocked")
	if err != nil {
		return err
	}
	q.blocked = map[string]bool{}
	for _, a := range strings.Fields(string(b)) {
		q.blocked[a] = true
	}
	q.items, q.loaded = items, true
	if q.busy == nil {
		q.busy, q.perHost = map[string]bool{}, map[string]int{}
	}
	return nil
}

const stampForm = "20060102T150405"

var idForm = regexp.MustCompile(`^\d{8}T\d{6}-[0-9a-f]{20}$`)

func (q *Queue) read(id string) (*Item, error) {
	if !idForm.MatchString(id) {
		return nil, ErrUnknown
	}
	b, err := q.Vault.ReadSmall(q.path(id+".json"), "out/"+id+"/state")
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, ErrUnknown
	}
	i := &Item{}
	return i, json.Unmarshal(b, i)
}

func (q *Queue) save(i *Item) error {
	return q.Vault.WriteSmall(q.path(i.ID+".json"), "out/"+i.ID+"/state", func(w io.Writer) error { return json.NewEncoder(w).Encode(i) })
}

// prepare checks and writes a mail, without keeping it.
func prepare(m *Mail, host string) (i *Item, msg []byte, rcpts []string, err error) {
	ask, err := json.Marshal(struct {
		*Mail
		Answers string
	}{m, m.InReplyTo})
	if err != nil {
		return nil, nil, nil, err
	}
	h := sha256.Sum256(ask)
	now := time.Now()
	var rnd [10]byte
	rand.Read(rnd[:])
	id := now.UTC().Format(stampForm) + "-" + hex.EncodeToString(rnd[:])
	i = &Item{ID: id, Subject: m.Subject, MessageID: "<" + id + "@" + host + ">", Created: now, Sum: hex.EncodeToString(h[:])}
	msg, i.From, rcpts, err = m.build(i.MessageID, now)
	return i, msg, rcpts, err
}

// Try is Add for the local test server: the same checks, but nothing is stored or sent. sum
// tells whether two requests ask for the same mail.
func Try(m *Mail) (i *Item, sum string, err error) {
	i, _, rcpts, err := prepare(m, "localhost.test")
	if err != nil {
		return nil, "", err
	}
	for _, to := range rcpts {
		i.Rcpts = append(i.Rcpts, Rcpt{To: to, State: Test, Done: i.Created})
	}
	return i, i.Sum, nil
}

// Add accepts a mail. When it returns without an error, the mail survives a crash.
func (q *Queue) Add(m *Mail, by Who, idem string) (*Item, error) {
	if by.Test == false && q.Way() == nil {
		return nil, ErrOff
	}
	i, msg, rcpts, err := prepare(m, q.Host)
	if err != nil {
		return nil, err
	}
	return q.put(i, msg, rcpts, by, idem)
}

func (q *Queue) put(i *Item, msg []byte, rcpts []string, by Who, idem string) (*Item, error) {
	if q.Allow != nil {
		if err := q.Allow(i.From, rcpts); err != nil {
			return nil, ErrInput(err.Error())
		}
	}
	i.By, i.Idem = by.Name, idem
	id, now := i.ID, i.Created

	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.load(); err != nil {
		return nil, err
	}
	used := 0
	for _, old := range q.items {
		if old.By != by.Name || now.Sub(old.Created) > 24*time.Hour {
			continue
		}
		if idem != "" && old.Idem == idem { // the caller did not hear our first answer
			if old.Sum != i.Sum {
				return nil, ErrReused
			}
			return old.clone(), nil
		}
		used += len(old.Rcpts)
	}
	if by.Daily > 0 && used+len(rcpts) > by.Daily {
		return nil, ErrLimit
	}
	seal, err := q.Sign(msg)
	if err != nil {
		return nil, err
	}
	msg = append([]byte(seal), msg...)
	i.Size = int64(len(msg))
	var failed []Rcpt
	for _, to := range rcpts {
		r := Rcpt{To: to, State: Waiting, Next: now}
		if by.Test {
			r = Rcpt{To: to, State: Test, Done: now}
		} else if q.blocked[strings.ToLower(to)] {
			r = Rcpt{To: to, State: Failed, Done: now, Why: "this address is on the blocked list"}
			failed = append(failed, r)
		}
		i.Rcpts = append(i.Rcpts, r)
	}
	if err := q.Vault.WriteSmall(q.path(id+".eml"), "out/"+id, func(w io.Writer) error { _, err := w.Write(msg); return err }); err != nil {
		return nil, err
	}
	if i.waiting() {
		if err := vault.Replace(q.path(id+".wait"), func(io.Writer) error { return nil }); err != nil {
			return nil, err
		}
	}
	if err := q.save(i); err != nil {
		return nil, err
	}
	q.items[id] = i
	for _, r := range failed {
		q.bounce(i, r)
	}
	q.nudge()
	return i.clone(), nil
}

func (q *Queue) bounce(i *Item, r Rcpt) {
	if q.Bounce != nil {
		q.Bounce(i, r)
	}
}

func (q *Queue) nudge() {
	select {
	case q.wake <- struct{}{}:
	default: // nobody listens, or a nudge is waiting already
	}
}

// Step starts everything that is due. Run calls it again and again.
func (q *Queue) Step(ctx context.Context) {
	q.mu.Lock()
	defer q.mu.Unlock()
	way := q.Way()
	if q.load() != nil || way == nil {
		return
	}
	now := time.Now()
	for id, i := range q.items {
		if !i.waiting() {
			if now.Sub(i.Created) > 25*time.Hour {
				delete(q.items, id)
			}
			continue
		}
		for n := range i.Rcpts {
			r := &i.Rcpts[n]
			key := fmt.Sprintf("%s/%d", id, n)
			host := strings.ToLower(r.To[strings.LastIndexByte(r.To, '@')+1:])
			// Few connections at a time: many at once look like a spammer.
			if r.State != Waiting || q.busy[key] || r.Next.After(now) || len(q.busy) >= 20 || q.perHost[host] >= 2 {
				continue
			}
			q.busy[key] = true
			q.perHost[host]++
			from, to, size := i.From, r.To, i.Size
			q.wg.Go(func() {
				how, err := q.deliver(ctx, way, id, from, to, size)
				q.done(ctx, i, n, key, host, how, err)
			})
		}
	}
}

func (q *Queue) deliver(ctx context.Context, way *Client, id, from, to string, size int64) (how string, err error) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("sending crashed", "id", id, "why", p)
			err = errors.New("our own mistake while sending")
		}
	}()
	return way.Deliver(ctx, from, to, size, func() (io.ReadCloser, error) { return q.Text(id) })
}

func (q *Queue) done(ctx context.Context, i *Item, n int, key, host, how string, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	defer q.nudge()
	delete(q.busy, key)
	if q.perHost[host]--; q.perHost[host] <= 0 {
		delete(q.perHost, host)
	}
	// The vault may have been closed and opened meanwhile; then the queue has a newer copy.
	if now := q.items[i.ID]; now != nil {
		i = now
	}
	r, now := &i.Rcpts[n], time.Now()
	if err != nil && (ctx.Err() != nil || !q.Vault.IsOpen()) {
		return // we stopped, not they; try again after the next start
	}
	r.Tries++
	switch {
	case err == nil:
		r.State, r.How, r.Why, r.Done, r.Next = Sent, how, "", now, time.Time{}
	case permanent(err) || now.Sub(i.Created) > giveUp:
		r.State, r.Why, r.Done, r.Next = Failed, err.Error(), now, time.Time{}
		var no *Refused
		// "No such person" (5.1.x). Writing there again and again is what spammers do.
		if errors.As(err, &no) && no.AtTo && strings.HasPrefix(no.Text, "5.1.") {
			if err := q.block(r.To); err != nil && err != vault.ErrClosed {
				slog.Error("cannot block an address", "why", err)
			}
		}
	default:
		r.Why = err.Error()
		r.Next = now.Add(pauses[min(r.Tries-1, len(pauses)-1)])
	}
	if r.State == Failed { // before saving: after a crash a notice may come twice, but not never
		q.bounce(i, *r)
	}
	slog.Info("mail sent or tried", "id", i.ID, "state", r.State, "try", r.Tries) // no names in the log
	if err := q.save(i); err != nil {
		slog.Error("cannot save the state", "id", i.ID, "why", err)
		return
	}
	meter.Add("ownmail.mail.deliveries", "state", r.State)
	if !i.waiting() {
		os.Remove(q.path(i.ID + ".wait"))
	}
	if q.Tell != nil && r.State != Waiting {
		q.Tell("mail."+r.State, map[string]any{"id": i.ID, "by": i.By, "recipient_number": n + 1, "tries": r.Tries})
	}
}

func (q *Queue) block(addr string) error {
	if err := q.load(); err != nil {
		return err
	}
	q.blocked[strings.ToLower(addr)] = true
	return q.keepBlocked()
}

func (q *Queue) keepBlocked() error {
	var l []string
	for a := range q.blocked {
		l = append(l, a)
	}
	slices.Sort(l)
	return q.Vault.WriteSmall(q.path("blocked"), "out/blocked", func(w io.Writer) error {
		_, err := io.WriteString(w, strings.Join(l, "\n"))
		return err
	})
}

// Block stops all future mail to an address; Unblock allows it again.
func (q *Queue) Block(addr string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.block(addr)
}

func (q *Queue) Unblock(addr string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.load(); err != nil {
		return err
	}
	delete(q.blocked, strings.ToLower(addr))
	return q.keepBlocked()
}

func (q *Queue) Blocked() ([]string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.load(); err != nil {
		return nil, err
	}
	var l []string
	for a := range q.blocked {
		l = append(l, a)
	}
	slices.Sort(l)
	return l, nil
}

// Get returns one mail's state.
func (q *Queue) Get(id string) (*Item, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.load(); err != nil {
		return nil, err
	}
	if i := q.items[id]; i != nil {
		return i.clone(), nil
	}
	return q.read(id)
}

// Text opens the message as it is sent.
func (q *Queue) Text(id string) (io.ReadCloser, error) {
	if !idForm.MatchString(id) {
		return nil, ErrUnknown
	}
	b, err := q.Vault.ReadSmall(q.path(id+".eml"), "out/"+id)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: the message file is gone", ErrNever)
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

// List returns mail newest first, at most max (0: all).
func (q *Queue) List(max int) ([]*Item, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := q.load(); err != nil {
		return nil, err
	}
	es, err := os.ReadDir(q.path(""))
	if err != nil {
		return nil, err
	}
	var out []*Item
	for _, e := range slices.Backward(es) {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !idForm.MatchString(id) {
			continue
		}
		i := q.items[id]
		if i == nil {
			if i, err = q.read(id); err != nil {
				slog.Error("cannot read a sent mail", "id", id, "why", err)
				continue
			}
		}
		if out = append(out, i.clone()); len(out) == max {
			break
		}
	}
	return out, nil
}

// Run sends until ctx ends, and then waits for what is under way.
func (q *Queue) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	wake := make(chan struct{}, 1)
	q.mu.Lock()
	q.wake = wake
	q.mu.Unlock()
	for ctx.Err() == nil {
		q.Step(ctx)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-wake:
		}
	}
	q.wg.Wait()
}

// SignWith gives a Sign function that reads the locked key when it is needed, and makes one
// the first time.
func SignWith(dir, domain string, v *vault.Vault) (sign func([]byte) (string, error), record func() (string, string, error)) {
	var mu sync.Mutex
	get := func() (*auth.Signer, error) {
		mu.Lock()
		defer mu.Unlock()
		p := filepath.Join(dir, "dkim.key")
		b, err := v.ReadSmall(p, "dkim")
		if err != nil {
			return nil, err
		}
		if len(b) == 0 {
			if b, err = auth.NewSignerKey(); err != nil {
				return nil, err
			}
			if err := v.WriteSmall(p, "dkim", func(w io.Writer) error { _, err := w.Write(b); return err }); err != nil {
				return nil, err
			}
		}
		return auth.NewSigner(domain, "ownmail1", b)
	}
	return func(m []byte) (string, error) {
			s, err := get()
			if err != nil {
				return "", err
			}
			return s.Sign(m, time.Now())
		}, func() (string, string, error) {
			s, err := get()
			if err != nil {
				return "", "", err
			}
			return s.Record()
		}
}
