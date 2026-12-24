// Package hooks tells other programs what happened, by calling a web address. Requests are
// signed as in the Standard Webhooks specification, so its libraries can check them.
package hooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ownmail/internal/meter"
	"ownmail/internal/outbox"
	"ownmail/internal/vault"
)

// Events and what they mean to a person.
var Events = map[string]string{
	"mail.sent":     "A mail was delivered",
	"mail.failed":   "A mail could not be delivered",
	"draft.waiting": "An AI agent wrote a reply that waits for your approval",
	"reply.lead":    "Somebody answered an agent and sounds interested",
	"reply.other":   "Somebody answered an agent",
	"test":          "This is a test",

	"vault.opened":   "The vault was opened",
	"vault.closed":   "The vault was closed",
	"device.added":   "A device got access to a mailbox",
	"device.removed": "A device was signed out for good",
	"device.refused": "Somebody tried to sign in with a wrong password",
	"sso.refused":    "Somebody without a linked mailbox tried to sign in",
	"app.added":      "An AI app got access to a mailbox",
	"app.removed":    "An AI app lost its access",
}

type Hook struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`
	Secret []byte   `json:"secret"`
	Events []string `json:"events"`          // empty: all
	Slack  bool     `json:"slack,omitempty"` // written by older versions; now Form
	Form   string   `json:"form,omitempty"`  // what the receiver understands; empty: our own signed form
	Token  string   `json:"token,omitempty"`
	Local  bool     `json:"local"` // may point into this network; only the owner can say so
}

type job struct {
	ID    string    `json:"id"`
	Hook  string    `json:"hook"`
	Type  string    `json:"type"`
	Body  []byte    `json:"body"`
	At    time.Time `json:"at"`
	Next  time.Time `json:"next"`
	Tries int       `json:"tries"`
	Why   string    `json:"why"`
}

type Sender struct {
	Dir   string
	Vault *vault.Vault
	Host  string // how other systems call this server

	mu   sync.Mutex
	last map[string]time.Time // of events that a stranger can cause
	busy map[string]bool      // one request at a time for each hook
	wake chan struct{}
	once sync.Once
}

// Forms says which services we can speak to, and whether they need a token.
var Forms = map[string]bool{"slack": false, "teams": false, "pagerduty": true, "splunk": true, "elastic": true}

const pagerDuty = "https://events.pagerduty.com/v2/enqueue"

// urgent events wake somebody up; the others only inform.
var urgent = map[string]string{"mail.failed": "error", "device.refused": "warning", "sso.refused": "warning"}

// shape writes an event as the receiver wants it.
func (h *Hook) shape(id, event, host string, now time.Time, data map[string]any) any {
	text := "ownmail: " + Events[event] + "."
	all := map[string]any{"type": event, "timestamp": now.Format(time.RFC3339Nano), "data": data}
	switch h.Form {
	case "slack":
		return map[string]string{"text": text}
	case "teams":
		return map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.3",
				"body": []any{map[string]any{"type": "TextBlock", "text": text, "wrap": true}}}}}}
	case "pagerduty":
		level := urgent[event]
		if level == "" {
			level = "info"
		}
		// The same key again does not open a second incident, so a repeated request is harmless.
		return map[string]any{"routing_key": h.Token, "event_action": "trigger", "dedup_key": id,
			"payload": map[string]any{"summary": text, "source": host, "severity": level, "timestamp": now.Format(time.RFC3339), "custom_details": data}}
	case "splunk":
		return map[string]any{"time": float64(now.UnixMilli()) / 1000, "host": host, "source": "ownmail", "sourcetype": "_json", "event": all}
	case "elastic":
		return map[string]any{"@timestamp": now.Format(time.RFC3339Nano), "message": text, "event": map[string]any{"id": id, "action": event, "dataset": "ownmail"},
			"host": map[string]any{"name": host}, "ownmail": data}
	}
	return all
}

var pauses = []time.Duration{5 * time.Second, time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}

const (
	giveUp  = 3 * 24 * time.Hour
	maxJobs = 10000
)

var nameForm = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func (s *Sender) path() string { return filepath.Join(s.Dir, "hooks") }
func (s *Sender) jobs() string { return filepath.Join(s.Dir, "hooks.waiting") }

func (s *Sender) List() (l []Hook, err error) {
	b, err := s.Vault.ReadSmall(s.path(), "hooks")
	if errors.Is(err, os.ErrNotExist) || err == nil && len(b) == 0 {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	err = json.Unmarshal(b, &l)
	for i := range l {
		if l[i].Slack {
			l[i].Slack, l[i].Form = false, "slack"
		}
	}
	return l, err
}

func (s *Sender) save(l []Hook) error {
	return s.Vault.WriteSmall(s.path(), "hooks", func(w io.Writer) error { return json.NewEncoder(w).Encode(l) })
}

// Add returns the secret with which the receiver can check that a call is from us.
func (s *Sender) Add(h Hook) (string, error) {
	token, known := Forms[h.Form]
	if h.Form != "" && !known {
		return "", errors.New("there is no form " + h.Form)
	}
	if token != (h.Token != "") || strings.ContainsFunc(h.Token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", errors.New("this service needs a token")
	}
	if h.Form == "pagerduty" {
		if h.URL == "" {
			h.URL = pagerDuty
		}
		if len(h.Events) == 0 { // nobody wants to be called for every mail
			h.Events = []string{"mail.failed"}
		}
	}
	u, err := url.Parse(h.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && !(u.Scheme == "http" && h.Local) {
		return "", errors.New("the address must start with https://")
	}
	if !nameForm.MatchString(h.Name) {
		return "", errors.New("names may contain a-z, 0-9, - and _")
	}
	for _, e := range h.Events {
		if Events[e] == "" {
			return "", errors.New("there is no event " + e)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.List()
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(l, func(x Hook) bool { return x.Name == h.Name }) {
		return "", errors.New("this name is taken")
	}
	h.Secret = make([]byte, 32)
	rand.Read(h.Secret)
	return "whsec_" + base64.StdEncoding.EncodeToString(h.Secret), s.save(append(l, h))
}

func (s *Sender) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.List()
	if err != nil {
		return err
	}
	n := slices.DeleteFunc(slices.Clone(l), func(h Hook) bool { return h.Name == name })
	if len(n) == len(l) {
		return errors.New("there is no hook " + name)
	}
	return s.save(n)
}

// Tell keeps an event until every hook that wants it has it. data holds numbers and
// states, never what a mail says or who wrote it.
func (s *Sender) Tell(event string, data map[string]any) {
	if err := s.tell(event, "", data); err != nil && !errors.Is(err, vault.ErrClosed) {
		slog.Error("cannot keep an event", "event", event, "why", err)
	}
}

// TellOnce is for events that a stranger can cause, such as a wrong password. One each
// minute gets through; otherwise a flood of them would push out the important ones.
func (s *Sender) TellOnce(event string, data map[string]any) {
	s.mu.Lock()
	if s.last == nil {
		s.last = map[string]time.Time{}
	}
	ok := time.Since(s.last[event]) > time.Minute
	if ok {
		s.last[event] = time.Now()
	}
	s.mu.Unlock()
	if ok {
		s.Tell(event, data)
	}
}

func (s *Sender) Test(name string) error {
	l, err := s.List()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(l, func(h Hook) bool { return h.Name == name }) {
		return errors.New("there is no hook " + name)
	}
	return s.tell("test", name, map[string]any{})
}

func (s *Sender) tell(event, only string, data map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.List()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, h := range l {
		if only != "" && h.Name != only || only == "" && len(h.Events) > 0 && !slices.Contains(h.Events, event) {
			continue
		}
		if es, _ := os.ReadDir(s.jobs()); len(es) >= maxJobs {
			return errors.New("too many events wait")
		}
		var r [12]byte
		rand.Read(r[:])
		id := "msg_" + hex.EncodeToString(r[:])
		b, err := json.Marshal(h.shape(id, event, s.Host, now, data))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(s.jobs(), 0o700); err != nil {
			return err
		}
		if err := s.keep(&job{ID: id, Hook: h.Name, Type: event, Body: b, At: now, Next: now}); err != nil {
			return err
		}
	}
	s.nudge()
	return nil
}

func (s *Sender) keep(j *job) error {
	return s.Vault.WriteSmall(filepath.Join(s.jobs(), j.ID), "event/"+j.ID, func(w io.Writer) error { return json.NewEncoder(w).Encode(j) })
}

func (s *Sender) init() {
	s.once.Do(func() { s.wake = make(chan struct{}, 1); s.busy = map[string]bool{} })
}

func (s *Sender) nudge() {
	s.init()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Waiting lists events that did not arrive yet.
func (s *Sender) Waiting() (out []string, err error) {
	l, err := s.load()
	for _, j := range l {
		out = append(out, fmt.Sprintf("%s for %s, tried %d times: %s", j.Type, j.Hook, j.Tries, j.Why))
	}
	return out, err
}

func (s *Sender) load() (out []*job, err error) {
	es, err := os.ReadDir(s.jobs())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), "msg_") || len(e.Name()) != 28 {
			continue
		}
		b, err := s.Vault.ReadSmall(filepath.Join(s.jobs(), e.Name()), "event/"+e.Name())
		if errors.Is(err, vault.ErrClosed) {
			return nil, err
		}
		j := &job{}
		if err != nil || json.Unmarshal(b, j) != nil {
			continue
		}
		out = append(out, j)
	}
	slices.SortFunc(out, func(a, b *job) int { return a.At.Compare(b.At) })
	return out, nil
}

func (s *Sender) Run(ctx context.Context) {
	s.init()
	var wg sync.WaitGroup
	defer wg.Wait()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		if s.Vault.IsOpen() {
			s.step(ctx, &wg)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Sender) step(ctx context.Context, wg *sync.WaitGroup) {
	s.mu.Lock()
	defer s.mu.Unlock()
	hooks, err := s.List()
	if err != nil {
		return
	}
	l, err := s.load()
	if err != nil {
		return
	}
	for _, j := range l {
		i := slices.IndexFunc(hooks, func(h Hook) bool { return h.Name == j.Hook })
		if i < 0 {
			os.Remove(filepath.Join(s.jobs(), j.ID))
			continue
		}
		if s.busy[j.Hook] || time.Now().Before(j.Next) {
			continue
		}
		s.busy[j.Hook] = true
		wg.Go(func() {
			err := call(ctx, hooks[i], j)
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.busy, j.Hook)
			defer s.nudge()
			switch {
			case err != nil && ctx.Err() != nil:
				return
			case err == nil, time.Since(j.At) > giveUp:
				meter.Add("ownmail.webhooks", "result", map[bool]string{true: "delivered", false: "given_up"}[err == nil])
				os.Remove(filepath.Join(s.jobs(), j.ID))
				return
			}
			meter.Add("ownmail.webhooks", "result", "retry")
			j.Why, j.Next, j.Tries = err.Error(), time.Now().Add(pauses[min(j.Tries, len(pauses)-1)]), j.Tries+1
			if err := s.keep(j); err != nil && !errors.Is(err, vault.ErrClosed) {
				slog.Error("cannot keep an event", "why", err)
			}
		})
	}
}

func signature(secret []byte, id, at string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(id + "." + at + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func call(ctx context.Context, h Hook, j *job) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", h.URL, bytes.NewReader(j.Body))
	if err != nil {
		return errors.New("the address is not usable")
	}
	at := strconv.FormatInt(time.Now().Unix(), 10)
	r.Header.Set("Content-Type", "application/json")
	switch h.Form {
	case "splunk":
		r.Header.Set("Authorization", "Splunk "+h.Token)
	case "elastic":
		r.Header.Set("Authorization", "ApiKey "+h.Token)
	}
	r.Header.Set("Webhook-Id", j.ID)
	r.Header.Set("Webhook-Timestamp", at)
	r.Header.Set("Webhook-Signature", signature(h.Secret, j.ID, at, j.Body))
	d := net.Dialer{Timeout: 10 * time.Second}
	if !h.Local { // looks at the address that is really used, after the name was looked up
		d.Control = func(_, addr string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil || outbox.Inside(ap.Addr()) {
				return errors.New("inside")
			}
			return nil
		}
	}
	c := http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a, err := c.Do(r)
	if err != nil {
		if strings.HasSuffix(err.Error(), "inside") {
			return errors.New("the address points into a private network")
		}
		return errors.New("no answer") // the full error holds the address, which can be a secret
	}
	a.Body.Close()
	if a.StatusCode/100 != 2 {
		return fmt.Errorf("answered %d", a.StatusCode)
	}
	return nil
}
