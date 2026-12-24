// Package cloudflare sets the DNS entries of a mail server. It only adds what is missing and
// repairs its own entries. What belongs to another mail service is never touched, because
// that would stop the mail of a whole company.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const Base = "https://api.cloudflare.com/client/v4"

type Client struct {
	Token string // never stored, never logged
	Base  string // empty: the real one
	HTTP  *http.Client
}

type Record struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority *int   `json:"priority,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	base := c.Base
	if base == "" {
		base = Base
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	h := c.HTTP
	if h == nil {
		h = &http.Client{Timeout: 20 * time.Second}
	}
	n := *h // the token must not follow a redirect to somebody else
	n.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := n.Do(r)
	if err != nil {
		return errors.New("Cloudflare cannot be reached")
	}
	defer res.Body.Close()
	var a struct {
		Success bool
		Errors  []struct {
			Code    int
			Message string
		}
		Result json.RawMessage
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&a); err != nil {
		return fmt.Errorf("Cloudflare gave a strange answer (%d)", res.StatusCode)
	}
	if !a.Success || res.StatusCode/100 != 2 {
		why := "no reason given"
		if len(a.Errors) > 0 {
			why = fmt.Sprintf("%s (%d)", Printable(a.Errors[0].Message), a.Errors[0].Code)
		}
		if res.StatusCode == 401 || res.StatusCode == 403 {
			return errors.New("Cloudflare refused the token; it needs Zone > DNS > Edit for this domain: " + why)
		}
		return errors.New("Cloudflare: " + why)
	}
	return json.Unmarshal(a.Result, out)
}

// Printable makes foreign text safe to show.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s[:min(len(s), 300)])
}

// Zone finds the zone that a name lies in: for mail.example.com that is example.com.
func (c *Client) Zone(ctx context.Context, name string) (id, zone string, err error) {
	for n := name; strings.Contains(n, "."); _, n, _ = strings.Cut(n, ".") {
		var l []struct{ ID, Name string }
		if err := c.call(ctx, "GET", "/zones?name="+url.QueryEscape(n), nil, &l); err != nil {
			return "", "", err
		}
		for _, z := range l {
			if strings.EqualFold(z.Name, n) {
				return z.ID, z.Name, nil
			}
		}
	}
	return "", "", errors.New("this token does not see the domain " + name + " at Cloudflare")
}

// at lists everything that a name has.
func (c *Client) at(ctx context.Context, zone, name string) (l []Record, err error) {
	return l, c.call(ctx, "GET", "/zones/"+url.PathEscape(zone)+"/dns_records?per_page=100&name="+url.QueryEscape(name), nil, &l)
}

type Kind int

const (
	Fine Kind = iota
	Add
	Change
	Conflict // a person must decide; nothing at all is done
)

// Step is one entry that is needed, and what has to happen for it.
type Step struct {
	Kind Kind
	Want Record
	Old  string // what is there now
	Why  string
}

func plain(s string) string { // TXT values come back in quotes, long ones in several pieces
	return strings.ReplaceAll(strings.Trim(strings.ReplaceAll(s, `" "`, ""), `" `), `"`, "")
}

func same(a, b string) bool {
	n := func(s string) string { return strings.TrimSuffix(strings.Join(strings.Fields(plain(s)), " "), ";") }
	return n(a) == n(b)
}

func host(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Plan compares what is needed with what is there. It changes nothing.
func (c *Client) Plan(ctx context.Context, zone string, want []Record) (steps []Step, err error) {
	for _, w := range want {
		have, err := c.at(ctx, zone, w.Name)
		if err != nil {
			return nil, err
		}
		steps = append(steps, Compare(w, have))
	}
	return steps, nil
}

// Compare decides about one entry, given everything that its name holds.
func Compare(w Record, have []Record) Step {
	s := Step{Kind: Add, Want: w}
	var l []Record // what stands in the way or is the entry itself
	for _, h := range have {
		switch {
		case h.Type == "CNAME":
			s.Kind, s.Old, s.Why = Conflict, "CNAME "+h.Content, "this name points to another name, so it can hold nothing else"
		case w.Type == "A" && (h.Type == "A" || h.Type == "AAAA"), h.Type == w.Type && (w.Type != "TXT" || group(h.Content) == group(w.Content)):
			l = append(l, h)
		}
	}
	if s.Kind == Conflict {
		return s
	}
	for _, h := range l {
		s.Old = strings.TrimSpace(s.Old + " " + plain(h.Content))
	}
	switch {
	case len(l) == 0:
	case w.Type == "MX":
		s.Kind = Fine
		for _, h := range l {
			if host(h.Content) != host(w.Content) {
				s.Kind, s.Why = Conflict, "another service receives the mail of this domain; use a subdomain such as mail."+w.Name+", or remove its entries yourself"
			}
		}
	case w.Type == "A":
		s.Kind = Fine
		for _, h := range l {
			if h.Content != w.Content {
				s.Kind, s.Why = Conflict, "this name already belongs to another address"
			}
		}
		if h := l[0]; s.Kind == Fine && h.Proxied != nil && *h.Proxied {
			s.Kind, s.Want.ID, s.Why = Change, h.ID, "Cloudflare's proxy does not pass mail on, so it is switched off for this name"
		}
	case len(l) > 1:
		s.Kind, s.Why = Conflict, "there are several of these; only one may exist"
	case same(l[0].Content, w.Content):
		s.Kind = Fine
	case group(w.Content) == "v=dkim1":
		s.Kind, s.Want.ID, s.Why = Change, l[0].ID, "our own entry holds an old key"
	case group(w.Content) == "v=dmarc1":
		s.Kind, s.Why = Fine, "you have a rule already; it stays"
	default:
		s.Kind, s.Why = Conflict, "there is another list of senders; add the word mx to it yourself"
	}
	return s
}

// group tells which kind of TXT entry this is. A name may hold many that do not concern us.
func group(s string) string {
	w, _, _ := strings.Cut(strings.ToLower(plain(s)), " ")
	w, _, _ = strings.Cut(w, ";")
	return w
}

// Apply does what Plan found. It can be repeated: what is done already is Fine next time.
func (c *Client) Apply(ctx context.Context, zone string, steps []Step) (done int, err error) {
	for _, s := range steps {
		if s.Kind == Conflict {
			return 0, errors.New("a person must decide about " + s.Want.Name + " first")
		}
	}
	for _, s := range steps {
		w := s.Want
		w.TTL, w.Comment = 1, "set by ownmail"
		if w.Type == "TXT" {
			w.Content = Quoted(w.Content)
		}
		path := "/zones/" + url.PathEscape(zone) + "/dns_records"
		var out Record
		switch s.Kind {
		case Add:
			err = c.call(ctx, "POST", path, w, &out)
		case Change:
			id := w.ID
			w.ID = ""
			err = c.call(ctx, "PATCH", path+"/"+url.PathEscape(id), w, &out)
		default:
			continue
		}
		if err != nil {
			return done, fmt.Errorf("%s %s: %w", w.Type, w.Name, err)
		}
		done++
	}
	return done, nil
}

// Quoted cuts a long text into pieces of 255 letters, the most that DNS allows in one.
func Quoted(s string) string {
	var l []string
	for len(s) > 255 {
		l, s = append(l, `"`+s[:255]+`"`), s[255:]
	}
	return strings.Join(append(l, `"`+s+`"`), " ")
}
