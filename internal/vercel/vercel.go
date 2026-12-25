// Package vercel sets DNS entries at Vercel. Vercel cannot run a mail server, because it only
// passes on web requests, but its DNS may point to one.
package vercel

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

	"ownmail/internal/cloudflare"
)

const Base = "https://api.vercel.com"

type Client struct {
	Token string // never stored, never logged
	Team  string // empty: the account's own domains
	Base  string // empty: the real one
}

var errNone = errors.New("not there")

func (c *Client) call(ctx context.Context, method, path string, q url.Values, in, out any) error {
	base := c.Base
	if base == "" {
		base = Base
	}
	if q == nil {
		q = url.Values{}
	}
	if c.Team != "" {
		q.Set("teamId", c.Team)
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, base+path+"?"+q.Encode(), body)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Content-Type", "application/json")
	// The token must not follow a redirect to somebody else.
	h := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a, err := h.Do(r)
	if err != nil {
		return errors.New("Vercel cannot be reached")
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, 8<<20))
	if err != nil {
		return errors.New("Vercel stopped in the middle of its answer")
	}
	switch {
	case a.StatusCode == 404:
		return errNone
	case a.StatusCode/100 != 2:
		var e struct{ Error struct{ Message string } }
		json.Unmarshal(b, &e)
		why := cloudflare.Printable(e.Error.Message)
		if a.StatusCode == 401 || a.StatusCode == 403 {
			return errors.New("Vercel refused the token; it must be allowed to manage the team that owns the domain: " + why)
		}
		return fmt.Errorf("Vercel: %s (%d)", why, a.StatusCode)
	case out == nil:
		return nil
	}
	if json.Unmarshal(b, out) != nil {
		return errors.New("Vercel gave a strange answer")
	}
	return nil
}

// Zone finds the domain at Vercel that a name lies in. Entries at Vercel do nothing as long as
// the domain uses other name servers, so that is an error.
func (c *Client) Zone(ctx context.Context, name string) (string, error) {
	for n := name; strings.Contains(n, "."); _, n, _ = strings.Cut(n, ".") {
		var a struct {
			Domain struct {
				Name                string
				ServiceType         string
				IntendedNameservers []string
			}
		}
		err := c.call(ctx, "GET", "/v5/domains/"+url.PathEscape(n), nil, nil, &a)
		if err == errNone {
			continue
		}
		if err != nil {
			return "", err
		}
		if !strings.EqualFold(a.Domain.Name, n) {
			return "", errors.New("Vercel gave a strange answer")
		}
		if a.Domain.ServiceType != "zeit.world" {
			return "", fmt.Errorf("%s is at Vercel, but its DNS is managed somewhere else; choose \"manual\", or first set the name servers to %s where you bought the domain", n, cloudflare.Printable(strings.Join(a.Domain.IntendedNameservers, " and ")))
		}
		return n, nil
	}
	return "", errors.New("this token does not see the domain " + name + " at Vercel")
}

// Records lists all entries of a domain, with full names.
func (c *Client) Records(ctx context.Context, zone string) (l []cloudflare.Record, err error) {
	q := url.Values{"limit": {"100"}}
	for range 100 {
		var a struct {
			Records []struct {
				ID, Name, Type, Value string
			}
			Pagination struct{ Next *int64 }
		}
		if err := c.call(ctx, "GET", "/v5/domains/"+url.PathEscape(zone)+"/records", q, nil, &a); err != nil {
			return nil, err
		}
		for _, r := range a.Records {
			n := zone
			if r.Name != "" && r.Name != "@" {
				n = strings.ToLower(r.Name) + "." + zone
			}
			v := r.Value
			switch r.Type {
			case "ALIAS": // Vercel's own kind: the name shows the address of another one
				r.Type = "A"
			case "MX": // may come with its number in front
				if f := strings.Fields(v); len(f) == 2 {
					v = f[1]
				}
			}
			l = append(l, cloudflare.Record{ID: r.ID, Type: r.Type, Name: n, Content: v})
		}
		if a.Pagination.Next == nil || len(a.Records) == 0 {
			return l, nil
		}
		q.Set("until", fmt.Sprint(*a.Pagination.Next))
	}
	return nil, errors.New("this domain has too many entries")
}

// Add makes one entry and returns its number, so that we can later remove just this one.
func (c *Client) Add(ctx context.Context, zone string, r cloudflare.Record) (string, error) {
	in := map[string]any{"type": r.Type, "name": strings.TrimSuffix(strings.TrimSuffix(r.Name, zone), "."), "value": r.Content, "ttl": 300, "comment": "set by ownmail"}
	if r.Priority != nil {
		in["mxPriority"] = *r.Priority
	}
	var a struct{ UID string }
	err := c.call(ctx, "POST", "/v2/domains/"+url.PathEscape(zone)+"/records", nil, in, &a)
	if err == nil && a.UID == "" {
		err = errors.New("Vercel gave a strange answer")
	}
	return a.UID, err
}

// Remove deletes one entry. If it is gone already, that is fine.
func (c *Client) Remove(ctx context.Context, zone, id string) error {
	if err := c.call(ctx, "DELETE", "/v2/domains/"+url.PathEscape(zone)+"/records/"+url.PathEscape(id), nil, nil, nil); err != errNone {
		return err
	}
	return nil
}
