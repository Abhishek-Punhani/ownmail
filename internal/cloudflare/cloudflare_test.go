package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fake is a small Cloudflare. It counts everything that would change something.
type fake struct {
	l      []Record
	writes int
	failAt int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	say := func(code int, v any) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"success": code == 200, "result": v, "errors": []map[string]any{{"code": 9109, "message": "bad\x1b[31m"}}})
	}
	if r.Header.Get("Authorization") != "Bearer good" {
		say(403, nil)
		return
	}
	if r.URL.Path == "/zones" {
		if r.URL.Query().Get("name") == "example.com" {
			say(200, []map[string]string{{"id": "z1", "name": "example.com"}})
		} else {
			say(200, []int{})
		}
		return
	}
	if r.Method == "GET" {
		out := []Record{}
		for _, x := range f.l {
			if x.Name == r.URL.Query().Get("name") {
				out = append(out, x)
			}
		}
		say(200, out)
		return
	}
	if f.writes++; f.writes == f.failAt {
		say(500, nil)
		return
	}
	var x Record
	json.NewDecoder(r.Body).Decode(&x)
	if r.Method == "POST" {
		x.ID = fmt.Sprint("id", len(f.l))
		f.l = append(f.l, x)
	} else {
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		for i := range f.l {
			if f.l[i].ID == id {
				x.ID = id
				f.l[i] = x
			}
		}
	}
	say(200, x)
}

func want() []Record {
	no, ten := false, 10
	return []Record{{Type: "A", Name: "mail.example.com", Content: "203.0.113.9", Proxied: &no}, {Type: "MX", Name: "example.com", Content: "mail.example.com", Priority: &ten},
		{Type: "TXT", Name: "example.com", Content: "v=spf1 mx -all"}, {Type: "TXT", Name: "k._domainkey.example.com", Content: "v=DKIM1; k=rsa; p=" + strings.Repeat("A", 392)},
		{Type: "TXT", Name: "_dmarc.example.com", Content: "v=DMARC1; p=none"}}
}

func TestSetup(t *testing.T) {
	f := &fake{l: []Record{{ID: "v", Type: "TXT", Name: "example.com", Content: `"google-site-verification=x"`}}}
	s := httptest.NewServer(f)
	defer s.Close()
	ctx := context.Background()
	c := &Client{Token: "good", Base: s.URL}
	id, zone, err := c.Zone(ctx, "mail.example.com")
	if err != nil || id != "z1" || zone != "example.com" {
		t.Fatal(id, zone, err)
	}
	p, err := c.Plan(ctx, id, want())
	if err != nil || f.writes != 0 {
		t.Fatal("planning must change nothing", err)
	}
	f.failAt = 3 // it breaks in the middle
	if n, err := c.Apply(ctx, id, p); n != 2 || err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Fatal(n, err)
	}
	p, _ = c.Plan(ctx, id, want())
	if n, err := c.Apply(ctx, id, p); n != 3 || err != nil {
		t.Fatal("the second try does the rest", n, err)
	}
	p, _ = c.Plan(ctx, id, want())
	for _, x := range p {
		if x.Kind != Fine {
			t.Error("not stable", x)
		}
	}
	if len(f.l) != 6 {
		t.Error(f.l)
	}
	if _, _, err := (&Client{Token: "bad", Base: s.URL}).Zone(ctx, "example.com"); err == nil || strings.Contains(err.Error(), "bad ") {
		t.Error(err)
	}
	if _, _, err := c.Zone(ctx, "other.org"); err == nil {
		t.Error("foreign domain")
	}
}

func TestNeverBreaksWhatIsThere(t *testing.T) {
	yes := true
	for name, c := range map[string]struct {
		have Record
		kind Kind
	}{
		"other mail service": {Record{Type: "MX", Name: "example.com", Content: "aspmx.l.google.com"}, Conflict},
		"other SPF":          {Record{Type: "TXT", Name: "example.com", Content: `"v=spf1 include:_spf.google.com ~all"`}, Conflict},
		"other address":      {Record{Type: "A", Name: "mail.example.com", Content: "198.51.100.1"}, Conflict},
		"alias":              {Record{Type: "CNAME", Name: "mail.example.com", Content: "x.test"}, Conflict},
		"own DMARC rule":     {Record{Type: "TXT", Name: "_dmarc.example.com", Content: `"v=DMARC1; p=reject"`}, Fine},
		"proxy":              {Record{ID: "p", Type: "A", Name: "mail.example.com", Content: "203.0.113.9", Proxied: &yes}, Change},
		"old key":            {Record{ID: "k", Type: "TXT", Name: "k._domainkey.example.com", Content: `"v=DKIM1; p=old"`}, Change},
	} {
		f := &fake{l: []Record{c.have}}
		s := httptest.NewServer(f)
		cl := &Client{Token: "good", Base: s.URL}
		p, err := cl.Plan(context.Background(), "z1", want())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, x := range p {
			found = found || x.Want.Name == c.have.Name && x.Kind == c.kind && x.Old != ""
		}
		_, err = cl.Apply(context.Background(), "z1", p)
		if !found || (err != nil) != (c.kind == Conflict) || c.kind == Conflict && f.writes != 0 {
			t.Error(name, p, err, f.writes)
		}
		if c.kind != Change && f.l[0].Content != c.have.Content {
			t.Error(name, "was changed")
		}
		s.Close()
	}
}
