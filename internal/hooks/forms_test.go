package hooks

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ownmail/internal/vault"
)

func TestForms(t *testing.T) {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	type call struct {
		auth string
		body map[string]any
	}
	got := map[string]chan call{}
	for f := range Forms {
		got[f] = make(chan call, 10)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c := call{auth: r.Header.Get("Authorization")}
		if json.Unmarshal(b, &c.body) != nil {
			t.Error("not JSON")
		}
		got[r.URL.Path[1:]] <- c
		w.WriteHeader(202)
	}))
	defer srv.Close()
	s := &Sender{Dir: dir, Vault: v, Host: "mail.example.test"}
	for f, token := range Forms {
		h := Hook{Name: f, URL: srv.URL + "/" + f, Form: f, Local: true}
		if token {
			if _, err := s.Add(h); err == nil {
				t.Error(f, "works without a token")
			}
			h.Token = "tok123"
		}
		if _, err := s.Add(h); err != nil {
			t.Fatal(f, err)
		}
	}
	if _, err := s.Add(Hook{Name: "x", URL: srv.URL, Form: "splunk", Token: "a\r\nX: y", Local: true}); err == nil {
		t.Error("a token smuggled in a header line")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go s.Run(ctx)
	s.Tell("mail.sent", map[string]any{"id": "1"}) // not for PagerDuty
	s.Tell("mail.failed", map[string]any{"id": "2"})
	next := func(f string) call {
		select {
		case c := <-got[f]:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal(f, "got nothing")
			return call{}
		}
	}
	dig := func(v any, path ...string) any {
		for _, p := range path {
			m, _ := v.(map[string]any)
			v = m[p]
		}
		return v
	}
	if c := next("pagerduty"); c.body["routing_key"] != "tok123" || c.body["event_action"] != "trigger" || dig(c.body, "payload", "severity") != "error" ||
		dig(c.body, "payload", "source") != "mail.example.test" || c.body["dedup_key"] == "" || !strings.Contains(dig(c.body, "payload", "summary").(string), "could not") {
		t.Error(c)
	}
	if c := next("splunk"); c.auth != "Splunk tok123" || dig(c.body, "event", "data", "id") == nil || c.body["time"].(float64) < 1e9 {
		t.Error(c)
	}
	if c := next("elastic"); c.auth != "ApiKey tok123" || c.body["@timestamp"] == nil || dig(c.body, "event", "action") == nil {
		t.Error(c)
	}
	c := next("teams")
	a, _ := c.body["attachments"].([]any)
	if c.body["type"] != "message" || len(a) != 1 || dig(a[0], "contentType") != "application/vnd.microsoft.card.adaptive" || dig(a[0], "content", "type") != "AdaptiveCard" {
		t.Error(c)
	}
	if c := next("slack"); !strings.HasPrefix(c.body["text"].(string), "ownmail: ") || c.auth != "" {
		t.Error(c)
	}
	// A stranger tries many wrong passwords: one event, not a flood.
	for range 1000 {
		s.TellOnce("device.refused", map[string]any{})
	}
	l, _ := s.load()
	n := 0 // others may still wait on a slow computer
	for _, j := range l {
		if j.Type == "device.refused" {
			n++
		}
	}
	if n > 5 { // one for each receiver
		t.Error("flooded with", n)
	}
}
