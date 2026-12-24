package hooks

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHooks(t *testing.T) {
	old := pauses
	pauses = []time.Duration{10 * time.Millisecond}
	defer func() { pauses = old }()
	var mu sync.Mutex
	var secret []byte
	ids, tries, leaked := map[string]int{}, 0, false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		h := r.Header.Get
		if h("Webhook-Signature") != signature(secret, h("Webhook-Id"), h("Webhook-Timestamp"), b) {
			t.Error("wrong signature")
		}
		tries++
		switch tries {
		case 1:
			w.WriteHeader(500)
			return
		case 2:
			http.Redirect(w, r, other.URL, 307)
			return
		}
		ids[h("Webhook-Id")]++
	}))
	defer srv.Close()
	s := &Sender{Dir: t.TempDir()}
	for _, u := range []string{srv.URL, "ftp://x.test", "https://user:pw@x.test/", "x"} {
		if _, err := s.Add(Hook{Name: "bad", URL: u}); err == nil {
			t.Error("accepted", u)
		}
	}
	str, err := s.Add(Hook{Name: "good", URL: srv.URL, Local: true, Events: []string{"mail.sent"}})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	secret, _ = base64.StdEncoding.DecodeString(strings.TrimPrefix(str, "whsec_"))
	mu.Unlock()
	inside := strings.Replace(srv.URL, "http:", "https:", 1) // an address of this computer
	if _, err := s.Add(Hook{Name: "inside", URL: inside}); err != nil {
		t.Fatal(err)
	}
	s.Tell("mail.sent", map[string]any{"id": "1"})
	s.Tell("mail.failed", map[string]any{"id": "2"}) // not wanted by "good"

	run := func(enough func() bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		go func() {
			for ctx.Err() == nil && !enough() {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
		}()
		s2 := &Sender{Dir: s.Dir} // as after a restart
		s2.Run(ctx)
	}
	run(func() bool { mu.Lock(); defer mu.Unlock(); return tries > 0 })
	run(func() bool { // delivered, and the refused ones were tried
		w, err := s.Waiting()
		return err == nil && len(w) == 2 && strings.Contains(w[0], "private network") && strings.Contains(w[1], "private network")
	})
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 1 || tries != 3 || leaked {
		t.Error("arrived", ids, "tries", tries, "followed a redirect", leaked)
	}
	w, _ := s.Waiting()
	if len(w) != 2 || !strings.Contains(w[0], "private network") {
		t.Error("inside:", w)
	}
}
