package access

import (
	"crypto/ed25519"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSignedRequests(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	b := &Book{Dir: t.TempDir()}
	if err := b.AddApp(App{Name: "bot", Public: pub, User: "me", Daily: 3}); err != nil {
		t.Fatal(err)
	}
	try := func(k ed25519.PrivateKey, name, path string, change func(h map[string][]string), body string) error {
		r := httptest.NewRequest("POST", "/v1/app/read_mail", nil)
		SignRequest(r, name, k, []byte("{}"))
		r.URL.Path = path
		if change != nil {
			change(r.Header)
		}
		_, err := b.ByApp(r, []byte(body))
		return err
	}
	const p = "/v1/app/read_mail"
	for name, err := range map[string]error{
		"other key":    try(other, "bot", p, nil, "{}"),
		"unknown app":  try(priv, "bat", p, nil, "{}"),
		"other path":   try(priv, "bot", "/v1/app/draft_reply", nil, "{}"),
		"changed body": try(priv, "bot", p, nil, `{"id":"1"}`),
		"new time":     try(priv, "bot", p, func(h map[string][]string) { h["Ownmail-Time"] = []string{"1"} }, "{}"),
		"no signature": try(priv, "bot", p, func(h map[string][]string) { delete(h, "Ownmail-Signature") }, "{}"),
	} {
		if err == nil {
			t.Error(name, "accepted")
		}
	}
	r := httptest.NewRequest("POST", p, nil)
	SignRequest(r, "bot", priv, nil)
	if _, err := b.ByApp(r, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ByApp(r, nil); err == nil {
		t.Error("the same request worked twice")
	}
	again := &Book{Dir: b.Dir, since: time.Now().Add(time.Second)} // as after a restart
	if _, err := again.ByApp(r, nil); err == nil {
		t.Error("an old request worked after a restart")
	}
	for range 2 {
		if err := try(priv, "bot", p, nil, "{}"); err != nil {
			t.Fatal(err)
		}
	}
	if err := try(priv, "bot", p, nil, "{}"); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Error("limit:", err)
	}
	if err := b.Remove("bot"); err != nil {
		t.Fatal(err)
	}
	if try(priv, "bot", p, nil, "{}") == nil {
		t.Error("a removed app got in")
	}
}
