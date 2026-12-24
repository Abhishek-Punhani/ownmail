package sso

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"ownmail/internal/vault"
)

var b64 = base64.RawURLEncoding.EncodeToString

func TestDoor(t *testing.T) {
	good, _ := rsa.GenerateKey(rand.Reader, 2048)
	evil, _ := rsa.GenerateKey(rand.Reader, 2048)
	var forge func(head, claims map[string]any) *rsa.PrivateKey // changes the next proof
	var nonce, challenge, back string
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token", "jwks_uri": srv.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "k1", "use": "sig", "n": b64(good.N.Bytes()), "e": "AQAB"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, pw, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if id != "mail" || pw != "s3cret" || r.FormValue("code") != "c1" || b64(sum[:]) != challenge || r.FormValue("redirect_uri") != back {
			w.WriteHeader(400)
			return
		}
		head := map[string]any{"alg": "RS256", "kid": "k1"}
		c := map[string]any{"iss": srv.URL, "sub": "user-1", "aud": "mail", "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "email": "ann@example.test"}
		k := good
		if forge != nil {
			if x := forge(head, c); x != nil {
				k = x
			}
		}
		h, _ := json.Marshal(head)
		p, _ := json.Marshal(c)
		text := b64(h) + "." + b64(p)
		var sig []byte
		switch head["alg"] {
		case "none":
		case "HS256": // signed with the public key, which everybody knows
			m := hmac.New(sha256.New, good.N.Bytes())
			m.Write([]byte(text))
			sig = m.Sum(nil)
		default:
			s := sha256.Sum256([]byte(text))
			sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, s[:])
		}
		json.NewEncoder(w).Encode(map[string]string{"id_token": text + "." + b64(sig)})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	d := &Door{Dir: dir, Vault: v, Tell: func(string, map[string]any) { refused++ }}
	if d.On() {
		t.Error("on before it was set")
	}
	if d.Set(ctx, "http://192.0.2.1", "mail", "x") == nil || d.Set(ctx, srv.URL+"/", "mail", "x") == nil {
		t.Error("took a service without encryption, or one with another name")
	}
	if err := d.Set(ctx, srv.URL, "mail", "s3cret"); err != nil {
		t.Fatal(err)
	}
	back = "https://mail.example.test/sso/back"
	try := func(change func(state, id *string)) (string, string, error) {
		to, id, err := d.Start(ctx, back)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(to)
		q := u.Query()
		nonce, challenge = q.Get("nonce"), q.Get("code_challenge")
		state := q.Get("state")
		if strings.Contains(to, "s3cret") {
			t.Error("the secret is in an address")
		}
		if change != nil {
			change(&state, &id)
		}
		return d.Finish(ctx, id, state, "c1", back)
	}
	// The address ann@example.test in the proof must not open ann's mailbox.
	if u, s, err := try(nil); err != nil || u != "" || s != "user-1" || refused != 1 {
		t.Fatal(u, s, err, refused)
	}
	if err := d.Link("me", "user-1"); err != nil {
		t.Fatal(err)
	}
	if d.Link("ann", "user-1") == nil {
		t.Error("one person got a second mailbox by accident")
	}
	if u, _, err := try(nil); err != nil || u != "me" {
		t.Fatal(u, err)
	}
	for name, c := range map[string]func(state, id *string){
		"wrong state":     func(s, _ *string) { *s = "x" },
		"no cookie":       func(_, i *string) { *i = "" },
		"another browser": func(_, i *string) { _, *i, _ = d.Start(ctx, back) },
	} {
		if u, _, err := try(c); err == nil {
			t.Error(name, "got in as", u)
		}
	}
	for name, f := range map[string]func(h, c map[string]any) *rsa.PrivateKey{
		"no signature":         func(h, _ map[string]any) *rsa.PrivateKey { h["alg"] = "none"; return nil },
		"signed by public key": func(h, _ map[string]any) *rsa.PrivateKey { h["alg"] = "HS256"; return nil },
		"foreign key":          func(_, _ map[string]any) *rsa.PrivateKey { return evil },
		"unknown key":          func(h, _ map[string]any) *rsa.PrivateKey { h["kid"] = "k9"; return evil },
		"another service":      func(_, c map[string]any) *rsa.PrivateKey { c["iss"] = "https://evil.test"; return nil },
		"another program":      func(_, c map[string]any) *rsa.PrivateKey { c["aud"] = "game"; return nil },
		"shared with another":  func(_, c map[string]any) *rsa.PrivateKey { c["aud"] = []string{"mail", "game"}; return nil },
		"issued for another":   func(_, c map[string]any) *rsa.PrivateKey { c["azp"] = "game"; return nil },
		"expired":              func(_, c map[string]any) *rsa.PrivateKey { c["exp"] = time.Now().Add(-time.Hour).Unix(); return nil },
		"old proof again":      func(_, c map[string]any) *rsa.PrivateKey { c["nonce"] = "old"; return nil },
		"no nonce":             func(_, c map[string]any) *rsa.PrivateKey { delete(c, "nonce"); return nil },
	} {
		forge = f
		if u, _, err := try(nil); err == nil {
			t.Error(name, "got in as", u)
		}
	}
	forge = nil
	// The same answer cannot be used twice.
	to, id, _ := d.Start(ctx, back)
	u, _ := url.Parse(to)
	nonce, challenge = u.Query().Get("nonce"), u.Query().Get("code_challenge")
	if _, _, err := d.Finish(ctx, id, u.Query().Get("state"), "c1", back); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Finish(ctx, id, u.Query().Get("state"), "c1", back); err == nil {
		t.Error("worked twice")
	}
	if err := d.Unlink("me"); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := try(nil); u != "" {
		t.Error("still linked")
	}
	v.Close()
	if _, _, err := d.Start(ctx, back); err == nil {
		t.Error("the vault is closed")
	}
}
