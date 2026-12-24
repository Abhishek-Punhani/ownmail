// Package sso lets a company's sign-in service (Okta, Entra, Google, Keycloak) decide who a
// person is, with OpenID Connect. Who gets which mailbox is decided here, by the owner: a
// mailbox is linked to the service's fixed number for a person ("sub"). Their address is not
// used, because at some services people can change it.
package sso

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/vault"
)

const ID = "sso" // stands for these sessions in the list of devices

type Settings struct {
	Issuer string            `json:"issuer"`
	Client string            `json:"client"`
	Secret string            `json:"secret"`
	Links  map[string]string `json:"links"` // subject to mailbox
}

type Door struct {
	Dir   string
	Vault *vault.Vault
	Tell  func(event string, data map[string]any) // may be nil

	mu   sync.Mutex
	open map[string]*waiting
	keys map[string]*rsa.PublicKey
	from string // the issuer and the time of keys
	at   time.Time
}

// waiting is a person who was sent to the service and has not come back yet.
type waiting struct {
	state, nonce, verifier, back string
	at                           time.Time
}

const maxWaiting = 1000

func (d *Door) path() string { return filepath.Join(d.Dir, "sso") }

// On tells whether there is a service, also while the vault is closed.
func (d *Door) On() bool { _, err := os.Stat(d.path()); return err == nil }

func (d *Door) Settings() (s Settings, err error) {
	b, err := d.Vault.ReadSmall(d.path(), "sso")
	if err != nil {
		return s, err
	}
	if len(b) == 0 {
		return s, os.ErrNotExist
	}
	return s, json.Unmarshal(b, &s)
}

func (d *Door) save(s Settings) error {
	return d.Vault.WriteSmall(d.path(), "sso", func(w io.Writer) error { return json.NewEncoder(w).Encode(s) })
}

func usable(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
		return errors.New("addresses of the sign-in service must start with https://")
	}
	return nil
}

// Set stores the service after asking it who it is. Links are kept only for the same one:
// another service gives the same number to another person.
func (d *Door) Set(ctx context.Context, issuer, client, secret string) error {
	if client == "" || secret == "" {
		return errors.New("the client id and its secret are needed")
	}
	if _, err := discover(ctx, issuer); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.Settings()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if s.Issuer != issuer {
		s.Links = nil
	}
	s.Issuer, s.Client, s.Secret = issuer, client, secret
	return d.save(s)
}

func (d *Door) Off() error { return os.Remove(d.path()) }

var subjectForm = regexp.MustCompile(`^[A-Za-z0-9_.:@=|/+-]{1,255}$`)

func (d *Door) Link(user, subject string) error {
	if !subjectForm.MatchString(subject) {
		return errors.New("this is not a usable number of a person")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.Settings()
	if err != nil {
		return err
	}
	if s.Links == nil {
		s.Links = map[string]string{}
	}
	if have := s.Links[subject]; have != "" && have != user {
		return errors.New("this person is linked to " + have + " already")
	}
	s.Links[subject] = user
	return d.save(s)
}

// Unlink ends the access of everybody who came to this mailbox by the service. The caller
// must also cut their sessions.
func (d *Door) Unlink(user string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, err := d.Settings()
	if err != nil {
		return err
	}
	n := len(s.Links)
	for k, u := range s.Links {
		if u == user {
			delete(s.Links, k)
		}
	}
	if len(s.Links) == n {
		return errors.New("nobody is linked to " + user)
	}
	return d.save(s)
}

func (d *Door) Linked(subject string) (string, error) {
	s, err := d.Settings()
	return s.Links[subject], err
}

type service struct {
	Issuer  string   `json:"issuer"`
	Auth    string   `json:"authorization_endpoint"`
	Token   string   `json:"token_endpoint"`
	Keys    string   `json:"jwks_uri"`
	Methods []string `json:"token_endpoint_auth_methods_supported"`
}

var web = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func get(r *http.Request, v any) error {
	a, err := web.Do(r)
	if err != nil {
		return errors.New("the sign-in service does not answer")
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, 1<<20))
	if err != nil {
		return err
	}
	if a.StatusCode != 200 {
		return fmt.Errorf("the sign-in service answered %d", a.StatusCode)
	}
	return json.Unmarshal(b, v)
}

func discover(ctx context.Context, issuer string) (*service, error) {
	if err := usable(issuer); err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	s := &service{}
	if err := get(r, s); err != nil {
		return nil, err
	}
	if s.Issuer != issuer {
		return nil, errors.New("the sign-in service calls itself " + s.Issuer + "; use exactly this address")
	}
	for _, u := range []string{s.Auth, s.Token, s.Keys} {
		if err := usable(u); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func random() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Start gives the address to send the person to, and a number for their cookie.
func (d *Door) Start(ctx context.Context, back string) (to, id string, err error) {
	set, err := d.Settings()
	if err != nil {
		return "", "", err
	}
	s, err := discover(ctx, set.Issuer)
	if err != nil {
		return "", "", err
	}
	w := &waiting{state: random(), nonce: random(), verifier: random(), back: back, at: time.Now()}
	id = random()
	d.mu.Lock()
	if d.open == nil {
		d.open = map[string]*waiting{}
	}
	for k, x := range d.open {
		if time.Since(x.at) > 10*time.Minute {
			delete(d.open, k)
		}
	}
	full := len(d.open) >= maxWaiting
	if !full {
		d.open[id] = w
	}
	d.mu.Unlock()
	if full {
		return "", "", errors.New("too many people are signing in")
	}
	sum := sha256.Sum256([]byte(w.verifier))
	u, err := url.Parse(s.Auth)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": set.Client, "redirect_uri": back, "scope": "openid", "state": w.state, "nonce": w.nonce,
		"code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256"} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), id, nil
}

// Finish checks what the person brought back. user is empty if no mailbox is linked to them.
func (d *Door) Finish(ctx context.Context, id, state, code, back string) (user, subject string, err error) {
	d.mu.Lock()
	w := d.open[id]
	delete(d.open, id) // works once
	d.mu.Unlock()
	if w == nil || time.Since(w.at) > 10*time.Minute || w.back != back || subtle.ConstantTimeCompare([]byte(w.state), []byte(state)) != 1 || code == "" {
		return "", "", errors.New("this browser did not start this sign-in")
	}
	set, err := d.Settings()
	if err != nil {
		return "", "", err
	}
	s, err := discover(ctx, set.Issuer)
	if err != nil {
		return "", "", err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {back}, "code_verifier": {w.verifier}}
	basic := len(s.Methods) == 0 || slices.Contains(s.Methods, "client_secret_basic")
	if !basic {
		form.Set("client_id", set.Client)
		form.Set("client_secret", set.Secret)
	}
	r, err := http.NewRequestWithContext(ctx, "POST", s.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		r.SetBasicAuth(url.QueryEscape(set.Client), url.QueryEscape(set.Secret))
	}
	var t struct {
		ID string `json:"id_token"`
	}
	if err := get(r, &t); err != nil {
		return "", "", err
	}
	if subject, err = d.verify(ctx, s, set, t.ID, w.nonce); err != nil {
		return "", "", err
	}
	if user = set.Links[subject]; user == "" && d.Tell != nil {
		d.Tell("sso.refused", map[string]any{"subject": subject})
	}
	return user, subject, nil
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}

// verify reads an ID token. Only one kind of signature is allowed: letting the token choose
// is a classic mistake.
func (d *Door) verify(ctx context.Context, s *service, set Settings, token, nonce string) (string, error) {
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return "", errors.New("the service sent no proof")
	}
	var head struct{ Alg, Kid string }
	var c struct {
		Iss, Sub, Azp, Nonce string
		Aud                  audience
		Exp, Iat             float64
	}
	for i, v := range []any{&head, &c} {
		b, err := base64.RawURLEncoding.DecodeString(p[i])
		if err != nil || json.Unmarshal(b, v) != nil {
			return "", errors.New("the proof is unreadable")
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(p[2])
	if err != nil || head.Alg != "RS256" {
		return "", errors.New("the proof is signed in a way that is not allowed")
	}
	k, err := d.key(ctx, s, head.Kid)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) != nil {
		return "", errors.New("the signature of the proof is wrong")
	}
	now := float64(time.Now().Unix())
	switch {
	case c.Iss != set.Issuer:
		return "", errors.New("the proof is from another service")
	case !slices.Contains(c.Aud, set.Client) || (len(c.Aud) > 1 || c.Azp != "") && c.Azp != set.Client:
		return "", errors.New("the proof is for another program")
	case c.Exp < now-60 || c.Iat > now+300:
		return "", errors.New("the proof is not valid now; check the clock")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1:
		return "", errors.New("the proof belongs to another sign-in")
	case !subjectForm.MatchString(c.Sub):
		return "", errors.New("the proof names nobody")
	}
	return c.Sub, nil
}

// key finds the service's key. Services change keys, so an unknown name means asking again,
// but not more than once a minute.
func (d *Door) key(ctx context.Context, s *service, kid string) (*rsa.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if k := d.keys[kid]; k != nil && d.from == s.Keys && time.Since(d.at) < time.Hour {
		return k, nil
	}
	if d.from == s.Keys && time.Since(d.at) < time.Minute {
		return nil, errors.New("the service has no such key")
	}
	r, err := http.NewRequestWithContext(ctx, "GET", s.Keys, nil)
	if err != nil {
		return nil, err
	}
	var l struct {
		Keys []struct{ Kty, Kid, Use, N, E string }
	}
	if err := get(r, &l); err != nil {
		return nil, err
	}
	d.keys, d.from, d.at = map[string]*rsa.PublicKey{}, s.Keys, time.Now()
	for _, k := range l.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || k.Use != "" && k.Use != "sig" || err1 != nil || err2 != nil || len(n) < 256 || len(e) > 4 {
			continue
		}
		d.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if k := d.keys[kid]; k != nil {
		return k, nil
	}
	return nil, errors.New("the service has no such key")
}
