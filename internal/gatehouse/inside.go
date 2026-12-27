package gatehouse

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/acme"
)

// Passes are the people whom the gate lets through to the mailbox page. They lie in the mail
// server, not in the gate. A pass opens no mail.
type Passes struct {
	Dir string

	mu   sync.Mutex
	list []Pass
	read bool
}

type Pass struct {
	Name string
	ID   string // new for each pass: removing one ends its browsers
	Hash []byte
	Made time.Time
}

var (
	ErrDenied = errors.New("no such pass")
	goodName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)
	letters   = base32.NewEncoding("abcdefghijkmnpqrstuvwxyz23456789").WithPadding(base32.NoPadding)
)

func (p *Passes) load() error {
	if p.read {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(p.Dir, "passes.json"))
	if err == nil {
		err = json.Unmarshal(b, &p.list)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	p.read = err == nil
	return err
}

func (p *Passes) save(l []Pass) error {
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(p.Dir, "passes-*.new") // mode 600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(p.Dir, "passes.json"))
	}
	if err != nil {
		return err
	}
	p.list = l
	if d, err := os.Open(p.Dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (p *Passes) List() ([]Pass, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	err := p.load()
	return slices.Clone(p.list), err
}

// hash may be a fast one: the password has 120 random bits, and nobody can try them all.
func hash(password string) []byte {
	password = strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, password)
	h := sha256.Sum256([]byte("ownmail gate\x00" + password))
	return h[:]
}

func (p *Passes) Add(name string) (password string, err error) {
	name = strings.ToLower(name)
	if !goodName.MatchString(name) {
		return "", errors.New("a name has letters, digits, dots and dashes, at most 40")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.load(); err != nil {
		return "", err
	}
	if slices.ContainsFunc(p.list, func(x Pass) bool { return x.Name == name }) {
		return "", errors.New(name + " has a pass already; remove it first")
	}
	var r [15]byte
	var id [12]byte
	rand.Read(r[:])
	rand.Read(id[:])
	s := letters.EncodeToString(r[:])
	for i := 0; i < len(s); i += 4 {
		password += "-" + s[i:i+4]
	}
	password = password[1:]
	x := Pass{Name: name, ID: hex.EncodeToString(id[:]), Hash: hash(password), Made: time.Now().UTC().Truncate(time.Second)}
	return password, p.save(append(slices.Clone(p.list), x))
}

func (p *Passes) Remove(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.load(); err != nil {
		return err
	}
	l := slices.DeleteFunc(slices.Clone(p.list), func(x Pass) bool { return x.Name == strings.ToLower(name) })
	if len(l) == len(p.list) {
		return ErrDenied
	}
	return p.save(l)
}

func (p *Passes) check(name, password string) (id string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.load() != nil {
		return "", false
	}
	h := hash(password)
	for _, x := range p.list {
		if x.Name == strings.ToLower(strings.TrimSpace(name)) && subtle.ConstantTimeCompare(x.Hash, h) == 1 {
			return x.ID, true
		}
	}
	return "", false
}

func (p *Passes) known(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.load() == nil && id != "" && slices.ContainsFunc(p.list, func(x Pass) bool { return x.ID == id })
}

// Inside answers the gate. It serves App only for visitors with a pass that still exists.
type Inside struct {
	Passes    *Passes
	Host      string
	Cert      func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	MaySignIn func(ip string) bool
	App       http.Handler
}

const (
	visitor = "Ownmail-Visitor" // the network address that the gate saw
	guest   = "Ownmail-Guest"   // the number of the pass
	state   = "Ownmail-Gate"    // "out": this pass is gone
)

func (s *Inside) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	if r.TLS.ServerName == forAsk {
		s.ask(w, r)
		return
	}
	ip, err := netip.ParseAddr(r.Header.Get(visitor))
	if err != nil {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	if !s.Passes.known(r.Header.Get(guest)) {
		w.Header().Set(state, "out")
		http.Error(w, "refused", http.StatusUnauthorized)
		return
	}
	r.RemoteAddr = net.JoinHostPort(ip.Unmap().String(), "0")
	r.Header.Del(visitor)
	r.Header.Del(guest)
	s.App.ServeHTTP(w, r)
}

type question struct {
	Do             string // "enter" or "cert"
	Name, Password string `json:",omitempty"`
	IP             string `json:",omitempty"`
	Proof          bool   `json:",omitempty"` // the certificate that Let's Encrypt wants to see
}

type reply struct {
	Pass  string   `json:",omitempty"`
	Host  string   `json:",omitempty"`
	Chain [][]byte `json:",omitempty"`
	Key   []byte   `json:",omitempty"`
}

func (s *Inside) ask(w http.ResponseWriter, r *http.Request) {
	var q question
	d := json.NewDecoder(io.LimitReader(r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil {
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	var a reply
	switch q.Do {
	case "enter":
		ip, err := netip.ParseAddr(q.IP)
		if err != nil || !s.MaySignIn(ip.Unmap().String()) {
			slog.Warn("gate: this network may not sign in", "from", q.IP)
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		id, ok := s.Passes.check(q.Name, q.Password)
		if !ok {
			slog.Warn("gate: refused", "from", ip) // not the name: people type passwords there
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		slog.Info("gate: entered", "who", strings.ToLower(strings.TrimSpace(q.Name)), "from", ip)
		a.Pass = id
	case "cert":
		h := &tls.ClientHelloInfo{ServerName: s.Host, SupportedCurves: []tls.CurveID{tls.CurveP256}, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
		if q.Proof {
			h.SupportedProtos = []string{acme.ALPNProto}
		}
		c, err := s.Cert(h)
		if err == nil && c != nil {
			a.Chain = c.Certificate
			a.Key, err = x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		}
		if err != nil || c == nil {
			http.Error(w, "no certificate", http.StatusNotFound)
			return
		}
		a.Host = s.Host
	default:
		http.Error(w, "refused", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(a)
}
