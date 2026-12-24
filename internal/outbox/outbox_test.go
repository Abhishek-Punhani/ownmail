package outbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmail/internal/auth"
	"ownmail/internal/vault"
)

type book struct {
	mx  map[string][]string
	ip  map[string]string
	err error
}

func (b book) TXT(context.Context, string) ([]string, error) { return nil, auth.ErrNotFound }
func (b book) PTR(context.Context, netip.Addr) ([]string, error) {
	return nil, auth.ErrNotFound
}
func (b book) MX(_ context.Context, n string) ([]string, error) {
	if b.err != nil {
		return nil, b.err
	}
	if v := b.mx[n]; v != nil {
		return v, nil
	}
	return nil, auth.ErrNotFound
}
func (b book) IP(_ context.Context, n string, v6 bool) ([]netip.Addr, error) {
	if v, ok := b.ip[n]; ok && !v6 {
		return []netip.Addr{netip.MustParseAddr(v)}, nil
	}
	return nil, auth.ErrNotFound
}

// server plays the other side. act may change what it answers to a command.
type server struct {
	l     net.Listener
	mu    sync.Mutex
	mails []string
	said  []string
	calls int
	act   func(call int, line string, c net.Conn) (answer string, handled bool)
}

func selfSigned(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"other"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func play(t *testing.T, act func(int, string, net.Conn) (string, bool)) *server {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, cert := &server{l: l, act: act}, selfSigned(t)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.calls++
			n := s.calls
			s.mu.Unlock()
			go s.talk(n, c, cert)
		}
	}()
	return s
}

func (s *server) talk(n int, c net.Conn, cert tls.Certificate) {
	defer func() { c.Close() }()
	r := bufio.NewReader(c)
	say := func(line, normal string) bool {
		if s.act != nil {
			if a, ok := s.act(n, line, c); ok {
				if a == "" {
					return false
				}
				normal = a
			}
		}
		io.WriteString(c, normal+"\r\n")
		return true
	}
	if !say("hello", "220 other ESMTP") {
		return
	}
	safe := false
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimSuffix(l, "\r\n")
		s.mu.Lock()
		s.said = append(s.said, l)
		s.mu.Unlock()
		switch v := strings.ToUpper(strings.Fields(l + " x")[0]); v {
		case "EHLO":
			a := "250-other\r\n250-SIZE 1000000\r\n250 STARTTLS"
			if safe {
				a = "250-other\r\n250-AUTH LOGIN PLAIN\r\n250 SIZE 1000000"
			}
			if !say(l, a) {
				return
			}
		case "STARTTLS":
			if !say(l, "220 go") {
				return
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			if tc.Handshake() != nil {
				return
			}
			c, r, safe = tc, bufio.NewReader(tc), true
		case "DATA":
			if !say(l, "354 go") {
				return
			}
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.mu.Lock()
			s.mails = append(s.mails, b.String())
			s.mu.Unlock()
			if !say("end", "250 thanks") {
				return
			}
		case "QUIT":
			return
		default:
			if !say(l, "250 ok") {
				return
			}
		}
	}
}

func (s *server) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.mails...)
}

func (s *server) client() *Client {
	_, port, _ := net.SplitHostPort(s.l.Addr().String())
	return &Client{Host: "mail.example.test", Port: port, private: true,
		DNS: book{mx: map[string][]string{"b.test": {"mx.b.test."}}, ip: map[string]string{"mx.b.test": "127.0.0.1"}}}
}

func queue(t *testing.T, c *Client) *Queue {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	q := &Queue{Dir: dir, Host: "mail.example.test", Vault: v, Client: c}
	q.Sign, _ = SignWith(dir, "example.test", v)
	if err := v.Open("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	return q
}

func one(to string) *Mail {
	return &Mail{From: "Shop <me@example.test>", To: []string{to}, Subject: "Grüße 🎉", Text: "Hi\n.\n.dot\nEnde"}
}

func turn(q *Queue) { q.Step(context.Background()); q.wg.Wait() }

func TestDelivery(t *testing.T) {
	s := play(t, nil)
	q := queue(t, s.client())
	i, err := q.Add(one("ann@b.test"), Who{Name: "k"}, "")
	if err != nil {
		t.Fatal(err)
	}
	turn(q)
	i, _ = q.Get(i.ID)
	if r := i.Rcpts[0]; r.State != Sent || r.How != "TLS 1.3" {
		t.Fatal(r)
	}
	m, err := mail.ReadMessage(strings.NewReader(s.got()[0]))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(m.Body)
	if string(b) != "Hi\r\n.\r\n.dot\r\nEnde\r\n" || m.Header.Get("DKIM-Signature") == "" {
		t.Errorf("%q", b)
	}
	if v, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); v != "Grüße 🎉" {
		t.Error(v)
	}
	if l, _ := filepath.Glob(q.path("*.wait")); len(l) != 0 {
		t.Error("still marked as waiting")
	}
	for _, f := range []string{".eml", ".json"} {
		if b, _ := os.ReadFile(q.path(i.ID + f)); bytes.Contains(b, []byte("b.test")) || len(b) == 0 {
			t.Error("readable on the disk:", f)
		}
	}
}

// Every trick of a hostile or broken server, and what must follow from it.
func TestHostileServers(t *testing.T) {
	at := func(cmd, answer string) func(int, string, net.Conn) (string, bool) {
		return func(_ int, l string, _ net.Conn) (string, bool) { return answer, strings.HasPrefix(l, cmd) }
	}
	for name, c := range map[string]struct {
		act  func(int, string, net.Conn) (string, bool)
		want string
	}{
		"no such person":        {at("RCPT", "550 5.1.1 unknown"), Failed},
		"busy":                  {at("RCPT", "451 4.2.0 later"), Waiting},
		"refuses the text":      {at("end", "554 5.7.1 spam"), Failed},
		"hangs up at once":      {at("hello", ""), Waiting},
		"hangs up after data":   {at("end", ""), Waiting},
		"nonsense":              {at("MAIL", "yes please"), Waiting},
		"success to RCPT is 3":  {at("RCPT", "354 go on"), Waiting},
		"two codes in one":      {at("MAIL", "250-ok\r\n550 no"), Waiting},
		"line without an end":   {at("MAIL", strings.Repeat("2", 100000)), Waiting},
		"answer without an end": {at("MAIL", strings.Repeat("250-more\r\n", 9000)), Waiting},
		"text before TLS":       {at("STARTTLS", "220 go\r\n250 fake"), Waiting},
		"TLS refused":           {at("STARTTLS", "454 not now"), Waiting},
		"too big for them": {func(_ int, l string, _ net.Conn) (string, bool) {
			return "250-other\r\n250 SIZE 10", strings.HasPrefix(l, "EHLO")
		}, Failed},
		"colours in the answer": {at("RCPT", "550 \x1b[31mred\x07"), Failed},
	} {
		t.Run(name, func(t *testing.T) {
			s := play(t, c.act)
			q := queue(t, s.client())
			i, err := q.Add(one("ann@b.test"), Who{Name: "k"}, "")
			if err != nil {
				t.Fatal(err)
			}
			turn(q)
			i, _ = q.Get(i.ID)
			r := i.Rcpts[0]
			if r.State != c.want || r.Tries != 1 || strings.ContainsAny(r.Why, "\x1b\x07") {
				t.Fatalf("%+v", r)
			}
			if r.State == Waiting && time.Until(r.Next) < 50*time.Second {
				t.Error("tries again too soon")
			}
			b, _ := q.Blocked()
			if (len(b) == 1) != (name == "no such person") {
				t.Error("blocked:", b)
			}
		})
	}
}

func TestRetryKeepsIdentity(t *testing.T) {
	s := play(t, func(n int, l string, _ net.Conn) (string, bool) { return "", n == 1 && l == "end" })
	q := queue(t, s.client())
	i, _ := q.Add(one("ann@b.test"), Who{Name: "k"}, "")
	turn(q)
	q.items[i.ID].Rcpts[0].Next = time.Now()
	turn(q)
	if g := s.got(); len(g) != 2 || g[0] != g[1] {
		t.Fatal("the second try must be the very same mail", len(g))
	}
	if i, _ = q.Get(i.ID); i.Rcpts[0].State != Sent || i.Rcpts[0].Tries != 2 {
		t.Fatal(i)
	}
}

// Closing and opening the vault while a mail is on its way must not send it twice.
func TestReopenWhileSending(t *testing.T) {
	hold, there := make(chan bool), make(chan bool)
	s := play(t, func(n int, l string, _ net.Conn) (string, bool) {
		if l == "end" && n == 1 {
			there <- true
			<-hold
		}
		return "", false
	})
	q := queue(t, s.client())
	i, _ := q.Add(one("ann@b.test"), Who{Name: "k"}, "")
	q.Step(context.Background())
	<-there
	q.Vault.Close()
	q.Step(context.Background())
	if err := q.Vault.Open("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	q.Step(context.Background())
	hold <- true
	q.wg.Wait()
	turn(q)
	if n := len(s.got()); n != 1 {
		t.Fatal("sent", n, "times")
	}
	if i, _ = q.Get(i.ID); i.Rcpts[0].State != Sent {
		t.Fatal(i)
	}
}

func TestWhereItMayGo(t *testing.T) {
	s := play(t, nil)
	for name, c := range map[string]struct {
		ip, mx string
		err    error
		never  bool
	}{
		"own machine":      {ip: "127.0.0.1", mx: "mx.b.test", never: true},
		"home network":     {ip: "192.168.1.1", mx: "mx.b.test", never: true},
		"cloud secrets":    {ip: "169.254.169.254", mx: "mx.b.test", never: true},
		"hidden in IPv6":   {ip: "::ffff:10.0.0.1", mx: "mx.b.test", never: true},
		"6to4":             {ip: "2002:7f00:1::1", mx: "mx.b.test", never: true},
		"nothing":          {ip: "0.0.0.0", mx: "mx.b.test", never: true},
		"takes no mail":    {ip: "127.0.0.1", mx: ".", never: true},
		"DNS does not say": {ip: "127.0.0.1", mx: "mx.b.test", err: errors.New("timeout"), never: false},
	} {
		cl := s.client()
		cl.private = false
		cl.DNS = book{mx: map[string][]string{"b.test": {c.mx}}, ip: map[string]string{"mx.b.test": c.ip}, err: c.err}
		_, err := cl.Deliver(context.Background(), "me@example.test", "ann@b.test", 1, nil)
		if err == nil || permanent(err) != c.never {
			t.Error(name, err)
		}
	}
	if s.calls != 0 {
		t.Error("we called a private address")
	}
}

// The relay gets a password, so it must prove its name.
func TestRelayMustProveItself(t *testing.T) {
	s := play(t, nil)
	c := s.client()
	c.Relay = &Relay{Addr: s.l.Addr().String(), User: "u", Password: func() (string, error) { return "secret", nil }}
	if _, err := c.Deliver(context.Background(), "me@example.test", "ann@b.test", 1, nil); err == nil || permanent(err) {
		t.Fatal(err)
	}
	plain := play(t, func(_ int, l string, _ net.Conn) (string, bool) {
		return "250-x\r\n250 AUTH PLAIN", strings.HasPrefix(l, "EHLO")
	})
	c.Relay.Addr = plain.l.Addr().String()
	if _, err := c.Deliver(context.Background(), "me@example.test", "ann@b.test", 1, nil); err == nil {
		t.Fatal("no encryption")
	}
	for _, l := range append(s.said, plain.said...) {
		if strings.HasPrefix(l, "AUTH") {
			t.Fatal("the password was given away")
		}
	}
}

func TestInputs(t *testing.T) {
	q := queue(t, nil)
	who := Who{Name: "k", Test: true}
	for _, m := range []*Mail{
		{From: "me@example.test\r\nBcc: x@evil.test", To: []string{"a@b.test"}, Text: "x"},
		{From: "me@example.test", To: []string{"a@b.test\nX: y"}, Text: "x"},
		{From: "me@example.test", To: []string{"a@b.test"}, Subject: "x\r\nBcc: x@evil.test", Text: "x"},
		{From: "\"a\r\nb\" <me@example.test>", To: []string{"a@b.test"}, Text: "x"},
		{From: "me@evil.test", To: []string{"a@b.test"}, Text: "x"},
		{From: "me@example.test", To: []string{"a@[127.0.0.1]"}, Text: "x"},
		{From: "me@example.test", To: []string{"a@localhost"}, Text: "x"},
		{From: "me@example.test", To: []string{"<a@b.test> RCPT"}, Text: "x"},
		{From: "me@example.test", Text: "x"},
		{From: "me@example.test", To: []string{"a@b.test"}},
		{From: "me@example.test", To: []string{"a@b.test"}, Text: "x", ReplyTo: "a@b.test\r\nX: y"},
		{From: "me@example.test", To: []string{"a@b.test"}, Text: "x", Attachments: []File{{Name: "a\r\nb"}}},
	} {
		if i, err := q.Add(m, who, ""); err == nil {
			t.Errorf("accepted %+v as %+v", m, i)
		}
	}
	m := &Mail{From: "Jörg Ä <me@example.test>", To: []string{"a@b.test"}, Bcc: []string{"secret@b.test", "A@b.test"}, Subject: strings.Repeat("sehr länger ", 40),
		Text: "text", HTML: "<b>html</b>", Attachments: []File{{Name: "../../übel.pdf", Type: "text/x\r\nEvil: 1", Content: []byte(strings.Repeat("z", 200))}}}
	i, err := q.Add(m, who, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(i.Rcpts) != 2 || i.Rcpts[0].State != Test {
		t.Error(i.Rcpts)
	}
	r, _ := q.Text(i.ID)
	b, _ := io.ReadAll(r)
	for l := range strings.SplitSeq(string(b), "\r\n") {
		if len(l) > 200 || strings.ContainsFunc(l, func(r rune) bool { return r > '~' || r < ' ' && r != '\t' }) {
			t.Errorf("unusual line %q", l)
		}
	}
	if strings.Contains(string(b), "secret@") || strings.Contains(string(b), "Evil") {
		t.Error("Bcc or a trick is visible")
	}
	p, _ := mail.ReadMessage(bytes.NewReader(b))
	_, params, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
	mr, parts := multipart.NewReader(p.Body, params["boundary"]), 0
	for {
		x, err := mr.NextPart()
		if err != nil {
			break
		}
		if parts++; parts == 2 && x.FileName() != "übel.pdf" {
			t.Error(x.FileName())
		}
	}
	if parts != 2 {
		t.Error(parts)
	}
}

func TestLimitsAndRepeats(t *testing.T) {
	q := queue(t, nil)
	who := Who{Name: "k", Test: true, Daily: 3}
	a, err := q.Add(one("a@b.test"), who, "n1")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := q.Add(one("a@b.test"), who, "n1"); err != nil || b.ID != a.ID {
		t.Error("a repeated request made a second mail", err)
	}
	if _, err := q.Add(one("other@b.test"), who, "n1"); err != ErrReused {
		t.Error(err)
	}
	// The limit must also hold after a restart.
	q2 := &Queue{Dir: q.Dir, Host: q.Host, Vault: q.Vault, Sign: q.Sign}
	q2.Add(one("a@b.test"), who, "")
	q2.Add(one("a@b.test"), who, "")
	if _, err := q2.Add(one("a@b.test"), who, ""); err != ErrLimit {
		t.Error(err)
	}
	if _, err := q2.Add(one("a@b.test"), Who{Name: "live"}, ""); err != ErrOff {
		t.Error(err)
	}
	q2.Vault.Close()
	if _, err := q2.Add(one("a@b.test"), Who{Name: "z", Test: true}, ""); err != vault.ErrClosed {
		t.Error(err)
	}
	// Many at the same moment, all with one number: one mail.
	q3 := queue(t, nil)
	ids := make(chan string, 20)
	for range 20 {
		go func() {
			i, err := q3.Add(one("a@b.test"), Who{Name: "k", Test: true}, "same")
			ids <- fmt.Sprint(i != nil && i.ID != "", err, i.ID)
		}()
	}
	first := <-ids
	for range 19 {
		if x := <-ids; x != first {
			t.Error(x, first)
		}
	}
}

// Sending can be switched on, changed and switched off while the queue runs.
func TestUse(t *testing.T) {
	q := queue(t, nil)
	if _, err := q.Add(one("ann@b.test"), Who{Name: "k"}, ""); err != ErrOff {
		t.Fatal(err)
	}
	s := play(t, nil)
	q.Use(s.client())
	i, err := q.Add(one("ann@b.test"), Who{Name: "k"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { turn(q) })
	wg.Go(func() { q.Use(s.client()) })
	wg.Wait()
	turn(q)
	if i, _ = q.Get(i.ID); i.Rcpts[0].State != Sent || len(s.got()) != 1 {
		t.Fatal(i.Rcpts[0])
	}
	q.Use(nil)
	if _, err := q.Add(one("ann@b.test"), Who{Name: "k"}, ""); err != ErrOff {
		t.Fatal(err)
	}
}
