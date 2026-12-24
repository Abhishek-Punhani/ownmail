package outbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"ownmail/internal/auth"
)

// Client delivers one mail to one person: it finds the server of their domain and speaks
// SMTP with it, this time as the caller.
type Client struct {
	Host  string   // our name
	DNS   auth.DNS // the phone book
	Port  string   // "25"; tests use another
	Relay *Relay   // nil: deliver directly

	OwnDomain, OwnAddr string // mail to ourselves goes straight to our own front door

	private bool           // tests only: allow servers inside this network
	roots   *x509.CertPool // tests only
}

// Relay is a service that delivers for us, for networks that may not use port 25.
type Relay struct {
	Addr, User string
	Password   func() (string, error) // locked in the vault
}

// Refused is an answer of the other server that is not a yes.
type Refused struct {
	Code int
	Text string
	AtTo bool // it was about the recipient, not about us or the mail
}

func (r *Refused) Error() string { return fmt.Sprintf("%d %s", r.Code, r.Text) }

// ErrNever means that trying again is pointless.
var ErrNever = errors.New("undeliverable")

// permanent tells a "never" from a "not now".
func permanent(err error) bool {
	var r *Refused
	return errors.Is(err, ErrNever) || errors.As(err, &r) && r.Code >= 500
}

// Inside reports addresses that are not on the public internet. A stranger can publish
// "my mail server is 127.0.0.1" and would make us talk to our own machines.
func Inside(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return true
	}
	for _, p := range insiders {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var insiders = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"} { // the last four can hide an IPv4 address
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// servers finds where mail for a domain goes, best first.
func (c *Client) servers(ctx context.Context, domain string) ([]string, error) {
	mx, err := c.DNS.MX(ctx, domain)
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return []string{domain}, nil // RFC 5321, 5.1: then the domain itself is the server
	case err != nil:
		return nil, fmt.Errorf("the mail server of %s is not known now", domain)
	case len(mx) == 1 && strings.Trim(mx[0], ".") == "":
		return nil, fmt.Errorf("%w: %s takes no mail", ErrNever, domain) // RFC 7505
	}
	return mx[:min(len(mx), 5)], nil
}

// Deliver returns how the line was protected. After an error that is not permanent, the
// caller should try again later.
func (c *Client) Deliver(ctx context.Context, from, to string, size int64, text func() (io.ReadCloser, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	domain := strings.ToLower(to[strings.LastIndexByte(to, '@')+1:])
	try := func(host, addr string, strict bool) (string, bool, error) {
		d := net.Dialer{Timeout: 30 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return "", false, fmt.Errorf("%s cannot be reached", host)
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		s := &talk{conn: conn, r: bufio.NewReader(conn)}
		how, err := c.speak(s, host, strict, from, to, size, text)
		return how, s.begun, err
	}
	if domain == strings.ToLower(c.OwnDomain) && c.OwnAddr != "" {
		how, _, err := try(c.Host, c.OwnAddr, false)
		return how, err
	}
	if c.Relay != nil {
		host, _, err := net.SplitHostPort(c.Relay.Addr)
		if err != nil {
			return "", err
		}
		how, _, err := try(host, c.Relay.Addr, true)
		return how, err
	}
	hosts, err := c.servers(ctx, domain)
	if err != nil {
		return "", err
	}
	last := error(nil)
	for _, h := range hosts {
		h = strings.TrimSuffix(h, ".")
		var ips []netip.Addr
		known := false
		for _, v6 := range []bool{false, true} {
			l, err := c.DNS.IP(ctx, h, v6)
			known = known || err == nil || errors.Is(err, auth.ErrNotFound)
			ips = append(ips, l[:min(len(l), 2)]...)
		}
		if len(ips) == 0 {
			if last = fmt.Errorf("%s has no address", h); !known {
				last = fmt.Errorf("the address of %s is not known now", h)
			} else if h == domain {
				last = fmt.Errorf("%w: %s has no mail server", ErrNever, domain)
			}
			continue
		}
		for _, ip := range ips {
			if Inside(ip) && !c.private {
				if last == nil { // another server may only be away for now
					last = fmt.Errorf("%w: %s points into a private network", ErrNever, h)
				}
				continue
			}
			// The address that was checked is the one that is called; asking DNS again could
			// give another answer.
			how, begun, err := try(h, net.JoinHostPort(ip.String(), c.Port), false)
			if err == nil || begun {
				return how, err // this server took a decision about this mail
			}
			last = err
		}
	}
	return "", last
}

// Check signs in at the relay and hangs up, so that a wrong password shows at once.
func (c *Client) Check(ctx context.Context) error {
	host, _, err := net.SplitHostPort(c.Relay.Addr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Relay.Addr)
	if err != nil {
		return fmt.Errorf("%s cannot be reached", c.Relay.Addr)
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_, err = c.speak(&talk{conn: conn, r: bufio.NewReader(conn)}, host, true, "", "", 0, nil)
	return err
}

// talk is one conversation.
type talk struct {
	conn  net.Conn
	r     *bufio.Reader
	begun bool // our mail was offered
}

func (t *talk) send(line string) error {
	t.conn.SetWriteDeadline(time.Now().Add(2 * time.Minute))
	_, err := io.WriteString(t.conn, line+"\r\n")
	return err
}

// reply reads an answer, which may have several lines: "250-..." until "250 ...".
func (t *talk) reply(wait time.Duration) (code int, lines []string, err error) {
	t.conn.SetReadDeadline(time.Now().Add(wait))
	size := 0
	for {
		b, err := t.r.ReadSlice('\n')
		if size += len(b); err != nil || size > 32<<10 || len(b) < 4 {
			return 0, nil, errors.New("the other server broke off or answered nonsense")
		}
		l := strings.TrimRight(string(b), "\r\n")
		n, err := strconv.Atoi(l[:min(3, len(l))])
		if err != nil || n < 200 || n > 599 || code != 0 && n != code || len(l) > 3 && l[3] != ' ' && l[3] != '-' {
			return 0, nil, errors.New("the other server answered nonsense")
		}
		code = n
		if len(l) > 4 {
			lines = append(lines, l[4:])
		}
		if len(l) == 3 || l[3] == ' ' {
			return code, lines, nil
		}
	}
}

// say sends a command and expects an answer that starts with want.
func (t *talk) say(cmd string, want int) ([]string, error) {
	if err := t.send(cmd); err != nil {
		return nil, errors.New("the connection broke")
	}
	return t.expect(want, 5*time.Minute)
}

func (t *talk) expect(want int, wait time.Duration) ([]string, error) {
	code, lines, err := t.reply(wait)
	if err != nil {
		return nil, err
	}
	if code/100 != want {
		if code < 400 {
			return nil, errors.New("the other server answered out of order")
		}
		return nil, &Refused{Code: code, Text: clip(strings.Join(lines, " "), 300)}
	}
	return lines, nil
}

func (c *Client) hello(t *talk) (map[string]string, error) {
	lines, err := t.say("EHLO "+c.Host, 2)
	if err != nil {
		return nil, err
	}
	can := map[string]string{}
	for _, l := range lines[min(1, len(lines)):] {
		k, v, _ := strings.Cut(l, " ")
		can[strings.ToUpper(k)] = strings.ToUpper(v)
	}
	return can, nil
}

func (c *Client) speak(t *talk, host string, strict bool, from, to string, size int64, text func() (io.ReadCloser, error)) (string, error) {
	how := "without encryption"
	secure := func() error {
		// Between mail servers, certificates often do not fit the name, and an attacker could
		// also hide STARTTLS. So this protects from listeners, not from an active attacker. A
		// relay gets our password and has to prove who it is.
		tc := tls.Client(t.conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: !strict, RootCAs: c.roots})
		tc.SetDeadline(time.Now().Add(time.Minute))
		if err := tc.Handshake(); err != nil {
			return fmt.Errorf("no safe connection to %s", host)
		}
		tc.SetDeadline(time.Time{})
		t.conn, t.r, how = tc, bufio.NewReader(tc), tls.VersionName(tc.ConnectionState().Version)
		return nil
	}
	if strict && strings.HasSuffix(c.Relay.Addr, ":465") {
		if err := secure(); err != nil {
			return "", err
		}
	}
	if _, err := t.expect(2, 5*time.Minute); err != nil {
		return "", err
	}
	can, err := c.hello(t)
	if err != nil {
		return "", err
	}
	if _, ok := can["STARTTLS"]; ok && how == "without encryption" {
		if _, err := t.say("STARTTLS", 2); err != nil {
			return "", err
		}
		if t.r.Buffered() > 0 { // somebody slipped in text before the encryption began
			return "", errors.New("text was slipped in before the encryption")
		}
		if err := secure(); err != nil {
			return "", err
		}
		if can, err = c.hello(t); err != nil { // what was said before may be forged
			return "", err
		}
	}
	if strict {
		if how == "without encryption" {
			return "", errors.New("the relay offers no encryption")
		}
		if c.Relay.User != "" {
			if !strings.Contains(" "+can["AUTH"]+" ", " PLAIN ") {
				return "", errors.New("the relay does not offer AUTH PLAIN")
			}
			pw, err := c.Relay.Password()
			if err != nil {
				return "", err
			}
			p := base64.StdEncoding.EncodeToString([]byte("\x00" + c.Relay.User + "\x00" + pw))
			if _, err := t.say("AUTH PLAIN "+p, 2); err != nil {
				// A wrong password is our mistake, not a reason to give up the mail.
				return "", errors.New("the relay did not accept the login")
			}
		}
	}
	if text == nil { // only a test of the login
		t.send("QUIT")
		return how, nil
	}
	param := ""
	if v, ok := can["SIZE"]; ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && size > n {
			return "", fmt.Errorf("%w: the mail is too big for %s", ErrNever, host)
		}
		param = fmt.Sprintf(" SIZE=%d", size)
	}
	t.begun = true
	if _, err := t.say("MAIL FROM:<"+from+">"+param, 2); err != nil {
		return "", err
	}
	if _, err := t.say("RCPT TO:<"+to+">", 2); err != nil {
		var r *Refused
		if errors.As(err, &r) {
			r.AtTo = true
		}
		return "", err
	}
	if _, err := t.say("DATA", 3); err != nil {
		return "", err
	}
	f, err := text()
	if err != nil {
		return "", err // no final dot: the other server throws away what it has
	}
	defer f.Close()
	if err := t.data(f); err != nil {
		return "", err
	}
	// Only this answer passes the responsibility on. If it gets lost, the mail is sent
	// again, with the same Message-ID: twice is better than never.
	if _, err := t.expect(2, 10*time.Minute); err != nil {
		return "", err
	}
	t.send("QUIT")
	return how, nil
}

// data sends the text. A dot at the start of a line is doubled, because a line with a
// single dot means "the end".
func (t *talk) data(r io.Reader) error {
	in, out := bufio.NewReaderSize(r, 32<<10), bufio.NewWriterSize(slow{t.conn}, 32<<10)
	last := byte('\n')
	for {
		b, err := in.ReadByte()
		if err == io.EOF {
			break
		} else if err != nil {
			return err
		}
		if b == '\n' && last != '\r' || last == '\r' && b != '\n' {
			return fmt.Errorf("%w: a line has a wrong ending", ErrNever)
		}
		if b == '.' && last == '\n' {
			out.WriteByte('.')
		}
		if err := out.WriteByte(b); err != nil {
			return errors.New("the connection broke")
		}
		last = b
	}
	if last != '\n' {
		out.WriteString("\r\n")
	}
	out.WriteString(".\r\n")
	if out.Flush() != nil {
		return errors.New("the connection broke")
	}
	return nil
}

// slow gives every piece its own time limit.
type slow struct{ net.Conn }

func (s slow) Write(p []byte) (int, error) {
	s.SetWriteDeadline(time.Now().Add(3 * time.Minute))
	return s.Conn.Write(p)
}
