// Package auth answers one question about an email: did it really come from the domain that
// it shows? It combines SPF (RFC 7208), DKIM (RFC 6376) and DMARC (RFC 9989).
package auth

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// ErrNotFound means that DNS answered, and the answer is "nothing there". Any other error
// means that we do not know, which is very different: it must never count as a "no".
var ErrNotFound = errors.New("no such record")

// DNS is what the checks need from the internet's phone book. Tests replace it.
type DNS interface {
	TXT(ctx context.Context, name string) ([]string, error)
	IP(ctx context.Context, name string, v6 bool) ([]netip.Addr, error)
	MX(ctx context.Context, name string) ([]string, error)
	PTR(ctx context.Context, ip netip.Addr) ([]string, error)
}

// System uses the computer's own DNS settings.
type System struct{ R net.Resolver }

// NewSystem returns a System; with server ("1.1.1.1:53") that one is asked instead of the
// computer's own. Some home routers cannot pass on large answers, and large companies have
// large records. A mail server should have its own DNS server on the same machine.
func NewSystem(server string) *System {
	s := &System{}
	if server != "" {
		s.R = net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		}}
	}
	return s
}

func dnsErr(n int, err error) error {
	var de *net.DNSError
	switch {
	case errors.As(err, &de) && de.IsNotFound:
		return ErrNotFound
	case n > 0: // some records were unusable; the rest are fine
		return nil
	case err == nil:
		return ErrNotFound
	}
	return err
}

// abs adds the final dot, so that the local search domain is never appended.
func abs(name string) string { return strings.TrimSuffix(name, ".") + "." }

func (s *System) TXT(ctx context.Context, name string) ([]string, error) {
	v, err := s.R.LookupTXT(ctx, abs(name))
	return v, dnsErr(len(v), err)
}

func (s *System) IP(ctx context.Context, name string, v6 bool) ([]netip.Addr, error) {
	n := "ip4"
	if v6 {
		n = "ip6"
	}
	v, err := s.R.LookupNetIP(ctx, n, abs(name))
	return v, dnsErr(len(v), err)
}

func (s *System) MX(ctx context.Context, name string) ([]string, error) {
	v, err := s.R.LookupMX(ctx, abs(name))
	var out []string
	for _, m := range v {
		out = append(out, m.Host)
	}
	return out, dnsErr(len(v), err)
}

func (s *System) PTR(ctx context.Context, ip netip.Addr) ([]string, error) {
	v, err := s.R.LookupAddr(ctx, ip.String())
	return v, dnsErr(len(v), err)
}

// validName reports whether DNS could hold this name. Underscores occur in names like
// _spf.example.com.
func validName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			if l[i] < ' ' || l[i] > '~' {
				return false
			}
		}
	}
	return true
}

// hostName is the stricter form for domains that people and policies use.
func hostName(s string) bool {
	return validName(s) && strings.Trim(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz0123456789-._") == ""
}

func under(name, domain string) bool { return name == domain || strings.HasSuffix(name, "."+domain) }

func norm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Own answers for our own signing key itself. Our mail to ourselves must be provable even
// before the DNS entry exists, and while the internet is away.
type Own struct {
	DNS
	Record func() (name, value string, err error)

	mu          sync.Mutex
	name, value string
}

func (o *Own) TXT(ctx context.Context, name string) ([]string, error) {
	if strings.Contains(name, "._domainkey.") {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.name == "" {
			if n, v, err := o.Record(); err == nil { // needs the open vault once
				o.name, o.value = norm(n), v
			}
		}
		if o.name != "" && norm(name) == o.name {
			return []string{o.value}, nil
		}
	}
	return o.DNS.TXT(ctx, name)
}
