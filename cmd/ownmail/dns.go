package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"ownmail/internal/cloudflare"
)

// zone asks the name servers of a domain directly. The usual servers remember for up to
// hours that a name did not exist. If we asked them before you add an entry, they would hide
// it from us, and from others, long after it is there.
type zone struct {
	name string
	ask  *net.Resolver
}

func resolver(address string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, n, address)
	}}
}

func missing(err error) bool {
	var d *net.DNSError
	return errors.As(err, &d) && d.IsNotFound
}

// findZone goes from the end of the name to its front and stops at the first gap, so that
// it asks for as few names as possible that do not exist yet. The server it asks should be
// one that few mail services use, for the reason above.
func findZone(ctx context.Context, domain, server string) (*zone, []string, error) {
	r := resolver(server)
	parts := strings.Split(domain, ".")
	var z string
	var servers []string
	for i := len(parts) - 2; i >= 0; i-- {
		n := strings.Join(parts[i:], ".")
		l, err := r.LookupNS(ctx, n+".")
		if missing(err) && z == "" {
			continue // such as "co.in", which may be no zone of its own
		}
		if missing(err) {
			break
		}
		if err != nil {
			return nil, nil, errors.New("I cannot ask the DNS about " + n)
		}
		z, servers = n, nil
		for _, s := range l {
			servers = append(servers, strings.ToLower(strings.TrimSuffix(s.Host, ".")))
		}
	}
	if z == "" {
		return nil, nil, errors.New("the DNS does not know " + domain + "; is it registered, and has it name servers?")
	}
	_, port, err := net.SplitHostPort(server)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range servers {
		if a, err := r.LookupNetIP(ctx, "ip4", s+"."); err == nil && len(a) > 0 {
			return &zone{z, resolver(net.JoinHostPort(a[0].Unmap().String(), port))}, servers, nil
		}
	}
	return nil, nil, errors.New("the name servers of " + z + " have no address")
}

// dnsHome guesses who manages a domain by the names of its name servers.
func dnsHome(servers []string) string {
	all := func(end string) bool {
		return len(servers) > 0 && !slices.ContainsFunc(servers, func(s string) bool { return !strings.HasSuffix(s, end) })
	}
	switch {
	case all(".ns.cloudflare.com"):
		return "cloudflare"
	case all(".vercel-dns.com"):
		return "vercel"
	}
	return "manual"
}

func (z *zone) raw(ctx context.Context, kind, name string) (l []string, err error) {
	name += "."
	switch kind {
	case "A":
		a, e := z.ask.LookupNetIP(ctx, "ip4", name)
		for err = e; len(a) > 0; a = a[1:] {
			l = append(l, a[0].Unmap().String())
		}
	case "MX":
		m, e := z.ask.LookupMX(ctx, name)
		for err = e; len(m) > 0; m = m[1:] {
			l = append(l, strings.ToLower(strings.TrimSuffix(m[0].Host, ".")))
		}
	case "TXT":
		l, err = z.ask.LookupTXT(ctx, name)
	}
	if missing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the name servers of " + z.name + " do not answer; does this network block DNS?")
	}
	slices.Sort(l)
	return l, nil
}

// at tells what a name holds. Many domains answer for every name that does not exist (an
// entry for "*"). That is not in our way, because a real entry goes first.
func (z *zone) at(ctx context.Context, kind, name string) (l []cloudflare.Record, err error) {
	have, err := z.raw(ctx, kind, name)
	if err != nil || len(have) == 0 {
		return nil, err
	}
	if _, up, _ := strings.Cut(name, "."); name != z.name {
		any, err := z.raw(ctx, kind, strings.ToLower(rand.Text()[:12])+"."+up)
		if err != nil {
			return nil, err
		}
		if slices.Equal(any, have) {
			return nil, nil
		}
	}
	for _, v := range have {
		l = append(l, cloudflare.Record{Type: kind, Name: name, Content: v})
	}
	return l, nil
}

// needed lists our entries in a fixed order, the address of the server first.
func (l *launcher) needed(address string) []cloudflare.Record {
	out := []cloudflare.Record{{Type: "A", Name: l.st.Host, Content: address}}
	for _, k := range slices.Sorted(maps.Keys(l.st.Records)) {
		r := l.st.Records[k]
		out = append(out, cloudflare.Record{Type: r.Type, Name: r.Name, Content: r.Content, Priority: r.Priority})
	}
	return out
}

func stuckAt(s cloudflare.Step) error {
	return fmt.Errorf("%s %s holds something else now: %s. Remove it or decide what it is for, then run the command again", s.Want.Type, s.Want.Name, clean(s.Old))
}

// vercelDNS adds what is missing. It remembers the numbers of its own entries, so that
// removing the server later removes these and nothing else.
func (l *launcher) vercelDNS(ctx context.Context, address string) error {
	have, err := l.vc.Records(ctx, l.st.Zone)
	if err != nil {
		return err
	}
	for _, w := range l.needed(address) {
		s := cloudflare.Compare(w, named(have, w.Name))
		switch s.Kind {
		case cloudflare.Fine:
			continue
		case cloudflare.Add:
		default:
			return stuckAt(s)
		}
		id, err := l.vc.Add(ctx, l.st.Zone, w)
		if err != nil {
			return fmt.Errorf("%s %s: %w", w.Type, w.Name, err)
		}
		l.st.Made = append(l.st.Made, id)
		if err := l.save(); err != nil {
			return err
		}
		fmt.Printf("   made     %-4s %s\n", w.Type, w.Name)
	}
	return nil
}

func named(l []cloudflare.Record, name string) (out []cloudflare.Record) {
	for _, r := range l {
		if strings.EqualFold(r.Name, name) {
			out = append(out, r)
		}
	}
	return out
}

// manualDNS shows the entries and waits until the name servers of the domain have them.
// It reports whether all are there.
func (l *launcher) manualDNS(ctx context.Context, address string) (bool, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DNS entries for %s, to add where you manage %s.\n", l.st.Domain, l.st.Zone)
	fmt.Fprint(&b, "Most providers want the short name; @ means the domain itself. Switch off any proxy for them.\n")
	want := l.needed(address)
	for _, r := range want {
		short := strings.TrimSuffix(strings.TrimSuffix(r.Name, l.st.Zone), ".")
		fmt.Fprintf(&b, "\n  Type      %s\n  Name      %s      (in full: %s)\n  Value     %s\n", r.Type, or(short, "@"), r.Name, r.Content)
		if r.Priority != nil {
			fmt.Fprintf(&b, "  Priority  %d\n", *r.Priority)
		}
	}
	if err := os.WriteFile(l.file("dns.txt"), b.Bytes(), 0o600); err != nil {
		return false, err
	}
	for shown := false; ; {
		z, _, err := findZone(ctx, l.st.Domain, l.resolver)
		var open []string
		if err != nil {
			open = []string{err.Error()}
		} else {
			for _, w := range want {
				have, err := z.at(ctx, w.Type, w.Name)
				if err != nil {
					open = []string{err.Error()}
					break
				}
				if s := cloudflare.Compare(w, have); s.Kind == cloudflare.Add {
					open = append(open, "missing  "+w.Type+" "+w.Name)
				} else if s.Kind != cloudflare.Fine {
					open = append(open, "wrong    "+w.Type+" "+w.Name+"   now: "+clean(s.Old))
				}
			}
		}
		if len(open) == 0 {
			fmt.Println("   All DNS entries are there.")
			return true, nil
		}
		if !shown {
			shown = true
			fmt.Printf("\n%s\nThis list is also in %s\n\n", b.Bytes(), l.file("dns.txt"))
		} else {
			fmt.Println("   " + strings.Join(open, "\n   "))
		}
		a, err := question("   Press Return when you have added them, or type later", "")
		if err != nil {
			return false, err
		}
		if a == "later" {
			return false, nil
		}
	}
}
