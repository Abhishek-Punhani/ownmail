package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The seven answers of SPF. "none" and the two errors all mean "not proven", for different
// reasons.
const (
	None      = "none"
	Neutral   = "neutral"
	Pass      = "pass"
	Fail      = "fail"
	SoftFail  = "softfail"
	TempError = "temperror"
	PermError = "permerror"
)

const (
	maxLookups = 10 // a record is written by a stranger and must not make us work forever
	maxVoid    = 2
)

type spf struct {
	ctx            context.Context
	dns            DNS
	ip             netip.Addr
	sender, helo   string
	lookups, voids int
}

// CheckSPF asks whether the domain lets this IP address send its mail. Without a sender
// (bounces) the name from the greeting is checked instead. It returns the domain checked.
func CheckSPF(ctx context.Context, dns DNS, ip netip.Addr, from, helo string) (result, domain string) {
	if from == "" {
		from = "postmaster@" + helo
	}
	at := strings.LastIndexByte(from, '@')
	domain = norm(from[at+1:])
	if at <= 0 {
		from = "postmaster@" + domain
	}
	s := &spf{ctx: ctx, dns: dns, ip: ip.Unmap().WithZone(""), sender: from, helo: helo}
	return s.check(domain), domain
}

type term struct {
	result string // when it matches
	name   string
	spec   string // domain, may contain macros
	net    netip.Prefix
	c4, c6 int
}

func (s *spf) check(domain string) string {
	if !validName(domain) {
		return None
	}
	txt, err := s.dns.TXT(s.ctx, domain)
	if errors.Is(err, ErrNotFound) {
		return None
	} else if err != nil {
		return TempError
	}
	var recs []string
	for _, t := range txt {
		if l := strings.ToLower(t); l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ") {
			recs = append(recs, t)
		}
	}
	if len(recs) == 0 {
		return None
	} else if len(recs) > 1 {
		return PermError
	}
	// The whole record is checked before any of it is used.
	terms, redirect, ok := parseSPF(recs[0][6:])
	if !ok {
		return PermError
	}
	for _, t := range terms {
		match, bad := s.match(t, domain)
		if bad != "" {
			return bad
		}
		if match {
			return t.result
		}
	}
	if redirect == "" {
		return Neutral
	}
	if s.lookups++; s.lookups > maxLookups {
		return PermError
	}
	name, bad := s.expand(redirect, domain)
	if bad != "" {
		return bad
	}
	if r := s.check(name); r != None {
		return r
	}
	return PermError
}

var (
	modifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*=`)
	cidr     = regexp.MustCompile(`(/(0|[1-9][0-9]?))?(//(0|[1-9][0-9]{0,2}))?$`)
	macro    = regexp.MustCompile(`%\{([a-zA-Z])([0-9]*)([rR]?)([.+,/_=-]*)\}|%[%_-]`)
	topLabel = regexp.MustCompile(`^([A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*|[A-Za-z0-9]+-[A-Za-z0-9-]*[A-Za-z0-9])$`)
)

func parseSPF(rec string) (terms []term, redirect string, ok bool) {
	for i := 0; i < len(rec); i++ {
		if rec[i] < ' ' || rec[i] > '~' {
			return nil, "", false
		}
	}
	seen := map[string]bool{}
	for _, f := range strings.Split(rec, " ") {
		if f == "" {
			continue
		}
		if m := modifier.FindString(f); m != "" {
			name, val := strings.ToLower(m[:len(m)-1]), f[len(m):]
			if name == "redirect" || name == "exp" {
				if seen[name] || !validSpec(val) {
					return nil, "", false
				}
				seen[name] = true
				if name == "redirect" {
					redirect = val
				}
			} else if !validMacros(val, true) {
				return nil, "", false
			}
			continue
		}
		t, good := parseTerm(f)
		if !good {
			return nil, "", false
		}
		terms = append(terms, t)
	}
	return terms, redirect, true
}

func parseTerm(f string) (t term, ok bool) {
	t = term{result: Pass, c4: 32, c6: 128}
	if i := strings.IndexByte("+-~?", f[0]); i >= 0 {
		t.result, f = []string{Pass, Fail, SoftFail, Neutral}[i], f[1:]
	}
	end := strings.IndexAny(f, ":/")
	if end < 0 {
		end = len(f)
	}
	t.name = strings.ToLower(f[:end])
	arg := f[end:]
	hasSpec := strings.HasPrefix(arg, ":")
	switch t.name {
	case "all":
		return t, arg == ""
	case "ip4", "ip6":
		if !hasSpec {
			return t, false
		}
		return t, t.parseNet(arg[1:])
	case "include", "exists":
		t.spec = strings.TrimPrefix(arg, ":")
		return t, hasSpec && validSpec(t.spec)
	case "ptr":
		t.spec = strings.TrimPrefix(arg, ":")
		return t, arg == "" || hasSpec && validSpec(t.spec)
	case "a", "mx":
		m := cidr.FindStringSubmatch(arg)
		if m[2] != "" {
			t.c4, _ = strconv.Atoi(m[2])
		}
		if m[4] != "" {
			t.c6, _ = strconv.Atoi(m[4])
		}
		t.spec = strings.TrimPrefix(arg[:len(arg)-len(m[0])], ":")
		if t.c4 > 32 || t.c6 > 128 {
			return t, false
		}
		return t, t.spec == "" && !hasSpec && len(m[0]) == len(arg) || hasSpec && validSpec(t.spec)
	}
	return t, false
}

func (t *term) parseNet(s string) bool {
	a, bits, has := strings.Cut(s, "/")
	ip, err := netip.ParseAddr(a)
	if err != nil || ip.Zone() != "" || ip.Is4() != (t.name == "ip4") {
		return false
	}
	n := ip.BitLen()
	if has {
		if n, err = strconv.Atoi(bits); err != nil || bits != strconv.Itoa(n) || n < 0 || n > ip.BitLen() {
			return false
		}
	}
	t.net = netip.PrefixFrom(ip, n)
	return true
}

func validMacros(s string, text bool) bool {
	rest := macro.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) > 2 {
			g := macro.FindStringSubmatch(m)
			letters := "slodiphv"
			if text {
				letters += "crt"
			}
			if !strings.Contains(letters, strings.ToLower(g[1])) || g[2] != "" && strings.Trim(g[2], "0") == "" {
				return "%"
			}
		}
		return ""
	})
	return !strings.Contains(rest, "%")
}

// validSpec: a domain that ends in a macro or in a plausible top-level name.
func validSpec(s string) bool {
	if s == "" || !validMacros(s, false) {
		return false
	}
	tail := s
	if m := macro.FindAllStringIndex(s, -1); m != nil {
		tail = s[m[len(m)-1][1]:]
	}
	if tail == "" {
		return true
	}
	tail = strings.TrimSuffix(tail, ".")
	i := strings.LastIndexByte(tail, '.')
	return i >= 0 && topLabel.MatchString(tail[i+1:])
}

// match evaluates one term. bad is set when the whole check must end with an error.
func (s *spf) match(t term, domain string) (match bool, bad string) {
	switch t.name {
	case "all":
		return true, ""
	case "ip4", "ip6":
		return t.net.Contains(s.ip), ""
	}
	if s.lookups++; s.lookups > maxLookups {
		return false, PermError
	}
	name := domain
	if t.spec != "" {
		if name, bad = s.expand(t.spec, domain); bad != "" {
			return false, bad
		}
	}
	if t.name == "include" {
		switch r := s.check(name); r {
		case Pass:
			return true, ""
		case TempError:
			return false, TempError
		case PermError, None:
			return false, PermError
		}
		return false, ""
	}
	if t.name == "ptr" {
		return slices.ContainsFunc(s.names(), func(n string) bool { return under(n, norm(name)) }), ""
	}
	if !validName(name) {
		return false, "" // cannot exist
	}
	switch t.name {
	case "exists":
		ips, bad := s.ips(name, false, true)
		return len(ips) > 0, bad
	case "a":
		ips, bad := s.ips(name, s.ip.Is6(), true)
		return s.near(ips, t), bad
	}
	hosts, err := s.dns.MX(s.ctx, name)
	if errors.Is(err, ErrNotFound) {
		return false, s.void()
	} else if err != nil {
		return false, TempError
	}
	if len(hosts) > 10 {
		return false, PermError
	}
	for _, h := range hosts {
		if !validName(h) {
			continue
		}
		ips, bad := s.ips(h, s.ip.Is6(), false)
		if bad != "" || s.near(ips, t) {
			return bad == "", bad
		}
	}
	return false, ""
}

func (s *spf) near(ips []netip.Addr, t term) bool {
	bits := t.c4
	if s.ip.Is6() {
		bits = t.c6
	}
	return slices.ContainsFunc(ips, func(ip netip.Addr) bool {
		p, err := ip.Unmap().Prefix(bits)
		return err == nil && p.Contains(s.ip)
	})
}

func (s *spf) void() string {
	if s.voids++; s.voids > maxVoid {
		return PermError
	}
	return ""
}

func (s *spf) ips(name string, v6, countVoid bool) ([]netip.Addr, string) {
	ips, err := s.dns.IP(s.ctx, name, v6)
	if errors.Is(err, ErrNotFound) {
		if countVoid {
			return nil, s.void()
		}
		return nil, ""
	} else if err != nil {
		return nil, TempError
	}
	return ips, ""
}

// names gives the host names of the caller. Whoever owns the IP address can claim any name
// there, so a name counts only if it points back to the address.
func (s *spf) names() []string {
	ptr, err := s.dns.PTR(s.ctx, s.ip)
	if err != nil {
		return nil
	}
	var out []string
	for i, n := range ptr {
		if i == 10 {
			break
		}
		if !validName(n) {
			continue
		}
		if ips, err := s.dns.IP(s.ctx, n, s.ip.Is6()); err == nil && slices.ContainsFunc(ips, func(a netip.Addr) bool { return a.Unmap() == s.ip }) {
			out = append(out, norm(n))
		}
	}
	return out
}

// expand fills in macros such as %{i}, the caller's address.
func (s *spf) expand(spec, domain string) (name, bad string) {
	out := macro.ReplaceAllStringFunc(spec, func(m string) string {
		switch m {
		case "%%":
			return "%"
		case "%_":
			return " "
		case "%-":
			return "%20"
		}
		g := macro.FindStringSubmatch(m)
		v := s.value(strings.ToLower(g[1]), domain)
		if v == "" && s.lookups > maxLookups {
			bad = PermError
		}
		split := g[4]
		if split == "" {
			split = "."
		}
		parts := splitAny(v, split)
		if g[3] != "" {
			slices.Reverse(parts)
		}
		if n, err := strconv.Atoi(g[2]); err == nil && n < len(parts) {
			parts = parts[len(parts)-n:]
		}
		v = strings.Join(parts, ".")
		if g[1] != strings.ToLower(g[1]) {
			v = urlEscape(v)
		}
		return v
	})
	out = strings.TrimSuffix(out, ".")
	for len(out) > 253 {
		_, rest, ok := strings.Cut(out, ".")
		if !ok {
			break
		}
		out = rest
	}
	return out, bad
}

func (s *spf) value(letter, domain string) string {
	at := strings.LastIndexByte(s.sender, '@')
	switch letter {
	case "s":
		return s.sender
	case "l":
		return s.sender[:at]
	case "o":
		return s.sender[at+1:]
	case "d":
		return domain
	case "h":
		return s.helo
	case "v":
		if s.ip.Is4() {
			return "in-addr"
		}
		return "ip6"
	case "i":
		if s.ip.Is4() {
			return s.ip.String()
		}
		var b []string
		for _, x := range s.ip.As16() {
			b = append(b, fmt.Sprintf("%x", x>>4), fmt.Sprintf("%x", x&15))
		}
		return strings.Join(b, ".")
	case "p":
		if s.lookups++; s.lookups > maxLookups {
			return ""
		}
		names := s.names()
		for _, n := range names {
			if n == domain {
				return n
			}
		}
		for _, n := range names {
			if under(n, domain) {
				return n
			}
		}
		if len(names) > 0 {
			return names[0]
		}
	}
	return "unknown"
}

func splitAny(s, chars string) []string {
	out := []string{""}
	for _, r := range s {
		if strings.ContainsRune(chars, r) {
			out = append(out, "")
		} else {
			out[len(out)-1] += string(r)
		}
	}
	return out
}

func urlEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
