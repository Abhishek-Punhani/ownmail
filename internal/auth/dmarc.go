package auth

import (
	"context"
	"errors"
	"strings"
)

// policy is a DMARC record: what a domain asks receivers to do with mail that fails.
type policy struct {
	domain string
	tags   map[string]string
}

func parsePolicy(txt string) map[string]string {
	// Broken tags are skipped, not fatal: the standard prefers defaults over no protection.
	m := map[string]string{}
	for i, p := range strings.Split(txt, ";") {
		k, v, ok := strings.Cut(p, "=")
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if i == 0 && (!ok || k != "v" || v != "DMARC1") {
			return nil
		}
		if _, twice := m[k]; ok && !twice {
			m[k] = v
			if k != "v" && k != "rua" && k != "ruf" {
				m[k] = strings.ToLower(v)
			}
		}
	}
	return m
}

func fetchPolicy(ctx context.Context, dns DNS, domain string) (*policy, error) {
	txt, err := dns.TXT(ctx, "_dmarc."+domain)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var found *policy
	for _, t := range txt {
		if m := parsePolicy(t); m != nil {
			if found != nil {
				return nil, nil // two records: neither counts
			}
			found = &policy{domain, m}
		}
	}
	return found, nil
}

// walk climbs from a domain towards the root and collects the policies on the way. This
// replaced the old list of "public suffixes" (such as co.uk) in RFC 9989.
func walk(ctx context.Context, dns DNS, domain string) ([]*policy, error) {
	labels := strings.Split(domain, ".")
	var out []*policy
	for q := 0; q < 8 && len(labels) > 0; q++ {
		p, err := fetchPolicy(ctx, dns, strings.Join(labels, "."))
		if err != nil {
			return nil, err
		}
		if p != nil {
			out = append(out, p)
			if s := p.tags["psd"]; s == "y" || s == "n" {
				break
			}
		}
		if len(labels) > 8 {
			labels = labels[len(labels)-7:]
		} else {
			labels = labels[1:]
		}
	}
	return out, nil
}

// organization finds the top domain of the same owner: mail.shop.example.com belongs to
// example.com. suffix is the policy of the registry above it, if there is one.
func organization(domain string, found []*policy) (org string, own, suffix *policy) {
	for _, p := range found {
		switch {
		case p.tags["psd"] == "n":
			return p.domain, p, nil
		case p.tags["psd"] == "y" && p.domain != domain:
			n := strings.Count(p.domain, ".") + 2
			l := strings.Split(domain, ".")
			org = strings.Join(l[len(l)-n:], ".")
			for _, o := range found {
				if o.domain == org {
					own = o
				}
			}
			return org, own, p
		}
	}
	if len(found) > 0 {
		p := found[len(found)-1]
		return p.domain, p, nil
	}
	return domain, nil, nil
}

type dmarc struct {
	result string // pass, fail, none or temperror
	policy string // what the owner wants done with failing mail
	by     string // which check proved the sender
}

// proof is a domain that SPF or DKIM has proven.
type proof struct{ domain, by string }

func checkDMARC(ctx context.Context, dns DNS, from string, proofs []proof) dmarc {
	temp := dmarc{result: TempError}
	pol, err := fetchPolicy(ctx, dns, from)
	if err != nil {
		return temp
	}
	path, err := walk(ctx, dns, from)
	if err != nil {
		return temp
	}
	org, own, suffix := organization(from, path)
	if pol == nil {
		if pol = own; pol == nil {
			pol = suffix
		}
	}
	d := dmarc{result: Fail}
	if pol == nil { // the owner asks for nothing, so only an exact match counts
		d.result = None
	} else {
		if d.policy, err = wanted(ctx, dns, from, pol); err != nil {
			return temp
		}
	}
	for _, p := range proofs {
		ok := p.domain == from
		if !ok && pol != nil {
			mode := pol.tags["aspf"]
			if p.by != "spf" {
				mode = pol.tags["adkim"]
			}
			if mode != "s" { // relaxed: the same owner is enough
				found, err := walk(ctx, dns, p.domain)
				if err != nil {
					return temp
				}
				o, _, _ := organization(p.domain, found)
				ok = o == org
			}
		}
		if ok {
			d.result, d.by = Pass, p.by
			if p.by != "spf" {
				break // a signature is the stronger proof
			}
		}
	}
	return d
}

func wanted(ctx context.Context, dns DNS, from string, pol *policy) (string, error) {
	valid := func(s string) bool { return s == "none" || s == "quarantine" || s == "reject" }
	p := pol.tags["p"]
	sp, hasSP := pol.tags["sp"]
	np, hasNP := pol.tags["np"]
	if !valid(p) || hasSP && !valid(sp) || hasNP && !valid(np) {
		return "none", nil
	}
	if pol.domain != from {
		if hasSP {
			p = sp
		}
		if hasNP {
			there, err := exists(ctx, dns, from)
			if err != nil {
				return "", err
			}
			if !there {
				p = np
			}
		}
	}
	if pol.tags["t"] == "y" { // still testing: one step milder
		p = map[string]string{"reject": "quarantine", "quarantine": "none", "none": "none"}[p]
	}
	return p, nil
}

func exists(ctx context.Context, dns DNS, name string) (bool, error) {
	_, e1 := dns.IP(ctx, name, false)
	_, e2 := dns.IP(ctx, name, true)
	_, e3 := dns.MX(ctx, name)
	if e1 == nil || e2 == nil || e3 == nil {
		return true, nil
	}
	for _, e := range []error{e1, e2, e3} {
		if !errors.Is(e, ErrNotFound) {
			return false, e
		}
	}
	return false, nil
}
