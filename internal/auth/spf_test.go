package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// fakeDNS holds records as "TYPE name" → values. The value TIMEOUT is a failure.
type fakeDNS map[string][]string

func (f fakeDNS) get(typ, name string) ([]string, error) {
	key := typ + " " + norm(name)
	for range 10 {
		if v, ok := f[key]; ok {
			if slices.Contains(v, "TIMEOUT") {
				return nil, errors.New("timeout")
			}
			return v, nil
		}
		c, ok := f["CNAME "+strings.SplitN(key, " ", 2)[1]]
		if !ok {
			break
		}
		key = typ + " " + norm(c[0])
	}
	return nil, ErrNotFound
}
func (f fakeDNS) TXT(_ context.Context, n string) ([]string, error) { return f.get("TXT", n) }
func (f fakeDNS) MX(_ context.Context, n string) ([]string, error)  { return f.get("MX", n) }
func (f fakeDNS) IP(_ context.Context, n string, v6 bool) (out []netip.Addr, err error) {
	t := "A"
	if v6 {
		t = "AAAA"
	}
	v, err := f.get(t, n)
	for _, s := range v {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, err
}
func (f fakeDNS) PTR(_ context.Context, ip netip.Addr) ([]string, error) {
	s := &spf{ip: ip}
	n, _ := s.expand("%{ir}.%{v}.arpa", "")
	return f.get("PTR", n)
}

// TestSPFSuite runs the public test suite of RFC 7208, which others wrote.
func TestSPFSuite(t *testing.T) {
	b, err := os.ReadFile("testdata/rfc7208-tests.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []struct {
		Description string
		Tests       map[string]struct {
			Helo, Host, Mailfrom string
			Result               any
		}
		Zonedata map[string][]any
	}
	if err := json.Unmarshal(b, &suites); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range suites {
		dns := fakeDNS{}
		for name, recs := range s.Zonedata {
			hasTXT := slices.ContainsFunc(recs, func(r any) bool { m, ok := r.(map[string]any); return ok && m["TXT"] != nil })
			for _, r := range recs {
				m, ok := r.(map[string]any)
				if !ok { // "TIMEOUT" stands for every type not listed
					for _, typ := range []string{"TXT", "A", "AAAA", "MX", "PTR"} {
						if k := typ + " " + norm(name); dns[k] == nil {
							dns[k] = []string{"TIMEOUT"}
						}
					}
					continue
				}
				for typ, v := range m {
					if typ == "SPF" { // the suite's convention: also a TXT record, unless one is given
						if hasTXT {
							continue
						}
						typ = "TXT"
					}
					var val string
					switch v := v.(type) {
					case string:
						val = v
					case []any:
						if typ == "MX" {
							v = v[1:] // the priority
						}
						for _, p := range v {
							val += p.(string) // parts of a TXT record
						}
					}
					k := typ + " " + norm(name)
					if typ == "TXT" && val == "NONE" {
						continue
					}
					if slices.Contains(dns[k], "TIMEOUT") {
						dns[k] = nil
					}
					dns[k] = append(dns[k], val)
				}
			}
		}
		for name, c := range s.Tests {
			n++
			want := []any{c.Result}
			if l, ok := c.Result.([]any); ok {
				want = l
			}
			got, _ := CheckSPF(context.Background(), dns, netip.MustParseAddr(c.Host), c.Mailfrom, c.Helo)
			if !slices.Contains(want, any(got)) {
				t.Errorf("%s / %s: got %s, want %v", s.Description, name, got, want)
			}
		}
	}
	t.Log("cases:", n)
	if n < 200 {
		t.Error("the suite was not read completely")
	}
}
