package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ownmail/deploy"
)

// Without Cloudflare no trace of it may stay, or Terraform asks for a token that nobody has.
func TestWithoutCloudflare(t *testing.T) {
	for c := range clouds {
		b, err := deploy.Files.ReadFile(c + "/main.tf")
		if err != nil {
			t.Fatal(err)
		}
		if b, err = withoutCloudflare(b); err != nil {
			t.Fatal(c, err)
		}
		for l := range strings.SplitSeq(string(b), "\n") {
			if l, _, _ = strings.Cut(l, "#"); strings.Contains(l, "cloudflare") || strings.Contains(l, "module.dns") || strings.Contains(l, `"dns"`) {
				t.Errorf("%s: %s", c, l)
			}
		}
		if d := os.Getenv("OWNMAIL_TF_OUT"); d != "" { // to look at them with the real Terraform
			if err := os.WriteFile(filepath.Join(d, c+".tf"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDNSHome(t *testing.T) {
	for want, l := range map[string][]string{
		"cloudflare": {"ada.ns.cloudflare.com", "bob.ns.cloudflare.com"},
		"vercel":     {"ns1.vercel-dns.com", "ns2.vercel-dns.com"},
		"manual":     {"ns1.vercel-dns.com", "ns.other.example"},
	} {
		if got := dnsHome(l); got != want {
			t.Errorf("%v: %s", l, got)
		}
	}
	if dnsHome(nil) != "manual" {
		t.Error("no name servers")
	}
}
