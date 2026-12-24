package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ownmail/internal/cloudflare"
	"ownmail/internal/outbox"
	"ownmail/internal/smtp"
	"ownmail/internal/vault"
)

// settings are what "ownmail setup" asked for. Flags of "serve" win over them.
type settings struct {
	Domain    string `json:"domain"`
	Host      string `json:"host"`
	Users     string `json:"users"`
	Address   string `json:"address"`
	Send      string `json:"send"` // "", "direct" or HOST:PORT of a relay
	RelayUser string `json:"relay_user,omitempty"`
	RelaySPF  string `json:"relay_spf,omitempty"`
}

func settingsFile(dir string) string { return filepath.Join(dir, "settings.json") }

func loadSettings(dir string) (s settings, err error) {
	b, err := os.ReadFile(settingsFile(dir))
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// fill gives serve the answers from the setup, except where a flag was typed.
func (s settings) fill(fs *flag.FlagSet) {
	typed := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { typed[f.Name] = true })
	set := func(name, v string) {
		if v != "" && !typed[name] {
			fs.Set(name, v)
		}
	}
	set("domain", s.Domain)
	set("host", s.Host)
	set("users", s.Users)
	if !typed["send"] && !typed["relay"] {
		if s.Send == "direct" {
			fs.Set("send", "true")
		} else if s.Send != "" {
			fs.Set("relay", s.Send)
			set("relay-user", s.RelayUser)
		}
	}
}

// waitForSetup lets a container start before anybody has answered the questions.
func waitForSetup(ctx context.Context, dir string) error {
	for first := true; ; first = false {
		_, a := os.Stat(settingsFile(dir))
		_, b := os.Stat(filepath.Join(dir, "vault.json"))
		if a == nil && b == nil {
			return nil
		}
		if first {
			slog.Info("waiting for: ownmail setup")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func question(text, old string) (string, error) {
	if old != "" {
		text += " [" + old + "]"
	}
	fmt.Fprint(os.Stderr, text+": ")
	l, err := stdin.ReadString('\n')
	if err != nil && l == "" {
		return "", errors.New("nothing was typed")
	}
	if l = strings.TrimSpace(l); l == "" {
		l = old
	}
	return l, nil
}

func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	fs.String("dir", "data", "where mail is kept")
	api := fs.String("cloudflare-api", "", "another address for Cloudflare, for tests")
	fs.Parse(args)
	dir, err := dirOf(args)
	if err != nil {
		return err
	}
	if u, err := url.Parse(*api); *api != "" && (err != nil || u.Scheme != "https" && u.Hostname() != "127.0.0.1") {
		return errors.New("the token would travel readable; use https")
	}
	s, err := loadSettings(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("I ask a few questions, show what will change, and change nothing at Cloudflare before you say yes.")
	if s.Domain, err = question("\n1. Domain for your mail, such as example.com", s.Domain); err != nil {
		return err
	}
	s.Domain = strings.ToLower(strings.TrimSuffix(s.Domain, "."))
	if !smtp.ValidDomain(s.Domain) || !strings.Contains(s.Domain, ".") {
		return errors.New("this is not a domain name")
	}
	if s.Host == "" {
		s.Host = "mail." + s.Domain
	}
	if s.Host, err = question("   Name of this server", s.Host); err != nil {
		return err
	}
	if s.Host = strings.ToLower(s.Host); !smtp.ValidDomain(s.Host) || s.Host == s.Domain {
		return errors.New("the server needs a name of its own, such as mail." + s.Domain)
	}
	if s.Address, err = question("   Its public IP address", s.Address); err != nil {
		return err
	}
	ip, err := netip.ParseAddr(s.Address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return errors.New("this must be a public IPv4 address that others can reach")
	}
	if s.Users == "" {
		s.Users = "me"
	}
	if s.Users, err = question("2. Mailboxes, separated by commas", s.Users); err != nil {
		return err
	}
	if _, err := smtp.New(smtp.Config{Host: s.Host, Domain: s.Domain, Users: strings.Split(s.Users, ",")}, nil); err != nil {
		return err
	}
	if s.Send, err = question("3. Sending: a relay such as smtp.example.net:587, or direct, or off", or(s.Send, "off")); err != nil {
		return err
	}
	relayPassword := ""
	switch s.Send {
	case "off":
		s.Send, s.RelayUser, s.RelaySPF = "", "", ""
	case "direct":
		s.RelayUser, s.RelaySPF = "", ""
		fmt.Println("   Many hosting companies block port 25. Ask yours before you rely on this.")
	default:
		if h, p, err := net.SplitHostPort(s.Send); err != nil || !smtp.ValidDomain(h) || p != "587" && p != "465" {
			return errors.New("a relay needs a name and port 587 or 465")
		}
		if s.RelayUser, err = question("   Login name at the relay", s.RelayUser); err != nil {
			return err
		}
		if relayPassword, err = secret("   Password at the relay (empty: keep the old one): "); err != nil {
			return err
		}
		if s.RelaySPF, err = question("   Name for your SPF entry, as the relay tells you", s.RelaySPF); err != nil {
			return err
		}
		if s.RelaySPF != "" && !smtp.ValidDomain(s.RelaySPF) {
			return errors.New("the SPF entry needs a name, such as spf.example.net")
		}
	}

	fmt.Println("\n4. The vault, which locks your mail")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	v, err := vault.Load(dir)
	var pass string
	if errors.Is(err, os.ErrNotExist) {
		var recovery string
		if pass, err = newPassphrase(); err != nil {
			return err
		}
		if v, recovery, err = vault.Create(dir, pass); err != nil {
			return err
		}
		showRecovery(recovery)
		if _, err := question("Press Return when it is on paper", ""); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		if pass, err = secret("Passphrase: "); err != nil {
			return err
		}
		if err := v.Open(pass); err != nil {
			return err
		}
	}
	if relayPassword != "" {
		if err := v.WriteSmall(filepath.Join(dir, "relay"), "relay", func(w io.Writer) error { _, err := io.WriteString(w, relayPassword); return err }); err != nil {
			return err
		}
	}

	_, record := outbox.SignWith(dir, s.Domain, v)
	name, value, err := record()
	if err != nil {
		return err
	}
	need := entries(s.Domain, s.Host, s.RelaySPF, name, value)
	no := false
	want := []cloudflare.Record{{Type: "A", Name: s.Host, Content: s.Address, Proxied: &no}}
	for _, r := range need {
		c := cloudflare.Record{Type: r.kind, Name: r.name, Content: r.value}
		if r.kind == "MX" {
			ten := 10
			c.Content, c.Priority = s.Host, &ten
		}
		want = append(want, c)
	}
	fmt.Println("\n5. DNS entries")
	fmt.Println("   At Cloudflare I can set them. Make a token there with the permission Zone > DNS > Edit,")
	fmt.Println("   for this one domain only. I use it now, do not keep it, and you should delete it afterwards.")
	token, err := secret("   Token (empty: I only show the entries): ")
	if err != nil {
		return err
	}
	if token = strings.TrimSpace(token); token == "" {
		for _, w := range want {
			p := ""
			if w.Priority != nil {
				p = fmt.Sprint(*w.Priority, " ")
			}
			fmt.Printf("   %-4s %s\n        %s%s\n", w.Type, w.Name, p, w.Content)
		}
	} else if err := applyDNS(&cloudflare.Client{Token: token, Base: *api}, s.Domain, want); err != nil {
		return err
	}

	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	// Written last: a server that waits for this file finds everything ready.
	if err := vault.Replace(settingsFile(dir), func(w io.Writer) error { _, err := w.Write(append(b, '\n')); return err }); err != nil {
		return err
	}
	fmt.Println("\n6. Saved.")
	for range 20 {
		if _, running, _ := ask(dir, request{Do: "status"}); running {
			a, _, err := ask(dir, request{Do: "open", Passphrase: pass})
			fmt.Print("   " + a.Out)
			if err != nil {
				return err
			}
			fmt.Println("   If the server was running before, restart it so that it uses new answers.")
			break
		}
		if os.Getenv("OWNMAIL_WAITS") == "" { // nobody waits for us outside a container
			fmt.Println("   Start the server with: ownmail serve     and open the vault with: ownmail open")
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	fmt.Printf(`
What only you can do:
  - Where you rent the server, set the reverse entry (PTR) of %s to %s.
  - Get a certificate for %s, so that phones trust the server.
Then check the entries with "ownmail dns -check", add your phone with "ownmail device add phone",
and send yourself a mail from outside. Until that mail has arrived, the setup is not proven.
`, s.Address, s.Host, s.Host)
	return nil
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func applyDNS(c *cloudflare.Client, domain string, want []cloudflare.Record) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	id, zone, err := c.Zone(ctx, domain)
	if err != nil {
		return err
	}
	steps, err := c.Plan(ctx, id, want)
	if err != nil {
		return err
	}
	fmt.Printf("\n   Plan for the zone %s:\n", clean(zone))
	todo, stuck := 0, 0
	for _, s := range steps {
		word := [...]string{"is fine", "ADD", "CHANGE", "CONFLICT"}[s.Kind]
		fmt.Printf("   %-9s %-4s %s\n", word, s.Want.Type, s.Want.Name)
		if s.Kind == cloudflare.Add || s.Kind == cloudflare.Change {
			todo++
			fmt.Printf("             new: %s\n", clean(s.Want.Content))
		}
		if s.Old != "" && s.Kind != cloudflare.Fine {
			fmt.Printf("             now: %s\n", clean(s.Old))
		}
		if s.Why != "" {
			fmt.Printf("             (%s)\n", s.Why)
		}
		if s.Kind == cloudflare.Conflict {
			stuck++
		}
	}
	if stuck > 0 {
		return errors.New("nothing was changed at Cloudflare, because it could stop mail that works today; solve the conflicts and run the setup again")
	}
	if todo == 0 {
		return nil
	}
	yes, err := question("   Make these changes? Type yes", "")
	if err != nil {
		return err
	}
	if yes != "yes" {
		return errors.New("nothing was changed at Cloudflare; run the setup again when you are ready")
	}
	n, err := c.Apply(ctx, id, steps)
	fmt.Printf("   %d of %d done.\n", n, todo)
	if err != nil {
		return fmt.Errorf("%w; run the setup again, it does only the rest", err)
	}
	return nil
}

type entry struct{ kind, name, value, why string }

func entries(domain, host, relaySPF, name, value string) []entry {
	spf := "v=spf1 mx -all"
	if relaySPF != "" {
		spf = "v=spf1 mx include:" + relaySPF + " -all"
	}
	return []entry{
		{"MX", domain, "10 " + host, "where mail for you goes"},
		{"TXT", domain, spf, "which computers may send for you"},
		{"TXT", name, value, "the key that checks your seal"},
		{"TXT", "_dmarc." + domain, "v=DMARC1; p=none; rua=mailto:postmaster@" + domain, "what others do with forgeries; change none to quarantine when all is well"},
	}
}

// renewing reads a certificate again when its file changes, because the usual ones live
// only for weeks and a mail server should not have to restart for that.
func renewing(cert, key string) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	var mu sync.Mutex
	var have *tls.Certificate
	var from, looked time.Time
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if have != nil && time.Since(looked) < time.Minute {
			return have, nil
		}
		looked = time.Now()
		i, err := os.Stat(cert)
		if err == nil && (have == nil || !i.ModTime().Equal(from)) {
			var c tls.Certificate
			if c, err = tls.LoadX509KeyPair(cert, key); err == nil {
				have, from = &c, i.ModTime()
			}
		}
		if have == nil {
			return nil, err
		}
		if err != nil {
			slog.Error("cannot read the new certificate; the old one stays", "why", err)
		}
		return have, nil
	}
	_, err := get(nil)
	return get, err
}
