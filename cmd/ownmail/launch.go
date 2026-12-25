package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"ownmail/deploy"
	"ownmail/internal/cloudflare"
	"ownmail/internal/outbox"
	"ownmail/internal/smtp"
	"ownmail/internal/vault"
	"ownmail/internal/vercel"
)

// launched is what we remember between two runs. No token and no password is in it.
type launched struct {
	settings
	Cloud   string               `json:"cloud"`
	Region  string               `json:"region"`
	Size    string               `json:"size,omitempty"`
	Project string               `json:"project,omitempty"` // Google Cloud
	Account string               `json:"account,omitempty"` // Azure subscription
	DNS     string               `json:"dns,omitempty"`     // who manages the domain; empty means cloudflare
	Team    string               `json:"team,omitempty"`    // Vercel
	Made    []string             `json:"made,omitempty"`    // our entries at Vercel
	Zone    string               `json:"zone"`
	Records map[string]dnsRecord `json:"records"`
	Boot    string               `json:"boot"`           // first orders for the server
	From    string               `json:"from,omitempty"` // -ssh-from, if you gave it
	Done    bool                 `json:"done"`           // mail was handed over to the server
}

type dnsRecord struct {
	Type     string `json:"type"`
	Name     string `json:"name"`
	Content  string `json:"content"`
	Priority *int   `json:"priority,omitempty"`
}

var clouds = map[string]struct{ region, regions string }{
	"hetzner": {"fsn1", "fsn1 or nbg1 Germany, hel1 Finland"},
	"aws":     {"eu-central-1", "eu-central-1 Frankfurt, ap-south-1 Mumbai, us-east-1 Virginia"},
	"gcp":     {"europe-west3", "europe-west3 Frankfurt, asia-south1 Mumbai, us-east4 Virginia"},
	"azure":   {"germanywestcentral", "germanywestcentral, centralindia, eastus"},
}

var regionForm = regexp.MustCompile(`^[a-z0-9-]{2,40}$`)

type launcher struct {
	dir      string // everything about this server; if it is lost, Terraform forgets what it made
	st       launched
	env      []string // logins, for Terraform only
	tf, ssh  string
	from     string
	cf       *cloudflare.Client
	vc       *vercel.Client
	resolver string
}

func launchDir(domain string) (string, error) {
	h, err := os.UserHomeDir()
	return filepath.Join(h, ".ownmail", domain), err
}

func launch(args []string) error {
	f := flag.NewFlagSet("launch", flag.ExitOnError)
	folder := f.String("folder", "", "where to remember the server (default ~/.ownmail/DOMAIN)")
	size := f.String("size", "", "kind of server (default: a small one)")
	from := f.String("ssh-from", "", "addresses that may repair the server, such as 203.0.113.0/28 (default: yours); remembered")
	program := f.String("program", "", "ownmail for Linux on amd64 (default: build it from the source here)")
	remove := f.Bool("remove", false, "delete the server with all mail on it")
	l := &launcher{}
	f.StringVar(&l.tf, "terraform", "terraform", "the Terraform program")
	f.StringVar(&l.ssh, "ssh", "ssh", "the ssh program")
	api := f.String("cloudflare-api", "", "another address for Cloudflare, for tests")
	vapi := f.String("vercel-api", "", "another address for Vercel, for tests")
	f.StringVar(&l.resolver, "resolver", "9.9.9.9:53", "DNS server to find the name servers of your domain")
	f.Parse(args)
	if *from != "" {
		// Terraform refuses the whole internet, too, but a slip such as /2 would get past it.
		if n, err := netip.ParsePrefix(*from); err != nil || !n.Addr().Is4() || n.Bits() < 16 || n != n.Masked() {
			return errors.New("-ssh-from needs a small network, such as 203.0.113.7/32 or 203.0.113.0/28")
		}
	}
	for _, a := range []string{*api, *vapi} {
		if strings.HasPrefix(a, "http:") && !strings.HasPrefix(a, "http://127.0.0.1:") {
			return errors.New("the token would travel readable; use https")
		}
	}
	if _, err := exec.LookPath(l.tf); err != nil {
		return errors.New("Terraform is missing. On a Mac: brew install hashicorp/tap/terraform     Others: https://developer.hashicorp.com/terraform/install")
	}
	ctx := context.Background()
	fmt.Println("I ask a few questions, show what will be made, and rent or change nothing before you say yes.")
	domain, err := question("\n1. Domain for your mail, such as box.example.com", f.Arg(0))
	if err != nil {
		return err
	}
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if !smtp.ValidDomain(domain) || !strings.Contains(domain, ".") {
		return errors.New("this is not a domain name")
	}
	if l.dir = *folder; l.dir == "" {
		if l.dir, err = launchDir(domain); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(l.dir, "launch.json"))
	again := err == nil
	if again {
		if err := json.Unmarshal(b, &l.st); err != nil {
			return err
		}
		if l.st.Domain != domain {
			return errors.New("this folder belongs to " + l.st.Domain)
		}
		fmt.Printf("   I know this server (%s, %s). I continue or update it.\n", l.st.Cloud, l.st.Region)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if *remove && !again {
		return errors.New("I did not make a server for this domain")
	}
	l.st.Domain, l.st.Size = domain, or(*size, l.st.Size)
	var relayPassword string
	if !again {
		if relayPassword, err = l.questions(ctx); err != nil {
			return err
		}
	}
	if err := l.logins(); err != nil {
		return err
	}
	if l.cf != nil {
		l.cf.Base = *api
	}
	if l.vc != nil {
		l.vc.Base = *vapi
	}
	if err := l.writeFiles(*remove); err != nil {
		return err
	}
	if *from != "" {
		l.st.From = *from
		if again { // the first time, it is saved with the rest
			if err := l.save(); err != nil {
				return err
			}
		}
	}
	if l.from = l.st.From; l.from == "" {
		if l.from, err = ownAddress(ctx); err != nil {
			return err
		}
	}
	if *remove {
		return l.remove(ctx)
	}
	bin, err := linuxProgram(ctx, *program)
	if err != nil {
		return err
	}
	pass := ""
	if !l.st.Done {
		if pass, err = l.prepare(ctx, again, relayPassword); err != nil {
			return err
		}
	}
	address, err := l.build(ctx, false)
	if err != nil {
		return err
	}
	fmt.Printf("\n6. The server is at %s.\n", address)
	set := true
	switch l.st.DNS {
	case "vercel":
		err = l.vercelDNS(ctx, address)
	case "manual":
		set, err = l.manualDNS(ctx, address)
	}
	if err != nil {
		return err
	}
	seen := false
	if set {
		fmt.Println("   Waiting until others can see its name.")
		seen = waitName(ctx, l.st.Host, address)
	}
	fmt.Println("   Installing ownmail. A new server needs a minute or two to wake up.")
	if err := l.install(ctx, address, bin); err != nil {
		return err
	}
	if !l.st.Done {
		if err := l.finish(ctx, address, pass); err != nil {
			return err
		}
	} else {
		fmt.Println("   Updated. The vault is closed after a restart. Open it with: ownmail remote " + domain + " open")
	}
	if seen {
		if _, err := l.build(ctx, true); err != nil {
			fmt.Println("   The reverse entry could not be set. Receiving works without it. Run this command again later.\n   Reason:", err)
		}
	} else {
		fmt.Println("   The name cannot be seen yet, so the reverse entry is missing. Run this command again when the DNS entries are there.")
	}
	if trusted(l.st.Host, address, seen) {
		fmt.Println("   The certificate is there. Browsers and phones trust the server.")
	} else {
		fmt.Println("   The certificate is not there yet. The server keeps trying by itself; look again in some minutes.")
	}
	fmt.Printf(`
Done. Your mailbox: https://%s     Name: %s@%s

  Look after it from here:   ownmail remote %s status
  Add your phone:            ownmail remote %s device add phone
  Test it now:               send yourself a mail from another service. Until it arrives, nothing is proven.

Keep the folder %s and copy it to a safe place. It holds the key to the server.
You can delete the tokens now. For changes, make new ones.
`, l.st.Host, strings.Split(l.st.Users, ",")[0], domain, domain, domain, l.dir)
	return nil
}

func (l *launcher) questions(ctx context.Context) (relayPassword string, err error) {
	s := &l.st
	if s.Host = "mail." + s.Domain; strings.HasPrefix(s.Domain, "mail.") {
		s.Host = "mx." + s.Domain
	}
	if s.Users, err = question("2. Mailboxes, separated by commas", "me"); err != nil {
		return "", err
	}
	if _, err := smtp.New(smtp.Config{Host: s.Host, Domain: s.Domain, Users: strings.Split(s.Users, ",")}, nil); err != nil {
		return "", err
	}
	home := "manual"
	if _, servers, err := findZone(ctx, s.Domain, l.resolver); err == nil {
		home = dnsHome(servers)
	}
	if s.DNS, err = question("   DNS entries: cloudflare or vercel (I set them), or manual (you add them)", home); err != nil {
		return "", err
	}
	if s.DNS != "cloudflare" && s.DNS != "vercel" && s.DNS != "manual" {
		return "", errors.New("I know cloudflare, vercel and manual")
	}
	if s.Cloud, err = question("3. Cloud: hetzner, aws, gcp or azure", "hetzner"); err != nil {
		return "", err
	}
	c, ok := clouds[s.Cloud]
	if !ok {
		return "", errors.New("I know hetzner, aws, gcp and azure")
	}
	if s.Region, err = question("   Place ("+c.regions+")", c.region); err != nil {
		return "", err
	}
	if !regionForm.MatchString(s.Region) {
		return "", errors.New("this is not a place in a cloud")
	}
	fmt.Println("   New servers may not send mail directly in any of these clouds. A sending service such as Brevo solves that.")
	if s.Send, err = question("   Sending service, such as smtp.example.net:587 (off: only receive for now)", "off"); err != nil {
		return "", err
	}
	if s.Send == "off" {
		s.Send = ""
		return "", nil
	}
	if h, p, err := net.SplitHostPort(s.Send); err != nil || !smtp.ValidDomain(h) || p != "587" && p != "465" {
		return "", errors.New("a sending service needs a name and port 587 or 465")
	}
	if s.RelayUser, err = question("   Login name there", ""); err != nil {
		return "", err
	}
	if relayPassword, err = secret("   Password there: "); err != nil {
		return "", err
	}
	if s.RelaySPF, err = question("   Name for your SPF entry, as they tell you", ""); err == nil && s.RelaySPF != "" && !smtp.ValidDomain(s.RelaySPF) {
		err = errors.New("the SPF entry needs a name, such as spf.example.net")
	}
	return relayPassword, err
}

// logins asks for the keys to the DNS and the cloud. Those for Terraform go to it as environment
// variables: not into files, and not into commands, which other programs can see.
func (l *launcher) logins() error {
	fmt.Println("\n4. Logins. I use them now and store them nowhere.")
	ask := func(prompt, name string) (string, error) {
		old := os.Getenv(name)
		if old != "" {
			prompt += " (empty: " + name + " from this computer)"
		}
		v, err := secret("   " + prompt + ": ")
		if v = or(strings.TrimSpace(v), old); err == nil && v == "" {
			err = errors.New("this is needed")
		}
		return v, err
	}
	need := func(prompt, name string) error {
		v, err := ask(prompt, name)
		l.env = append(l.env, name+"="+v)
		return err
	}
	var err error
	switch l.st.DNS {
	case "manual":
	case "vercel":
		fmt.Println("   Vercel: Account Settings, Tokens. Limit it to the team with this domain, and let it expire tomorrow.")
		if l.st.Team, err = question("   Vercel team ID (empty: the default of your account)", l.st.Team); err != nil {
			return err
		}
		v, err := ask("Vercel token", "VERCEL_TOKEN")
		if err != nil {
			return err
		}
		l.vc = &vercel.Client{Token: v, Team: l.st.Team}
	default:
		fmt.Println("   Cloudflare: make a token with the permission Zone > DNS > Edit, for this one domain only.")
		v, err := ask("Cloudflare token", "CLOUDFLARE_API_TOKEN")
		if err != nil {
			return err
		}
		l.env = append(l.env, "CLOUDFLARE_API_TOKEN="+v)
		l.cf = &cloudflare.Client{Token: v}
	}
	switch l.st.Cloud {
	case "hetzner":
		fmt.Println("   Hetzner: console.hetzner.com, your project, Security, API tokens, read and write.")
		return need("Hetzner token", "HCLOUD_TOKEN")
	case "aws":
		id, err := question("   AWS access key ID (empty: the login that is on this computer)", "")
		if err != nil || id == "" {
			return err
		}
		l.env = append(l.env, "AWS_ACCESS_KEY_ID="+id, "AWS_PROFILE=", "AWS_SESSION_TOKEN=")
		return need("AWS secret access key", "AWS_SECRET_ACCESS_KEY")
	case "gcp":
		if l.st.Project, err = question("   Google Cloud project ID", l.st.Project); err != nil {
			return err
		}
		if !regionForm.MatchString(l.st.Project) {
			return errors.New("this is not a project ID")
		}
		p, err := question("   File with the key of a service account (empty: the login of gcloud on this computer)", "")
		if err != nil || p == "" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		l.env = append(l.env, "GOOGLE_CREDENTIALS="+string(b))
	case "azure":
		if l.st.Account, err = question("   Azure subscription ID", l.st.Account); err != nil {
			return err
		}
		if !regionForm.MatchString(l.st.Account) {
			return errors.New("this is not a subscription ID")
		}
		l.env = append(l.env, "ARM_SUBSCRIPTION_ID="+l.st.Account)
		id, err := question("   Client ID of a service principal (empty: the login of \"az\" on this computer)", "")
		if err != nil || id == "" {
			return err
		}
		t, err := question("   Tenant ID", "")
		if err != nil {
			return err
		}
		l.env = append(l.env, "ARM_CLIENT_ID="+id, "ARM_TENANT_ID="+t)
		return need("Client secret", "ARM_CLIENT_SECRET")
	}
	return nil
}

func (l *launcher) save() error {
	b, err := json.MarshalIndent(l.st, "", "  ")
	if err != nil {
		return err
	}
	return vault.Replace(filepath.Join(l.dir, "launch.json"), func(w io.Writer) error { _, err := w.Write(b); return err })
}

// writeFiles puts our Terraform files into the folder, next to what Terraform remembers.
func (l *launcher) writeFiles(remove bool) error {
	return fs.WalkDir(deploy.Files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if top, _, _ := strings.Cut(p, "/"); top != l.st.Cloud && (top != "dns" || l.st.DNS != "" && l.st.DNS != "cloudflare") || strings.HasSuffix(p, ".tftest.hcl") {
			return nil
		}
		b, err := deploy.Files.ReadFile(p)
		if err != nil {
			return err
		}
		if strings.HasSuffix(p, "/main.tf") && l.st.DNS != "" && l.st.DNS != "cloudflare" {
			if b, err = withoutCloudflare(b); err != nil {
				return err
			}
		}
		if remove {
			b = bytes.ReplaceAll(b, []byte("prevent_destroy = true"), []byte("prevent_destroy = false"))
		}
		to := filepath.Join(l.dir, "terraform", filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
}

// withoutCloudflare takes the DNS out of our Terraform files. Terraform would otherwise ask
// for a Cloudflare token that you do not have.
func withoutCloudflare(b []byte) ([]byte, error) {
	s := string(b)
	for _, part := range []string{
		"    cloudflare = {\n      source  = \"cloudflare/cloudflare\"\n      version = \"~> 5.30\"\n    }\n",
		"provider \"cloudflare\" {}\n",
		"module \"dns\" {\n  source  = \"../dns\"\n  zone_id = var.zone_id\n  host    = var.host\n  address = local.address\n  records = var.records\n}\n",
	} {
		if strings.Count(s, part) != 1 {
			return nil, errors.New("the Terraform files are not as expected")
		}
		s = strings.Replace(s, part, "", 1)
	}
	return []byte(s), nil
}

// ownAddress asks Cloudflare how the world sees this computer.
func ownAddress(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	h := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", a)
	}}}
	r, err := http.NewRequestWithContext(ctx, "GET", "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return "", err
	}
	if a, err := h.Do(r); err == nil {
		defer a.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(a.Body, 4<<10))
		for line := range strings.SplitSeq(string(b), "\n") {
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				if ip, err := netip.ParseAddr(v); err == nil && ip.Is4() {
					return v + "/32", nil
				}
			}
		}
	}
	return "", errors.New("I cannot find out your public address; give it with -ssh-from 203.0.113.7/32")
}

// linuxProgram finds or builds the program for the server.
func linuxProgram(ctx context.Context, file string) (string, error) {
	if file != "" {
		_, err := os.Stat(file)
		return file, err
	}
	if b, err := os.ReadFile("go.mod"); err != nil || !strings.HasPrefix(string(b), "module ownmail\n") {
		// install.sh puts the program for the server next to the one for this computer.
		if exe, err := os.Executable(); err == nil {
			if exe, err = filepath.EvalSymlinks(exe); err == nil {
				p := filepath.Join(filepath.Dir(exe), "..", "share", "ownmail", "ownmail-linux-amd64")
				if _, err := os.Stat(p); err == nil {
					return p, nil
				}
			}
		}
		return "", errors.New("run this in the folder with the source of ownmail, or name a Linux program with -program")
	}
	out := filepath.Join("bin", "ownmail-linux-amd64")
	c := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags=-s -w", "-o", out, "./cmd/ownmail")
	c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if b, err := c.CombinedOutput(); err != nil {
		return "", fmt.Errorf("cannot build the program for the server: %s", b)
	}
	return out, nil
}

func (l *launcher) stage() string { return filepath.Join(l.dir, "data") }

// prepare makes the vault and the list of DNS entries, here and not on the server. So the
// passphrase and the recovery key are typed and shown only on your own computer.
func (l *launcher) prepare(ctx context.Context, again bool, relayPassword string) (string, error) {
	dir := l.stage()
	fmt.Println("\n5. The vault, which locks your mail")
	v, err := vault.Load(dir)
	var pass string
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		if pass, err = newPassphrase(); err != nil {
			return "", err
		}
		var recovery string
		if v, recovery, err = vault.Create(dir, pass); err != nil {
			return "", err
		}
		showRecovery(recovery)
		if _, err := question("Press Return when it is on paper", ""); err != nil {
			return "", err
		}
	} else if err != nil {
		return "", err
	} else {
		if pass, err = secret("Passphrase: "); err != nil {
			return "", err
		}
		if err := v.Open(pass); err != nil {
			return "", err
		}
	}
	defer v.Close()
	if relayPassword != "" {
		if err := v.WriteSmall(filepath.Join(dir, "relay"), "relay", func(w io.Writer) error { _, err := io.WriteString(w, relayPassword); return err }); err != nil {
			return "", err
		}
	}
	if again {
		return pass, nil // the rest was decided before anything was made
	}
	_, record := outbox.SignWith(dir, l.st.Domain, v)
	name, value, err := record()
	if err != nil {
		return "", err
	}
	if err := l.plan(ctx, name, value); err != nil {
		return "", err
	}
	if err := l.keys(); err != nil {
		return "", err
	}
	// The server learns its address from nobody; it does not need it.
	b, err := json.MarshalIndent(l.st.settings, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(settingsFile(dir), b, 0o600); err != nil {
		return "", err
	}
	return pass, l.save()
}

// plan looks at the domain before Terraform does. Terraform would add our entries next to
// those of another mail service, and then mail would get lost.
func (l *launcher) plan(ctx context.Context, name, value string) error {
	want := []cloudflare.Record{{Type: "A", Name: l.st.Host, Content: "0.0.0.0"}}
	keys := []string{"", "mx", "spf", "dkim", "dmarc"}
	for _, r := range entries(l.st.Domain, l.st.Host, l.st.RelaySPF, name, value) {
		c := cloudflare.Record{Type: r.kind, Name: r.name, Content: r.value}
		if r.kind == "MX" {
			ten := 10
			c.Content, c.Priority = l.st.Host, &ten
		}
		want = append(want, c)
	}
	id, steps, err := l.compare(ctx, want)
	if err != nil {
		return err
	}
	l.st.Zone, l.st.Records = id, map[string]dnsRecord{}
	stuck := false
	for i, s := range steps {
		switch {
		case s.Kind == cloudflare.Add:
			if l.cf == nil {
				fmt.Printf("   %-8s %-4s %s\n", map[string]string{"vercel": "make", "manual": "you add"}[l.st.DNS], s.Want.Type, s.Want.Name)
			}
			if i > 0 {
				c := s.Want.Content
				if s.Want.Type == "TXT" && l.cf != nil {
					c = cloudflare.Quoted(c)
				}
				l.st.Records[keys[i]] = dnsRecord{s.Want.Type, s.Want.Name, c, s.Want.Priority}
			}
		case s.Kind == cloudflare.Fine: // it is right already and stays yours
		default:
			stuck = true
			fmt.Printf("   IN THE WAY  %-4s %s\n               now: %s\n               (%s)\n", s.Want.Type, s.Want.Name, clean(s.Old), or(s.Why, "it belongs to something else"))
		}
	}
	if stuck {
		return errors.New("nothing was made, because mail that works today could stop; use a subdomain such as box." + l.st.Domain + ", or remove these entries yourself")
	}
	return nil
}

// compare asks whoever manages the domain what is there already.
func (l *launcher) compare(ctx context.Context, want []cloudflare.Record) (id string, steps []cloudflare.Step, err error) {
	switch l.st.DNS {
	case "vercel":
		if id, err = l.vc.Zone(ctx, l.st.Domain); err != nil {
			return "", nil, err
		}
		have, err := l.vc.Records(ctx, id)
		if err != nil {
			return "", nil, err
		}
		for _, w := range want {
			steps = append(steps, cloudflare.Compare(w, named(have, w.Name)))
		}
	case "manual":
		z, _, err := findZone(ctx, l.st.Domain, l.resolver)
		if err != nil {
			return "", nil, err
		}
		id = z.name
		for _, w := range want {
			have, err := z.at(ctx, w.Type, w.Name)
			if err != nil {
				return "", nil, err
			}
			steps = append(steps, cloudflare.Compare(w, have))
		}
	default:
		if id, _, err = l.cf.Zone(ctx, l.st.Domain); err == nil {
			steps, err = l.cf.Plan(ctx, id, want)
		}
		return id, steps, err
	}
	return id, steps, nil
}

func (l *launcher) file(name string) string { return filepath.Join(l.dir, name) }

// keys makes your key for the server, and the server's first own key. Because we choose the
// server's key, we know from the first moment that we talk to the right one.
func (l *launcher) keys() error {
	for _, n := range []string{"key", "hostkey"} {
		if _, err := os.Stat(l.file(n)); err == nil {
			continue
		}
		if b, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ownmail", "-f", l.file(n)).CombinedOutput(); err != nil {
			return fmt.Errorf("ssh-keygen: %s", b)
		}
	}
	read := func(n string) string { b, _ := os.ReadFile(l.file(n)); return string(b) }
	// JSON is also YAML, and it needs no care with spaces.
	b, err := json.Marshal(map[string]any{
		"users": []any{map[string]any{"name": "keeper", "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL", "lock_passwd": true,
			"ssh_authorized_keys": []string{strings.TrimSpace(read("key.pub"))}}},
		"disable_root": true, "ssh_pwauth": false, "ssh_deletekeys": true,
		"ssh_keys": map[string]string{"ed25519_private": read("hostkey"), "ed25519_public": strings.TrimSpace(read("hostkey.pub"))},
	})
	if err != nil {
		return err
	}
	l.st.Boot = "#cloud-config\n" + string(b) + "\n"
	return os.WriteFile(l.file("known_hosts"), []byte("ownmail "+read("hostkey.pub")), 0o600)
}

func (l *launcher) terraform(ctx context.Context, show bool, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, l.tf, args...)
	c.Dir = l.file(filepath.Join("terraform", l.st.Cloud))
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "TF_LOG") && !strings.HasPrefix(e, "TF_CLI_ARGS") {
			c.Env = append(c.Env, e) // a log of Terraform could hold tokens
		}
	}
	c.Env = append(append(c.Env, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"), l.env...)
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if show {
		c.Stdout = io.MultiWriter(&out, os.Stdout)
	}
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("terraform %s: %s", args[0], strings.TrimSpace(bad.String()))
	}
	return out.Bytes(), nil
}

func (l *launcher) variables(reverse bool) error {
	v := map[string]any{"name": strings.ReplaceAll("ownmail-"+l.st.Domain, ".", "-"), "host": l.st.Host, "region": l.st.Region, "ssh_from": []string{l.from},
		"user_data": l.st.Boot, "zone_id": l.st.Zone, "records": l.st.Records, "reverse": reverse}
	if n := v["name"].(string); len(n) > 50 {
		v["name"] = strings.TrimRight(n[:50], "-")
	}
	k, err := os.ReadFile(l.file("key.pub"))
	if err != nil {
		return err
	}
	v["ssh_public_key"] = strings.TrimSpace(string(k))
	if l.st.Size != "" {
		v["size"] = l.st.Size
	}
	if l.st.Cloud == "gcp" {
		v["project"] = l.st.Project
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(l.file(filepath.Join("terraform", l.st.Cloud, "launch.auto.tfvars.json")), b, 0o600)
}

// build shows Terraform's plan in plain words, asks, and carries out exactly this plan.
func (l *launcher) build(ctx context.Context, reverse bool) (string, error) {
	if !reverse { // keep an entry that is there already
		if b, err := l.terraform(ctx, false, "output", "-json"); err == nil && bytes.Contains(b, []byte(`"reverse"`)) {
			var o struct{ Reverse struct{ Value bool } }
			json.Unmarshal(b, &o)
			reverse = o.Reverse.Value
		}
	}
	if err := l.variables(reverse); err != nil {
		return "", err
	}
	fmt.Println("\n   Terraform compares the plan with the cloud ...")
	if _, err := l.terraform(ctx, false, "init", "-input=false", "-no-color"); err != nil {
		return "", err
	}
	if _, err := l.terraform(ctx, false, "plan", "-input=false", "-no-color", "-out=plan"); err != nil {
		return "", err
	}
	defer os.Remove(l.file(filepath.Join("terraform", l.st.Cloud, "plan")))
	n, gone, err := l.explain(ctx)
	if err != nil {
		return "", err
	}
	if n > 0 {
		if gone || !reverse {
			fmt.Println("   This costs money at your cloud from now on, until you remove it.")
			yes, err := question("   Do it? Type yes", "")
			if err != nil {
				return "", err
			}
			if yes != "yes" {
				return "", errors.New("nothing was changed; run the command again when you are ready")
			}
		}
		if _, err := l.terraform(ctx, true, "apply", "-input=false", "-no-color", "plan"); err != nil {
			return "", fmt.Errorf("%w\nRun the command again when this is solved. It does only the rest", err)
		}
	}
	b, err := l.terraform(ctx, false, "output", "-raw", "address")
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(string(b)); err != nil {
		return "", errors.New("the cloud gave the server no address")
	}
	return string(b), nil
}

func (l *launcher) explain(ctx context.Context) (n int, gone bool, err error) {
	b, err := l.terraform(ctx, false, "show", "-json", "plan")
	if err != nil {
		return 0, false, err
	}
	var p struct {
		Changes []struct {
			Address string
			Change  struct{ Actions []string }
		} `json:"resource_changes"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return 0, false, err
	}
	for _, c := range p.Changes {
		word := ""
		switch a := c.Change.Actions; {
		case slices.Contains(a, "delete") && slices.Contains(a, "create"):
			word, gone = "REPLACE", true
		case slices.Contains(a, "delete"):
			word, gone = "DELETE", true
		case slices.Contains(a, "create"):
			word = "make"
		case slices.Contains(a, "update"):
			word = "change"
		default:
			continue
		}
		n++
		fmt.Printf("   %-8s %s\n", word, clean(c.Address))
	}
	return n, gone, nil
}

func waitName(ctx context.Context, host, address string) bool {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, n, "1.1.1.1:53")
	}}
	for range 24 {
		if os.Getenv("OWNMAIL_TEST") != "" {
			return true
		}
		if l, err := r.LookupHost(ctx, host); err == nil && slices.Contains(l, address) {
			return true
		}
		time.Sleep(5 * time.Second)
	}
	return false
}

func trusted(host, address string, seen bool) bool {
	for i := 0; seen && i < 18; i++ {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(address, "443"), &tls.Config{ServerName: host})
		if err == nil {
			c.Close()
			return true
		}
		if os.Getenv("OWNMAIL_TEST") != "" {
			return false
		}
		time.Sleep(5 * time.Second)
	}
	return false
}

// door is how we reach the server: only with our key, and only if it shows the key we expect.
func (l *launcher) door(address string, tty bool, command string) *exec.Cmd {
	a := []string{"-F", "/dev/null", "-i", l.file("key"), "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=\"" + l.file("known_hosts") + "\"", "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlias=ownmail", "-o", "StrictHostKeyChecking=yes", "-o", "PasswordAuthentication=no", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15"}
	if tty {
		a = append(a, "-t")
	}
	return exec.Command(l.ssh, append(a, "keeper@"+address, command)...)
}

var errForeign = errors.New("the server at this address shows a key that is not ours, so I sent it nothing; if this stays so, somebody may be in between")

func (l *launcher) tell(address, command string, in io.Reader) (string, error) {
	c := l.door(address, false, command)
	var out, bad bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = in, &out, &bad
	if err := c.Run(); err != nil {
		if strings.Contains(bad.String(), "ost key verification failed") {
			return "", errForeign
		}
		l := strings.Split(strings.TrimSpace(bad.String()), "\n")
		return "", fmt.Errorf("the server says: %s", clean(strings.Join(l[max(0, len(l)-5):], "; ")))
	}
	return out.String(), nil
}

func (l *launcher) install(ctx context.Context, address, bin string) error {
	var err error
	for range 40 {
		if _, err = l.tell(address, "command -v cloud-init >/dev/null && sudo cloud-init status --wait >/dev/null; sudo true", nil); err == nil {
			break
		}
		if err == errForeign {
			return err
		}
		time.Sleep(5 * time.Second)
	}
	if err != nil {
		if strings.Contains(err.Error(), "timed out") {
			return fmt.Errorf("%w\nThe server's door for repairs lets in only %s. Many providers share a few addresses among their customers and change them from one connection to the next. Look yours up at two or three websites. If they differ, run this again with a small network that holds them all, such as -ssh-from 203.0.113.0/28", err, l.from)
		}
		return fmt.Errorf("the server does not let me in: %w", err)
	}
	// The key that came through the cloud is replaced by one that never left the server. We
	// learn the new one over the connection that the old one protects.
	next, err := l.tell(address, `sudo sh -c 'cd /etc/ssh && if [ ! -e ownmail_changed ]; then [ -e ownmail_next.pub ] || ssh-keygen -q -t ed25519 -N "" -C ownmail -f ownmail_next; cat ownmail_next.pub; fi'`, nil)
	if err != nil {
		return err
	}
	if f := strings.Fields(next); len(f) >= 2 && f[0] == "ssh-ed25519" {
		old, err := os.ReadFile(l.file("known_hosts"))
		if err != nil {
			return err
		}
		first, _, _ := strings.Cut(string(old), "\n")
		if err := os.WriteFile(l.file("known_hosts"), []byte(first+"\nownmail "+f[0]+" "+f[1]+"\n"), 0o600); err != nil {
			return err
		}
	} else if next != "" {
		return errors.New("the server gave a strange key")
	}
	r, w := io.Pipe()
	go func() { w.CloseWithError(l.pack(w, bin)) }()
	if _, err := l.tell(address, "sudo sh -c 'rm -rf /root/ownmail-new && mkdir -m 700 /root/ownmail-new && cd /root/ownmail-new && tar xf - && sh install.sh && touch /etc/ssh/ownmail_changed && cd / && rm -rf /root/ownmail-new'", r); err != nil {
		return err
	}
	// Forget the old key, but only when the new one has let us in. Otherwise we would lock
	// ourselves out.
	both, err := os.ReadFile(l.file("known_hosts"))
	if err != nil {
		return err
	}
	_, last, _ := strings.Cut(string(both), "\n")
	if strings.TrimSpace(last) == "" {
		return nil
	}
	if err := os.WriteFile(l.file("known_hosts"), []byte(last), 0o600); err != nil {
		return err
	}
	for range 5 {
		if _, err := l.tell(address, "true", nil); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	fmt.Println("   The server still shows its first key. I accept both, and try to change it the next time.")
	return os.WriteFile(l.file("known_hosts"), both, 0o600)
}

func (l *launcher) pack(w io.Writer, bin string) error {
	t := tar.NewWriter(w)
	add := func(name string, mode int64, b []byte) error {
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
			return err
		}
		_, err := t.Write(b)
		return err
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		return err
	}
	if err := add("ownmail", 0o755, b); err != nil {
		return err
	}
	for _, n := range []string{"ownmail.service", "ownmail-gate.service", "install.sh"} {
		b, err := deploy.Files.ReadFile(n)
		if err != nil {
			return err
		}
		if err := add(n, 0o600, b); err != nil {
			return err
		}
	}
	if !l.st.Done {
		err := filepath.WalkDir(l.stage(), func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			rel, err := filepath.Rel(l.stage(), p)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return add(path.Join("data", filepath.ToSlash(rel)), 0o600, b)
		})
		if err != nil {
			return err
		}
	}
	return t.Close()
}

// The folder is closed to everybody but the user ownmail, so we enter it as that user.
const there = `sudo -u ownmail sh -c 'cd /srv/ownmail && exec /usr/local/bin/ownmail "$@"' ownmail `

// finish opens the vault, makes the password for your browser, and removes the copy here.
func (l *launcher) finish(ctx context.Context, address, pass string) error {
	var out string
	var err error
	for range 10 { // the server may still be starting
		if out, err = l.tell(address, there+"open", strings.NewReader(pass+"\n")); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return err
	}
	fmt.Print("   " + clean(strings.TrimSpace(out)) + "\n")
	user := strings.TrimSpace(strings.Split(l.st.Users, ",")[0])
	if out, err = l.tell(address, there+"device add browser -user "+quote(user), nil); err != nil && !strings.Contains(err.Error(), "already") {
		return err
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.Contains(line, "Password") {
			fmt.Println("\n   For your browser, shown only this once:\n   " + strings.TrimSpace(clean(line)))
		}
	}
	if out, err = l.tell(address, there+"pass add "+quote(user), nil); err != nil && !strings.Contains(err.Error(), "already") {
		return err
	}
	for line := range strings.SplitSeq(out, "\n") {
		if s := strings.TrimSpace(clean(line)); strings.HasPrefix(s, "Name ") || strings.HasPrefix(s, "Gate password") {
			fmt.Println("   " + s)
		}
	}
	fmt.Println("   The website asks for the gate password first, and then for your address and the browser password.")
	l.st.Done = true
	if err := l.save(); err != nil {
		return err
	}
	return os.RemoveAll(l.stage()) // the server has it now, and two vaults would confuse
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func (l *launcher) remove(ctx context.Context) error {
	fmt.Printf("\n   This deletes the server of %s, all mail on it, and its DNS entries. It cannot be undone.\n", l.st.Domain)
	if l.st.Cloud == "aws" || l.st.Cloud == "gcp" {
		fmt.Println("   The disk stays in your cloud and costs a little; delete it there when you are sure.")
	}
	typed, err := question("   Type the domain to go on", "")
	if err != nil {
		return err
	}
	if typed != l.st.Domain {
		return errors.New("nothing was deleted")
	}
	if err := l.variables(false); err != nil {
		return err
	}
	if _, err := l.terraform(ctx, false, "init", "-input=false", "-no-color"); err != nil {
		return err
	}
	if _, err := l.terraform(ctx, true, "destroy", "-auto-approve", "-input=false", "-no-color"); err != nil {
		return err
	}
	for len(l.st.Made) > 0 {
		if err := l.vc.Remove(ctx, l.st.Zone, l.st.Made[0]); err != nil {
			return fmt.Errorf("the server is gone, but not all DNS entries: %w. Run the command again", err)
		}
		l.st.Made = l.st.Made[1:]
		if err := l.save(); err != nil {
			return err
		}
	}
	if l.st.DNS == "manual" {
		fmt.Println("   Now remove the DNS entries yourself; they are listed in dns.txt. The old address may soon belong to somebody else.")
	}
	old := l.dir + time.Now().Format("-removed-20060102-150405")
	if err := os.Rename(l.dir, old); err != nil {
		return err
	}
	fmt.Println("   Deleted. What I remembered about it is now in " + old)
	return nil
}

// remote runs a command of ownmail on the server that launch made.
func remote(args []string) error {
	f := flag.NewFlagSet("remote", flag.ExitOnError)
	folder := f.String("folder", "", "")
	l := &launcher{}
	f.StringVar(&l.ssh, "ssh", "ssh", "")
	f.StringVar(&l.tf, "terraform", "terraform", "")
	f.Parse(args)
	if f.NArg() < 2 || !smtp.ValidDomain(f.Arg(0)) {
		return errors.New("usage: ownmail remote DOMAIN COMMAND, such as: ownmail remote example.com inbox")
	}
	var err error
	if l.dir = *folder; l.dir == "" {
		if l.dir, err = launchDir(f.Arg(0)); err != nil {
			return err
		}
	}
	b, err := os.ReadFile(l.file("launch.json"))
	if err != nil {
		return errors.New("I did not make a server for this domain")
	}
	if err := json.Unmarshal(b, &l.st); err != nil {
		return err
	}
	a, err := l.terraform(context.Background(), false, "output", "-raw", "address")
	if err != nil {
		return err
	}
	if _, err := netip.ParseAddr(string(a)); err != nil {
		return errors.New("there is no server yet; run: ownmail launch")
	}
	cmd := there
	for _, x := range f.Args()[1:] {
		cmd += quote(x) + " "
	}
	i, err := os.Stdin.Stat()
	c := l.door(string(a), err == nil && i.Mode()&os.ModeCharDevice != 0, cmd)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("%w. If the server did not answer, your own address may have changed: run ownmail launch %s again", err, f.Arg(0))
	}
	return nil
}
