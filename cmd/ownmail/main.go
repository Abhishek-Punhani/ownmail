// Command ownmail is a mail server written from scratch.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ownmail/internal/auth"
	"ownmail/internal/content"
	"ownmail/internal/learn"
	"ownmail/internal/meter"
	"ownmail/internal/outbox"
	"ownmail/internal/sift"
	"ownmail/internal/smtp"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

func main() {
	// A crash must not write our memory, with the key in it, to the disk.
	syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
	var err error
	switch first(os.Args[1:]) {
	case "serve":
		err = serve(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "vault":
		err = keys(os.Args[2:])
	case "open", "close", "status":
		err = lockup(os.Args[1:])
	case "setup":
		err = setup(os.Args[2:])
	case "mcp":
		err = mcp(os.Args[2:])
	case "version":
		fmt.Println("ownmail", version)
	case "dev":
		err = dev(os.Args[2:])
	case "launch":
		err = launch(os.Args[2:])
	case "remote":
		err = remote(os.Args[2:])
	case "gate":
		err = guardhouse(os.Args[2:])
	case "app":
		err = app(os.Args[2:])
	case "restore":
		err = restore(os.Args[1:])
	case "relay":
		err = lockup(os.Args[1:])
	case "inbox", "learn", "allow", "export", "send", "sent", "key", "blocked", "dns", "drafts", "dashboard", "hook", "device", "sso", "backup", "import", "user", "group", "firewall", "audit", "pass", "sending":
		err = run(os.Args[1:])
	default:
		err = errUsage
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ownmail:", err)
		os.Exit(1)
	}
}

const version = "0.1.0"

var errUsage = errors.New(`usage:
  ownmail launch [DOMAIN]                   rent a server at Hetzner, AWS, Google Cloud or Azure and set up everything
  ownmail remote DOMAIN COMMAND...          run one of the commands below on that server
  ownmail setup                             answer a few questions: vault, mailboxes, DNS at Cloudflare
  ownmail vault create                      make the keys that lock your mail
  ownmail serve [flags]                     take mail (-h lists the flags)
  ownmail open | close | status             open or close the vault of the running server
  ownmail inbox [-spam|-suspicious] [N]     list mail, or read one
  ownmail learn good|spam N [flags]         make an exception, or teach the spam filter
  ownmail allow [flags] [add|remove ADDR]   show or change the exceptions
  ownmail check [flags] FILE                check a saved email
  ownmail export FOLDER                     write readable copies of all mail
  ownmail dev                               a local test server that catches all mail
  ownmail dns [-check]                      the DNS entries that your domain needs
  ownmail send [flags] TO SUBJECT TEXT      send a mail
  ownmail sent                              what happened to sent mail
  ownmail key [create|remove NAME] [flags]  API keys, for programs that send mail
  ownmail sending [set HOST:PORT LOGIN [-spf NAME]|direct|off]   how mail leaves: through a service, directly, or not at all
  ownmail relay                             store the password for -relay
  ownmail blocked [add|remove ADDR]         addresses that get no more mail
  ownmail app create NAME [-draft]          let an AI app read the inbox, within limits (MCP)
  ownmail app [log|remove NAME]             the apps, what they did, or end one
  ownmail drafts [approve|reject CODE]      replies that apps wrote and you decide on
  ownmail dashboard                         a link to the page with the results of each app
  ownmail hook [add NAME URL|test NAME|remove NAME]   tell other programs what happens
               -for slack|teams|pagerduty|splunk|elastic   speak to one of these services
  ownmail user [add NAME [-role R]|role NAME R|also NAME ALIAS,...|inside|outside|off|on|delete NAME]   mailboxes
  ownmail group [set NAME MEMBER,... [-from anyone|inside|members] [-reply]|delete NAME]   one address for several people
  ownmail firewall [allow|block WHO [-for NAME]|remove ID|mode open|listed|only|signin|outward LIST]   who may write to whom
  ownmail gate [pair DIR DIR|flags]         a login in front of the mailbox page, as a program of its own
  ownmail pass [add|remove NAME]            who may pass that gate
  ownmail audit [N]                         what administrators did
  ownmail device [add|remove NAME] [-user]  phones and laptops that may read and send mail
  ownmail sso [set ISSUER CLIENT-ID|link MAILBOX NUMBER|unlink MAILBOX|off]   sign in with Okta, Entra, Google, Keycloak
  ownmail backup [set URL BUCKET KEY-ID [-region R]|now|off]   a locked copy at S3 or Google Cloud Storage
  ownmail restore [flags] URL BUCKET KEY-ID bring a backup into a new folder
  ownmail import [-user] [-folder] FILE     take over old mail (.mbox from Google Takeout, .eml)
  ownmail vault passphrase | recover        change the passphrase, or use the recovery key`)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	domain := fs.String("domain", "example.test", "the domain to take mail for")
	host := fs.String("host", "", "this server's name (default mail.DOMAIN)")
	users := fs.String("users", "me", "mailboxes to begin with, separated by commas; the first is the owner")
	listen := fs.String("listen", "127.0.0.1:2525", "address and port")
	dir := fs.String("dir", "data", "where mail is kept")
	cert := fs.String("cert", "", "certificate file (default: a temporary one, for local use)")
	key := fs.String("key", "", "key file")
	auto := fs.Bool("auto-cert", false, "get a certificate from Let's Encrypt and renew it (accepts their terms; needs -web, or the gate, on port 443)")
	ca := fs.String("auto-cert-ca", "", "another address for that service, for tests")
	verify := fs.Bool("check", true, "check senders (SPF, DKIM, DMARC), links, files and words")
	resolver := fs.String("dns", "", "DNS server to ask, such as 1.1.1.1:53 (default: this computer's)")
	open := fs.Bool("plain", false, "store mail readable, without a vault; only for tests")
	imapAddr := fs.String("imap", "127.0.0.1:2993", "address and port where phones and laptops read mail (empty: off)")
	submitAddr := fs.String("submit", "127.0.0.1:2465", "address and port where phones and laptops send mail (empty: off)")
	webAddr := fs.String("web", "127.0.0.1:2582", "address and port of the mailbox for browsers (empty: off)")
	webGate := fs.String("web-gate", "", "let only the gate reach -web; the folder with our half of the link (see: ownmail gate pair)")
	apiAddr := fs.String("api", "127.0.0.1:2580", "address and port for programs (empty: off)")
	panelAddr := fs.String("dashboard", "127.0.0.1:2581", "address and port for the dashboard, on this computer only (empty: off)")
	logs := fs.String("log", "text", "form of the log: text or json")
	direct := fs.Bool("send", false, "really send mail, directly to other mail servers")
	relay := fs.String("relay", "", "really send mail, through this service (HOST:587 or HOST:465)")
	relayUser := fs.String("relay-user", "", "login name at the relay; store the password with: ownmail relay")
	trace := fs.Bool("trace", false, "show every conversation, with all mail")
	passFile := fs.String("passphrase-file", "", "open the vault with the passphrase in this file; whoever can read the file can open the mail")
	wait := fs.Bool("wait", false, "wait until \"ownmail setup\" has run; for containers")
	fs.Parse(args)
	var lh slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *logs == "json" {
		lh = slog.NewJSONHandler(os.Stderr, nil)
	} else if *logs != "text" {
		return errors.New("-log is text or json")
	}
	slog.SetDefault(slog.New(meter.Log{Handler: lh}))
	home, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if *wait {
		if err := waitForSetup(ctx, home); err != nil {
			return nil // told to stop
		}
	}
	wayTyped := *relay != "" || *direct
	if set, err := loadSettings(home); err == nil {
		set.fill(fs)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("settings.json cannot be read: %w", err)
	}
	if *host == "" {
		*host = "mail." + *domain
	}
	v, err := vault.Load(home)
	switch {
	case errors.Is(err, os.ErrNotExist) && *open:
		v = nil
	case errors.Is(err, os.ErrNotExist):
		return errors.New("there is no vault yet; make one with: ownmail vault create")
	case err != nil:
		return err
	case *open:
		return errors.New("there is a vault here, so mail will not be stored readable")
	}
	var issue func(context.Context)
	cfg := smtp.Config{Host: *host, Domain: *domain, Users: strings.Split(*users, ","),
		TLS: &tls.Config{MinVersion: tls.VersionTLS12}}
	if *cert != "" || *key != "" {
		if cfg.TLS.GetCertificate, err = renewing(*cert, *key); err != nil {
			return err
		}
	} else if *auto {
		a, err := newAutoCert(*host, home, *ca)
		if err != nil {
			return err
		}
		cfg.TLS.GetCertificate = a.get
		issue = a.run
	} else {
		c, err := certificate(*host)
		if err != nil {
			return err
		}
		cfg.TLS.Certificates = []tls.Certificate{c}
	}
	e := newEnv(home, v, nil)
	e.setDomain(*domain, *host)
	e.ownCert = *cert == "" && !*auto
	e.webGate = *webGate
	e.wayByFlag = wayTyped
	ownAddr := "" // known once we listen
	e.way = func(send, user string, password func() (string, error)) (*outbox.Client, error) {
		if send == "" {
			return nil, nil
		}
		c := &outbox.Client{Host: *host, DNS: auth.NewSystem(*resolver), Port: "25", OwnDomain: *domain, OwnAddr: ownAddr}
		if send == "direct" {
			return c, nil
		}
		if h, p, err := net.SplitHostPort(send); err != nil || h == "" || p == "" {
			return nil, errors.New("the relay needs a name and a port, such as smtp.example.com:587")
		}
		if password == nil {
			password = func() (string, error) {
				b, err := v.ReadSmall(filepath.Join(home, "relay"), "relay")
				return string(b), err
			}
		}
		c.Relay = &outbox.Relay{Addr: send, User: user, Password: password}
		return c, nil
	}
	send := *relay
	if send == "" && *direct {
		send = "direct"
	}
	if e.queue.Client, err = e.way(send, *relayUser, nil); err != nil {
		return err
	}
	if *verify {
		sender := &auth.Judge{Host: *host, DNS: &auth.Own{DNS: auth.NewSystem(*resolver), Record: e.record}}
		e.sift.Sender, e.sift.Links = sender.Judge, content.NewChecker(*domain)
		cfg.Check = e.sift.Judge
	}
	cfg.Route, cfg.Admit = e.route, e.office.MayConnect
	cfg.Check = e.guard(cfg.Check)
	if *trace {
		cfg.Trace = func(who, line string) {
			for l := range strings.SplitSeq(line, "\n") {
				fmt.Printf("  %-5s %s\n", who, clean(l))
			}
		}
	}
	for i, u := range cfg.Users {
		cfg.Users[i] = strings.ToLower(strings.TrimSpace(u))
	}
	var st smtp.Store
	srv, err := smtp.New(cfg, storeFunc(func(e smtp.Envelope) (smtp.Draft, error) { return st.Begin(e) }))
	if err != nil {
		return err // names are checked before they become folders
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	// Before anything is touched: a second server would clear the drafts of the first.
	ctl, err := control(home, e)
	if err != nil {
		return err
	}
	defer ctl.Close()
	if err := e.office.Load(cfg.Users); err != nil {
		return err
	}
	if st, err = spool.Open(home, *host, e.office.Names(), v); err != nil {
		return err
	}
	if *passFile != "" {
		if err := openByFile(e, *passFile); err != nil {
			return err
		}
		slog.Warn("the vault was opened by a file; whoever can read it can open the mail")
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	ownAddr = net.JoinHostPort("127.0.0.1", port)
	if e.queue.Client != nil {
		e.queue.Client.OwnAddr = ownAddr
	}
	go func() { // mail that was still arriving while the vault was opened
		for range time.Tick(time.Minute) {
			if v != nil && v.IsOpen() {
				if _, err := e.sift.Recheck(); err != nil && err != vault.ErrClosed {
					slog.Error("cannot look at mail again", "why", err)
				}
				if _, err := e.desk.Reports(); err != nil && err != vault.ErrClosed { // people who want no more mail
					slog.Error("cannot look for answers", "why", err)
				}
			}
		}
	}()
	if *apiAddr != "" {
		var tc *tls.Config
		if *cert != "" {
			tc = cfg.TLS
		}
		stopAPI, err := e.serveAPI(*apiAddr, tc)
		if err != nil {
			return err
		}
		defer stopAPI()
	}
	stopDevices, err := e.serveDevices(ctx, *imapAddr, *submitAddr, *webAddr, cfg)
	if err != nil {
		return err
	}
	defer stopDevices()
	defer stop() // runs first: the devices end when ctx ends
	if *panelAddr != "" {
		stopPanel, err := e.servePanel(*panelAddr)
		if err != nil {
			return err
		}
		defer stopPanel()
	}
	var side sync.WaitGroup
	defer side.Wait()
	if issue != nil {
		go issue(ctx) // now that port 443 answers
	}
	side.Go(func() { e.hooks.Run(ctx) })
	side.Go(func() {
		e.backup.Every(ctx, 6*time.Hour, func(err error) { slog.Error("backup failed", "why", err) })
	})
	if m, err := meter.FromEnv(*host); err != nil {
		return err
	} else if m != nil {
		m.Gauges = e.gauges
		side.Go(func() { m.Run(ctx) })
		slog.Info("reporting numbers", "changes only", m.Delta)
	}
	sent := make(chan struct{})
	go func() { e.queue.Run(ctx); close(sent) }()
	defer func() { <-sent }()
	defer stop() // whatever ends the server also ends the work beside it
	slog.Info("taking mail", "domain", *domain, "on", l.Addr().String(), "own certificate", e.ownCert)
	slog.Info(state(v))
	return srv.Serve(ctx, l)
}

type storeFunc func(smtp.Envelope) (smtp.Draft, error)

func (f storeFunc) Begin(e smtp.Envelope) (smtp.Draft, error) { return f(e) }

func certificate(host string) (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, err
}

// clean removes control characters. Mail can carry codes that would change what the
// terminal shows or does.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' && r != '\t' || r >= 0x7f && r < 0xa0 || r == 0x202e || r == 0x202d || r >= 0x2066 && r <= 0x2069 {
			return '�'
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
}

func folder(user string, odd, junk bool) string {
	switch box := filepath.Base(user); {
	case odd:
		return filepath.Join(box, spool.Suspicious)
	case junk:
		return filepath.Join(box, spool.Spam)
	default:
		return box
	}
}

// teach takes the user's word for a message: "learn good 2 -spam".
func teach(args []string, e *env) error {
	if len(args) < 2 || args[0] != "good" && args[0] != "spam" {
		return errUsage
	}
	fs := e.flags("learn")
	user := fs.String("user", "me", "mailbox")
	odd := fs.Bool("suspicious", false, "the number is from the suspicious folder")
	junk := fs.Bool("spam", false, "the number is from the spam folder")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	files, err := e.spool().List(folder(*user, *odd, *junk))
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 || n > len(files) {
		return fmt.Errorf("there is no message %s", clean(args[1]))
	}
	s := e.sift
	if err := s.Learn(filepath.Base(*user), files[n-1], args[0] == "spam"); err != nil {
		return err
	}
	if args[0] == "good" {
		fmt.Fprintln(e.out, "Moved to the inbox. This sender's mail will no longer go to spam. The spam filter stays as it was.")
	} else {
		fmt.Fprintln(e.out, "Moved to spam, and the filter learned from it.")
	}
	return nil
}

// allow shows or changes the list of senders that never go to spam.
func allow(args []string, e *env) error {
	fs := e.flags("allow")
	user := fs.String("user", "me", "mailbox")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, box := e.sift, filepath.Base(*user)
	switch {
	case fs.NArg() == 0:
		list, err := s.Exceptions(box)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(e.out, "No exceptions.")
		}
		for _, l := range list {
			a, n, ok := strings.Cut(l, " ")
			if ok {
				fmt.Fprintf(e.out, "%-36s from network %s\n", clean(a), clean(n))
			} else {
				fmt.Fprintf(e.out, "%-36s when the sender is proven\n", clean(a))
			}
		}
	case fs.NArg() == 2 && fs.Arg(0) == "add":
		if err := s.Allow(box, fs.Arg(1)); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "Added. It counts when the sender is proven.")
	case fs.NArg() == 2 && fs.Arg(0) == "remove":
		n, err := s.Remove(box, fs.Arg(1))
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%s is not on the list", clean(fs.Arg(1)))
		}
		fmt.Fprintln(e.out, "Removed. The spam filter judges this sender again.")
	default:
		return errUsage
	}
	return nil
}

func inbox(args []string, e *env) error {
	fs := e.flags("inbox")
	user := fs.String("user", "me", "mailbox")
	odd := fs.Bool("suspicious", false, "show the mail that was set aside")
	junk := fs.Bool("spam", false, "show unwanted mail")
	if err := fs.Parse(args); err != nil {
		return err
	}
	box := folder(*user, *odd, *junk)
	files, err := e.spool().List(box)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		var n int
		if _, err := fmt.Sscanf(fs.Arg(0), "%d", &n); err != nil || n < 1 || n > len(files) {
			return fmt.Errorf("there is no message %s", clean(fs.Arg(0)))
		}
		f, err := e.spool().Read(files[n-1])
		if err != nil {
			return err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return err
		}
		for l := range strings.SplitSeq(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			fmt.Fprintln(e.out, clean(l))
		}
		return nil
	}
	if len(files) == 0 {
		fmt.Fprintln(e.out, "No mail yet.")
	}
	dec := new(mime.WordDecoder)
	for i, p := range files {
		f, err := e.spool().Read(p)
		if err != nil {
			return err
		}
		from, subject, mark, kind := "(unreadable)", "", "?", ""
		var remarks []string
		if m, err := mail.ReadMessage(f); err == nil {
			head := func(k string) string {
				v := m.Header.Get(k)
				if d, err := dec.DecodeHeader(v); err == nil {
					v = d
				}
				return clean(v)
			}
			from, subject = head("From"), head("Subject")
			// The first one is ours: copies in the message itself were removed.
			if note := m.Header.Get("X-Ownmail-Sender"); strings.HasPrefix(note, "verified ") {
				mark = "✓"
			} else if strings.HasPrefix(note, "suspicious") {
				mark = "!"
			}
			kind = head("X-Ownmail-Kind")
			for _, r := range m.Header["X-Ownmail-Content"] {
				if !strings.HasPrefix(r, "note") {
					remarks = append(remarks, clean(r))
				}
			}
			if w := head("X-Ownmail-Spam"); w != "" {
				remarks = append(remarks, "words that look like spam: "+w)
			}
		}
		f.Close()
		fmt.Fprintf(e.out, "%3d %s %-11s %-36s %s\n", i+1, mark, kind, from, subject)
		for _, r := range remarks {
			fmt.Fprintln(e.out, "        - "+r)
		}
	}
	return nil
}

// check runs the sender checks on a saved email, for example Gmail's "Download original".
func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	ip := fs.String("ip", "192.0.2.1", "address of the computer that delivered it")
	from := fs.String("from", "", "envelope sender")
	resolver := fs.String("dns", "", "DNS server to ask (default: this computer's)")
	helo := fs.String("helo", "unknown.invalid", "name it gave")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("name one file")
	}
	b, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n", "\r\n")
	sender := &auth.Judge{Host: "check", DNS: auth.NewSystem(*resolver)}
	s := &sift.Sifter{Sender: sender.Judge, Links: content.NewChecker(""), Model: learn.Default()}
	j, err := s.Judge(context.Background(), smtp.Envelope{ClientIP: *ip, From: *from, Helo: *helo, To: []string{"me"}}, strings.NewReader(text))
	if err != nil {
		return err
	}
	for l := range strings.SplitSeq(j.Refuse+j.Header, "\r\n") {
		if l != "" {
			fmt.Println(clean(l))
		}
	}
	return nil
}
