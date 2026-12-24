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
	"net/http"
	"net/netip"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ownmail/internal/access"
	"ownmail/internal/api"
	"ownmail/internal/auth"
	"ownmail/internal/outbox"
	"ownmail/internal/sandbox"
	"ownmail/internal/smtp"
	"ownmail/internal/vault"
)

// serveAPI listens for programs. Keys and mail would be readable on the way without
// encryption, so without a certificate only this computer may connect.
func (e *env) serveAPI(addr string, tc *tls.Config) (stop func(), err error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(l.Addr().String())
	if tc == nil && (err != nil || !ap.Addr().Unmap().IsLoopback()) {
		l.Close()
		return nil, errors.New("-api on an outside address needs -cert and -key")
	}
	if tc != nil {
		tc = tc.Clone()
		tc.NextProtos = []string{"h2", "http/1.1"}
		l = tls.NewListener(l, tc)
	}
	mux := http.NewServeMux()
	(&api.Server{Book: e.book, Queue: e.queue}).Handler(mux)
	e.gate.Handler(mux)
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute,
		WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	// gRPC needs HTTP/2; without a certificate it is spoken in the clear, on this computer only.
	s.Protocols = new(http.Protocols)
	s.Protocols.SetHTTP1(true)
	s.Protocols.SetHTTP2(true)
	s.Protocols.SetUnencryptedHTTP2(tc == nil)
	go s.Serve(l)
	slog.Info("taking requests from programs", "on", l.Addr().String())
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Shutdown(ctx)
	}, nil
}

// dev is a mail server for testing an application on this computer.
func dev(args []string) error {
	fs := flag.NewFlagSet("dev", flag.ExitOnError)
	port := fs.Int("port", 2580, "port")
	fs.Parse(args)
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return fmt.Errorf("port %d is taken; use -port for another one", *port)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s := &http.Server{Handler: (&sandbox.Server{}).Handler(), ReadHeaderTimeout: 10 * time.Second, Protocols: new(http.Protocols)}
	s.Protocols.SetHTTP1(true)
	s.Protocols.SetUnencryptedHTTP2(true)
	context.AfterFunc(ctx, func() { s.Close() })
	fmt.Printf("Test mail server: http://%s\nIt catches all mail, needs no key and sends nothing. Ctrl+C ends it and forgets the mail.\n", l.Addr())
	if err := s.Serve(l); err != http.ErrServerClosed {
		return err
	}
	return nil
}

var errServer = errors.New("the server is not running; start it first with: ownmail serve")

func send(args []string, e *env) error {
	if e.domain == "" {
		return errServer
	}
	fs := e.flags("send")
	user := fs.String("user", "me", "mailbox to send from")
	test := fs.Bool("test", false, "write and sign the mail, but do not send it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 3 {
		return errors.New(`write it like this: ownmail send someone@example.com "Subject" "Text"`)
	}
	i, err := e.queue.Add(&outbox.Mail{From: *user + "@" + e.domain, To: strings.Split(fs.Arg(0), ","), Subject: fs.Arg(1), Text: fs.Arg(2)},
		outbox.Who{Name: "you", Test: *test, Daily: 500}, "")
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "Accepted as %s. See what happens with: ownmail sent\n", i.ID)
	return nil
}

func sent(args []string, e *env) error {
	fs := e.flags("sent")
	n := fs.Int("n", 20, "how many")
	text := fs.String("text", "", "show the full text of this mail")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *text != "" {
		r, err := e.queue.Text(*text)
		if err != nil {
			return err
		}
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, 1<<20))
		for l := range strings.SplitSeq(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			fmt.Fprintln(e.out, clean(l))
		}
		return err
	}
	l, err := e.queue.List(*n)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(e.out, "Nothing sent yet.")
	}
	for _, i := range l {
		fmt.Fprintf(e.out, "%s  by %-12s %s\n", i.ID, clean(i.By), clean(i.Subject))
		for _, r := range i.Rcpts {
			what := r.State
			switch {
			case r.State == outbox.Sent:
				what += ", " + r.How
			case r.State == outbox.Waiting && r.Tries > 0:
				what += fmt.Sprintf(", try %d at %s: %s", r.Tries+1, r.Next.Local().Format("15:04"), r.Why)
			case r.Why != "":
				what += ": " + r.Why
			}
			fmt.Fprintf(e.out, "    %-34s %s\n", clean(r.To), clean(what))
		}
	}
	return nil
}

func key(args []string, e *env) error {
	what := first(args)
	if what == "create" || what == "remove" {
		args = args[1:]
	}
	fs := e.flags("key")
	test := fs.Bool("test", false, "a key whose mail is never really sent")
	from := fs.String("from", "", "addresses it may send from, separated by commas (default: noreply@DOMAIN; *@DOMAIN for all)")
	daily := fs.Int("daily", 200, "recipients in 24 hours")
	name := ""
	if (what == "create" || what == "remove") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" {
		name = fs.Arg(0)
	}
	switch what {
	case "create":
		if e.domain == "" {
			return errServer
		}
		if *from == "" {
			*from = "noreply@" + e.domain
		}
		k := access.Key{Name: name, Test: *test, Daily: *daily}
		for f := range strings.SplitSeq(*from, ",") {
			f = strings.ToLower(strings.TrimSpace(f))
			if u, ok := strings.CutSuffix(f, "@"+e.domain); !ok || u != "*" && outbox.Address(f) != f {
				return fmt.Errorf("%s is not an address of %s", clean(f), e.domain)
			}
			k.From = append(k.From, f)
		}
		if *daily < 1 {
			return errors.New("-daily must be at least 1")
		}
		s, err := e.book.AddKey(k)
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "%s\n\nThis key is shown only once. Keep it out of your code. It can send mail as %s, and nothing else.\n", s, strings.Join(k.From, ", "))
	case "remove":
		if err := e.book.Remove(name); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "Removed. It no longer works.")
	default:
		keys, _, err := e.book.List()
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			fmt.Fprintln(e.out, "No keys.")
		}
		for _, k := range keys {
			kind := "live"
			if k.Test {
				kind = "test"
			}
			fmt.Fprintf(e.out, "%-20s %s  %4d a day  from %s\n", k.Name, kind, k.Daily, strings.Join(k.From, ", "))
		}
	}
	return nil
}

func blocked(args []string, e *env) error {
	fs := e.flags("blocked")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case fs.NArg() == 0:
		l, err := e.queue.Blocked()
		if err != nil {
			return err
		}
		if len(l) == 0 {
			fmt.Fprintln(e.out, "Nobody is blocked.")
		}
		for _, a := range l {
			fmt.Fprintln(e.out, clean(a))
		}
		return nil
	case fs.NArg() == 2 && outbox.Address(fs.Arg(1)) == fs.Arg(1) && fs.Arg(0) == "add":
		return e.queue.Block(fs.Arg(1))
	case fs.NArg() == 2 && fs.Arg(0) == "remove":
		return e.queue.Unblock(fs.Arg(1))
	}
	return errUsage
}

// records shows what the domain's DNS must say, and can compare it with what it does say.
func records(args []string, e *env) error {
	if e.domain == "" {
		return errServer
	}
	fs := e.flags("dns")
	check := fs.Bool("check", false, "ask DNS whether the entries are there")
	resolver := fs.String("dns", "", "DNS server to ask, such as 1.1.1.1:53")
	if err := fs.Parse(args); err != nil {
		return err
	}
	name, value, err := e.record()
	if err != nil {
		return err
	}
	set, _ := loadSettings(e.dir)
	if c := e.queue.Way(); c != nil && c.Relay != nil && set.RelaySPF == "" {
		fmt.Fprintln(e.out, "Some relays want a name in your SPF entry. If yours tells you one, add it with: ownmail sending set ... -spf NAME")
	}
	list := entries(e.domain, e.host, set.RelaySPF, name, value)
	sys := auth.NewSystem(*resolver)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for _, r := range list {
		fmt.Fprintf(e.out, "%-4s %s\n     %s\n     (%s)\n", r.kind, r.name, r.value, r.why)
		if !*check {
			continue
		}
		var have []string
		if r.kind == "MX" {
			have, err = sys.MX(ctx, r.name)
		} else {
			have, err = sys.TXT(ctx, r.name)
		}
		state := "missing"
		squeeze := func(s string) string { return strings.ToLower(strings.Trim(strings.ReplaceAll(s, " ", ""), ".")) }
		prefix, _, _ := strings.Cut(r.value, " ")
		for _, h := range have {
			switch {
			case squeeze(h) == squeeze(strings.TrimPrefix(r.value, "10 ")):
				state = "correct"
			case state != "correct" && (r.kind == "MX" || strings.HasPrefix(strings.ToLower(h), strings.ToLower(strings.TrimSuffix(prefix, ";")))):
				state = "different: " + clean(h)
			}
		}
		if err != nil && !errors.Is(err, auth.ErrNotFound) {
			state = "no answer from DNS"
		}
		fmt.Fprintf(e.out, "     --> %s\n", state)
	}
	fmt.Fprintf(e.out, "\nAlso needed: an A entry for %s with your server's address, and at the company that rents you the server, a reverse entry (PTR) with the same name.\n", e.host)
	return nil
}

// sending shows or changes how mail leaves this server, while it runs.
func sending(args []string, e *env) error {
	if e.way == nil {
		return errServer
	}
	fs := e.flags("sending")
	spf := fs.String("spf", "", "name for your SPF entry, if the service tells you one")
	var words []string
	for rest := args; ; { // flags may stand anywhere
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		words, rest = append(words, fs.Arg(0)), fs.Args()[1:]
	}
	args = words
	set, err := loadSettings(e.dir)
	if len(args) == 0 {
		switch c := e.queue.Way(); {
		case c == nil:
			fmt.Fprintln(e.out, "Sending is off. This server only receives.")
		case c.Relay != nil:
			fmt.Fprintf(e.out, "Mail leaves through %s, signed in as %s.\n", clean(c.Relay.Addr), clean(c.Relay.User))
		default:
			fmt.Fprintln(e.out, "Mail goes directly to the servers of the recipients.")
		}
		return nil
	}
	if e.wayByFlag {
		return errors.New("this server was started with -send or -relay; change it there")
	}
	if err != nil {
		return errors.New("this server was not set up with ownmail setup or launch; use -relay or -send when you start it")
	}
	if !e.sift.Vault.IsOpen() {
		return vault.ErrClosed
	}
	was := set
	set.Send, set.RelayUser, set.RelaySPF = "", "", ""
	switch {
	case len(args) == 1 && args[0] == "off":
	case len(args) == 1 && args[0] == "direct":
		set.Send = "direct"
	case args[0] == "set" && len(args) == 3:
		h, p, err := net.SplitHostPort(args[1])
		if err != nil || !smtp.ValidDomain(h) || p != "587" && p != "465" {
			return errors.New("a sending service needs a name and port 587 or 465, such as smtp.example.net:587")
		}
		set.Send, set.RelayUser = args[1], args[2]
		if set.RelaySPF = *spf; *spf != "" && !smtp.ValidDomain(*spf) {
			return errors.New("the SPF entry needs a name, such as spf.example.net")
		}
		// Sign in first. Otherwise a typing mistake would show days later, as mail that never left.
		try, err := e.way(set.Send, set.RelayUser, func() (string, error) { return e.secret, nil })
		if err != nil {
			return err
		}
		if err := try.Check(context.Background()); err != nil {
			return fmt.Errorf("nothing was changed: %w", err)
		}
		if err := e.sift.Vault.WriteSmall(filepath.Join(e.dir, "relay"), "relay", func(w io.Writer) error { _, err := io.WriteString(w, e.secret); return err }); err != nil {
			return err
		}
	default:
		return errUsage
	}
	c, err := e.way(set.Send, set.RelayUser, nil)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return err
	}
	if err := vault.Replace(settingsFile(e.dir), func(w io.Writer) error { _, err := w.Write(append(b, '\n')); return err }); err != nil {
		return err
	}
	e.queue.Use(c)
	slog.Info("sending was changed", "from", or(was.Send, "off"), "to", or(set.Send, "off"))
	switch {
	case set.Send == "":
		fmt.Fprintln(e.out, "Sending is off now. Mail that waits stays in the queue.")
	case set.Send == "direct":
		fmt.Fprintln(e.out, "Mail now goes directly to other servers. This works only where your cloud lets port 25 out.")
	default:
		fmt.Fprintln(e.out, "The login works. Mail now leaves through "+set.Send+".")
		if set.RelaySPF != was.RelaySPF {
			fmt.Fprintln(e.out, "Your SPF entry changed. See it with: ownmail dns")
		}
	}
	return nil
}
