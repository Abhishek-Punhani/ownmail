package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"ownmail/internal/gatehouse"
	"ownmail/internal/imap"
	"ownmail/internal/outbox"
	"ownmail/internal/smtp"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
	"ownmail/internal/webmail"

	"golang.org/x/crypto/acme"
)

const (
	perDevice  = 500 // recipients in 24 hours: enough for a person, little for a thief
	byDevice   = "device "
	noticeFrom = "postmaster@"
)

// mailboxes lists those of the running server, or those that have a folder.
func (e *env) mailboxes() ([]string, error) {
	if l := e.office.Names(); len(l) > 0 {
		return l, nil
	}
	es, err := os.ReadDir(filepath.Join(e.dir, "mail"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var l []string
	for _, x := range es {
		if x.IsDir() {
			l = append(l, x.Name())
		}
	}
	return l, err
}

func (e *env) serveDevices(ctx context.Context, readAt, sendAt, webAt string, main smtp.Config) (wait func(), err error) {
	var wg sync.WaitGroup
	if e.sift.Vault == nil {
		return wg.Wait, nil // without a vault there are no keys that a device could have
	}
	mail := e.mail
	mail.TLS, mail.Admit = main.TLS, e.office.MaySignIn
	if webAt != "" {
		if err := e.serveWeb(ctx, webAt, mail, main); err != nil {
			return nil, err
		}
	}
	if readAt != "" {
		l, err := net.Listen("tcp", readAt)
		if err != nil {
			return nil, err
		}
		e.imap = l.Addr().String()
		wg.Go(func() { mail.Serve(ctx, l) })
	}
	if sendAt != "" {
		c := smtp.Config{Host: main.Host, Domain: main.Domain, Users: main.Users, MaxRcpt: 50, MaxPerIP: 30, Login: e.signIn, Admit: e.office.MaySignIn}
		s, err := smtp.New(c, nil)
		if err != nil {
			return nil, err
		}
		l, err := net.Listen("tcp", sendAt)
		if err != nil {
			return nil, err
		}
		e.submit = l.Addr().String()
		t := main.TLS.Clone()
		t.NextProtos = []string{"smtp"} // browsers offer something else and fail
		wg.Go(func() { s.Serve(ctx, tls.NewListener(l, t)) })
	}
	return wg.Wait, nil
}

// serveWeb offers the mailbox to browsers. Without encryption it stays on this computer.
func (e *env) serveWeb(ctx context.Context, addr string, mail *imap.Server, main smtp.Config) error {
	var link *tls.Config
	if e.webGate != "" {
		var err error
		if link, err = gatehouse.CoreTLS(e.webGate); err != nil {
			return err
		}
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	a, ok := l.Addr().(*net.TCPAddr)
	secure := !ok || !a.IP.IsLoopback() || !e.ownCert || link != nil
	scheme := "http://"
	if link != nil {
		l, scheme = tls.NewListener(l, link), "only through the gate: https://"
	} else if secure {
		t := main.TLS.Clone()
		t.NextProtos = []string{"h2", "http/1.1"}
		if t.GetCertificate != nil {
			t.NextProtos = append(t.NextProtos, acme.ALPNProto) // the proof for Let's Encrypt
		}
		l, scheme = tls.NewListener(l, t), "https://"
	}
	w := &webmail.Server{Book: e.devices, Mail: mail, Queue: e.queue, Gate: e.gate, Host: main.Host, Secure: secure, Daily: perDevice, By: byDevice, SSO: e.sso, Office: e.office}
	h := w.Handler()
	if link != nil {
		h = &gatehouse.Inside{Passes: e.passes, Host: main.Host, MaySignIn: e.office.MaySignIn, App: h, Cert: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if main.TLS.GetCertificate == nil {
				return &main.TLS.Certificates[0], nil
			}
			return main.TLS.GetCertificate(c)
		}}
	}
	s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute,
		WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	go s.Serve(l)
	go w.Sweep(ctx)
	context.AfterFunc(ctx, func() { s.Close() })
	slog.Info("showing mailboxes to browsers", "on", scheme+a.String())
	return nil
}

// signIn is the door for sending.
func (e *env) signIn(name, password string, end func()) (*smtp.Account, error) {
	d, err := e.devices.Login(name, password, end)
	if err != nil {
		return nil, err
	}
	own := func(addr string) bool { return e.office.Owns(d.User, addr) }
	return &smtp.Account{End: d.End, Submit: func(to []string, text []byte) string {
		i, err := e.queue.AddRaw(text, to, own, outbox.Who{Name: byDevice + d.User + "/" + d.Name, Daily: perDevice})
		var in outbox.ErrInput
		switch {
		case err == nil:
			return "250 2.0.0 Will be sent as " + i.ID
		case errors.As(err, &in):
			return "554 5.6.0 Refused: " + string(in)
		case errors.Is(err, outbox.ErrOff):
			return "554 5.3.2 Sending is switched off on this server"
		case errors.Is(err, outbox.ErrLimit):
			return "452 4.7.1 The daily limit of this device is reached"
		case errors.Is(err, vault.ErrClosed):
			return "451 4.3.0 The vault is closed on the server; try again when it is open"
		}
		slog.Error("cannot take a mail from a device", "why", err)
		return "451 4.3.0 Cannot take this now, try again later"
	}}, nil
}

// bounce tells the owner of a phone that a mail did not arrive. Programs ask the API instead.
func (e *env) bounce(i *outbox.Item, r outbox.Rcpt) {
	rest, ok := strings.CutPrefix(i.By, byDevice)
	if !ok {
		return
	}
	user, _, _ := strings.Cut(rest, "/")
	ascii := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r < ' ' || r > '~' {
				return '?'
			}
			return r
		}, s)
	}
	e.notice(user, "Your mail was not delivered",
		"This mail did not arrive, and I have stopped trying.\r\n\r\nTo:      "+ascii(r.To)+"\r\nSubject: "+ascii(i.Subject)+"\r\nReason:  "+ascii(r.Why)+"\r\n")
}

// notice puts a mail from the server itself into a mailbox. subject is plain ASCII.
func (e *env) notice(user, subject, body string) {
	now := time.Now()
	id := spool.NewID(now)
	text := "From: Your mail server <" + noticeFrom + e.domain + ">\r\nTo: <" + user + "@" + e.domain + ">\r\nSubject: " + subject + "\r\n" +
		"Date: " + now.Format("Mon, 02 Jan 2006 15:04:05 -0700") + "\r\nMessage-ID: <" + id + "@" + e.host + ">\r\nAuto-Submitted: auto-replied\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body
	if err := e.spool().Put(user, "", id, strings.NewReader(text)); err != nil {
		slog.Error("cannot store a notice", "why", err)
	}
}

func devices(args []string, e *env) error {
	do := first(args)
	if do == "add" || do == "remove" {
		args = args[1:]
	} else {
		do = ""
	}
	name := ""
	if do != "" && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs := e.flags("device")
	user := fs.String("user", "me", "the mailbox")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" {
		name = strings.Join(fs.Args(), " ")
	}
	if e.host == "" {
		return errors.New("start the server first; devices sign in to it")
	}
	if !slices.Contains(e.office.Names(), *user) {
		return errors.New("there is no mailbox " + clean(*user))
	}
	switch do {
	case "add":
		p, err := e.office.NewPassword(console, *user, name)
		if err != nil {
			return err
		}
		_, in, _ := net.SplitHostPort(e.imap)
		_, out, _ := net.SplitHostPort(e.submit)
		fmt.Fprintf(e.out, `Type this into the mail app of %q. The password is shown only this once.

  Name          %s@%s
  Password      %s
  Read  (IMAP)  %s, port %s, SSL/TLS
  Send  (SMTP)  %s, port %s, SSL/TLS

`, clean(name), *user, e.domain, p, e.host, in, e.host, out)
		if e.ownCert {
			fmt.Fprintln(e.out, "This server uses a temporary certificate, so apps will warn. Do not teach people to ignore that: use -cert and -key for real devices.")
		}
		fmt.Fprintf(e.out, "Lost the device? ownmail device remove %q\n", clean(name))
		return nil
	case "remove":
		if err := e.devices.Remove(*user, name); err != nil {
			return errors.New(clean(err.Error()))
		}
		fmt.Fprintf(e.out, "%s is signed out. Mail that it has already downloaded is still on it.\n", clean(name))
		return nil
	}
	l, now, err := e.devices.List(*user)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(e.out, "No devices yet. Add one with: ownmail device add phone")
	}
	for _, d := range l {
		used := "never used"
		if !d.Used.IsZero() {
			used = "last used " + d.Used.Local().Format("2 Jan 2006 15:00")
		}
		if n := now[d.ID]; n > 0 {
			used = fmt.Sprintf("connected now (%d)", n)
		}
		fmt.Fprintf(e.out, "%-20s added %s, %s\n", clean(d.Name), d.Created.Local().Format("2 Jan 2006"), used)
	}
	return nil
}
