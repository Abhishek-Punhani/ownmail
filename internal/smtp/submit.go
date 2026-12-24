package smtp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"time"
)

// auth takes a name and a password, in the two ways that mail apps know.
func (x *session) auth(arg string) {
	kind, first, _ := strings.Cut(arg, " ")
	switch {
	case x.s.cfg.Login == nil:
		x.refuse("502 5.5.1 There is nothing to sign in to here")
		return
	case x.tls == "":
		x.refuse("538 5.7.11 Not without encryption")
		return
	case x.helo == "" || x.who != nil || x.hasFrom:
		x.refuse("503 5.5.1 Not now")
		return
	}
	ask := func(q string) (string, bool) {
		x.reply("334 " + q)
		l, err := readLine(x.r)
		if err != nil {
			x.closed = true
			return "", false
		}
		if l == "*" {
			x.refuse("501 5.7.0 Cancelled")
			return "", false
		}
		b, err := base64.StdEncoding.DecodeString(l)
		if err != nil {
			x.refuse("501 5.5.2 That is not base64")
			return "", false
		}
		return string(b), true
	}
	var name, pass string
	ok := true
	switch strings.ToUpper(kind) {
	case "PLAIN":
		var all string
		if first == "" {
			if all, ok = ask(""); !ok {
				return
			}
		} else if b, err := base64.StdEncoding.DecodeString(first); err == nil {
			all = string(b)
		}
		f := strings.Split(all, "\x00")
		if len(f) != 3 || f[0] != "" && f[0] != f[1] {
			x.refuse("501 5.5.2 That is not a name and a password")
			return
		}
		name, pass = f[1], f[2]
	case "LOGIN":
		if first != "" {
			b, err := base64.StdEncoding.DecodeString(first)
			if err != nil {
				x.refuse("501 5.5.2 That is not base64")
				return
			}
			name = string(b)
		} else if name, ok = ask("VXNlcm5hbWU6"); !ok {
			return
		}
		if pass, ok = ask("UGFzc3dvcmQ6"); !ok {
			return
		}
	default:
		x.refuse("504 5.5.4 Only PLAIN and LOGIN")
		return
	}
	who, err := x.s.cfg.Login(name, pass, func() { x.gone.Store(true); x.conn.Close() })
	if err != nil {
		time.Sleep(x.s.cfg.Delay)
		slog.Warn("a device was refused", "ip", x.ip)
		x.errors += 2 // a wrong password weighs more than a typing mistake
		x.refuse("535 5.7.8 Wrong name or password")
		return
	}
	x.who = who
	x.reply("235 2.7.0 Welcome")
}

// submit takes a mail that the owner sends. It stays in memory until the queue locks it.
func (x *session) submit() {
	x.reply("354 Go ahead, end with a line that holds only a dot")
	var b bytes.Buffer
	switch err := readData(x.r, &b, x.s.cfg.MaxSize); {
	case errors.Is(err, errTooBig):
		x.refuse("552 5.3.4 Message too big")
	case errors.Is(err, errBareNewline):
		x.hangUp("554 5.5.2 Lines must end with CR LF")
	case err != nil:
		x.hangUp("451 4.3.0 Message not received")
	case x.gone.Load():
		x.closed = true
	default:
		if r := x.who.Submit(x.to, b.Bytes()); strings.HasPrefix(r, "2") {
			x.reply(r)
		} else {
			x.refuse(r)
		}
	}
	x.reset()
}
