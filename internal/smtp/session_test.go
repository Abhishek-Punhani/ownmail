package smtp_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ownmail/internal/smtp"
	"ownmail/internal/spool"
)

func start(t *testing.T, change func(*smtp.Config)) (addr string, box func(string) []string) {
	t.Helper()
	cfg := smtp.Config{Host: "mail.example.test", Domain: "example.test", Users: []string{"me", "ana"}, MaxErrors: 5}
	if change != nil {
		change(&cfg)
	}
	sp, err := spool.Open(t.TempDir(), cfg.Host, cfg.Users, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := smtp.New(cfg, sp)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { stop(); <-done })
	return l.Addr().String(), func(u string) []string {
		fs, _ := sp.List(u)
		var out []string
		for _, f := range fs {
			b, _ := os.ReadFile(f)
			out = append(out, string(b))
		}
		if d, _ := filepath.Glob(filepath.Join(sp.Dir, "tmp", "*")); len(d) > 0 {
			t.Error("drafts left behind", d)
		}
		return out
	}
}

type client struct {
	t *testing.T
	net.Conn
	r *bufio.Reader
}

func dial(t *testing.T, addr string) *client {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return &client{t, c, bufio.NewReader(c)}
}

// want reads one reply and checks its code.
func (c *client) want(code string) {
	c.t.Helper()
	for {
		l, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("wanted %s, got %v", code, err)
		}
		if len(l) > 3 && l[3] == '-' {
			continue
		}
		if !strings.HasPrefix(l, code) {
			c.t.Fatalf("wanted %s, got %q", code, l)
		}
		return
	}
}

// talk sends pairs of a line and the expected reply code.
func (c *client) talk(pairs ...string) {
	c.t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		fmt.Fprint(c, pairs[i]+"\r\n")
		c.want(pairs[i+1])
	}
}

func (c *client) closed() {
	c.t.Helper()
	if b, err := c.r.ReadByte(); err == nil {
		c.t.Fatalf("still open, sent %q", b)
	}
}

func TestDelivery(t *testing.T) {
	addr, box := start(t, nil)
	c := dial(t, addr)
	c.want("220")
	c.talk("EHLO x.test", "250", "mail from:<a@b.test> SIZE=10", "250", "RCPT TO:<ME+shop@Example.Test>", "250",
		"RCPT TO:<ana@example.test>", "250", "RCPT TO:<me@example.test>", "250", "DATA", "354", "Subject: hi\r\n\r\n..dot\r\n.", "250", "QUIT", "221")
	c.closed()
	for _, u := range []string{"me", "ana"} {
		m := box(u)
		if len(m) != 1 || !strings.HasSuffix(m[0], "Subject: hi\r\n\r\n.dot\r\n") || !strings.HasPrefix(m[0], "Return-Path: <a@b.test>\r\nReceived: from x.test ([127.0.0.1])\r\n") {
			t.Errorf("%s has %q", u, m)
		}
		if strings.Contains(strings.Join(m, ""), "ana") {
			t.Error("recipients can see each other")
		}
	}
}

func TestOrderAndAddresses(t *testing.T) {
	addr, box := start(t, func(c *smtp.Config) { c.MaxErrors = 100; c.MaxSize = 100 })
	c := dial(t, addr)
	c.want("220")
	c.talk("MAIL FROM:<a@b.test>", "503", "EHLO x", "250", "RCPT TO:<me@example.test>", "503", "DATA", "503",
		"MAIL FROM:<a@b.test> SIZE=101", "552", "MAIL FROM:<a@b.test> X=1", "555", "MAIL FROM:<a@b.test> SIZE=-1", "555",
		"MAIL FROM:a@b.test", "501", "MAIL FROM:<\"x y\"@b.test>", "501", "MAIL FROM:<@evil.test:a@b.test>", "501",
		"MAIL FROM:<>", "250", "MAIL FROM:<a@b.test>", "503", "DATA", "503",
		"RCPT TO:<you@gmail.com>", "550", "RCPT TO:<me%gmail.com@example.test>", "550", "RCPT TO:<me@example.test.evil.test>", "550",
		"RCPT TO:<../../etc@example.test>", "501", "RCPT TO:</etc@example.test>", "550", "RCPT TO:<nobody@example.test>", "550", "RCPT TO:<>", "501",
		"RCPT TO:<postmaster>", "250", "RCPT TO:<abuse@example.test>", "250", "RSET", "250", "RCPT TO:<me@example.test>", "503",
		"VRFY me", "252", "STARTTLS", "503", "MAIL FROM:<a@b.test>", "250", "RCPT TO:<me@example.test>", "250", "DATA", "354",
		strings.Repeat("a", 200)+"\r\n.", "552", "NOOP", "250")
	if m := box("me"); len(m) != 0 {
		t.Error("nothing should have arrived", m)
	}
}

func TestLoop(t *testing.T) {
	addr, box := start(t, nil)
	c := dial(t, addr)
	c.want("220")
	c.talk("EHLO x", "250", "MAIL FROM:<>", "250", "RCPT TO:<me@example.test>", "250", "DATA", "354", strings.Repeat("Received: x\r\n", 110)+"\r\nx\r\n.", "554")
	if len(box("me")) != 0 {
		t.Error("stored")
	}
}

func TestHangsUp(t *testing.T) {
	addr, box := start(t, nil)
	for name, text := range map[string]string{
		"web request":     "POST / HTTP/1.1\r\n",
		"lone newline":    "EHLO x\n",
		"endless line":    strings.Repeat("a", 5000),
		"too many errors": strings.Repeat("BOGUS\r\n", 5),
		"early text":      "EHLO x\r\nMAIL FROM:<>\r\nRCPT TO:<me@example.test>\r\nDATA\r\nSubject: early\r\n\r\n.\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			c := dial(t, addr)
			c.want("220")
			fmt.Fprint(c, text)
			last := ""
			for {
				l, err := c.r.ReadString('\n')
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						t.Fatal("line stays open")
					}
					break
				}
				last = l
			}
			if last == "" || last[0] != '4' && last[0] != '5' {
				t.Errorf("last words: %q", last)
			}
		})
	}
	if len(box("me")) != 0 {
		t.Error("stored something")
	}
}

func TestSilenceAndLimits(t *testing.T) {
	addr, _ := start(t, func(c *smtp.Config) {
		c.Idle, c.MaxSession, c.MaxPerIP = 300*time.Millisecond, time.Second, 2
	})
	quiet, drip := dial(t, addr), dial(t, addr)
	quiet.want("220")
	drip.want("220")
	third := dial(t, addr)
	third.want("421")
	begin := time.Now()
	go func() { // one byte at a time beats the silence limit, not the total one
		for {
			if _, err := drip.Write([]byte("a")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	quiet.want("421")
	if d := time.Since(begin); d > 900*time.Millisecond {
		t.Error("silence tolerated for", d)
	}
	drip.r.ReadString('\n')
	if d := time.Since(begin); d > 3*time.Second {
		t.Error("slow caller stayed for", d)
	}
	time.Sleep(1200 * time.Millisecond)
	dial(t, addr).want("220") // places are free again
}
