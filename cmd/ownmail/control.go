package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"ownmail/internal/access"
	"ownmail/internal/agents"
	"ownmail/internal/backup"
	"ownmail/internal/content"
	"ownmail/internal/device"
	"ownmail/internal/gate"
	"ownmail/internal/gatehouse"
	"ownmail/internal/hooks"
	"ownmail/internal/imap"
	"ownmail/internal/learn"
	"ownmail/internal/office"
	"ownmail/internal/outbox"
	"ownmail/internal/sift"
	"ownmail/internal/spool"
	"ownmail/internal/sso"
	"ownmail/internal/vault"
)

// The private key stays inside the server. Commands such as "inbox" are sent to it through
// a local socket that only the same user of this computer can reach. If no server runs, the
// command opens the vault itself and forgets the key when it ends.

type env struct {
	out  io.Writer
	dir  string
	sift *sift.Sifter

	domain, host string // empty if no server runs
	queue        *outbox.Queue
	book         *access.Book
	gate         *gate.Gate
	desk         *agents.Desk
	panel        *agents.Panel
	panelAddr    string
	hooks        *hooks.Sender
	sso          *sso.Door
	backup       *backup.Store
	mail         *imap.Server
	secret       string // typed for this command
	sure         bool   // the person confirmed it by typing the name
	devices      *device.Book
	office       *office.Office
	passes       *gatehouse.Passes
	webGate      string // folder with our half of the link to the gate; empty: no gate
	imap, submit string // addresses for devices; empty: off
	ownCert      bool
	record       func() (name, value string, err error)
	way          func(send, user string, password func() (string, error)) (*outbox.Client, error)
	wayByFlag    bool // -send or -relay was typed, so the settings do not decide
}

func newEnv(dir string, v *vault.Vault, out io.Writer) *env {
	e := &env{out: out, dir: dir, sift: &sift.Sifter{Links: content.NewChecker(""), Model: learn.Default(), Dir: dir, Vault: v},
		queue: &outbox.Queue{Dir: dir, Vault: v}, book: &access.Book{Dir: dir, Vault: v}}
	e.gate = &gate.Gate{Dir: dir, Vault: v, Book: e.book, Queue: e.queue}
	e.desk = &agents.Desk{Dir: dir, Vault: v, Book: e.book, Queue: e.queue, Gate: e.gate}
	e.gate.Results = e.desk.Own
	e.devices = &device.Book{Dir: dir, Vault: v}
	e.office = &office.Office{Dir: dir, Vault: v}
	e.passes = &gatehouse.Passes{Dir: dir}
	e.staff()
	e.queue.Bounce = e.bounce
	e.hooks = &hooks.Sender{Dir: dir, Vault: v}
	e.queue.Tell, e.gate.Tell, e.desk.Tell = e.hooks.Tell, e.hooks.Tell, e.hooks.Tell
	e.sso = &sso.Door{Dir: dir, Vault: v, Tell: e.tell}
	e.devices.Tell = e.tell
	e.backup = &backup.Store{Dir: dir, Vault: v}
	e.mail = &imap.Server{Dir: dir, Book: e.devices, Sift: e.sift}
	e.panel = &agents.Panel{Desk: e.desk}
	return e
}

func (e *env) setDomain(domain, host string) {
	e.domain, e.host, e.queue.Host = strings.ToLower(domain), host, host
	e.hooks.Host = host
	e.gate.Domain, e.office.Domain, e.devices.Domain = e.domain, e.domain, e.domain
	e.queue.Sign, e.record = outbox.SignWith(e.dir, e.domain, e.sift.Vault)
}

func (e *env) spool() *spool.Spool { return &spool.Spool{Dir: e.dir, Vault: e.sift.Vault} }

// flags are for one command. A mistake must not end the program: it may be the server.
func (e *env) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.out)
	fs.String("dir", "data", "where mail is kept")
	return fs
}

var commands = map[string]func([]string, *env) error{"inbox": inbox, "learn": teach, "allow": allow, "export": export,
	"send": send, "sent": sent, "key": key, "blocked": blocked, "dns": records, "app": apps, "drafts": drafts, "dashboard": dashboard, "hook": hook, "device": devices, "sso": signOn, "backup": backups, "import": bring,
	"user": people, "group": groups, "firewall": firewall, "audit": audit, "pass": passes, "sending": sending}

type request struct {
	Do         string // "run", "open", "close", "status"
	Args       []string
	Passphrase string
	Sure       bool
}

type answer struct{ Out, Err string }

func dirOf(args []string) (string, error) {
	dir := "data"
	for i, a := range args {
		a = strings.TrimPrefix(a, "-")
		if v, ok := strings.CutPrefix(a, "-dir="); ok {
			dir = v
		} else if v, ok := strings.CutPrefix(a, "dir="); ok {
			dir = v
		} else if (a == "dir" || a == "-dir") && i+1 < len(args) && strings.HasPrefix(args[i], "-") {
			dir = args[i+1]
		}
	}
	return filepath.Abs(dir)
}

// socket names the socket of a mail folder. Its own folder must belong to us alone;
// otherwise somebody else could listen there and receive the passphrase.
func socket(dir string) (string, error) {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	base := fmt.Sprintf("/tmp/ownmail-%d", os.Getuid())
	if err := os.Mkdir(base, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	i, err := os.Lstat(base)
	if err != nil {
		return "", err
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || !i.IsDir() || i.Mode().Perm() != 0o700 || int(st.Uid) != os.Getuid() {
		return "", fmt.Errorf("%s does not belong to you alone; remove it first", base)
	}
	h := sha256.Sum256([]byte(dir))
	return filepath.Join(base, hex.EncodeToString(h[:8])+".sock"), nil
}

// ask sends a request to the running server. running is false if there is none.
func ask(dir string, r request) (a answer, running bool, err error) {
	p, err := socket(dir)
	if err != nil {
		return a, false, err
	}
	c, err := net.Dial("unix", p)
	if err != nil {
		return a, false, nil
	}
	defer c.Close()
	if err := json.NewEncoder(c).Encode(r); err != nil {
		return a, true, err
	}
	if err := json.NewDecoder(c).Decode(&a); err != nil {
		return a, true, errors.New("the server gave no answer")
	}
	if a.Err != "" {
		err = errors.New(a.Err)
	}
	return a, true, err
}

// control listens for commands. It also makes sure that only one server uses a folder.
func control(dir string, e *env) (io.Closer, error) {
	p, err := socket(dir)
	if err != nil {
		return nil, err
	}
	if c, err := net.Dial("unix", p); err == nil {
		c.Close()
		return nil, errors.New("a server is already running for this folder")
	}
	os.Remove(p) // left behind by a crash
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var r request
				if json.NewDecoder(io.LimitReader(c, 1<<20)).Decode(&r) == nil {
					json.NewEncoder(c).Encode(handle(r, e))
				}
			}()
		}
	}()
	return l, nil
}

func handle(r request, e *env) (a answer) {
	var out bytes.Buffer
	defer func() {
		if p := recover(); p != nil {
			slog.Error("command crashed", "why", p)
			a = answer{Err: "this command failed inside the server"}
		}
	}()
	v := e.sift.Vault
	var err error
	switch r.Do {
	case "run":
		if f := commands[first(r.Args)]; f == nil {
			err = errUsage
		} else {
			c := *e
			c.out, c.secret, c.sure = &out, r.Passphrase, r.Sure
			err = f(r.Args[1:], &c)
		}
	case "status":
		fmt.Fprintln(&out, state(v))
	case "open":
		if v == nil {
			err = errors.New("this server runs without a vault")
			break
		}
		if err = v.Open(r.Passphrase); err != nil {
			slog.Warn("vault not opened", "why", err)
			break
		}
		slog.Info("vault opened")
		e.hooks.Tell("vault.opened", map[string]any{})
		var n int
		if n, err = opened(e); err == nil {
			fmt.Fprintln(&out, "The vault is open.")
			if n > 0 {
				fmt.Fprintf(&out, "%d messages that came while it was closed were moved by your own rules.\n", n)
			}
		}
	case "relay":
		if !v.IsOpen() {
			err = vault.ErrClosed
		} else if err = v.WriteSmall(filepath.Join(e.dir, "relay"), "relay", func(w io.Writer) error { _, err := io.WriteString(w, r.Passphrase); return err }); err == nil {
			fmt.Fprintln(&out, "Stored, locked.")
		}
	case "close":
		if v == nil {
			err = errors.New("this server runs without a vault")
			break
		}
		e.hooks.Tell("vault.closed", map[string]any{}) // before: events are locked, too
		v.Close()
		slog.Info("vault closed")
		fmt.Fprintln(&out, "The vault is closed. New mail still arrives.")
	default:
		err = errUsage
	}
	a.Out = out.String()
	if err != nil {
		a.Err = err.Error()
	}
	return a
}

func opened(e *env) (int, error) {
	users, err := e.mailboxes()
	if err != nil {
		return 0, err
	}
	if remark, err := e.office.Sealed(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	} else if remark != "" {
		slog.Warn(remark)
	}
	changed, err := e.sift.Vault.Boxes(users)
	if err != nil {
		return 0, err
	}
	for _, u := range changed {
		slog.Error("somebody exchanged the public key of a mailbox. It is repaired. Mail that came since then cannot be read by you, but maybe by them", "mailbox", u)
	}
	if _, err := e.spool().LockOld(); err != nil {
		return 0, err
	}
	return e.sift.Recheck()
}

func state(v *vault.Vault) string {
	switch {
	case v == nil:
		return "There is no vault: mail is stored readable."
	case v.IsOpen():
		return "The vault is open."
	default:
		return "The vault is closed. New mail still arrives. Open it with: ownmail open"
	}
}

func first(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// run gives a command to the server, or does it here if none is running.
func run(args []string) error {
	dir, err := dirOf(args)
	if err != nil {
		return err
	}
	if (args[0] == "export" || args[0] == "import") && len(args) > 1 && !strings.HasPrefix(args[len(args)-1], "-") {
		p, err := filepath.Abs(args[len(args)-1]) // the server may work in another folder
		if err != nil {
			return err
		}
		args = append(args[:len(args)-1:len(args)-1], p)
	}
	typed := ""
	if q := asksFor(args); q != "" {
		if typed, err = secret(q); err != nil {
			return err
		}
	}
	sure := false
	if len(args) > 2 && args[0] == "user" && args[1] == "delete" {
		n, err := question("This deletes the mailbox "+clean(args[2])+" and all its mail. It cannot be undone. Type the name again", "")
		if err != nil {
			return err
		}
		if sure = n == args[2]; !sure {
			return errors.New("the names differ, so nothing was deleted")
		}
	}
	a, running, err := ask(dir, request{Do: "run", Args: args, Passphrase: typed, Sure: sure})
	if running || err != nil {
		fmt.Print(a.Out)
		if err != nil && err.Error() == vault.ErrClosed.Error() {
			err = errors.New("the vault is closed; open it with: ownmail open")
		}
		return err
	}
	v, err := vault.Load(dir)
	if errors.Is(err, os.ErrNotExist) {
		v = nil
	} else if err != nil {
		return err
	} else {
		p, err := secret("Passphrase: ")
		if err != nil {
			return err
		}
		if err := v.Open(p); err != nil {
			return err
		}
	}
	e := newEnv(dir, v, os.Stdout)
	e.secret = typed
	return commands[args[0]](args[1:], e)
}

// lockup handles "open", "close" and "status".
func lockup(args []string) error {
	dir, err := dirOf(args)
	if err != nil {
		return err
	}
	r := request{Do: args[0]}
	if r.Do == "open" {
		if a, running, _ := ask(dir, request{Do: "status"}); !running {
			return errors.New("the server is not running; start it first with: ownmail serve")
		} else if strings.Contains(a.Out, "no vault") {
			return errors.New("this server runs without a vault")
		}
		if r.Passphrase, err = secret("Passphrase: "); err != nil {
			return err
		}
	}
	if r.Do == "relay" {
		if _, running, _ := ask(dir, request{Do: "status"}); !running {
			return errors.New("the server is not running; start it first with: ownmail serve")
		}
		if r.Passphrase, err = secret("Password for the relay: "); err != nil {
			return err
		}
	}
	a, running, err := ask(dir, r)
	if err == nil && !running {
		return errors.New("the server is not running, so nothing is open")
	}
	fmt.Print(a.Out)
	return err
}

// keys handles "vault create", "vault passphrase" and "vault recover".
func keys(args []string) error {
	dir, err := dirOf(args)
	if err != nil {
		return err
	}
	_, running, err := ask(dir, request{Do: "status"})
	if err != nil {
		return err
	}
	if what := first(args); running && (what == "create" || what == "recover") {
		return errors.New("stop the server first")
	}
	switch first(args) {
	case "create":
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		p, err := newPassphrase()
		if err != nil {
			return err
		}
		v, recovery, err := vault.Create(dir, p)
		if err != nil {
			return err
		}
		showRecovery(recovery)
		n, err := newEnv(dir, v, os.Stdout).spool().LockOld()
		if n > 0 {
			fmt.Printf("\nLocked %d files that were here before. Traces of the old ones can stay on the disk until it reuses the space.\n", n)
		}
		return err
	case "passphrase":
		v, err := vault.Load(dir)
		if err != nil {
			return err
		}
		old, err := secret("Old passphrase: ")
		if err != nil {
			return err
		}
		p, err := newPassphrase()
		if err != nil {
			return err
		}
		if err := v.ChangePassphrase(old, p); err != nil {
			return err
		}
		fmt.Println("Changed. Old copies of vault.json still open with the old passphrase, so delete them.")
		return nil
	case "recover":
		k, err := secret("Recovery key: ")
		if err != nil {
			return err
		}
		p, err := newPassphrase()
		if err != nil {
			return err
		}
		if _, err := vault.Recover(dir, k, p); err != nil {
			return err
		}
		fmt.Println("Done. The vault opens with the new passphrase.")
		return nil
	}
	return errUsage
}

func newPassphrase() (string, error) {
	a, err := secret("New passphrase (at least 12 characters, such as four random words): ")
	if err != nil {
		return "", err
	}
	b, err := secret("The same again: ")
	if err == nil && a != b {
		err = errors.New("the two are different")
	}
	return a, err
}

func showRecovery(key string) {
	fmt.Printf("\nYour recovery key. Write it on paper; it is shown only this once:\n\n  %s\n\n", key)
	fmt.Println("It opens the vault if you forget the passphrase or lose the vault file. Whoever has it can read all your mail. If you lose both, nobody can help you, and your mail is gone.")
}

var stdin = bufio.NewReader(os.Stdin)

// secret reads a line without showing it.
func secret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if i, err := os.Stdin.Stat(); err == nil && i.Mode()&os.ModeCharDevice != 0 {
		tty := func(arg string) error {
			c := exec.Command("stty", arg)
			c.Stdin = os.Stdin
			return c.Run()
		}
		if err := tty("-echo"); err != nil {
			return "", errors.New("cannot hide the typing here")
		}
		defer func() { tty("echo"); fmt.Fprintln(os.Stderr) }()
	}
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", errors.New("nothing was typed")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// export writes readable copies of all mail, for a backup or to move somewhere else.
func export(args []string, e *env) error {
	fs := e.flags("export")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("name a new folder for the copies")
	}
	to := fs.Arg(0)
	if !e.sift.Vault.IsOpen() {
		return vault.ErrClosed
	}
	if err := os.Mkdir(to, 0o700); err != nil {
		return err
	}
	sp, n := e.spool(), 0
	files, err := filepath.Glob(filepath.Join(e.dir, "mail", "*", "*.eml"))
	if err != nil {
		return err
	}
	more, err := filepath.Glob(filepath.Join(e.dir, "mail", "*", "*", "*.eml"))
	if err != nil {
		return err
	}
	damaged := 0
	for _, p := range append(files, more...) {
		rel, err := filepath.Rel(filepath.Join(e.dir, "mail"), p)
		if err != nil {
			return err
		}
		out := filepath.Join(to, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		if err := copyOut(sp, p, out); errors.Is(err, vault.ErrDamaged) {
			fmt.Fprintf(e.out, "%s: %v\n", rel, err)
			os.Remove(out)
			damaged++
		} else if err != nil {
			return err
		} else {
			n++
		}
	}
	fmt.Fprintf(e.out, "Wrote %d messages. These copies are NOT locked.\n", n)
	if damaged > 0 {
		return fmt.Errorf("%d messages could not be read", damaged)
	}
	return nil
}

func copyOut(sp *spool.Spool, from, to string) error {
	r, err := sp.Read(from)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, r)
	return err
}
