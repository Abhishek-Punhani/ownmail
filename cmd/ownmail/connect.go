package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"ownmail/internal/backup"
	"ownmail/internal/imap"
	"ownmail/internal/sso"
	"ownmail/internal/vault"
)

// asksFor says which commands need a secret. It is typed, not written into the command:
// other programs can read commands, and the shell remembers them.
func asksFor(args []string) string {
	has := func(names ...string) bool {
		for i, a := range args {
			a = strings.TrimLeft(a, "-")
			if v, ok := strings.CutPrefix(a, "for="); ok && slices.Contains(names, v) || a == "for" && i+1 < len(args) && slices.Contains(names, args[i+1]) {
				return true
			}
		}
		return false
	}
	switch {
	case len(args) < 2:
	case args[0] == "hook" && args[1] == "add" && has("pagerduty"):
		return "Integration key of the PagerDuty service: "
	case args[0] == "hook" && args[1] == "add" && has("splunk"):
		return "Token of the Splunk event collector: "
	case args[0] == "hook" && args[1] == "add" && has("elastic"):
		return "Encoded API key of Elasticsearch: "
	case args[0] == "sending" && slices.Contains(args, "set"):
		return "Password or SMTP key at that service: "
	case args[0] == "sso" && args[1] == "set":
		return "Client secret: "
	case args[0] == "backup" && args[1] == "set", args[0] == "restore":
		return "Secret key of the storage: "
	}
	return ""
}

// tell passes events on. Those that a stranger can cause are limited.
func (e *env) tell(event string, data map[string]any) {
	if strings.HasSuffix(event, ".refused") {
		e.hooks.TellOnce(event, data)
	} else {
		e.hooks.Tell(event, data)
	}
}

func signOn(args []string, e *env) error {
	fs := e.flags("sso")
	what := first(args)
	if what != "" && !strings.HasPrefix(what, "-") {
		args = args[1:]
	} else {
		what = ""
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case what == "set" && fs.NArg() == 2:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := e.sso.Set(ctx, fs.Arg(0), fs.Arg(1), e.secret); err != nil {
			return err
		}
		fmt.Fprintf(e.out, "Stored. In the sign-in service, allow this address to return to:\n  https://%s/sso/back\nThen link people to mailboxes: ownmail sso link MAILBOX NUMBER\nWho signs in without a link is shown their number.\n", e.host)
	case what == "link" && fs.NArg() == 2:
		l, err := e.mailboxes()
		if err != nil {
			return err
		}
		if !slices.Contains(l, fs.Arg(0)) {
			return errors.New("there is no such mailbox")
		}
		if err := e.sso.Link(fs.Arg(0), fs.Arg(1)); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "Linked. This person can now read and send as "+fs.Arg(0)+".")
	case what == "unlink" && fs.NArg() == 1:
		if err := e.sso.Unlink(fs.Arg(0)); err != nil {
			return err
		}
		e.devices.Cut(fs.Arg(0), sso.ID)
		fmt.Fprintln(e.out, "Unlinked, and signed out.")
	case what == "off" && fs.NArg() == 0:
		s, err := e.sso.Settings()
		if err != nil {
			return err
		}
		if err := e.sso.Off(); err != nil {
			return err
		}
		for _, u := range s.Links {
			e.devices.Cut(u, sso.ID)
		}
		fmt.Fprintln(e.out, "Switched off. Device passwords still work.")
	case what == "":
		s, err := e.sso.Settings()
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(e.out, "No sign-in service.")
			return nil
		} else if err != nil {
			return err
		}
		fmt.Fprintln(e.out, clean(s.Issuer))
		for k, u := range s.Links {
			fmt.Fprintf(e.out, "  %-16s %s\n", u, clean(k))
		}
	default:
		return errUsage
	}
	return nil
}

func backups(args []string, e *env) error {
	fs := e.flags("backup")
	region := fs.String("region", "auto", "")
	what := first(args)
	if what != "" && !strings.HasPrefix(what, "-") {
		args = args[1:]
	} else {
		what = ""
	}
	var words []string // flags may stand after the words
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		words, args = append(words, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	words = append(words, fs.Args()...)
	if !e.sift.Vault.IsOpen() || e.sift.Vault == nil {
		return vault.ErrClosed
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	switch {
	case what == "set" && len(words) == 3:
		if err := e.backup.Set(ctx, &backup.Bucket{URL: strings.TrimSuffix(words[0], "/"), Name: words[1], Key: words[2], Region: *region, Secret: e.secret}); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "Stored, locked. The server makes a backup every 6 hours while the vault is open. Make one now with: ownmail backup now")
	case what == "now" && len(words) == 0:
		s, err := e.backup.Run(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(e.out, s+".")
	case what == "off" && len(words) == 0:
		if err := e.backup.Off(); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "Switched off. What is in the bucket stays there.")
	case what == "" && len(words) == 0:
		b, err := e.backup.Bucket()
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(e.out, "No backup is set up.")
			return nil
		} else if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "Backup to %s at %s.\n", b.Name, b.URL)
		if l := e.backup.Last(); l != "" {
			fmt.Fprintln(e.out, "Last: "+l)
		}
	default:
		return errUsage
	}
	return nil
}

// restore runs without a server: there is none yet.
func restore(args []string) error {
	fs := (&env{out: os.Stderr}).flags("restore")
	region := fs.String("region", "auto", "")
	at := fs.String("at", "", "")
	dir := fs.Lookup("dir")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 3 {
		return errors.New("usage: ownmail restore [-region R] [-dir data] [-at NAME] URL BUCKET KEY-ID")
	}
	key, err := secret(asksFor([]string{"restore", ""}))
	if err != nil {
		return err
	}
	b := &backup.Bucket{URL: strings.TrimSuffix(fs.Arg(0), "/"), Name: fs.Arg(1), Key: fs.Arg(2), Region: *region, Secret: key}
	n, name, err := backup.Restore(context.Background(), b, dir.Value.String(), *at, func() (string, error) { return secret("Passphrase of the vault: ") })
	if err != nil {
		return err
	}
	fmt.Printf("Restored %d files from the backup of %s. Every one was checked.\nMail that was waiting to be sent is not in a backup, so nothing goes out twice.\n", n, name)
	return nil
}

func bring(args []string, e *env) error {
	fs := e.flags("import")
	user := fs.String("user", "me", "")
	into := fs.String("folder", "Archive", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("name an .mbox file, an .eml file or a folder of them")
	}
	if !e.sift.Vault.IsOpen() {
		return vault.ErrClosed
	}
	l, err := e.mailboxes()
	if err != nil {
		return err
	}
	if !slices.Contains(l, *user) {
		return errors.New("there is no such mailbox")
	}
	b := e.mail.Owner(*user, e.sift.Vault)
	var all, twice, skipped int
	err = filepath.WalkDir(fs.Arg(0), func(p string, d fsEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		mbox := strings.EqualFold(filepath.Ext(p), ".mbox")
		if !mbox && !strings.EqualFold(filepath.Ext(p), ".eml") || !d.Type().IsRegular() {
			skipped++
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		n, t, err := b.Import(old(f, mbox, *into))
		all, twice = all+n, twice+t
		return err
	})
	fmt.Fprintf(e.out, "Imported %d mails.", all)
	if twice > 0 {
		fmt.Fprintf(e.out, " %d were here already.", twice)
	}
	if skipped > 0 {
		fmt.Fprintf(e.out, " %d other files were left out.", skipped)
	}
	fmt.Fprintln(e.out)
	return err
}

type fsEntry = fs.DirEntry

const maxOld = 60 << 20

// old reads mails from a file. In an mbox file, each begins with a line "From ...", and
// lines in a mail that look like it have a > in front.
func old(f io.Reader, mbox bool, into string) func() (*imap.Old, error) {
	r := bufio.NewReaderSize(f, 1<<20)
	began, end := false, false
	return func() (*imap.Old, error) {
		var b bytes.Buffer
		blank, any := true, false
		for !end {
			l, err := r.ReadBytes('\n')
			if err == io.EOF {
				end = true
			} else if err != nil {
				return nil, err
			}
			l = bytes.TrimRight(l, "\r\n")
			if mbox && blank && bytes.HasPrefix(l, []byte("From ")) {
				if began && any {
					break
				}
				began = true
				continue
			}
			if mbox && !began && len(l) > 0 {
				return nil, errors.New("this is not an mbox file")
			}
			if mbox && len(l) > 0 && l[0] == '>' && bytes.HasPrefix(bytes.TrimLeft(l, ">"), []byte("From ")) {
				l = l[1:]
			}
			if end && len(l) == 0 {
				break
			}
			if blank = len(l) == 0; !blank {
				any = true
			}
			if b.Len()+len(l) > maxOld {
				return nil, errors.New("a mail in this file is larger than 60 MB")
			}
			b.Write(l)
			b.WriteString("\r\n")
		}
		if !any {
			return nil, io.EOF
		}
		text := b.Bytes()
		if mbox { // the empty line before the next mail is not part of this one
			text = bytes.TrimSuffix(text, []byte("\r\n\r\n"))
			text = append(text, "\r\n"...)
		}
		o := &imap.Old{Folder: into, Seen: true, At: time.Unix(0, 0), Text: text}
		if m, err := mail.ReadMessage(bytes.NewReader(text)); err == nil {
			if t, err := m.Header.Date(); err == nil && t.Year() >= 1970 && t.Before(time.Now().Add(24*time.Hour)) {
				o.At = t
			}
			// Google's export names the labels that a mail had.
			if l := m.Header.Get("X-Gmail-Labels"); l != "" {
				has := func(s string) bool {
					return slices.ContainsFunc(strings.Split(l, ","), func(x string) bool { return strings.EqualFold(strings.TrimSpace(x), s) })
				}
				o.Seen = !has("Unread")
				for _, x := range [][2]string{{"Trash", "Trash"}, {"Spam", "Spam"}, {"Drafts", "Drafts"}, {"Draft", "Drafts"}, {"Inbox", "INBOX"}, {"Sent", "Sent"}} {
					if has(x[0]) {
						o.Folder = x[1]
						break
					}
				}
			}
		}
		return o, nil
	}
}

// openByFile is for servers that nobody watches. It is a trade: whoever can read the file
// can open the mail.
func openByFile(e *env, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if a := handle(request{Do: "open", Passphrase: strings.TrimRight(string(b), "\r\n")}, e); a.Err != "" {
		return errors.New("the passphrase in the file does not work: " + a.Err)
	}
	return nil
}
