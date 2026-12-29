package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ownmail/internal/content"
	"ownmail/internal/meter"
	"ownmail/internal/office"
	"ownmail/internal/smtp"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

var console = office.Actor{Console: true}

// staff connects the list of mailboxes with the parts of the server that act on it.
func (e *env) staff() {
	o := e.office
	e.devices.Active, e.gate.Active, e.queue.Allow = o.Active, o.Active, o.MaySend
	o.Hands = office.Hands{
		Device: e.devices.Add,
		Notice: func(name, subject, text string) {
			if l, _, err := e.devices.List(name); err == nil && len(l) == 1 {
				return // the first way in: there is nobody yet to warn
			}
			e.notice(name, subject, text)
		},
		Prepare: func(name string) error {
			// The key of a mailbox comes from its name, so old mail would open for the new owner.
			if d, err := os.ReadDir(filepath.Join(e.dir, "mail", name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			} else if len(d) > 0 {
				return office.Problem("The server still has mail of an earlier mailbox " + name + ". Move the folder mail/" + name + " away first, or choose another name.")
			}
			if _, err := e.sift.Vault.Boxes([]string{name}); err != nil {
				return err
			}
			return spool.Make(e.dir, name)
		},
		Cut: func(name string) error { return e.devices.CutAll(name, false) },
		Wipe: func(name string) error {
			if err := e.devices.CutAll(name, true); err != nil {
				return err
			}
			if s, err := e.sso.Settings(); err == nil {
				for _, u := range s.Links {
					if u == name {
						if err := e.sso.Unlink(name); err != nil {
							return err
						}
						break
					}
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			_, apps, err := e.book.List()
			if err != nil {
				return err
			}
			for _, a := range apps {
				if a.User == name {
					if err := e.book.Remove(a.Name); err != nil {
						return err
					}
				}
			}
			ds, err := e.gate.Drafts()
			if err != nil {
				return err
			}
			for _, d := range ds {
				if d.User == name {
					if _, err := e.gate.Decide(d.Code(), false); err != nil {
						return err
					}
				}
			}
			for _, p := range []string{filepath.Join(spool.Later, name), filepath.Join("mail", name), filepath.Join("photos", name), filepath.Join("keys", name+".pub")} {
				if err := os.RemoveAll(filepath.Join(e.dir, p)); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func (e *env) route(ip, from, addr string) smtp.Way {
	w := e.office.Route(ip, from, addr)
	if w.Refuse != "" {
		meter.Add("ownmail.firewall.refused", "door", "recipient")
	}
	return smtp.Way{Local: w.Local, Boxes: w.Boxes, Refuse: w.Refuse, Rule: w.Rule}
}

// guard asks the firewall after all other checks. It can only turn a yes into a no.
func (e *env) guard(next func(context.Context, smtp.Envelope, io.Reader) (smtp.Judgement, error)) func(context.Context, smtp.Envelope, io.Reader) (smtp.Judgement, error) {
	return func(ctx context.Context, env smtp.Envelope, r io.Reader) (j smtp.Judgement, err error) {
		if next == nil {
			j.Author = content.Read(r).From // nothing is proven then
		} else if j, err = next(ctx, env, r); err != nil || j.Refuse != "" {
			return j, err
		}
		if no := e.office.Judge(env.ClientIP, env.Rcpt, j.Author, j.Verified); no != "" {
			meter.Add("ownmail.firewall.refused", "door", "sender")
			return smtp.Judgement{Refuse: no}, nil
		}
		return j, nil
	}
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// before takes the words in front of the flags, so that flags may come last.
func before(args []string) (words, rest []string) {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			return args[:i], args[i:]
		}
	}
	return args, nil
}

func (e *env) running() error {
	if e.host == "" {
		return errors.New("start the server first with: ownmail serve")
	}
	if !e.sift.Vault.IsOpen() {
		return vault.ErrClosed
	}
	return nil
}

func people(args []string, e *env) error {
	fs := e.flags("user")
	role := fs.String("role", office.Member, "owner, admin or member")
	w, rest := before(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if err := e.running(); err != nil {
		return err
	}
	o := e.office
	switch {
	case len(w) == 0:
		for _, p := range o.People() {
			fmt.Fprintf(e.out, "%-20s %-7s", p.Name, p.Role)
			if len(p.Aliases) > 0 {
				fmt.Fprintf(e.out, " also %s", strings.Join(p.Aliases, ", "))
			}
			if p.Inside {
				fmt.Fprint(e.out, " (only mail inside)")
			}
			if p.Off {
				fmt.Fprint(e.out, " (off)")
			}
			fmt.Fprintln(e.out)
		}
		return nil
	case len(w) == 2 && w[0] == "add":
		if err := o.Create(console, w[1], *role); err != nil {
			return err
		}
		fmt.Fprintf(e.out, "%s@%s is ready. Next, give this person a password:\n  ownmail device add browser -user %s\n", w[1], e.domain, w[1])
		return nil
	case len(w) == 3 && w[0] == "role":
		return e.done(o.SetRole(console, w[1], w[2]))
	case (len(w) == 2 || len(w) == 3) && w[0] == "also":
		return e.done(o.SetAliases(console, w[1], split(strings.Join(w[2:], ""))))
	case len(w) == 2 && (w[0] == "inside" || w[0] == "outside"):
		return e.done(o.SetInside(console, w[1], w[0] == "inside"))
	case len(w) == 2 && (w[0] == "off" || w[0] == "on"):
		return e.done(o.SetOff(console, w[1], w[0] == "off"))
	case len(w) == 2 && w[0] == "delete":
		if !e.sure {
			return errors.New("deleting a mailbox needs its name typed again")
		}
		return e.done(o.Delete(console, w[1]))
	}
	return errUsage
}

func (e *env) done(err error) error {
	if err == nil {
		fmt.Fprintln(e.out, "Done.")
	}
	return err
}

func groups(args []string, e *env) error {
	fs := e.flags("group")
	from := fs.String("from", office.Anyone, "who may write to it: anyone, inside or members")
	reply := fs.Bool("reply", false, "members may write as the group")
	w, rest := before(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if err := e.running(); err != nil {
		return err
	}
	switch {
	case len(w) == 0:
		for _, g := range e.office.Groups() {
			fmt.Fprintf(e.out, "%-20s %s (from %s", g.Name, strings.Join(g.Members, ", "), g.From)
			if g.Reply {
				fmt.Fprint(e.out, "; members may write as the group")
			}
			fmt.Fprintln(e.out, ")")
		}
		return nil
	case len(w) == 3 && w[0] == "set":
		fresh := true
		for _, g := range e.office.Groups() {
			fresh = fresh && g.Name != strings.ToLower(w[1])
		}
		return e.done(e.office.SetGroup(console, office.Group{Name: w[1], Members: split(w[2]), From: *from, Reply: *reply}, fresh))
	case len(w) == 2 && w[0] == "delete":
		return e.done(e.office.DeleteGroup(console, w[1]))
	}
	return errUsage
}

func firewall(args []string, e *env) error {
	fs := e.flags("firewall")
	target := fs.String("for", "", "only for this mailbox or group")
	note := fs.String("note", "", "why")
	w, rest := before(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if err := e.running(); err != nil {
		return err
	}
	o, wall := e.office, e.office.Wall()
	list := func(l []string, none string) string {
		if len(l) == 0 {
			return none
		}
		return strings.Join(l, ", ")
	}
	switch {
	case len(w) == 0:
		fmt.Fprintf(e.out, "Incoming mail: %s\n", map[string]string{office.Open: "from everybody, except who is blocked", office.Listed: "only from allowed senders and people of this server"}[wall.Mode])
		fmt.Fprintf(e.out, "Allowed senders only, for: %s\nDevices sign in from: %s\nMail may go to: %s\n", list(wall.Only, "nobody in particular"), list(wall.SignIn, "everywhere"), list(wall.Outward, "every domain"))
		for _, r := range wall.Rules {
			fmt.Fprintf(e.out, "%s  %-5s %-34s", r.ID, r.Do, r.Who)
			if r.For != "" {
				fmt.Fprint(e.out, " for "+r.For)
			}
			if r.Note != "" {
				fmt.Fprint(e.out, "  # "+clean(r.Note))
			}
			fmt.Fprintln(e.out)
		}
		return nil
	case len(w) == 2 && (w[0] == office.Allow || w[0] == office.Block):
		return e.done(o.AddRule(console, office.Rule{Do: w[0], Who: w[1], For: *target, Note: *note}))
	case len(w) == 2 && w[0] == "remove":
		return e.done(o.DropRule(console, w[1]))
	case len(w) == 2 && w[0] == "mode":
		wall.Mode = w[1]
	case w[0] == "only":
		wall.Only = split(strings.Join(w[1:], ","))
	case w[0] == "signin":
		wall.SignIn = split(strings.Join(w[1:], ","))
	case w[0] == "outward":
		wall.Outward = split(strings.Join(w[1:], ","))
	default:
		return errUsage
	}
	return e.done(o.SetWall(console, wall, ""))
}

func audit(args []string, e *env) error {
	fs := e.flags("audit")
	w, rest := before(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	n := 50
	if len(w) == 1 {
		var err error
		if n, err = strconv.Atoi(w[0]); err != nil || n < 1 {
			return errUsage
		}
	}
	l, err := e.office.Record(n)
	if err != nil {
		return err
	}
	if len(l) == 0 {
		fmt.Fprintln(e.out, "Nothing yet.")
	}
	for _, x := range l {
		fmt.Fprintf(e.out, "%s  %-12s %s\n", x.At.Local().Format("2 Jan 2006 15:04"), clean(x.By), clean(x.What))
	}
	return nil
}
