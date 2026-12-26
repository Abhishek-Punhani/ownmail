package office

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	maxPeople  = 2000
	maxAliases = 30
	letters    = "abcdefghijklmnopqrstuvwxyz0123456789-_"
)

// A mailbox name becomes a folder, so it has no dots. Aliases and groups never do.
func folderName(n string) bool { return n != "" && len(n) <= 64 && strings.Trim(n, letters) == "" }

func otherName(n string) bool {
	return n != "" && len(n) <= 64 && strings.Trim(n, letters+".") == "" && n[0] != '.' && n[len(n)-1] != '.' && !strings.Contains(n, "..")
}

func (s *state) person(n string) *Person {
	for i := range s.People {
		if s.People[i].Name == n {
			return &s.People[i]
		}
	}
	return nil
}

func (s *state) group(n string) *Group {
	for i := range s.Groups {
		if s.Groups[i].Name == n {
			return &s.Groups[i]
		}
	}
	return nil
}

// whose finds the person behind a name or another name of theirs.
func (s *state) whose(n string) *Person {
	for i := range s.People {
		if s.People[i].Name == n || slices.Contains(s.People[i].Aliases, n) {
			return &s.People[i]
		}
	}
	return nil
}

func (s *state) role(n string) string {
	if p := s.person(n); p != nil && !p.Off {
		return p.Role
	}
	return ""
}

func (s *state) taken(n string) string {
	if p := s.whose(n); p != nil {
		return n + " belongs to the mailbox " + p.Name + " already."
	}
	if s.group(n) != nil {
		return "There is a group " + n + " already."
	}
	return ""
}

func (s *state) first() string { // who gets the mail for postmaster and abuse
	for _, p := range s.People {
		if p.Role == Owner && !p.Off {
			return p.Name
		}
	}
	return ""
}

// check looks at the whole list, wherever it came from.
func (s *state) check() error {
	seen := map[string]bool{}
	add := func(n string, ok bool) error {
		if !ok {
			return Problem(fmt.Sprintf("%q cannot be a name here. Use a-z, 0-9, - and _; other names and groups may also have dots.", n))
		}
		if seen[n] {
			return Problem(n + " is used twice.")
		}
		seen[n] = true
		return nil
	}
	if len(s.People) == 0 {
		return Problem("At least one mailbox is needed.")
	}
	if len(s.People) > maxPeople || len(s.Groups) > maxPeople {
		return Problem("There are too many mailboxes or groups.")
	}
	for _, p := range s.People {
		if err := add(p.Name, folderName(p.Name)); err != nil {
			return err
		}
		if p.Role != Owner && p.Role != Admin && p.Role != Member {
			return Problem("A role is owner, admin or member.")
		}
		if len(p.Aliases) > maxAliases {
			return Problem("A mailbox can have 30 other names at most.")
		}
		for _, a := range p.Aliases {
			if err := add(a, otherName(a)); err != nil {
				return err
			}
		}
	}
	if s.first() == "" {
		return Problem("At least one active owner must stay.")
	}
	for _, g := range s.Groups {
		if err := add(g.Name, otherName(g.Name)); err != nil {
			return err
		}
		if g.From != Anyone && g.From != Inside && g.From != Members {
			return Problem("Choose who may write to the group: anyone, inside or members.")
		}
		have := map[string]bool{}
		for _, m := range g.Members {
			// Groups in groups could go in circles.
			if s.person(m) == nil {
				return Problem("There is no mailbox " + m + ". Members of a group are mailboxes of this server.")
			}
			if g.From == Anyone && s.person(m).Inside {
				return Problem(m + " may only get mail from inside, so " + g.Name + " cannot be open to anyone while " + m + " is in it.")
			}
			if have[m] {
				return Problem(m + " is in the group twice.")
			}
			have[m] = true
		}
	}
	return s.Wall.check()
}

// may tells whether somebody may change this person.
func may(role string, p *Person) error {
	if role != Owner && p.Role != Member {
		return Problem("Only an owner can change owners and administrators.")
	}
	return nil
}

func (o *Office) edit(by Actor, name, what string, do func(s *state, role string, p *Person) error) error {
	return o.editAnd(by, name, what, do, nil)
}

func (o *Office) editAnd(by Actor, name, what string, do func(s *state, role string, p *Person) error, act func() error) error {
	name = tidy(name)
	return o.changeAnd(by, what, func(s *state, role string) error {
		p := s.person(name)
		if p == nil {
			return Problem("There is no mailbox " + name + ".")
		}
		if err := may(role, p); err != nil {
			return err
		}
		return do(s, role, p)
	}, act)
}

// Create makes a mailbox. Its folders and its key exist before it is on the list, so that no
// mail comes too early.
func (o *Office) Create(by Actor, name, role string) error {
	name = tidy(name)
	return o.changeAnd(by, "created the mailbox "+name+" as "+role, func(s *state, mine string) error {
		if t := s.taken(name); t != "" {
			return Problem(t)
		}
		p := Person{Name: name, Role: role, Created: time.Now().UTC().Truncate(time.Second)}
		s.People = append(s.People, p)
		return may(mine, &p)
	}, func() error {
		if o.Hands.Prepare == nil {
			return nil
		}
		return o.Hands.Prepare(name)
	})
}

// NewPassword makes a password for a device of this mailbox. Whoever gets it can read the
// mail, so the owner of the mailbox is told.
func (o *Office) NewPassword(by Actor, name, device string) (string, error) {
	name = tidy(name)
	if err := o.CanAdmin(by, name); err != nil {
		return "", err
	}
	if !o.Active(name) {
		return "", Problem("Switch the mailbox on first.")
	}
	if err := o.Note(by, "made a device password for "+name+": "+device); err != nil {
		return "", err
	}
	pw, err := o.Hands.Device(name, device)
	if err == nil && o.Hands.Notice != nil && by.Name != name {
		who := "The administrator " + by.Name
		if by.Console {
			who = "Somebody at the server"
		}
		o.Hands.Notice(name, "A new device can read your mail", who+" made a password for a device called \""+device+"\".\r\n\r\n"+
			"If this is not for you, open Settings in your mailbox and sign it out.\r\n")
	}
	return pw, err
}

func (o *Office) SetRole(by Actor, name, role string) error {
	return o.edit(by, name, "made "+tidy(name)+" "+role, func(s *state, mine string, p *Person) error {
		p.Role = role
		return may(mine, p) // an admin cannot make another one
	})
}

func (o *Office) SetAliases(by Actor, name string, l []string) error {
	l = names(l)
	return o.edit(by, name, "set the other names of "+tidy(name)+" to: "+strings.Join(l, ", "), func(s *state, _ string, p *Person) error {
		p.Aliases = nil
		for _, a := range l {
			if t := s.taken(a); t != "" {
				return Problem(t)
			}
		}
		p.Aliases = l
		return nil
	})
}

func (o *Office) SetOff(by Actor, name string, off bool) error {
	what := "switched on "
	if off {
		what = "switched off "
	}
	err := o.edit(by, name, what+"the mailbox "+tidy(name), func(s *state, _ string, p *Person) error {
		p.Off = off
		return nil
	})
	if err == nil && off && o.Hands.Cut != nil {
		err = o.Hands.Cut(tidy(name)) // after the change, so nobody slips back in
	}
	return err
}

func (o *Office) SetInside(by Actor, name string, on bool) error {
	what := "allowed " + tidy(name) + " to exchange mail with everyone"
	if on {
		what = "limited " + tidy(name) + " to mail inside this domain"
	}
	return o.edit(by, name, what, func(s *state, _ string, p *Person) error {
		p.Inside = on
		return nil
	})
}

// Delete takes a mailbox off the list. It must be off already, so that this is never one
// wrong click.
func (o *Office) Delete(by Actor, name string) error {
	name = tidy(name)
	return o.editAnd(by, name, "deleted the mailbox "+name+" with all its mail", func(s *state, _ string, p *Person) error {
		if !p.Off {
			return Problem("Switch the mailbox off first.")
		}
		s.People = slices.DeleteFunc(s.People, func(p Person) bool { return p.Name == name })
		for i := range s.Groups {
			g := &s.Groups[i]
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == name })
		}
		s.Wall.forget(name)
		return nil
	}, func() error {
		if o.Hands.Wipe == nil {
			return nil
		}
		return o.Hands.Wipe(name)
	})
}

func names(l []string) (out []string) {
	for _, n := range l {
		if n = tidy(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// SetGroup makes a group or replaces its settings.
func (o *Office) SetGroup(by Actor, g Group, fresh bool) error {
	g.Name, g.Members = tidy(g.Name), names(g.Members)
	what := "changed"
	if fresh {
		what = "created"
	}
	what = fmt.Sprintf("%s the group %s: members %s; %s may write to it", what, g.Name, strings.Join(g.Members, ", "), g.From)
	if g.Reply {
		what += "; members may write as the group"
	}
	return o.change(by, what, func(s *state, _ string) error {
		old := s.group(g.Name)
		if fresh {
			if t := s.taken(g.Name); t != "" {
				return Problem(t)
			}
			g.Created = time.Now().UTC().Truncate(time.Second)
			s.Groups = append(s.Groups, g)
			return nil
		}
		if old == nil {
			return Problem("There is no group " + g.Name + ".")
		}
		g.Created = old.Created
		*old = g
		return nil
	})
}

func (o *Office) DeleteGroup(by Actor, name string) error {
	name = tidy(name)
	return o.change(by, "deleted the group "+name, func(s *state, _ string) error {
		if s.group(name) == nil {
			return Problem("There is no group " + name + ".")
		}
		s.Groups = slices.DeleteFunc(s.Groups, func(g Group) bool { return g.Name == name })
		s.Wall.forget(name)
		return nil
	})
}

// What the doors ask.

// Active tells whether this person may sign in.
func (o *Office) Active(name string) bool { return o.get().role(name) != "" }

func (o *Office) Role(name string) string { return o.get().role(name) }

// CanAdmin tells whether by may manage the person called name.
func (o *Office) CanAdmin(by Actor, name string) error {
	s := o.get()
	role := Owner
	if !by.Console {
		if role = s.role(by.Name); role != Owner && role != Admin {
			return Problem("Only an administrator can do this.")
		}
	}
	p := s.person(tidy(name))
	if p == nil {
		return Problem("There is no mailbox " + tidy(name) + ".")
	}
	return may(role, p)
}

func (o *Office) People() []Person { return slices.Clone(o.get().People) }
func (o *Office) Groups() []Group  { return slices.Clone(o.get().Groups) }

// Names lists every mailbox, also those that are switched off.
func (o *Office) Names() (l []string) {
	for _, p := range o.get().People {
		l = append(l, p.Name)
	}
	return l
}

// Addresses lists what a person may write as: their name, other names, and groups that
// allow it.
func (o *Office) Addresses(name string) (l []string) {
	s := o.get()
	p := s.person(name)
	if p == nil || p.Off {
		return nil
	}
	l = append(l, p.Name+"@"+o.Domain)
	for _, a := range p.Aliases {
		l = append(l, a+"@"+o.Domain)
	}
	for _, g := range s.Groups {
		if g.Reply && slices.Contains(g.Members, name) {
			l = append(l, g.Name+"@"+o.Domain)
		}
	}
	return l
}

// Owns tells whether a person may write as this address.
func (o *Office) Owns(name, addr string) bool {
	box, domain, ok := strings.Cut(strings.ToLower(addr), "@")
	box, _, _ = strings.Cut(box, "+") // me+shop@ belongs to me
	return ok && slices.Contains(o.Addresses(name), box+"@"+domain)
}
