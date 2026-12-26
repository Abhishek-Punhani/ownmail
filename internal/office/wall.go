package office

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// The firewall stands in front of the spam filter and never replaces it. It can only say
// "no" earlier: what it lets through is judged like all other mail.
//
// Blocking believes what a sender claims: who pretends to be a blocked sender may be
// blocked, too. Letting in believes only what is proven, because anybody can claim a name.

// Modes of the whole server.
const (
	Open   = "open"   // everybody may write to us, except who is blocked
	Listed = "listed" // only who is on the allow list, and people of this server
)

const (
	Allow = "allow"
	Block = "block"
)

type Rule struct {
	ID      string    `json:"id"`
	Do      string    `json:"do"`
	Who     string    `json:"who"`           // an address, a domain with its subdomains, or a network
	For     string    `json:"for,omitempty"` // a mailbox or group; empty: all
	Note    string    `json:"note,omitempty"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
}

type Wall struct {
	Mode    string   `json:"mode"`
	Rules   []Rule   `json:"rules,omitempty"`
	SignIn  []string `json:"sign_in,omitempty"` // networks that devices may come from; empty: all
	Outward []string `json:"outward,omitempty"` // domains that we may write to; empty: all
	Only    []string `json:"only,omitempty"`    // mailboxes and groups that are Listed on their own
}

const maxRules = 2000

func network(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return p, false
	}
	return p.Masked(), true
}

func domainName(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, letters) != "" {
			return false
		}
	}
	last := d[strings.LastIndexByte(d, '.')+1:]
	return strings.Trim(last, "0123456789") != "" // otherwise it is a broken IP address
}

func addressName(a string) bool {
	i := strings.LastIndexByte(a, '@')
	return i > 0 && i <= 64 && domainName(a[i+1:]) && !strings.ContainsFunc(a[:i], func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`"(),:;<>@[\]`, r) })
}

func (w *Wall) check() error {
	if w.Mode != Open && w.Mode != Listed {
		return Problem("The firewall is open or listed.")
	}
	if len(w.Rules) > maxRules || len(w.SignIn) > 200 || len(w.Outward) > maxRules {
		return Problem("There are too many rules.")
	}
	seen := map[string]bool{}
	for _, r := range w.Rules {
		_, net := network(r.Who)
		switch {
		case r.Do != Allow && r.Do != Block:
			return Problem("A rule allows or blocks.")
		case !net && !domainName(r.Who) && !addressName(r.Who):
			return Problem(fmt.Sprintf("%q is not an address, a domain or a network. Examples: ann@shop.com, shop.com, 203.0.113.0/24.", r.Who))
		case len(r.Note) > 200:
			return Problem("The note is too long.")
		case seen[r.Do+" "+r.Who+" "+r.For]:
			return Problem("There is such a rule already.")
		}
		seen[r.Do+" "+r.Who+" "+r.For] = true
	}
	for _, n := range w.SignIn {
		if _, ok := network(n); !ok {
			return Problem(fmt.Sprintf("%q is not a network. Examples: 203.0.113.7 or 203.0.113.0/24.", n))
		}
	}
	for _, d := range w.Outward {
		if !domainName(d) {
			return Problem(fmt.Sprintf("%q is not a domain.", d))
		}
	}
	return nil
}

func under(name, domain string) bool { return name == domain || strings.HasSuffix(name, "."+domain) }

func domainOf(addr string) string { return addr[strings.LastIndexByte(addr, '@')+1:] }

// fits tells whether a rule speaks about this address.
func fits(who, addr string) bool {
	if addr == "" {
		return false
	}
	if strings.Contains(who, "@") {
		return who == addr
	}
	return under(domainOf(addr), who)
}

func inNet(list []string, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	return slices.ContainsFunc(list, func(n string) bool {
		p, ok := network(n)
		return ok && p.Contains(a)
	})
}

func local(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().IsLoopback()
}

func (o *Office) Wall() Wall {
	w := o.get().Wall
	w.Rules, w.SignIn, w.Outward, w.Only = slices.Clone(w.Rules), slices.Clone(w.SignIn), slices.Clone(w.Outward), slices.Clone(w.Only)
	return w
}

func (o *Office) AddRule(by Actor, r Rule) error {
	r.Do, r.Who, r.For, r.Note = tidy(r.Do), strings.TrimPrefix(tidy(r.Who), "@"), tidy(r.For), strings.TrimSpace(r.Note)
	if p, ok := network(r.Who); ok {
		r.Who = p.String()
		if p.Addr().BitLen() == p.Bits() {
			r.Who = p.Addr().String()
		}
	}
	var b [6]byte
	rand.Read(b[:])
	r.ID, r.By, r.Created = hex.EncodeToString(b[:]), by.Name, time.Now().UTC().Truncate(time.Second)
	what := "firewall: " + r.Do + " " + r.Who
	if r.For != "" {
		what += " for " + r.For
	}
	return o.change(by, what, func(s *state, _ string) error {
		if r.For != "" && s.person(r.For) == nil && s.group(r.For) == nil {
			return Problem("There is no mailbox or group " + r.For + ".")
		}
		if r.Do == Block && (fits(r.Who, "x@"+o.Domain) || under(domainOf(r.Who), o.Domain)) {
			return Problem("This would block your own domain. Switch a mailbox off instead.")
		}
		s.Wall.Rules = append(s.Wall.Rules, r)
		return nil
	})
}

func (o *Office) DropRule(by Actor, id string) error {
	what := "firewall: removed a rule"
	for _, r := range o.get().Wall.Rules {
		if r.ID == id {
			what = "firewall: no longer " + r.Do + " " + r.Who
			if r.For != "" {
				what += " for " + r.For
			}
		}
	}
	return o.change(by, what, func(s *state, _ string) error {
		n := len(s.Wall.Rules)
		s.Wall.Rules = slices.DeleteFunc(s.Wall.Rules, func(r Rule) bool { return r.ID == id })
		if len(s.Wall.Rules) == n {
			return Problem("This rule is gone already.")
		}
		return nil
	})
}

// SetWall changes everything except the rules. from is the address of the administrator:
// nobody can lock themselves out by a typing mistake.
func (o *Office) SetWall(by Actor, w Wall, from string) error {
	w.SignIn, w.Outward, w.Only = names(w.SignIn), names(w.Outward), names(w.Only)
	list := func(l []string) string {
		if len(l) == 0 {
			return "all"
		}
		return strings.Join(l, ", ")
	}
	what := fmt.Sprintf("firewall: incoming mail %s; listed only for: %s; sign-in from: %s; mail to: %s", w.Mode, strings.Join(w.Only, ", "), list(w.SignIn), list(w.Outward))
	return o.change(by, what, func(s *state, _ string) error {
		for _, n := range w.Only {
			if s.person(n) == nil && s.group(n) == nil {
				return Problem("There is no mailbox or group " + n + ".")
			}
		}
		if len(w.SignIn) > 0 && !by.Console && !local(from) && !inNet(w.SignIn, from) {
			return Problem("You are signed in from " + from + ", and this list would lock you out. Add your own network.")
		}
		w.Rules = s.Wall.Rules
		s.Wall = w
		return nil
	})
}

// MaySignIn is for phones, laptops and browsers. This computer itself may always.
func (o *Office) MaySignIn(ip string) bool {
	l := o.get().Wall.SignIn
	return len(l) == 0 || local(ip) || inNet(l, ip)
}

// MayConnect refuses blocked networks before they have said a word.
func (o *Office) MayConnect(ip string) bool {
	if local(ip) {
		return true
	}
	for _, r := range o.get().Wall.Rules {
		if r.Do == Block && r.For == "" && inNet([]string{r.Who}, ip) {
			return false
		}
	}
	return true
}

// Way is where a recipient address leads.
type Way struct {
	Local  bool
	Boxes  []string
	Refuse string // an SMTP reply
	Rule   string // recipients with different rules must come in different mails
}

const (
	noUser  = "550 5.1.1 No such user"
	refused = "550 5.7.1 This address does not take mail from you"
)

func service(n string) bool { return n == "postmaster" || n == "abuse" }

// Route finds the mailboxes behind an address. What needs a proof of the sender is decided
// later, by Judge, when the mail is there.
func (o *Office) Route(ip, from, addr string) Way {
	s := o.get()
	addr = strings.ToLower(addr)
	name, domain, has := strings.Cut(addr, "@")
	if has && domain != o.Domain {
		return Way{}
	}
	w := Way{Local: true}
	name, _, _ = strings.Cut(name, "+")
	target := name
	if p := s.whose(name); p != nil {
		if p.Off {
			w.Refuse = "550 5.2.1 This mailbox is switched off"
			return w
		}
		target, w.Boxes = p.Name, []string{p.Name}
	} else if g := s.group(name); g != nil {
		for _, m := range g.Members {
			if s.role(m) != "" {
				w.Boxes = append(w.Boxes, m)
			}
		}
		if len(w.Boxes) == 0 {
			w.Refuse = "550 5.2.1 Nobody is in this group"
			return w
		}
	} else if service(name) { // these must always exist
		target, w.Boxes = s.first(), []string{s.first()}
	} else {
		w.Refuse = noUser
		return w
	}
	if s.blocked(target, ip, strings.ToLower(from)) {
		w.Refuse = refused
		return w
	}
	g, p := s.group(target), s.person(target)
	switch {
	case s.special(target), g != nil && g.From != Anyone, p != nil && p.Inside:
		w.Rule = target
	case s.guarded(name, target):
		w.Rule = "*" // the same answer for all of these
	}
	return w
}

// special: there are rules for this target alone.
func (s *state) special(target string) bool {
	return slices.ContainsFunc(s.Wall.Rules, func(r Rule) bool { return r.For == target })
}

func (s *state) blocked(target, ip, addr string) bool {
	// Address rules also count for mail from this computer: behind a local forwarder, such as
	// the one of Docker, all mail seems to come from here.
	return slices.ContainsFunc(s.Wall.Rules, func(r Rule) bool {
		return r.Do == Block && (r.For == "" || r.For == target) && (fits(r.Who, addr) || !local(ip) && inNet([]string{r.Who}, ip))
	})
}

// guarded: the target takes mail only from some.
func (s *state) guarded(name, target string) bool {
	if service(name) && s.person(name) == nil && s.group(name) == nil {
		return false // others must be able to report abuse and errors
	}
	if p := s.person(target); p != nil && p.Inside {
		return true
	}
	if g := s.group(target); g != nil && g.From != Anyone {
		return true
	}
	return s.Wall.Mode == Listed || slices.Contains(s.Wall.Only, target)
}

// Judge decides about a mail that has arrived. author is the address in its From line, and
// proven its domain if SPF or a signature has proven it. It returns an SMTP reply, or "".
func (o *Office) Judge(ip string, to []string, author, proven string) string {
	s := o.get()
	author = strings.ToLower(author)
	real := proven != "" && domainOf(author) == strings.ToLower(proven)
	var us *Person
	if real && domainOf(author) == o.Domain {
		n, _, _ := strings.Cut(author[:strings.LastIndexByte(author, '@')], "+")
		if us = s.whose(n); us == nil || us.Off {
			us = nil
			if g := s.group(n); g != nil && g.Reply { // one of its members, which was asked when it was sent
				us = &Person{Name: "@" + n}
			}
		}
	}
	for _, addr := range to {
		name, _, _ := strings.Cut(strings.ToLower(addr), "@")
		name, _, _ = strings.Cut(name, "+")
		target := name
		if p := s.whose(name); p != nil {
			target = p.Name
		} else if s.group(name) == nil && service(name) {
			target = s.first()
		}
		if s.blocked(target, ip, author) {
			return refused
		}
		if !s.guarded(name, target) {
			continue
		}
		g := s.group(target)
		if g != nil && g.From == Members {
			if us == nil || us.Name != "@"+target && !slices.Contains(g.Members, us.Name) {
				return refused
			}
			continue
		}
		if us != nil {
			continue
		}
		if p := s.person(target); p != nil && p.Inside || g != nil && g.From == Inside {
			return refused
		}
		if !slices.ContainsFunc(s.Wall.Rules, func(r Rule) bool {
			return r.Do == Allow && (r.For == "" || r.For == target) && (real && fits(r.Who, author) || inNet([]string{r.Who}, ip))
		}) {
			return refused
		}
	}
	return ""
}

// MaySend is asked for every mail that leaves, whoever wrote it: a browser, a phone, a
// program or an AI app.
func (o *Office) MaySend(from string, to []string) error {
	s := o.get()
	name, domain, _ := strings.Cut(strings.ToLower(from), "@")
	name, _, _ = strings.Cut(name, "+")
	inside := false
	if domain == o.Domain {
		if p := s.whose(name); p != nil {
			if p.Off {
				return Problem("This mailbox is switched off.")
			}
			inside = p.Inside
		}
	}
	for _, a := range to {
		d := domainOf(strings.ToLower(a))
		if d == o.Domain {
			continue
		}
		if inside {
			return Problem("This mailbox may write only inside " + o.Domain + ".")
		}
		if l := s.Wall.Outward; len(l) > 0 && !slices.ContainsFunc(l, func(w string) bool { return under(d, w) }) {
			return Problem("The firewall does not allow mail to " + d + ".")
		}
	}
	return nil
}

// forget removes what was said about a mailbox or group that is gone. Otherwise the next
// one with this name would inherit it.
func (w *Wall) forget(name string) {
	w.Rules = slices.DeleteFunc(w.Rules, func(r Rule) bool { return r.For == name })
	w.Only = slices.DeleteFunc(w.Only, func(n string) bool { return n == name })
}
