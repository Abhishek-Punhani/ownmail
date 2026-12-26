package office

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ownmail/internal/vault"
)

var root = Actor{Console: true}

func start(t *testing.T) *Office {
	v, _, err := vault.Create(t.TempDir(), "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	return at(t, t.TempDir(), v)
}

func at(t *testing.T, dir string, v *vault.Vault) *Office {
	o := &Office{Dir: dir, Domain: "example.test", Vault: v}
	if err := o.Load([]string{"me", "ann"}); err != nil {
		t.Fatal(err)
	}
	return o
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func no(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Errorf("got %v, wanted an error with %q", err, part)
	}
}

func TestPeople(t *testing.T) {
	o := start(t)
	if o.Role("me") != Owner || o.Role("ann") != Member {
		t.Error("the first name of the settings is not the owner")
	}
	ok(t, o.Create(root, "Bob", Member))
	ok(t, o.Create(root, "carl", Admin))
	for _, n := range []string{"", "..", "a/b", "a.b", "../me", "ü", "a b", strings.Repeat("a", 65), "me", "bob"} {
		no(t, o.Create(root, n, Member), "")
	}
	ok(t, o.SetAliases(root, "bob", []string{"bob.smith", "sales"}))
	no(t, o.SetAliases(root, "ann", []string{"sales"}), "bob")
	no(t, o.SetAliases(root, "ann", []string{"..x"}), "name")
	no(t, o.Create(root, "sales", Member), "bob")
	ok(t, o.SetGroup(root, Group{Name: "team", Members: []string{"bob", "ann"}, From: Members}, true))
	no(t, o.SetGroup(root, Group{Name: "team", Members: nil, From: Anyone}, true), "already")
	no(t, o.SetGroup(root, Group{Name: "loop", Members: []string{"team"}, From: Anyone}, true), "no mailbox team")
	no(t, o.SetGroup(root, Group{Name: "x", From: "everyone"}, true), "who may write")
	no(t, o.Delete(root, "bob"), "off first")
	ok(t, o.SetOff(root, "bob", true))
	if o.Active("bob") || o.Owns("bob", "sales@example.test") {
		t.Error("a mailbox that is off still works")
	}
	ok(t, o.Delete(root, "bob"))
	if g := o.Groups()[0]; slices.Contains(g.Members, "bob") {
		t.Error("a deleted person is still in a group")
	}
	// A deleted name from the settings does not come back at the next start.
	ok(t, o.SetOff(root, "ann", true))
	ok(t, o.Delete(root, "ann"))
	again := at(t, o.Dir, o.Vault)
	if slices.Contains(again.Names(), "ann") || !slices.Contains(again.Names(), "carl") {
		t.Error(again.Names())
	}
	no(t, o.SetOff(root, "me", true), "owner must stay")
	no(t, o.SetRole(root, "me", Member), "owner must stay")
}

func TestRights(t *testing.T) {
	o := start(t)
	for _, n := range []string{"boss", "boss2"} {
		ok(t, o.Create(root, n, Admin))
	}
	boss, ann := Actor{Name: "boss"}, Actor{Name: "ann"}
	before := len(o.People())
	for name, f := range map[string]func(Actor) error{
		"create":   func(a Actor) error { return o.Create(a, "eve", Member) },
		"role":     func(a Actor) error { return o.SetRole(a, "ann", Admin) },
		"alias":    func(a Actor) error { return o.SetAliases(a, "ann", []string{"ceo"}) },
		"off":      func(a Actor) error { return o.SetOff(a, "me", true) },
		"inside":   func(a Actor) error { return o.SetInside(a, "me", true) },
		"delete":   func(a Actor) error { return o.Delete(a, "me") },
		"group":    func(a Actor) error { return o.SetGroup(a, Group{Name: "g", From: Anyone}, true) },
		"rule":     func(a Actor) error { return o.AddRule(a, Rule{Do: Block, Who: "x.test"}) },
		"wall":     func(a Actor) error { return o.SetWall(a, Wall{Mode: Open}, "127.0.0.1") },
		"password": func(a Actor) error { _, err := o.NewPassword(a, "me", "x"); return err },
	} {
		for _, a := range []Actor{ann, {Name: "nobody"}, {}} {
			if f(a) == nil {
				t.Errorf("%q may %s", a.Name, name)
			}
		}
	}
	for what, err := range map[string]error{
		"make an admin":      o.Create(boss, "eve", Admin),
		"make an owner":      o.Create(boss, "eve", Owner),
		"promote":            o.SetRole(boss, "ann", Admin),
		"promote themselves": o.SetRole(boss, "boss", Owner),
		"stop the owner":     o.SetOff(boss, "me", true),
		"stop an admin":      o.SetOff(boss, "boss2", true),
	} {
		if err == nil {
			t.Error("an admin may", what)
		}
	}
	if _, err := o.NewPassword(boss, "me", "x"); err == nil {
		t.Error("an admin can get into the owner's mailbox")
	}
	if len(o.People()) != before {
		t.Error("a refused change was kept")
	}
	ok(t, o.Create(boss, "dan", Member))
	ok(t, o.SetOff(root, "boss", true))
	no(t, o.Create(boss, "eve", Member), "administrator") // at once, without signing in again
}

func TestRecordAndSeal(t *testing.T) {
	o := start(t)
	if r, err := o.Sealed(); err != nil || r != "" {
		t.Error("a list written with the open vault has no seal:", r, err)
	}
	ok(t, o.Create(root, "bob", Member))
	no(t, o.Create(root, "bob", Member), "already")
	l, err := o.Record(10)
	ok(t, err)
	if len(l) != 1 || l[0].By != "the console" || !strings.Contains(l[0].What, "bob") {
		t.Error(l)
	}
	b, _ := os.ReadFile(o.path())
	os.WriteFile(o.path(), []byte(strings.Replace(string(b), `"name":"bob","role":"member"`, `"name":"bob","role":"owner"`, 1)), 0o600)
	r, err := o.Sealed()
	ok(t, err)
	if !strings.Contains(r, "outside the server") || !strings.Contains(r, "bob (owner)") {
		t.Errorf("a changed list was not noticed: %q", r)
	}
	m, _ := filepath.Glob(filepath.Join(o.Dir, "audit", "*"))
	if b, _ := os.ReadFile(m[0]); strings.Contains(string(b), "bob") {
		t.Error("the record can be read on the disk")
	}
	// A record that cannot be written stops the change.
	os.WriteFile(m[0], []byte("damaged"), 0o600)
	if o.Create(root, "eve", Member) == nil || slices.Contains(o.Names(), "eve") {
		t.Error("a change without a record")
	}
	o.Vault.Close()
	if err := o.Create(root, "eve", Member); !errors.Is(err, vault.ErrClosed) {
		t.Error(err)
	}
	if w := o.Route("192.0.2.1", "a@b.test", "bob@example.test"); w.Refuse != "" {
		t.Error("mail does not find its mailbox while the vault is closed")
	}
}

func TestFirewall(t *testing.T) {
	o := start(t)
	ok(t, o.Create(root, "kid", Member))
	ok(t, o.SetAliases(root, "ann", []string{"ann.b"}))
	ok(t, o.SetGroup(root, Group{Name: "team", Members: []string{"me", "ann"}, From: Members, Reply: true}, true))
	ok(t, o.SetGroup(root, Group{Name: "staff", Members: []string{"ann"}, From: Inside}, true))
	ok(t, o.SetGroup(root, Group{Name: "help", Members: []string{"me"}, From: Anyone}, true))
	const out = "192.0.2.9"
	try := func(ip, from, proven, to string) bool {
		w := o.Route(ip, from, to+"@example.test")
		return w.Local && w.Refuse == "" && o.Judge(ip, []string{to + "@example.test"}, from, proven) == ""
	}
	want := func(yes bool, what, ip, from, proven, to string) {
		t.Helper()
		if try(ip, from, proven, to) != yes {
			t.Errorf("%s: %s (proven %q) to %s: wanted %v", what, from, proven, to, yes)
		}
	}
	want(true, "open", out, "a@shop.test", "", "me")
	want(false, "nobody", out, "a@shop.test", "", "ghost")
	want(true, "group", out, "a@shop.test", "", "help")
	want(false, "stranger to a closed group", out, "a@shop.test", "shop.test", "team")
	want(false, "forged member", out, "ann@example.test", "", "team")
	want(false, "forged member, other domain proven", out, "ann@example.test", "evil.test", "team")
	want(true, "member", "127.0.0.1", "ann@example.test", "example.test", "team")
	want(true, "member's other name", "127.0.0.1", "ann.b@example.test", "example.test", "team")
	want(true, "as the group itself", "127.0.0.1", "team@example.test", "example.test", "team")
	want(false, "not a member", "127.0.0.1", "kid@example.test", "example.test", "team")
	want(true, "colleague", "127.0.0.1", "kid@example.test", "example.test", "staff")
	want(false, "unknown name of ours", "127.0.0.1", "ghost@example.test", "example.test", "staff")

	ok(t, o.AddRule(root, Rule{Do: Block, Who: "@Spam.test"}))
	ok(t, o.AddRule(root, Rule{Do: Block, Who: "203.0.113.77/24"}))
	ok(t, o.AddRule(root, Rule{Do: Block, Who: "ex@shop.test", For: "ann"}))
	no(t, o.AddRule(root, Rule{Do: Block, Who: "spam.test"}), "already")
	for _, w := range []string{"", "*", "com", "a@", "@", "1.2.3", "1.2.3.4/99", "a b.test", "example.test", "test", "me@example.test"} {
		no(t, o.AddRule(root, Rule{Do: Block, Who: w}), "")
	}
	want(false, "blocked", out, "a@spam.test", "spam.test", "me")
	want(false, "blocked, through a local forwarder", "127.0.0.1", "a@spam.test", "", "me")
	want(false, "blocked subdomain", out, "a@x.spam.test", "", "me")
	want(true, "similar name", out, "a@notspam.test", "", "me")
	want(false, "blocked network", "203.0.113.5", "a@shop.test", "shop.test", "me")
	want(false, "blocked network, IPv6 form", "::ffff:203.0.113.5", "a@shop.test", "shop.test", "me")
	want(false, "blocked for one", out, "ex@shop.test", "", "ann")
	want(false, "blocked for one, other name", out, "ex@shop.test", "", "ann.b")
	want(true, "blocked for one", out, "ex@shop.test", "", "me")
	if o.MayConnect("203.0.113.5") || !o.MayConnect(out) {
		t.Error("connections")
	}
	// The From line counts, too, not only what was said before the mail.
	if o.Judge(out, []string{"me@example.test"}, "a@spam.test", "") == "" {
		t.Error("a blocked sender hid behind another envelope")
	}
	a, b := o.Route(out, "x@shop.test", "ann@example.test"), o.Route(out, "x@shop.test", "me@example.test")
	if a.Rule == b.Rule {
		t.Error("recipients with different rules in one mail")
	}

	ok(t, o.AddRule(root, Rule{Do: Allow, Who: "bank.test"}))
	ok(t, o.AddRule(root, Rule{Do: Allow, Who: "spam.test"}))
	ok(t, o.AddRule(root, Rule{Do: Allow, Who: "198.51.100.0/24", For: "me"}))
	ok(t, o.SetWall(root, Wall{Mode: Listed}, ""))
	if len(o.Wall().Rules) != 6 {
		t.Error("changing the mode lost rules")
	}
	want(false, "not listed", out, "a@shop.test", "shop.test", "me")
	want(true, "listed", out, "a@bank.test", "bank.test", "me")
	want(false, "listed but forged", out, "a@bank.test", "", "me")
	want(false, "listed but another domain is proven", out, "a@bank.test", "evil.test", "me")
	want(false, "blocking wins", out, "a@spam.test", "spam.test", "me")
	want(true, "listed network", "198.51.100.3", "a@shop.test", "", "me")
	want(false, "listed network of another", "198.51.100.3", "a@shop.test", "", "ann")
	want(true, "own people", "127.0.0.1", "kid@example.test", "example.test", "me")
	want(true, "abuse must work", out, "a@shop.test", "", "abuse")
	want(false, "no From", out, "", "", "me")

	ok(t, o.SetWall(root, Wall{Mode: Open, Only: []string{"kid"}, Outward: []string{"bank.test"}}, ""))
	want(false, "listed for one", out, "a@shop.test", "shop.test", "kid")
	want(true, "others are open", out, "a@shop.test", "shop.test", "ann")
	no(t, o.MaySend("me@example.test", []string{"a@shop.test"}), "shop.test")
	ok(t, o.MaySend("me@example.test", []string{"a@x.bank.test", "ann@example.test"}))
	no(t, o.MaySend("me@example.test", []string{"a@evilbank.test"}), "evilbank.test")
	ok(t, o.SetInside(root, "kid", true))
	no(t, o.MaySend("kid+x@example.test", []string{"a@bank.test"}), "inside")
	want(false, "inside only", out, "a@bank.test", "bank.test", "kid")
	no(t, o.SetGroup(root, Group{Name: "help", Members: []string{"me", "kid"}, From: Anyone}, false), "kid")

	if o.Hands.Cut != nil {
		t.Fatal()
	}
	ok(t, o.SetRole(root, "ann", Admin))
	ann := Actor{Name: "ann"}
	no(t, o.SetWall(ann, Wall{Mode: Open, SignIn: []string{"10.0.0.0/8"}}, "192.0.2.1"), "lock you out")
	ok(t, o.SetWall(ann, Wall{Mode: Open, SignIn: []string{"10.0.0.0/8", "192.0.2.0/24"}}, "192.0.2.1"))
	if o.MaySignIn("8.8.8.8") || !o.MaySignIn("10.1.1.1") || !o.MaySignIn("::1") || o.MaySignIn("nonsense") {
		t.Error("sign-in networks")
	}
	// A new mailbox does not inherit the rules of a deleted one with the same name.
	ok(t, o.SetRole(root, "ann", Member))
	ok(t, o.SetOff(root, "ann", true))
	ok(t, o.Delete(root, "ann"))
	for _, r := range o.Wall().Rules {
		if r.For == "ann" {
			t.Error("a rule of a deleted mailbox stayed")
		}
	}
}

func FuzzRule(f *testing.F) {
	for _, s := range []string{"a@b.test", "b.test", "10.0.0.0/8", "::1", "a@b@c", "%", "xn--a.test"} {
		f.Add(s)
	}
	o := &Office{Domain: "example.test"}
	o.now.Store(&state{People: []Person{{Name: "me", Role: Owner}}, Wall: Wall{Mode: Listed, Rules: []Rule{{Do: Allow, Who: "b.test"}}}})
	f.Fuzz(func(t *testing.T, s string) {
		o.Route(s, s, s)
		o.MaySend(s, []string{s})
		if o.Judge("192.0.2.1", []string{"me@example.test"}, s, "") == "" {
			t.Error("let in without a proof")
		}
	})
}
