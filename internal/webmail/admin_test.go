package webmail

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"ownmail/internal/office"
)

func staffed(t *testing.T) (*world, *office.Office) {
	w := start(t)
	o := &office.Office{Dir: w.dir, Domain: "example.test", Vault: w.v}
	o.Hands = office.Hands{
		Prepare: func(n string) error { return nil },
		Cut:     func(n string) error { return w.b.CutAll(n, false) },
		Wipe:    func(string) error { return nil },
		Device:  func(n, d string) (string, error) { return w.b.Add(n, d) },
		Notice:  func(string, string, string) {},
	}
	if err := o.Load([]string{"me", "ann"}); err != nil {
		t.Fatal(err)
	}
	w.b.Active, w.s.Office = o.Active, o
	return w, o
}

func TestAdmin(t *testing.T) {
	w, o := staffed(t)
	me, ann := w.login("me"), w.login("ann")
	do := func(ck, q string) reply { return w.call("POST", "/api/admin", ck, q) }
	prove := func(ck, pw string) reply { return w.call("POST", "/api/prove", ck, fmt.Sprintf(`{"Password":%q}`, pw)) }

	// The cookie alone, for instance a stolen one, shows people but changes nothing.
	for _, q := range []string{`{"Do":"create","Name":"eve","Role":"owner"}`, `{"Do":"password","Name":"ann","Device":"x"}`, `{"Do":"wall","Wall":{"mode":"open"}}`} {
		if a := do(me, q); a.code != 403 || !strings.Contains(a.text, `"prove":true`) {
			t.Error("changed with a cookie alone:", a.code, a.text)
		}
	}
	if a := w.call("POST", "/api/device", me, `{"Name":"x"}`); a.code != 403 {
		t.Error("a device password with a cookie alone")
	}
	for _, pw := range []string{"", "wrong", w.pw["ann"]} { // also not the right password of somebody else
		if a := prove(me, pw); a.code != 403 {
			t.Error("proved with", pw, a.code)
		}
	}
	if a := prove(me, w.pw["me"]); a.code != 200 {
		t.Fatal(a.code, a.text)
	}

	a := do(me, `{"Do":"create","Name":"bob","Role":"member"}`)
	var made struct{ Password string }
	json.Unmarshal([]byte(a.text), &made)
	if a.code != 200 || made.Password == "" {
		t.Fatal(a.code, a.text)
	}
	w.pw["bob"] = made.Password
	bob := w.login("bob")

	// A member sees and changes nothing, even with a fresh proof.
	prove(ann, w.pw["ann"])
	for _, p := range []string{"/api/admin", "/api/admin/record"} {
		if a := w.call("GET", p, ann, ""); a.code != 403 {
			t.Error(p, "is open to a member")
		}
	}
	if a := do(ann, `{"Do":"role","Name":"ann","Role":"owner"}`); a.code != 403 || o.Role("ann") != office.Member {
		t.Error("a member promoted themselves", a.code)
	}
	// Another website cannot use the open browser.
	if a := w.call("POST", "/api/admin", me, `{"Do":"off","Name":"bob","On":true}`, func(r *http.Request) { r.Header.Set("Origin", "http://evil.test") }); a.code < 400 {
		t.Error("another website changed something")
	}
	if a := do(me, `{"Do":"create","Name":"../x","Role":"member"}`); a.code != 400 {
		t.Error("a path as a name", a.code)
	}
	// Switching off ends an open browser at once.
	if a := do(me, `{"Do":"off","Name":"bob","On":true}`); a.code != 200 {
		t.Error(a.code, a.text)
	}
	if a := w.call("GET", "/api/folders", bob, ""); a.code != 401 {
		t.Error("a mailbox that is off is still open in a browser", a.code)
	}
	// So does losing a role.
	do(me, `{"Do":"role","Name":"ann","Role":"admin"}`)
	if a := w.call("GET", "/api/admin", ann, ""); a.code != 200 {
		t.Error("a new administrator cannot see the page", a.code)
	}
	do(me, `{"Do":"role","Name":"ann","Role":"member"}`)
	if a := do(ann, `{"Do":"create","Name":"eve","Role":"member"}`); a.code != 403 {
		t.Error("a former administrator still acts", a.code)
	}
	// The proof ends.
	w.s.mu.Lock()
	for _, x := range w.s.in {
		x.proved = time.Now().Add(-fresh)
	}
	w.s.mu.Unlock()
	if a := do(me, `{"Do":"off","Name":"bob","On":false}`); a.code != 403 {
		t.Error("an old proof still counts", a.code)
	}
}

func TestOwnAddresses(t *testing.T) {
	w, o := staffed(t)
	root := office.Actor{Console: true}
	if err := o.SetAliases(root, "ann", []string{"sales"}); err != nil {
		t.Fatal(err)
	}
	if err := o.SetGroup(root, office.Group{Name: "team", Members: []string{"ann"}, From: office.Anyone, Reply: true}, true); err != nil {
		t.Fatal(err)
	}
	if err := o.SetGroup(root, office.Group{Name: "board", Members: []string{"ann"}, From: office.Anyone}, true); err != nil {
		t.Fatal(err)
	}
	ann, me := w.login("ann"), w.login("me")
	send := func(ck, from string, n int) int {
		return w.call("POST", "/api/send", ck, fmt.Sprintf(`{"From":%q,"To":["x@y.test"],"Subject":"s","Text":"t","Once":"%032d"}`, from, n)).code
	}
	for n, c := range []struct {
		ck, from string
		want     int
	}{{ann, "", 200}, {ann, "sales@example.test", 200}, {ann, "team@example.test", 200}, {ann, "board@example.test", 403}, {ann, "me@example.test", 403}, {me, "sales@example.test", 403}, {me, "team@example.test", 403}, {me, "me@bank.test", 403}} {
		if got := send(c.ck, c.from, n); got != c.want {
			t.Errorf("as %q: %d, wanted %d", c.from, got, c.want)
		}
	}
}

func TestSignInNetworks(t *testing.T) {
	w, o := staffed(t)
	ck := w.login("me")
	if a := w.call("GET", "/api/folders", ck, ""); a.code != 200 {
		t.Fatal(a.code)
	}
	if err := o.SetWall(office.Actor{Console: true}, office.Wall{Mode: office.Open, SignIn: []string{"10.0.0.0/8"}}, ""); err != nil {
		t.Fatal(err)
	}
	from := func(ip, method, path string) int {
		r, _ := http.NewRequest(method, path, strings.NewReader(fmt.Sprintf(`{"Name":"me@example.test","Password":%q}`, w.pw["me"])))
		r.RemoteAddr, r.Host = ip+":5", "mail.example.test"
		r.Header.Set("Cookie", "ownmail="+ck)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-For", "10.1.1.1") // a claim that anybody can make
		a := &recorder{head: http.Header{}}
		w.web.Config.Handler.ServeHTTP(a, r)
		return a.code
	}
	if c := from("192.0.2.1", "GET", "/api/folders"); c != 403 {
		t.Error("an open browser in another network:", c)
	}
	if c := from("192.0.2.1", "POST", "/login"); c != 403 {
		t.Error("the right password in another network:", c)
	}
	if c := from("10.1.1.1", "GET", "/api/folders"); c != 200 {
		t.Error("the right network:", c)
	}
}

type recorder struct {
	head http.Header
	code int
}

func (r *recorder) Header() http.Header { return r.head }
func (r *recorder) WriteHeader(c int)   { r.code = c }
func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	return len(b), nil
}
