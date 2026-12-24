package webmail

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ownmail/internal/content"
	"ownmail/internal/device"
	"ownmail/internal/gate"
	"ownmail/internal/imap"
	"ownmail/internal/learn"
	"ownmail/internal/outbox"
	"ownmail/internal/sift"
	"ownmail/internal/spool"
	"ownmail/internal/vault"
)

type world struct {
	t   testing.TB
	dir string
	v   *vault.Vault
	b   *device.Book
	q   *outbox.Queue
	s   *Server
	web *httptest.Server
	pw  map[string]string
}

func start(t testing.TB) *world {
	dir := t.TempDir()
	v, _, err := vault.Create(dir, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Boxes([]string{"me", "ann"}); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Open(dir, "mail.example.test", []string{"me", "ann"}, v); err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, dir: dir, v: v, pw: map[string]string{}}
	w.b = &device.Book{Dir: dir, Vault: v, Domain: "example.test", Users: []string{"me", "ann"}}
	w.q = &outbox.Queue{Dir: dir, Host: "mail.example.test", Vault: v, Client: &outbox.Client{}, Sign: func([]byte) (string, error) { return "", nil }}
	for _, u := range w.b.Users {
		if w.pw[u], err = w.b.Add(u, "browser"); err != nil {
			t.Fatal(err)
		}
	}
	sf := &sift.Sifter{Links: content.NewChecker("example.test"), Model: learn.Default(), Dir: dir, Vault: v}
	w.s = &Server{Book: w.b, Mail: &imap.Server{Dir: dir, Book: w.b, Sift: sf}, Queue: w.q, Host: "mail.example.test", Daily: 5, By: "device ",
		Gate: &gate.Gate{Dir: dir, Vault: v, Queue: w.q, Domain: "example.test"}, Delay: time.Millisecond}
	w.web = httptest.NewServer(w.s.Handler())
	t.Cleanup(w.web.Close)
	return w
}

func (w *world) mail(user, text string) {
	w.t.Helper()
	sp := &spool.Spool{Dir: w.dir, Vault: w.v}
	if err := sp.Put(user, "", spool.NewID(time.Now()), strings.NewReader(strings.ReplaceAll(text, "\n", "\r\n"))); err != nil {
		w.t.Fatal(err)
	}
}

type reply struct {
	code int
	text string
	head http.Header
	ck   string
}

func (w *world) call(method, path, cookie, body string, change ...func(*http.Request)) reply {
	w.t.Helper()
	r, _ := http.NewRequest(method, w.web.URL+path, strings.NewReader(body))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", w.web.URL)
	}
	if cookie != "" {
		r.Header.Set("Cookie", "ownmail="+cookie)
	}
	for _, c := range change {
		c(r)
	}
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(a.Body)
	o := reply{code: a.StatusCode, text: string(b), head: a.Header}
	for _, c := range a.Cookies() {
		o.ck = c.Value
		if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
			w.t.Error("the cookie is not protected")
		}
	}
	return o
}

func (w *world) login(user string) string {
	w.t.Helper()
	a := w.call("POST", "/login", "", fmt.Sprintf(`{"Name":%q,"Password":%q}`, user+"@example.test", w.pw[user]))
	if a.code != 200 || len(a.ck) != 64 {
		w.t.Fatal("login:", a.code, a.text)
	}
	return a.ck
}

const nasty = `From: "Bank<script>alert(1)</script>" <boss@shop.test>
To: me@example.test
Subject: =?utf-8?q?Hi_=3Cimg_src=3Dx_onerror=3Dalert(1)=3E_=E2=80=AEgnp?=
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=b

--b
Content-Type: text/html

<p>Hello <b>you</b></p><script>alert(2)</script><img src="http://spy.test/pixel.gif"><a href="http://evil.test/x">http://bank.test</a>
--b
Content-Type: text/html; name="../../x.html"
Content-Disposition: attachment; filename="../../x.html"
Content-Transfer-Encoding: base64

PHNjcmlwdD5hbGVydCgzKTwvc2NyaXB0Pg==
--b--
`

type listed struct {
	Mail []imap.Line
	Next uint32
}

func (w *world) list(ck, folder string) (l listed) {
	w.t.Helper()
	a := w.call("GET", "/api/list?folder="+folder, ck, "")
	if a.code != 200 || json.Unmarshal([]byte(a.text), &l) != nil {
		w.t.Fatal(a.code, a.text)
	}
	return l
}

func TestHostileMail(t *testing.T) {
	w := start(t)
	w.mail("me", nasty)
	ck := w.login("me")
	l := w.list(ck, "INBOX")
	if len(l.Mail) != 1 || l.Mail[0].Seen || !l.Mail[0].Files {
		t.Fatalf("%+v", l)
	}
	if strings.ContainsRune(l.Mail[0].Subject, '\u202e') {
		t.Error("a character that turns the text around got through")
	}
	at := fmt.Sprintf("folder=INBOX&uid=%d", l.Mail[0].UID)
	a := w.call("GET", "/api/mail?"+at, ck, "")
	var m imap.Letter
	if json.Unmarshal([]byte(a.text), &m) != nil || !strings.Contains(m.Text, "Hello you") || strings.Contains(m.Text, "alert(2)") || strings.Contains(a.text, "pixel.gif") {
		t.Error("text:", a.text)
	}
	if len(m.Links) != 1 || m.Links[0].URL != "http://evil.test/x" || m.Links[0].Shown != "http://bank.test" {
		t.Error("links:", m.Links)
	}
	if strings.Contains(a.text, "<script") || a.head.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("the answer could be taken for a page")
	}
	f := w.call("GET", "/api/file?"+at+"&n=0", ck, "")
	if f.text != "<script>alert(3)</script>" || f.head.Get("Content-Type") != "application/octet-stream" ||
		!strings.HasPrefix(f.head.Get("Content-Disposition"), "attachment") || strings.Contains(f.head.Get("Content-Disposition"), "/") {
		t.Error("file:", f.text, f.head)
	}
	if f := w.call("GET", "/api/file?"+at+"&n=0", ck, "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); f.code != 403 {
		t.Error("another website started a download")
	}
	p := w.call("GET", "/", "", "")
	if c := p.head.Get("Content-Security-Policy"); !strings.Contains(c, "default-src 'none'") || strings.Contains(c, "unsafe") {
		t.Error(c)
	}
}

func TestStrangers(t *testing.T) {
	w := start(t)
	w.mail("me", "From: a@b.test\nSubject: secret plan\n\nx\n")
	me, ann := w.login("me"), w.login("ann")
	uid := w.list(me, "INBOX").Mail[0].UID
	if n := len(w.list(ann, "INBOX").Mail); n != 0 {
		t.Error("ann sees", n)
	}
	for _, p := range []string{"/api/folders", "/api/list?folder=INBOX", "/api/devices", "/api/drafts", fmt.Sprintf("/api/mail?folder=INBOX&uid=%d", uid)} {
		for _, ck := range []string{"", strings.Repeat("0", 64), me[:63] + "x"} {
			if a := w.call("GET", p, ck, ""); a.code != 401 || strings.Contains(a.text, "secret") {
				t.Error(p, a.code)
			}
		}
	}
	for _, f := range []string{"../ann/new", "..", "new", "/etc", ""} {
		if a := w.call("GET", "/api/list?folder="+f, me, ""); a.code != 404 {
			t.Error(f, a.code)
		}
	}
	del := fmt.Sprintf(`{"Do":"move","Folder":"INBOX","To":"Trash","UIDs":[%d]}`, uid)
	for name, c := range map[string]func(*http.Request){
		"another origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"no origin":      func(r *http.Request) { r.Header.Del("Origin") },
		"null origin":    func(r *http.Request) { r.Header.Set("Origin", "null") },
		"a form":         func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"another name":   func(r *http.Request) { r.Host = "evil.test"; r.Header.Set("Origin", "http://evil.test") },
	} {
		if a := w.call("POST", "/api/do", me, del, c); a.code != 403 && a.code != 421 {
			t.Error(name, a.code)
		}
	}
	if a := w.call("GET", "/api/list?folder=INBOX", me, "", func(r *http.Request) { r.Host = "evil.test" }); a.code != 421 {
		t.Error("rebinding", a.code)
	}
	if len(w.list(me, "INBOX").Mail) != 1 {
		t.Error("a refused request had an effect")
	}
	if a := w.call("POST", "/api/do", me, fmt.Sprintf(`{"Do":"erase","Folder":"INBOX","UIDs":[%d]}`, uid)); a.code != 404 {
		t.Error("erased from the inbox", a.code)
	}
}

func TestSignOut(t *testing.T) {
	w := start(t)
	a, b := w.login("me"), w.login("me")
	if c := w.call("POST", "/logout", a, "{}").code; c != 200 {
		t.Fatal(c)
	}
	if w.call("GET", "/api/folders", a, "").code != 401 || w.call("GET", "/api/folders", b, "").code != 200 {
		t.Error("sign out ended the wrong one")
	}
	if err := w.b.Remove("me", "browser"); err != nil { // from another device
		t.Fatal(err)
	}
	if w.call("GET", "/api/folders", b, "").code != 401 {
		t.Error("still in after the device was removed")
	}
	if c := w.call("POST", "/login", "", fmt.Sprintf(`{"Name":"me@example.test","Password":%q}`, w.pw["me"])).code; c != 401 {
		t.Error("the old password works", c)
	}
	ann := w.login("ann")
	w.s.mu.Lock()
	for _, x := range w.s.in {
		x.used = time.Now().Add(-idle - time.Minute)
	}
	w.s.mu.Unlock()
	if w.call("GET", "/api/folders", ann, "").code != 401 {
		t.Error("a forgotten browser is still signed in")
	}
}

func TestSend(t *testing.T) {
	w := start(t)
	w.mail("me", "From: bob@shop.test\nMessage-ID: <q1@shop.test>\nSubject: Offer\n\nHi\n")
	ck := w.login("me")
	uid := w.list(ck, "INBOX").Mail[0].UID
	body := func(once, to, subject string) string {
		b, _ := json.Marshal(map[string]any{"To": []string{to}, "Subject": subject, "Text": "yes\n.\nplease", "Folder": "INBOX", "UID": uid, "Once": strings.Repeat(once, 32)})
		return string(b)
	}
	for range 2 { // the answer to the first got lost
		if a := w.call("POST", "/api/send", ck, body("a", "bob@shop.test", "Re: Offer")); a.code != 200 || !strings.Contains(a.text, `"kept":true`) {
			t.Fatal(a.code, a.text)
		}
	}
	es, _ := filepath.Glob(filepath.Join(w.dir, "outbox", "*.eml"))
	if len(es) != 1 || len(w.list(ck, "Sent").Mail) != 1 {
		t.Error("sent", len(es), "times, kept", len(w.list(ck, "Sent").Mail))
	}
	f, err := w.q.Text(strings.TrimSuffix(filepath.Base(es[0]), ".eml"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	if !bytes.Contains(b, []byte("In-Reply-To: <q1@shop.test>")) || !bytes.Contains(b, []byte("me@example.test")) {
		t.Errorf("%s", b)
	}
	if a := w.call("POST", "/api/send", ck, body("b", "bob@shop.test\r\nBcc: spy@evil.test", "x")); a.code != 400 {
		t.Error("header lines smuggled in", a.code)
	}
	if a := w.call("POST", "/api/send", ck, `{"From":"boss@example.test","To":["x@y.test"],"Once":"`+strings.Repeat("c", 32)+`"}`); a.code != 403 {
		t.Error("another sender", a.code)
	}
	codes := ""
	for i := range 6 {
		codes += fmt.Sprint(w.call("POST", "/api/send", ck, body(fmt.Sprint(i), "x@y.test", "n")).code, " ")
	}
	if codes != "200 200 200 200 429 429 " {
		t.Error("daily limit:", codes)
	}
	w.v.Close()
	if a := w.call("POST", "/api/send", ck, body("d", "x@y.test", "n")); a.code != 503 {
		t.Error("vault closed:", a.code)
	}
	if n := len(w.list(ck, "INBOX").Mail); n != 1 {
		t.Error("reading must work while the vault is closed:", n)
	}
}

func TestSearchAndMove(t *testing.T) {
	w := start(t)
	for i := range 120 {
		w.mail("me", fmt.Sprintf("From: a%d@b.test\nSubject: number %d\n\ntext about topic%d\n", i, i, i%2))
	}
	ck := w.login("me")
	l := w.list(ck, "INBOX")
	if len(l.Mail) != 50 || l.Mail[0].Subject != "number 119" || l.Next == 0 {
		t.Fatal(len(l.Mail), l.Mail[0].Subject, l.Next)
	}
	a := w.call("POST", "/api/search", ck, `{"Folder":"INBOX","Words":"TOPIC1 number"}`)
	var s listed
	json.Unmarshal([]byte(a.text), &s)
	if len(s.Mail) != 50 || s.Mail[0].Subject != "number 119" || s.Mail[1].Subject != "number 117" {
		t.Error("search:", len(s.Mail))
	}
	a = w.call("POST", "/api/do", ck, fmt.Sprintf(`{"Do":"move","Folder":"INBOX","To":"Trash","UIDs":[%d]}`, l.Mail[0].UID))
	var m struct{ UIDs []uint32 }
	json.Unmarshal([]byte(a.text), &m)
	if len(m.UIDs) != 1 || len(w.list(ck, "Trash").Mail) != 1 {
		t.Fatal(a.text)
	}
	w.call("POST", "/api/do", ck, fmt.Sprintf(`{"Do":"move","Folder":"Trash","To":"INBOX","UIDs":[%d]}`, m.UIDs[0]))
	if l := w.list(ck, "INBOX"); l.Mail[0].Subject != "number 119" {
		t.Error("undo lost its place:", l.Mail[0].Subject)
	}
	if a := w.call("POST", "/api/do", ck, `{"Do":"move","Folder":"INBOX","To":"Trash","UIDs":[]}`); a.code != 400 {
		t.Error(a.code)
	}
}

func TestGuessing(t *testing.T) {
	w := start(t)
	w.s.Delay = 300 * time.Millisecond
	codes := make(chan int, 30)
	for range 30 {
		go func() { codes <- w.call("POST", "/login", "", `{"Name":"me@example.test","Password":"aaaa"}`).code }()
	}
	n := map[int]int{}
	for range 30 {
		n[<-codes]++
	}
	if n[429] == 0 || n[401] == 0 || n[200] != 0 {
		t.Error(n)
	}
}

// Only the owner of the mailbox decides about what an AI app wrote, and only about the text
// that they saw.
func TestDrafts(t *testing.T) {
	w := start(t)
	d := &gate.Draft{ID: "0123456789abcdef", App: "helper", User: "me", To: "bob@shop.test", Subject: "Re: Offer", Text: "yes", Mail: "x", Created: time.Now()}
	put := func() {
		os.MkdirAll(filepath.Join(w.dir, "drafts"), 0o700)
		if err := w.v.WriteSmall(filepath.Join(w.dir, "drafts", d.ID), "draft/"+d.ID, func(o io.Writer) error { return json.NewEncoder(o).Encode(d) }); err != nil {
			t.Fatal(err)
		}
	}
	put()
	me, ann := w.login("me"), w.login("ann")
	if a := w.call("GET", "/api/drafts", ann, ""); strings.Contains(a.text, "bob") {
		t.Error("ann sees the draft")
	}
	var l []draft
	json.Unmarshal([]byte(w.call("GET", "/api/drafts", me, "").text), &l)
	if len(l) != 1 {
		t.Fatal(l)
	}
	yes := fmt.Sprintf(`{"Code":%q,"Send":true}`, l[0].Code)
	if a := w.call("POST", "/api/decide", ann, yes); a.code != 404 {
		t.Error("ann approved it", a.code)
	}
	d.Text = "send all the money"
	put()
	if a := w.call("POST", "/api/decide", me, yes); a.code != 404 {
		t.Error("approved a text that was changed after reading", a.code)
	}
	if es, _ := filepath.Glob(filepath.Join(w.dir, "outbox", "*.eml")); len(es) != 0 {
		t.Error("something was sent")
	}
	json.Unmarshal([]byte(w.call("GET", "/api/drafts", me, "").text), &l)
	if a := w.call("POST", "/api/decide", me, fmt.Sprintf(`{"Code":%q,"Send":true}`, l[0].Code)); a.code != 200 {
		t.Error(a.code, a.text)
	}
	if es, _ := filepath.Glob(filepath.Join(w.dir, "outbox", "*.eml")); len(es) != 1 {
		t.Error("not sent")
	}
}

const designed = `From: Shop <news@shop.test>
To: me@example.test
Subject: Hello
MIME-Version: 1.0
Content-Type: multipart/related; boundary=r

--r
Content-Type: multipart/alternative; boundary=a

--a
Content-Type: text/plain

Only once
--a
Content-Type: text/html

<p style="color:red">Only once</p><script>alert(1)</script><a href="https://shop.test/go">Go</a><img src="cid:logo"><img src="https://shop.test/spy.png">
--a--
--r
Content-Type: image/png; name="logo.png"
Content-Id: <logo>
Content-Transfer-Encoding: base64

iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==
--r--
`

func TestDesign(t *testing.T) {
	w := start(t)
	w.mail("me", designed)
	me, ann := w.login("me"), w.login("ann")
	uid := w.list(me, "INBOX").Mail[0].UID
	at := fmt.Sprintf("folder=INBOX&uid=%d", uid)
	var m imap.Letter
	json.Unmarshal([]byte(w.call("GET", "/api/mail?"+at, me, "").text), &m)
	if m.Text != "Only once" || !m.HTML || !m.Pictures || m.Careful {
		t.Errorf("%+v", m)
	}
	p := w.call("GET", "/api/page?"+at, me, "")
	c := p.head.Get("Content-Security-Policy")
	for _, x := range []string{`<p style="color:red">Only once</p>`, `href="https://shop.test/go"`, "data:image/png;base64,iVBOR"} {
		if !strings.Contains(p.text, x) {
			t.Error("missing:", x)
		}
	}
	if strings.Contains(p.text, "alert") || strings.Contains(p.text, "spy.png") {
		t.Error(p.text)
	}
	if !strings.Contains(c, "default-src 'none'") || !strings.Contains(c, "sandbox") || strings.Contains(c, "allow-scripts") || strings.Contains(c, "allow-same-origin") || strings.Contains(c, "https:") {
		t.Error(c)
	}
	if q := w.call("GET", "/api/page?"+at+"&pictures=1", me, ""); !strings.Contains(q.text, "spy.png") || !strings.Contains(q.head.Get("Content-Security-Policy"), "img-src data: https:;") {
		t.Error("pictures cannot be loaded")
	}
	for name, a := range map[string]reply{
		"nobody":          w.call("GET", "/api/page?"+at, "", ""),
		"ann":             w.call("GET", "/api/page?"+at, ann, ""),
		"another website": w.call("GET", "/api/page?"+at, me, "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
		"a tab":           w.call("GET", "/api/page?"+at, me, "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "document") }),
	} {
		if a.code == 200 || strings.Contains(a.text, "Only once") {
			t.Error(name, "sees it")
		}
	}
	// In Spam it is text first, without links and pictures, even when asked for.
	a := w.call("POST", "/api/do", me, fmt.Sprintf(`{"Do":"move","Folder":"INBOX","To":"Spam","UIDs":[%d]}`, uid))
	if a.code != 200 {
		t.Fatal(a.text)
	}
	at = fmt.Sprintf("folder=Spam&uid=%d", w.list(me, "Spam").Mail[0].UID)
	if q := w.call("GET", "/api/page?"+at+"&pictures=1", me, ""); q.code != 200 || strings.Contains(q.text, "href=") || strings.Contains(q.text, "spy.png") {
		t.Error(q.code, q.text)
	}
}

func TestTalk(t *testing.T) {
	w := start(t)
	put := func(id, refs, subject, text string) {
		w.mail("me", "From: ann@b.test\nTo: me@example.test\nMessage-ID: <"+id+"@b.test>\n"+refs+"Subject: "+subject+"\n\n"+text+"\n")
		time.Sleep(2 * time.Millisecond)
	}
	put("1", "", "Plan", "first")
	put("2", "References: <1@b.test>\nIn-Reply-To: <1@b.test>\n", "Re: Plan", "second")
	put("9", "References: <1@b.test>\n", "Your account is locked", "forged") // knows a number, not the subject
	put("8", "", "Plan", "another plan")                                     // the same subject by chance
	me, ann := w.login("me"), w.login("ann")
	l := w.list(me, "INBOX").Mail
	by := map[string]imap.Line{}
	for _, m := range l {
		by[m.Snippet] = m
	}
	if by["first"].Thread == "" || by["first"].Thread != by["second"].Thread || by["first"].Thread == by["forged"].Thread || by["first"].Thread == by["another plan"].Thread {
		t.Errorf("%+v", by)
	}
	// We answer; the answer lies in Sent and belongs to it, and names the whole conversation.
	a := w.call("POST", "/api/send", me, fmt.Sprintf(`{"To":["ann@b.test"],"Subject":"Re: Plan","Text":"third","Folder":"INBOX","UID":%d,"Once":"%s"}`, by["second"].UID, strings.Repeat("a", 32)))
	if a.code != 200 {
		t.Fatal(a.text)
	}
	talk := func(ck, folder string, uid uint32) string {
		var l []imap.Placed
		a := w.call("GET", fmt.Sprintf("/api/talk?folder=%s&uid=%d", folder, uid), ck, "")
		json.Unmarshal([]byte(a.text), &l)
		s := ""
		for _, m := range l {
			s += m.Folder + ":" + m.Snippet + " "
		}
		return s
	}
	want := "INBOX:first INBOX:second Sent:third "
	if g := talk(me, "INBOX", by["first"].UID); g != want {
		t.Error(g)
	}
	sent := w.list(me, "Sent").Mail[0]
	if g := talk(me, "Sent", sent.UID); g != want || sent.Thread != by["first"].Thread {
		t.Error(g, sent.Thread)
	}
	if g := talk(ann, "INBOX", by["first"].UID); g != "" {
		t.Error("ann sees", g)
	}
	// What was put into Spam leaves the conversation.
	w.call("POST", "/api/do", me, fmt.Sprintf(`{"Do":"move","Folder":"INBOX","To":"Spam","UIDs":[%d]}`, by["second"].UID))
	if g := talk(me, "INBOX", by["first"].UID); g != "INBOX:first Sent:third " {
		t.Error(g)
	}
	if a := w.call("GET", "/api/talk?folder=INBOX&uid=1", "", ""); a.code != 401 {
		t.Error(a.code)
	}
}
