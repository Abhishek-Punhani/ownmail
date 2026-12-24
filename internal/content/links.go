package content

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type Level int

const (
	Note    Level = iota // worth showing
	Warning              // odd, but honest mail does it too
	Danger               // honest mail almost never does it
)

type Finding struct {
	Level Level
	Code  string
	Text  string
}

// brands are names that phishing likes to borrow. The list is short on purpose; your own
// domain is added to it.
var brands = strings.Fields(`paypal google gmail microsoft outlook office365 apple icloud amazon facebook instagram
whatsapp telegram netflix spotify linkedin dropbox docusign adobe github coinbase binance metamask chase wellsfargo
bankofamerica citibank hsbc barclays americanexpress mastercard hdfcbank icicibank axisbank onlinesbi paytm phonepe
flipkart irctc fedex walmart yahoo tesla booking airbnb`)

var shorteners = strings.Fields(`bit.ly tinyurl.com t.co goo.gl is.gd ow.ly buff.ly rebrand.ly cutt.ly rb.gy t.ly shorturl.at tiny.cc s.id qrco.de lnkd.in`)

var secondLevel = strings.Fields(`co com org net gov ac edu or ne go gob nic mil`)

// site gives the part of a host name that someone registered: a.b.example.co.uk → example.co.uk.
// The rule for country endings is a rough one, not the full public list.
func site(host string) string {
	l := strings.Split(host, ".")
	n := 2
	if len(l) > 2 && len(l[len(l)-1]) == 2 && slices.Contains(secondLevel, l[len(l)-2]) {
		n = 3
	}
	if len(l) <= n {
		return host
	}
	return strings.Join(l[len(l)-n:], ".")
}

func label(host string) string { l, _, _ := strings.Cut(site(host), "."); return l }

type target struct {
	scheme, host string
	user, ip     bool
	inner        string // another web address inside this one
}

// follow works out where a link goes, reading it the way a browser does. That is more
// forgiving than the standard: "https:\\evil.ru" and "ht\ntps://evil.ru" both work.
func follow(raw string) (t target, ok bool) {
	s := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || invisibleRune(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if strings.HasPrefix(strings.ToLower(s), "www.") {
		s = "http://" + s
	}
	if len(s) > 1 && strings.ContainsRune(`/\\`, rune(s[0])) && strings.ContainsRune(`/\\`, rune(s[1])) {
		s = "https:" + s
	}
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return t, false
	}
	t.scheme = strings.ToLower(strings.TrimSpace(s[:i]))
	if t.scheme != "http" && t.scheme != "https" {
		return t, true
	}
	rest := strings.TrimLeft(s[i+1:], `/\`)
	end := strings.IndexAny(rest, `/\?#`)
	auth, tail := rest, ""
	if end >= 0 {
		auth, tail = rest[:end], rest[end:]
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		t.user, auth = true, auth[at+1:]
	}
	if d, err := url.PathUnescape(auth); err == nil {
		auth = d
	}
	auth = strings.ToLower(auth)
	if !strings.HasPrefix(auth, "[") {
		auth, _, _ = strings.Cut(auth, ":")
	} else if j := strings.IndexByte(auth, ']'); j > 0 {
		auth = auth[1:j]
	}
	t.host = strings.TrimSuffix(strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(auth), ".")
	if len(t.host) > 253 { // no such name can exist
		return t, false
	}
	if ip, yes := numeric(t.host); yes {
		t.host, t.ip = ip, true
	}
	if d, err := url.QueryUnescape(tail); err == nil {
		tail = d
	}
	if j := strings.LastIndex(strings.ToLower(tail), "http"); j > 0 {
		if in, yes := follow(tail[j:]); yes && in.host != "" {
			t.inner = in.host
		}
	}
	return t, t.host != ""
}

// numeric recognizes an IP address in all the forms that browsers accept: 127.0.0.1,
// 0x7f.1 and 2130706433 are the same.
func numeric(h string) (string, bool) {
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.String(), true
	}
	p := strings.Split(h, ".")
	if len(p) > 4 {
		return "", false
	}
	var v uint64
	for i, s := range p {
		n, err := strconv.ParseUint(s, 0, 64)
		if err != nil || strings.Contains(s, "_") {
			return "", false
		}
		if i == len(p)-1 {
			if n >= 1<<(8*(5-len(p))) {
				return "", false
			}
			v = v<<(8*(5-len(p))) | n
		} else if n > 255 {
			return "", false
		} else {
			v = v<<8 | n
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), true
}

var looksLikeSite = regexp.MustCompile(`(?i)^(?:https?://)?((?:[\p{L}0-9-]+\.)+[\p{L}]{2,})(?:[/?#:].*)?$`)

// visible removes what takes no space on the screen.
func visible(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if invisibleRune(r) {
			return -1
		}
		return r
	}, s))
}

// Checker knows the names worth protecting.
type Checker struct{ names []string }

func NewChecker(own string) *Checker {
	c := &Checker{names: slices.Clone(brands)}
	if l := label(strings.ToLower(own)); len(l) > 3 {
		c.names = append(c.names, l)
	}
	return c
}

func (c *Checker) known(host string) bool { return slices.Contains(c.names, label(host)) }

// imitates reports which protected name a host pretends to be.
func (c *Checker) imitates(host string) (name string, l Level) {
	uni := toUnicode(host)
	own := label(uni)
	look := skeleton(own)
	if slices.Contains(c.names, own) {
		return "", 0
	}
	for _, n := range c.names {
		if look == skeleton(n) {
			return n, Danger // paypa1, or a Cyrillic letter in paypal
		}
		if s := "." + uni; strings.Contains(s, "."+n+".com.") && !strings.HasSuffix(site(uni), n+".com") {
			return n, Danger // paypal.com.evil.ru
		}
	}
	for _, n := range c.names {
		if len(n) >= 6 && near(look, n) || len(n) >= 5 && slices.Contains(strings.Split(look, "-"), n) {
			return n, Warning // paypaal, paypal-login
		}
	}
	return "", 0
}

// Check looks for tricks. proven is the sender's domain if phase 2 could prove it.
func (c *Checker) Check(m *Message, proven string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(l Level, code, text string) {
		if !seen[code+text] && len(out) < 20 {
			seen[code+text] = true
			out = append(out, Finding{l, code, text})
		}
	}
	sender := m.From[strings.LastIndexByte(m.From, '@')+1:]
	if sender != "" {
		if n, l := c.imitates(sender); n != "" {
			add(l, "sender-imitates", "the sender "+sender+" looks like "+n)
		}
	}
	// "elon@tesla.com" <x@evil.ru>: many apps show only the first part.
	for _, w := range strings.FieldsFunc(m.FromName, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`"'<>(),;`, r) }) {
		if _, d, ok := strings.Cut(strings.ToLower(w), "@"); ok && sender != "" && looksLikeSite.MatchString(d) && site(d) != site(sender) {
			add(Danger, "name-is-other-address", "the name says "+w+", but the sender is "+m.From)
		}
	}
	for _, l := range m.Links {
		t, ok := follow(l.URL)
		if !ok {
			continue
		}
		switch t.scheme {
		case "http", "https":
		case "javascript", "vbscript", "data", "file":
			add(Warning, "link-runs-code", "a link would run code ("+t.scheme+":)")
			continue
		default:
			continue // mailto:, tel: and so on
		}
		real := toUnicode(t.host)
		if t.ip {
			add(Warning, "link-to-number", "a link goes to a bare number: "+real)
		}
		if t.user {
			add(Danger, "link-hides-target", "a link hides that it goes to "+real)
		}
		if n, lv := c.imitates(t.host); n != "" {
			add(lv, "link-imitates", "a link goes to "+real+", which looks like "+n)
		}
		if slices.Contains(shorteners, site(t.host)) {
			add(Note, "link-shortened", "a link hides its target behind "+real)
		}
		if t.inner != "" && site(t.inner) != site(t.host) {
			add(Note, "link-forwards", "a link to "+real+" sends you on to "+toUnicode(t.inner))
		}
		if g := looksLikeSite.FindStringSubmatch(visible(l.Shown)); g != nil && l.Shown != l.URL {
			says := strings.ToLower(g[1])
			if site(says) != site(t.host) && site(says) != site(t.inner) {
				lv := Warning // newsletters count clicks through another company
				if c.known(says) {
					lv = Danger
				}
				if proven != "" && site(says) == site(proven) {
					lv = Note // the owner of that name wrote this mail
				}
				add(lv, "link-lies", "a link says "+says+", but goes to "+real)
			}
		}
	}
	for _, f := range m.Files {
		n := strings.ToLower(strings.TrimRight(f, ". "))
		ext := n[strings.LastIndexByte(n, '.')+1:]
		switch {
		case strings.ContainsRune(f, '\u202e'):
			add(Danger, "file-name-reversed", "an attachment hides its real type")
		case slices.Contains(strings.Fields("exe scr com pif bat cmd js jse vbs vbe wsf hta msi ps1 jar lnk iso img vhd reg cpl"), ext):
			add(Danger, "file-is-program", "an attachment is a program (."+ext+")")
		case slices.Contains(strings.Fields("html htm shtml svg docm xlsm pptm xlam one"), ext):
			add(Warning, "file-can-act", "an attachment can contain code (."+ext+")")
		}
	}
	if m.Form {
		add(Warning, "form", "the email contains a form to fill in")
	}
	if len(strings.Fields(m.Hidden)) > 40 {
		add(Note, "hidden-text", "the email contains text that you cannot see")
	}
	if m.Truncated {
		add(Warning, "too-long", "the email is too long or complicated to check completely")
	}
	return out
}
