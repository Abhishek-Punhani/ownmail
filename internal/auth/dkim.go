package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"hash"
	"io"
	"strconv"
	"strings"
	"time"
)

const maxSignatures = 8 // each one costs a DNS query and some arithmetic

// Signature is the outcome for one DKIM-Signature field.
type Signature struct {
	Domain, Selector string
	Result           string
	Why              string
}

type sigTags struct {
	field
	tags         map[string]string
	hCanon, body string
	signed       []string
	hash, sig    []byte
}

// parseTags reads "a=b; c=d". first is the name of the first tag.
func parseTags(s string) (m map[string]string, first string, ok bool) {
	m = map[string]string{}
	for i, p := range strings.Split(s, ";") {
		if strings.TrimSpace(p) == "" {
			continue
		}
		k, v, has := strings.Cut(p, "=")
		k = strings.TrimSpace(k)
		if _, twice := m[k]; !has || k == "" || twice {
			return nil, "", false
		}
		if i == 0 {
			first = k
		}
		m[k] = strings.TrimSpace(v)
	}
	return m, first, true
}

func unspace(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

func parseSignature(f field, now time.Time) (*sigTags, string) {
	t, _, ok := parseTags(f.value())
	if !ok {
		return nil, "unreadable signature"
	}
	s := &sigTags{field: f, tags: t}
	for _, k := range []string{"v", "a", "b", "bh", "d", "h", "s"} {
		if t[k] == "" {
			return s, "tag " + k + " is missing"
		}
	}
	t["d"], t["s"] = norm(t["d"]), norm(t["s"])
	if t["v"] != "1" || !hostName(t["d"]) || !hostName(t["s"]+"._domainkey."+t["d"]) {
		return s, "unusable version or domain"
	}
	if t["a"] != "rsa-sha256" && t["a"] != "ed25519-sha256" {
		return s, "outdated or unknown algorithm" // SHA-1 can be forged
	}
	s.hCanon, s.body, _ = strings.Cut(t["c"], "/")
	for _, p := range []*string{&s.hCanon, &s.body} {
		if *p == "" {
			*p = "simple"
		}
		if *p != "simple" && *p != "relaxed" {
			return s, "unknown canonicalization"
		}
	}
	if q := t["q"]; q != "" && !strings.Contains(q, "dns/txt") {
		return s, "unknown key source"
	}
	if i := t["i"]; i != "" && !under(norm(i[strings.LastIndexByte(i, '@')+1:]), t["d"]) {
		return s, "identity is outside the domain"
	}
	hasFrom := false
	for _, h := range strings.Split(t["h"], ":") {
		h = unspace(h)
		s.signed = append(s.signed, h)
		hasFrom = hasFrom || strings.EqualFold(h, "from")
	}
	if !hasFrom {
		return s, "From is not signed"
	}
	if x := t["x"]; x != "" {
		if n, err := strconv.ParseInt(x, 10, 64); err != nil || now.Unix() > n {
			return s, "expired"
		}
	}
	var e1, e2 error
	s.sig, e1 = base64.StdEncoding.DecodeString(unspace(t["b"]))
	s.hash, e2 = base64.StdEncoding.DecodeString(unspace(t["bh"]))
	if e1 != nil || e2 != nil {
		return s, "unreadable signature"
	}
	return s, ""
}

// bodyHash computes the hash of the body in both agreed forms while the body streams past.
// "simple" changes almost nothing. "relaxed" forgives changes in spacing, which some
// servers make on the way.
type bodyHash struct {
	relaxed   bool
	h         hash.Hash
	w         *bufio.Writer
	n         int64
	lines     int // line breaks not written yet: they count only if text follows
	space, st bool
}

func newBodyHash(relaxed bool) *bodyHash {
	h := sha256.New()
	return &bodyHash{relaxed: relaxed, h: h, w: bufio.NewWriter(h)}
}

func (b *bodyHash) put(s string) { b.w.WriteString(s); b.n += int64(len(s)) }

func (b *bodyHash) Write(p []byte) (int, error) {
	for _, c := range p {
		switch {
		case c == '\r': // always followed by a line feed here
		case c == '\n':
			b.lines++
			b.space = false
		case b.relaxed && (c == ' ' || c == '\t'):
			b.space = true
		default:
			for ; b.lines > 0; b.lines-- {
				b.put("\r\n")
			}
			if b.space {
				b.put(" ")
				b.space = false
			}
			b.w.WriteByte(c)
			b.n++
			b.st = true
		}
	}
	return len(p), nil
}

func (b *bodyHash) sum() []byte {
	if b.st || !b.relaxed {
		b.put("\r\n")
	}
	b.w.Flush()
	return b.h.Sum(nil)
}

func relaxHeader(f field, raw string) string {
	v := raw[len(f.name)+1:]
	v = strings.Join(strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' }), " ")
	return strings.ToLower(strings.TrimRight(f.name, " \t")) + ":" + v
}

// withoutB empties the b= tag: a signature cannot cover itself.
func withoutB(raw string) string {
	start := strings.IndexByte(raw, ':') + 1
	for i := start; i < len(raw); {
		end := strings.IndexByte(raw[i:], ';')
		if end < 0 {
			end = len(raw)
		} else {
			end += i
		}
		k, _, _ := strings.Cut(raw[i:end], "=")
		if unspace(k) == "b" {
			return raw[:i+len(k)+1] + raw[end:]
		}
		i = end + 1
	}
	return raw
}

func (s *sigTags) headerHash(fs []field) []byte {
	var b bytes.Buffer
	used := map[int]bool{}
	canon := func(f field, raw string) string {
		if s.hCanon == "relaxed" {
			return relaxHeader(f, raw)
		}
		return raw
	}
	for _, name := range s.signed {
		for i := len(fs) - 1; i >= 0; i-- { // from the bottom: new fields are added on top
			if !used[i] && fs[i].is(name) {
				used[i] = true
				b.WriteString(canon(fs[i], fs[i].raw) + "\r\n")
				break
			}
		}
	}
	b.WriteString(canon(s.field, withoutB(s.raw)))
	h := sha256.Sum256(b.Bytes())
	return h[:]
}

// CheckDKIM checks every signature in a message.
func CheckDKIM(ctx context.Context, dns DNS, fs []field, body io.Reader, now time.Time) ([]Signature, error) {
	var sigs []*sigTags
	var out []Signature
	need := map[string]*bodyHash{}
	for _, f := range fs {
		if !f.is("DKIM-Signature") || len(out) == maxSignatures {
			continue
		}
		s, bad := parseSignature(f, now)
		r := Signature{}
		if bad != "" {
			r.Result, r.Why = PermError, bad
			if bad == "expired" {
				r.Result = Fail
			}
		} else if need[s.body] == nil {
			need[s.body] = newBodyHash(s.body == "relaxed")
		}
		if s != nil && hostName(s.tags["d"]) {
			r.Domain = s.tags["d"]
			if hostName(s.tags["s"] + ".x") {
				r.Selector = s.tags["s"]
			}
		}
		sigs, out = append(sigs, s), append(out, r)
	}
	var ws []io.Writer
	for _, b := range need {
		ws = append(ws, b)
	}
	if len(ws) == 0 {
		return out, nil
	}
	if _, err := io.Copy(io.MultiWriter(ws...), body); err != nil {
		return nil, err
	}
	sums := map[string][]byte{}
	for k, b := range need {
		sums[k] = b.sum()
	}
	for i, s := range sigs {
		if out[i].Result == "" {
			out[i].Result, out[i].Why = s.verify(ctx, dns, fs, sums[s.body], need[s.body].n)
		}
	}
	return out, nil
}

func (s *sigTags) verify(ctx context.Context, dns DNS, fs []field, sum []byte, size int64) (result, why string) {
	if l, ok := s.tags["l"]; ok {
		// l= lets a signer cover only the first bytes. Anyone can then add text below.
		if n, err := strconv.ParseInt(l, 10, 64); err != nil || n != size {
			return Fail, "only part of the text is signed"
		}
	}
	if !bytes.Equal(sum, s.hash) {
		return Fail, "the text was changed"
	}
	if d := duplicate(fs); d != "" {
		return Fail, "two " + d + " lines"
	}
	subject, signed := false, false
	for _, f := range fs {
		subject = subject || f.is("Subject")
	}
	for _, h := range s.signed {
		signed = signed || strings.EqualFold(h, "subject")
	}
	if subject && !signed {
		return Fail, "the subject is not signed"
	}
	txt, err := dns.TXT(ctx, s.tags["s"]+"._domainkey."+s.tags["d"])
	if errors.Is(err, ErrNotFound) {
		return PermError, "no key published"
	} else if err != nil {
		return TempError, "key not available now"
	}
	digest := s.headerHash(fs)
	result, why = PermError, "no usable key"
	for i, t := range txt {
		if i == 4 {
			break
		}
		if result, why = s.tryKey(t, digest); result == Pass {
			break
		}
	}
	return result, why
}

func (s *sigTags) tryKey(rec string, digest []byte) (result, why string) {
	k, first, ok := parseTags(rec)
	if !ok || k["v"] != "" && (first != "v" || k["v"] != "DKIM1") {
		return PermError, "unreadable key"
	}
	if k["p"] == "" {
		return PermError, "the key was withdrawn"
	}
	allows := func(tag, want string) bool {
		v, ok := k[tag]
		if !ok {
			return true
		}
		for _, x := range strings.Split(v, ":") {
			if x = strings.TrimSpace(x); x == want || x == "*" {
				return true
			}
		}
		return false
	}
	if !allows("h", "sha256") || !allows("s", "email") {
		return PermError, "the key is for something else"
	}
	if i := s.tags["i"]; i != "" && norm(i[strings.LastIndexByte(i, '@')+1:]) != s.tags["d"] {
		for _, x := range strings.Split(k["t"], ":") {
			if strings.TrimSpace(x) == "s" {
				return PermError, "the key does not allow subdomains"
			}
		}
	}
	der, err := base64.StdEncoding.DecodeString(unspace(k["p"]))
	if err != nil {
		return PermError, "unreadable key"
	}
	typ := k["k"]
	if typ == "" {
		typ = "rsa"
	}
	if typ+"-sha256" != s.tags["a"] {
		return PermError, "the key is of another type"
	}
	if typ == "ed25519" {
		if len(der) != ed25519.PublicKeySize {
			return PermError, "unreadable key"
		}
		if !ed25519.Verify(der, digest, s.sig) {
			return Fail, "the signature does not fit"
		}
		return Pass, ""
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		if pub, err = x509.ParsePKCS1PublicKey(der); err != nil {
			return PermError, "unreadable key"
		}
	}
	rk, ok := pub.(*rsa.PublicKey)
	if !ok || rk.N.BitLen() > 8192 {
		return PermError, "unusable key"
	}
	if rk.N.BitLen() < 1024 {
		return PermError, "the key is too short to be safe"
	}
	if rsa.VerifyPKCS1v15(rk, crypto.SHA256, digest, s.sig) != nil {
		return Fail, "the signature does not fit"
	}
	return Pass, ""
}
