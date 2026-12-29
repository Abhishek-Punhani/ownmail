package content

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Decode turns the bytes of a text part into text we can use.
func Decode(b []byte, charset string) string { return toUTF8(b, charset) }

// Plain gives the text of a web page that a person would see.
func Plain(page string) string {
	m := &Message{}
	m.readHTML(page)
	return m.Text
}

// Look says what of a mail's design may be shown.
type Look struct {
	Links    bool                    // links can be opened
	Pictures bool                    // pictures may be loaded from the sender's server
	Inline   func(cid string) string // address of a picture that came with the mail, or ""
}

var (
	keepTags = set("a abbr address article aside b big blockquote br caption center code col colgroup dd del div dl dt em figcaption figure font footer h1 h2 h3 h4 h5 h6 header hr i img ins li main ol p pre q s section small span strike strong sub sup table tbody td tfoot th thead tr tt u ul wbr")
	// What these hold is code or belongs to them; it is not text for people.
	dropWhole = set("script title template noscript iframe object embed svg math textarea select noembed noframes xmp plaintext applet audio video canvas style")
	keepAttrs = set("align alt bgcolor border cellpadding cellspacing class color colspan dir face height hidden id lang rowspan size span start style type valign width")
	single    = set("br hr img col wbr")
	raster    = regexp.MustCompile(`^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$`)
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// Page writes the design of a mail anew. Nothing is copied: only tags and attributes from a
// short list are written, each value quoted by us. So what we misread cannot become code.
// far tells whether the mail wants pictures from elsewhere, which would tell the sender that
// it was read.
func Page(s string, look Look) (out string, far bool) {
	var b strings.Builder
	base := ""
	for s != "" {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			i = len(s)
		}
		b.WriteString(html.EscapeString(html.UnescapeString(s[:i])))
		if s = s[i:]; s == "" {
			break
		}
		if strings.HasPrefix(s, "<!--") {
			end := strings.Index(s, "-->")
			if end < 0 {
				break
			}
			s = s[end+3:]
			continue
		}
		name, attrs, closing, n := tag(s)
		if n == 0 {
			b.WriteString("&lt;")
			s = s[1:]
			continue
		}
		s = s[n:]
		if dropWhole[name] {
			if closing {
				continue
			}
			end := indexFold(s, "</"+name)
			if end < 0 {
				end = len(s)
			}
			if name == "style" {
				// Without "<" it cannot end the style early. What it may load is up to the browser's rules.
				b.WriteString("<style>" + strings.ReplaceAll(s[:end], "<", " ") + "</style>")
			}
			s = s[end:]
			continue
		}
		switch name {
		case "base":
			if base == "" {
				base = attrs["href"]
			}
			continue
		case "body": // its colours belong to the whole mail
			name = "div"
		}
		if !keepTags[name] {
			continue
		}
		if closing {
			if !single[name] {
				b.WriteString("</" + name + ">")
			}
			continue
		}
		b.WriteString("<" + name)
		put := func(k, v string) { b.WriteString(" " + k + `="` + html.EscapeString(v) + `"`) }
		for _, k := range sorted(attrs) {
			if keepAttrs[k] {
				put(k, attrs[k])
			}
		}
		switch name {
		case "a":
			if u := webLink(base, attrs["href"]); u != "" {
				put("title", u) // the true address, whatever the text says
				if look.Links {
					put("href", u)
					put("target", "_blank")
					put("rel", "noopener noreferrer nofollow")
				}
			}
		case "img":
			src := strings.TrimSpace(attrs["src"])
			switch {
			case len(src) > 4 && strings.EqualFold(src[:4], "cid:"):
				if look.Inline == nil {
					break
				}
				id := src[4:]
				if d, err := url.PathUnescape(id); err == nil {
					id = d
				}
				if d := look.Inline(id); raster.MatchString(d) {
					put("src", d)
				}
			case raster.MatchString(src):
				put("src", src)
			default:
				if u := webLink(base, src); strings.HasPrefix(u, "https://") {
					if far = true; look.Pictures {
						put("src", u)
					}
				}
			}
		}
		b.WriteString(">")
	}
	return b.String(), far
}

func sorted(m map[string]string) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// webLink gives a full address on the web, or "" for everything else, such as javascript:.
func webLink(base, s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	if !u.IsAbs() {
		b, err := url.Parse(base)
		if err != nil || !b.IsAbs() {
			return ""
		}
		u = b.ResolveReference(u)
	}
	if u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return ""
	}
	return u.String()
}

// indexFold finds a lower-case ASCII word in s, whatever its case. It reads s once.
func indexFold(s, word string) int {
	for i := 0; i+len(word) <= len(s); i++ {
		j := strings.IndexByte(s[i:], word[0])
		if j < 0 {
			return -1
		}
		if i += j; i+len(word) <= len(s) && strings.EqualFold(s[i:i+len(word)], word) {
			return i
		}
	}
	return -1
}
