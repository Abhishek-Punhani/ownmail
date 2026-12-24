package content

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

// readHTML is a small, forgiving reader. It keeps three things apart: visible text, hidden
// text and links. It draws nothing and loads nothing.
func (m *Message) readHTML(s string) {
	var text, hidden, shown strings.Builder
	href, inLink, base := "", false, ""
	// Short links such as "/login" count from the page's <base>.
	full := func(u string) string {
		if b, err := url.Parse(base); err == nil && base != "" {
			if r, err := b.Parse(strings.TrimSpace(u)); err == nil {
				return r.String()
			}
		}
		return u
	}
	type box struct {
		name string
		hide bool
	}
	var stack []box
	hiding := 0
	put := func(t string) {
		if hiding > 0 {
			hidden.WriteString(t)
			return
		}
		text.WriteString(t)
		if inLink {
			shown.WriteString(t)
		}
	}
	endLink := func() {
		if inLink && len(m.Links) < maxLinks {
			m.Links = append(m.Links, Link{strings.Join(strings.Fields(shown.String()), " "), full(href)})
		}
		inLink = false
		shown.Reset()
	}
	for s != "" {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			put(html.UnescapeString(s))
			break
		}
		put(html.UnescapeString(s[:i]))
		s = s[i:]
		if strings.HasPrefix(s, "<!--") {
			end := strings.Index(s, "-->")
			if end < 0 {
				break
			}
			s = s[end+3:]
			continue
		}
		name, attrs, closing, n := tag(s)
		if n == 0 { // a lone "<"
			put("<")
			s = s[1:]
			continue
		}
		s = s[n:]
		switch name {
		case "script", "style", "title", "template", "noscript":
			if !closing {
				end := strings.Index(strings.ToLower(s), "</"+name)
				if end < 0 {
					s = ""
				} else {
					s = s[end:]
				}
			}
			continue
		case "a", "area":
			endLink()
			if u, ok := attrs["href"]; ok && !closing {
				href, inLink = u, name == "a"
				if name == "area" {
					m.Links = append(m.Links, Link{attrs["alt"], full(u)})
				}
			}
		case "img":
			if a := attrs["alt"]; a != "" && inLink {
				put(" " + a + " ")
			}
			continue
		case "form":
			if !closing {
				m.Form = true
				if u := attrs["action"]; u != "" && len(m.Links) < maxLinks {
					m.Links = append(m.Links, Link{"(form)", full(u)})
				}
			}
		case "br", "hr", "meta", "link", "input", "base", "col", "wbr":
			if name == "base" && base == "" {
				base = attrs["href"]
			}
			if name != "wbr" {
				put("\n")
			}
			continue
		case "p", "div", "td", "th", "tr", "li", "h1", "h2", "h3", "h4", "table":
			put("\n")
		}
		if closing {
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].name == name {
					for _, b := range stack[i:] {
						if b.hide {
							hiding--
						}
					}
					stack = stack[:i]
					break
				}
			}
		} else if len(stack) < 1000 {
			_, attr := attrs["hidden"]
			hide := attr || invisible.MatchString(attrs["style"])
			if hide {
				hiding++
			}
			stack = append(stack, box{name, hide})
		}
	}
	endLink()
	m.Text += text.String() + "\n"
	m.Hidden += hidden.String()
	m.bareLinks(text.String())
}

var invisible = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](\.\d+)?(px|pt|em|%)?\s*(;|!|$)|opacity\s*:\s*0(\.0+)?\s*(;|!|$)|max-height\s*:\s*0`)

// tag reads one tag at the start of s and returns its length, or 0 if it is none.
func tag(s string) (name string, attrs map[string]string, closing bool, n int) {
	i := 1
	if i < len(s) && s[i] == '/' {
		closing = true
		i++
	}
	start := i
	for i < len(s) && (s[i]|32 >= 'a' && s[i]|32 <= 'z' || s[i] >= '0' && s[i] <= '9' || s[i] == '!' || s[i] == '?' || s[i] == ':') {
		i++
	}
	if i == start {
		return "", nil, false, 0
	}
	name = strings.ToLower(s[start:i])
	attrs = map[string]string{}
	for i < len(s) {
		for i < len(s) && (s[i] <= ' ' || s[i] == '/') {
			i++
		}
		if i >= len(s) || s[i] == '>' {
			break
		}
		k := i
		for i < len(s) && s[i] > ' ' && s[i] != '=' && s[i] != '>' && s[i] != '/' {
			i++
		}
		key := strings.ToLower(s[k:i])
		if i == k { // a stray "="
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] <= ' ' {
			j++
		}
		val := ""
		if j < len(s) && s[j] == '=' {
			j++
			for j < len(s) && s[j] <= ' ' {
				j++
			}
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				end := strings.IndexByte(s[j+1:], s[j])
				if end < 0 {
					end = len(s) - j - 1
				}
				val = s[j+1 : j+1+end]
				j = min(j+end+2, len(s))
			} else {
				v := j
				for j < len(s) && s[j] > ' ' && s[j] != '>' {
					j++
				}
				val = s[v:j]
			}
			i = j
		}
		if _, twice := attrs[key]; !twice { // browsers use the first
			attrs[key] = html.UnescapeString(val)
		}
	}
	return name, attrs, closing, min(i+1, len(s))
}

var bare = regexp.MustCompile(`(?i)\b(https?://|www\.)[^\s<>"'\x{00a0}]+`)

// bareLinks finds addresses in plain text, which most mail apps make clickable.
func (m *Message) bareLinks(s string) {
	have := map[string]bool{}
	for _, l := range m.Links {
		have[l.Shown] = true
	}
	for _, u := range bare.FindAllString(s, maxLinks) {
		u = strings.TrimRight(u, ".,;:!?)]}*")
		if !have[u] && len(m.Links) < maxLinks {
			m.Links = append(m.Links, Link{u, u})
			have[u] = true
		}
	}
}
