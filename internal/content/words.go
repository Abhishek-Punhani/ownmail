package content

import (
	"regexp"
	"strings"
	"unicode"
)

var addresses = regexp.MustCompile(`(?i)(https?://|www\.)\S+|\S+@\S+|\b[\w-]+(\.[\w-]+)*\.(com|net|org|ru|io|co|uk|de|it|info|biz)\b`)

// Words turns a text into the words a reader would see. Disguises are removed first, so that
// "v1agra", "vi<invisible>agra" and "v i a g r a" are all the same word. Addresses are left
// out (the link checker looks at those) and numbers become "0".
func Words(s string) []string {
	s = visible(addresses.ReplaceAllString(s, " "))
	var out []string
	var letters []string // single letters in a row
	flush := func() {
		if len(letters) >= 4 {
			out = append(out, strings.Join(letters, ""))
		}
		letters = letters[:0]
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.Is(unicode.Mn, r) }) {
		latin, other, digit := false, false, false
		rs := []rune(w)
		for i, r := range rs {
			r = plain(r)
			rs[i] = r
			_, twin := twins[r]
			latin = latin || r >= 'a' && r <= 'z'
			other = other || twin && r >= 0x370
			digit = digit || r >= '0' && r <= '9'
		}
		w = string(rs)
		if latin && (other || digit) {
			w = skeleton(w)
		} else if digit {
			w = "0"
		}
		if n := len([]rune(w)); n == 1 && w != "0" {
			letters = append(letters, w)
			continue
		} else if n > 24 {
			continue
		}
		flush()
		out = append(out, w)
	}
	flush()
	return out
}
