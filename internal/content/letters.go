package content

import (
	"strings"
	"unicode"
)

// Letters from other alphabets that look like Latin ones.
var twins = func() map[rune]rune {
	m := map[rune]rune{}
	for _, p := range []struct{ a, b string }{
		{"аеорсухіјѕһԁԛԝьгкмтвнАВЕКМНОРСТУХІЈЅ", "aeopcyxijshdqwbrkmtbhabekmhopctyxijs"},
		{"αορνικυτηωχεβγΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "aopvikuthwxebyabezhikmnoptyx"},
		{"ıłøđßæœɡɩʟ", "ilodbaogil"},
		{"àáâãäåāăąçćčèéêëēęěìíîïīñńňòóôõöőùúûüūůűýÿžźżšśř", "aaaaaaaaaccceeeeeeeiiiiinnnoooooouuuuuuuyyzzzssr"},
	} {
		b := []rune(p.b)
		for i, r := range []rune(p.a) {
			m[r] = b[i]
		}
	}
	return m
}()

// invisibleRune: characters that take no space, used to cut words into pieces.
func invisibleRune(r rune) bool {
	return r == 0xad || r == 0x34f || r == 0x61c || r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x206f || r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0000 && r <= 0xe01ef
}

// plain turns decorated and full-width letters into ordinary ones.
func plain(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r >= 0x1d400 && r < 0x1d6a4: // mathematical alphabets: A-Z a-z, 13 times
		if n := (r - 0x1d400) % 52; n < 26 {
			return 'a' + n
		} else {
			return 'a' + n - 26
		}
	case r >= 0x1d7ce && r <= 0x1d7ff:
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24e9: // circled
		return 'a' + (r-0x24b6)%26
	}
	return unicode.ToLower(r)
}

// skeleton reduces a name to its look, so that paypa1, pаypal and paypal become equal.
func skeleton(s string) string {
	var b strings.Builder
	for _, r := range s {
		if invisibleRune(r) || unicode.Is(unicode.Mn, r) {
			continue
		}
		if t, ok := twins[r]; ok {
			r = t
		}
		switch r = plain(r); r {
		case '0':
			r = 'o'
		case '1', '|':
			r = 'l'
		case '3':
			r = 'e'
		case '5':
			r = 's'
		}
		b.WriteRune(r)
	}
	return strings.NewReplacer("rn", "m", "vv", "w").Replace(b.String())
}

// near reports whether one typing mistake separates a and b.
func near(a, b string) bool {
	if a == b {
		return true
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(b)-len(a) > 1 {
		return false
	}
	i := 0
	for i < len(a) && a[i] == b[i] {
		i++
	}
	if len(a) < len(b) {
		return a[i:] == b[i+1:]
	}
	return a[i+1:] == b[i+1:] || i+1 < len(a) && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
}

// toUnicode decodes names such as xn--pypal-4ve.com (RFC 3492), which hide what they show.
func toUnicode(host string) string {
	l := strings.Split(host, ".")
	for i, s := range l {
		if strings.HasPrefix(s, "xn--") {
			if d, ok := punycode(s[4:]); ok {
				l[i] = d
			}
		}
	}
	return strings.Join(l, ".")
}

func punycode(s string) (string, bool) {
	var out []rune
	if i := strings.LastIndexByte(s, '-'); i > 0 {
		out, s = []rune(s[:i]), s[i+1:]
	}
	if len(s) > 63 {
		return "", false
	}
	n, i, bias := 128, 0, 72
	for first := true; s != ""; first = false {
		old, w := i, 1
		for k := 36; ; k += 36 {
			if s == "" {
				return "", false
			}
			d := 0
			switch c := s[0]; {
			case c >= 'a' && c <= 'z':
				d = int(c - 'a')
			case c >= '0' && c <= '9':
				d = int(c-'0') + 26
			default:
				return "", false
			}
			s = s[1:]
			if i += d * w; i > 1<<31 || w > 1<<31 {
				return "", false
			}
			t := min(max(k-bias, 1), 26)
			if d < t {
				break
			}
			w *= 36 - t
		}
		size := len(out) + 1
		delta := (i - old) / 2
		if first {
			delta = (i - old) / 700
		}
		delta += delta / size
		k := 0
		for ; delta > 455; k += 36 {
			delta /= 35
		}
		bias = k + 36*delta/(delta+38)
		n += i / size
		i %= size
		if n > unicode.MaxRune {
			return "", false
		}
		out = append(out[:i], append([]rune{rune(n)}, out[i:]...)...)
		i++
	}
	return string(out), true
}
