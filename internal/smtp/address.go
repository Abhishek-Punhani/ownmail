package smtp

import (
	"errors"
	"strconv"
	"strings"
)

var errSyntax = errors.New("syntax")

// parsePath reads "<user@domain> PARAMS". An empty address is allowed for senders: bounces
// use it, so that a bounce can never cause another bounce.
func parsePath(s string) (addr string, params []string, err error) {
	s = strings.TrimLeft(s, " ")
	end := strings.IndexByte(s, '>')
	if !strings.HasPrefix(s, "<") || end < 0 {
		return "", nil, errSyntax
	}
	addr, rest := s[1:end], s[end+1:]
	if rest != "" && rest[0] != ' ' {
		return "", nil, errSyntax
	}
	if addr != "" && !strings.EqualFold(addr, "postmaster") && !validAddress(addr) {
		return "", nil, errSyntax
	}
	return addr, strings.Fields(rest), nil
}

// validAddress accepts the plain form that real mail uses. Quoted names, comments and
// routes are legal in old standards, rare in practice, and a favourite of attackers.
func validAddress(a string) bool {
	at := strings.LastIndexByte(a, '@')
	return at > 0 && at <= 64 && len(a) <= 254 && validLocal(a[:at]) && validDomain(a[at+1:])
}

func validLocal(s string) bool {
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && !strings.ContainsRune(".!#$%&'*+-/=?^_`{|}~", rune(c)) {
			return false
		}
	}
	return s != ""
}

func validDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			if !alnum(l[i]) && l[i] != '-' {
				return false
			}
		}
	}
	return true
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// checkMailParams returns the size that the sender announces, or 0.
func checkMailParams(params []string) (size int64, ok bool) {
	for _, p := range params {
		k, v, _ := strings.Cut(strings.ToUpper(p), "=")
		switch k {
		case "SIZE":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return 0, false
			}
			size = n
		case "BODY":
			if v != "7BIT" && v != "8BITMIME" {
				return 0, false
			}
		default:
			return 0, false
		}
	}
	return size, true
}

// ValidAddress reports whether a is a plain user@domain address.
func ValidAddress(a string) bool { return validAddress(a) }

// ValidDomain reports whether d is a plain domain name.
func ValidDomain(d string) bool { return validDomain(d) }
