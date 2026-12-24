package gate

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"ownmail/internal/content"
)

// A mail with a login code or a reset link opens other accounts. An app that reads it could
// be talked into passing it on, so apps never see such mail. The rule is broad on purpose:
// hiding an ordinary mail is a nuisance, showing a code is a break-in.

var (
	aboutLogin = regexp.MustCompile(`(?i)\b(code|codes|otp|passcode|password|passwort|kennwort|pin|tan|2fa|mfa|token|one[- ]?time|verif\w*|authenti\w*|log[- ]?in|sign[- ]?in|anmeld\w*|einmal\w*|bestätig\w*|código|codigo|contraseña|clave|mot de passe|connexion|codice|senha|wachtwoord|hasło|kod)\b|验证码|認証|コード|кодо?|пароль|ओटीपी|पासवर्ड|رمز`)
	aCode      = regexp.MustCompile(`\d(?:[ .\-–]?\d){3,9}|\b[A-Z0-9]{3,5}-[A-Z0-9]{3,5}\b|\b(?:[A-Z]+\d|\d+[A-Z])[A-Z0-9]{2,}\b`)
	aAction    = regexp.MustCompile(`(?i)reset|verif|confirm|activat|magic|sign[- ]?in|log[- ]?in|password|passwort|recover|unlock|invit|bestätig|zurücksetz|anmeld`)
	longToken  = regexp.MustCompile(`[A-Za-z0-9_\-=.%]{16,}`)
	aURL       = regexp.MustCompile(`(?i)\b(?:https?://|www\.)[^\s<>"']+`)
)

// flat undoes tricks with letters: invisible characters inside a code, and digits from
// other alphabets.
func flat(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r) || r == 0xad || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		case r == 0xa0 || unicode.Is(unicode.Zs, r):
			return ' '
		case r >= 0xff01 && r <= 0xff5e: // wide letters
			return r - 0xfee0
		case r >= 0x1d7ce && r <= 0x1d7ff: // mathematical digits
			return '0' + (r-0x1d7ce)%10
		case r > 0x7f && unicode.Is(unicode.Nd, r): // each alphabet has its ten digits in a row
			n := rune(0)
			for n < 9 && unicode.Is(unicode.Nd, r-n-1) {
				n++
			}
			return '0' + n
		}
		return r
	}, s)
}

func holdsSecret(m *content.Message) bool {
	if m.Truncated || m.Broken { // what could not be read cannot be judged
		return true
	}
	t := flat(m.Subject + "\n" + m.Text + "\n" + m.Hidden + "\n" + strings.Join(m.Files, "\n"))
	subject := flat(m.Subject)
	if near(aURL.ReplaceAllString(t, " "), subject, aboutLogin, aCode) {
		return true
	}
	short := len(t) <= shortMail
	secret := func(link, around string) bool {
		u, err := url.Parse(link)
		if err != nil {
			return true
		}
		return longToken.MatchString(strings.ReplaceAll(u.Path, "/", " ")+" "+strings.ReplaceAll(u.RawQuery, "&", " ")+" "+u.Fragment) &&
			(aAction.MatchString(link+" "+subject+" "+around) || short && aAction.MatchString(t))
	}
	for _, at := range aURL.FindAllStringIndex(t, -1) {
		if secret(t[at[0]:at[1]], t[max(0, at[0]-reach):min(len(t), at[1]+reach)]) {
			return true
		}
	}
	for _, l := range m.Links {
		around := l.Shown
		if i := strings.Index(t, flat(l.Shown)); i >= 0 && l.Shown != "" {
			around = t[max(0, i-reach):min(len(t), i+len(l.Shown)+reach)]
		}
		if secret(l.URL, around) {
			return true
		}
	}
	return false
}

const (
	shortMail = 2000 // login mails are short; there, a word and a code anywhere are enough
	reach     = 250
)

// near tells whether word and code belong together.
func near(t, subject string, word, code *regexp.Regexp) bool {
	if len(t) <= shortMail || word.MatchString(subject) {
		return word.MatchString(t) && code.MatchString(t)
	}
	for _, w := range word.FindAllStringIndex(t, -1) {
		if code.MatchString(t[max(0, w[0]-reach):min(len(t), w[1]+reach)]) {
			return true
		}
	}
	return false
}

// withoutLinks keeps only where a link goes. The rest of an address can be a key to
// something, and an app has no need to open links.
func withoutLinks(s string) string {
	return aURL.ReplaceAllStringFunc(s, func(l string) string {
		if !strings.Contains(l, "://") {
			l = "https://" + l
		}
		u, err := url.Parse(l)
		if err != nil || u.Hostname() == "" {
			return "[link]"
		}
		return "[link to " + u.Hostname() + "]"
	})
}
