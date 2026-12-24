package content

import "strings"

var kinds = []struct{ name, words string }{
	{"security", "verification code|security code|login code|one time|new sign|sign in attempt|password reset|reset your password|new device|bestatigungscode|codice di verifica"},
	{"receipts", "your order|order confirmation|your receipt|invoice|payment received|has shipped|your booking|boarding pass|your subscription|rechnung|fattura"},
}

// Kind sorts mail into drawers with simple rules. It says nothing about honesty: a false
// invoice is filed under receipts, too.
func Kind(m *Message, words []string) string {
	start := " " + strings.Join(words[:min(len(words), 60)], " ") + " "
	for _, k := range kinds {
		for w := range strings.SplitSeq(k.words, "|") {
			if strings.Contains(start, " "+w) {
				return k.name
			}
		}
	}
	box, _, _ := strings.Cut(m.From, "@")
	if m.List {
		return "newsletters"
	}
	for _, w := range []string{"noreply", "no-reply", "donotreply", "do-not-reply", "notification", "alert", "newsletter"} {
		if strings.Contains(box, w) {
			return "notices"
		}
	}
	return "people"
}
