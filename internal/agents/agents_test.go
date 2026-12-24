package agents

import "testing"

func TestMeaning(t *testing.T) {
	for text, want := range map[string]string{
		"Sounds good, how much is it?":                   Lead,
		"We’d like to see a demo":                        Lead,
		"No thanks, we already have a supplier":          No,
		"Not interested":                                 No,
		"Interesting offer, but please stop emailing me": Stop,
		"STOP":                                  Stop,
		"Don't contact me again. What a price!": Stop,
		"I am out of the office until Monday":   Away,
		"Ok":                                    Other,
		"Thanks\n\nOn Mon, 1 Dec 2026 Bot <b@x> wrote:\n> tell me your price": Other,
		"No\n> interested? unsubscribe":                                       Other,
		"We stop at the bus station":                                          Other,
	} {
		if got := Meaning("Re: x", text); got != want {
			t.Errorf("%q: %s, not %s", text, got, want)
		}
	}
}
