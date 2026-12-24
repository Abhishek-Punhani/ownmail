package main

import (
	"fmt"
	"math/rand/v2"
	"strings"

	"ownmail/internal/content"
	"ownmail/internal/learn"
)

func teach(ms []mailItem, share float64) *learn.Model {
	m := learn.Train(lessons(pick(ms, func(m mailItem) bool { return fold(m) > 1 })), 8, 1)
	m.Threshold = threshold(m, pick(ms, func(m mailItem) bool { return fold(m) == 1 }), share)
	return m
}

func rate(m *learn.Model, ms []mailItem, change func([]string) []string) float64 {
	n := 0
	for _, x := range ms {
		if p, _ := m.Score(change(x.words)); p > m.Threshold {
			n++
		}
	}
	return 100 * float64(n) / float64(len(ms))
}

func same(w []string) []string { return w }

// corrections: a model that never saw newsletters is corrected by its user, one by one.
func corrections(ms []mailItem, share float64) string {
	isNews := func(m mailItem) bool { return strings.HasPrefix(m.source, "newsletters") }
	known := pick(ms, func(m mailItem) bool { return !isNews(m) && !strings.HasPrefix(m.source, "reworded") })
	news := pick(ms, isNews)
	bad := pick(known, func(m mailItem) bool { return m.bad && fold(m) == 0 })
	m := teach(known, share)
	rand.New(rand.NewPCG(1, 2)).Shuffle(len(news), func(i, j int) { news[i], news[j] = news[j], news[i] })
	exam := news[100:]
	s := "\nG. Learning from the user: newsletters, never seen before\n"
	for i := 0; i <= 100; i++ {
		if i == 0 || i == 10 || i == 25 || i == 50 || i == 100 {
			s += fmt.Sprintf("  after reading %3d: %5.1f%% of %d other newsletters marked, %5.1f%% of %d unwanted mails caught\n",
				i, rate(m, exam, same), len(exam), rate(m, bad, same), len(bad))
		}
		if i < 100 {
			if p, _ := m.Score(news[i].words); p > m.Threshold { // the user only corrects mistakes
				m.Correct(news[i].words, false)
			}
		}
	}
	return s
}

// attacks changes caught phishing the way a sender would.
func attacks(ms []mailItem, share float64) string {
	m := teach(pick(ms, func(m mailItem) bool { return !strings.HasPrefix(m.source, "reworded") }), share)
	caught := pick(ms, func(x mailItem) bool {
		p, _ := m.Score(x.words)
		return x.bad && fold(x) == 0 && !strings.HasPrefix(x.source, "reworded") && p > m.Threshold
	})
	var good []string
	for _, x := range ms {
		if x.source == "good 2002" && fold(x) > 1 && len(good) < 50000 {
			good = append(good, x.words...)
		}
	}
	rnd := rand.New(rand.NewPCG(3, 4))
	some := func(n int) []string { i := rnd.IntN(len(good) - n); return good[i : i+n] }
	join := func(a, b []string) []string { return append(append([]string{}, a...), b...) }
	disguise := func(f func(string) string) func([]string) []string {
		return func(w []string) []string { return content.Words(f(strings.Join(w, " "))) }
	}
	s := fmt.Sprintf("\nH. Attacks on %d unwanted mails that were caught before\n", len(caught))
	for _, a := range []struct {
		name string
		f    func([]string) []string
	}{
		{"600 harmless words below", func(w []string) []string { return join(w, some(600)) }},
		{"600 harmless words above", func(w []string) []string { return join(some(600), w) }},
		{"foreign letters that look the same", disguise(strings.NewReplacer("a", "а", "e", "е", "o", "о", "c", "с", "p", "р").Replace)},
		{"invisible letters inside words", disguise(strings.NewReplacer("a", "a\u200b", "e", "e\u00ad").Replace)},
		{"digits for letters", disguise(strings.NewReplacer("o", "0", "e", "3", "l", "1").Replace)},
		{"one harmless word after every word", func(w []string) []string {
			var o []string
			g := some(len(w))
			for i := range w {
				o = append(o, w[i], g[i])
			}
			return o
		}},
		{"every third word left out", func(w []string) []string {
			var o []string
			for i := range w {
				if i%3 != 2 {
					o = append(o, w[i])
				}
			}
			return o
		}},
	} {
		s += fmt.Sprintf("  %-36s %5.1f%% still caught\n", a.name, rate(m, caught, a.f))
	}
	return s
}
