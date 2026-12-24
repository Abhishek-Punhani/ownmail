// Command train teaches the spam model and examines it on mail that it has not seen.
package main

import (
	"flag"
	"fmt"
	"hash/fnv"
	"os"
	"slices"
	"strings"
	"sync"

	"ownmail/internal/content"
	"ownmail/internal/learn"
)

// fold puts every mail into one of ten groups, always the same one.
func fold(m mailItem) int {
	h := fnv.New32a()
	h.Write([]byte(strings.Join(m.words[:min(len(m.words), 25)], " ")))
	return int(h.Sum32() % 10)
}

func pick(ms []mailItem, f func(mailItem) bool) (out []mailItem) {
	for _, m := range ms {
		if f(m) {
			out = append(out, m)
		}
	}
	return out
}

// threshold finds the value that at most the given share of good mail exceeds.
func threshold(m *learn.Model, ms []mailItem, share float64) float64 {
	var s []float64
	for _, x := range ms {
		if !x.bad {
			p, _ := m.Score(x.words)
			s = append(s, p)
		}
	}
	slices.Sort(s)
	return max(0.5, s[len(s)-1-int(share*float64(len(s)))])
}

func report(title string, m *learn.Model, test []mailItem) string {
	type c struct{ n, hit int }
	by := map[string]*c{}
	var order []string
	for _, x := range test {
		if by[x.source] == nil {
			by[x.source] = &c{}
			order = append(order, x.source)
		}
		by[x.source].n++
		if p, _ := m.Score(x.words); p > m.Threshold {
			by[x.source].hit++
		}
	}
	s := fmt.Sprintf("\n%s (threshold %.3f, %d words)\n", title, m.Threshold, len(m.W))
	for _, o := range order {
		s += fmt.Sprintf("  %-18s %5d of %5d marked  %5.1f%%\n", o, by[o].hit, by[o].n, 100*float64(by[o].hit)/float64(by[o].n))
	}
	return s
}

func main() {
	dir := flag.String("data", "training/data", "folder with the downloaded mail")
	out := flag.String("o", "", "write the finished model here")
	links := flag.Bool("links", false, "only show how often each link rule fires")
	share := flag.Float64("share", 0.002, "share of good mail that may be marked, for choosing the threshold")
	flag.Parse()
	all, err := load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *links {
		linkReport(all)
		return
	}
	ms := unique(all)
	fmt.Printf("%d mails, %d after removing copies\n", len(all), len(ms))
	reworded := func(m mailItem) bool { return strings.HasPrefix(m.source, "reworded") }
	exam := func(title string, held func(mailItem) bool) func() string {
		return func() string {
			rest := pick(ms, func(m mailItem) bool { return !held(m) && !reworded(m) })
			m := learn.Train(lessons(pick(rest, func(m mailItem) bool { return fold(m) != 1 })), 8, 1)
			m.Threshold = threshold(m, pick(rest, func(m mailItem) bool { return fold(m) == 1 }), *share)
			return report(title, m, pick(ms, held))
		}
	}
	has := func(p ...string) func(mailItem) bool {
		return func(m mailItem) bool {
			return slices.ContainsFunc(p, func(s string) bool { return strings.HasPrefix(m.source, s) })
		}
	}
	exams := []func() string{
		func() string { return corrections(ms, *share) }, func() string { return attacks(ms, *share) },
		exam("A. Same sources, unseen mails", func(m mailItem) bool { return fold(m) == 0 && !reworded(m) }),
		exam("B. The future: phishing of 2025, never seen", has("phishing 2025")),
		exam("C. Real mail only in the exam: no phishing 2022-25 in the lessons", has("phishing")),
		exam("D. Newsletters of 2002, never seen", has("newsletters")),
		exam("E. AI-written mail, never seen", has("AI")),
		exam("F. Reworded attacks", reworded),
	}
	res := make([]string, len(exams))
	var wg sync.WaitGroup
	for i, e := range exams {
		wg.Go(func() { res[i] = e() })
	}
	wg.Wait()
	fmt.Print(strings.Join(res, ""))
	linkReport(all)
	if *out != "" {
		rest := pick(ms, func(m mailItem) bool { return !reworded(m) })
		m := learn.Train(lessons(pick(rest, func(m mailItem) bool { return fold(m) != 1 })), 8, 1)
		m.Threshold = threshold(m, pick(rest, func(m mailItem) bool { return fold(m) == 1 }), *share)
		f, err := os.Create(*out)
		if err == nil {
			err = m.Save(f)
			f.Close()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func linkReport(ms []mailItem) {
	c := content.NewChecker("example.test")
	n, hits := map[string]int{}, map[string]map[string]int{}
	var order []string
	for _, m := range ms {
		if m.msg == nil {
			continue
		}
		if n[m.source] == 0 {
			order = append(order, m.source)
		}
		n[m.source]++
		seen := map[string]bool{}
		for _, f := range c.Check(m.msg, "") {
			k := []string{"note   ", "warning", "danger "}[f.Level]
			seen["= any "+k] = true
			seen[k+" "+f.Code] = true
		}
		for k := range seen {
			if hits[k] == nil {
				hits[k] = map[string]int{}
			}
			hits[k][m.source]++
		}
	}
	keys := make([]string, 0)
	for k := range hits {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	fmt.Printf("%-32s", "share of mails")
	for _, o := range order {
		fmt.Printf("%18s", o)
	}
	for _, k := range keys {
		fmt.Printf("\n%-32s", k)
		for _, o := range order {
			fmt.Printf("%17.1f%%", 100*float64(hits[k][o])/float64(n[o]))
		}
	}
	fmt.Println()
}
