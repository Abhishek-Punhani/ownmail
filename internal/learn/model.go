// Package learn is a small model that learns from examples which words speak for unwanted
// mail. It is a logistic regression: every word has a weight, the weights are added up, and
// the sum becomes a probability.
package learn

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"

	"ownmail/internal/content"
)

// Texts are read in pieces of these lengths. The short one finds a small scam in front of a
// lot of harmless text, the long one sees more context.
var windows = []int{40, 150}

// Features lists what the model looks at: single words and pairs of neighbours, each once.
func Features(words []string) []string {
	seen := make(map[string]bool, 2*len(words))
	var out []string
	add := func(f string) {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for i, w := range words {
		add(w)
		if i > 0 {
			add(words[i-1] + " " + w)
		}
	}
	return out
}

type Example struct {
	Features []string
	Bad      bool
	Weight   float64
}

type Model struct {
	Bias      float64
	Threshold float64
	W         map[string]float64
	Own       map[string]float64 // what one user taught it, on top of W
}

//go:embed model.txt
var trained string

// Default is the model that comes with the program.
func Default() *Model {
	m, err := Load(strings.NewReader(trained))
	if err != nil {
		panic(err) // the file is part of the program
	}
	return m
}

func (m *Model) weight(f string) (float64, bool) {
	w, ok := m.W[f]
	o, ok2 := m.Own[f]
	return w + o, ok || ok2
}

func logit(p float64) float64 { return math.Log(p / (1 - p)) }

// Correct learns from one mail that the user judged. It changes the weights as little as
// possible, but enough that this mail would now be judged right, with some distance to the
// threshold ("passive-aggressive" learning, Crammer and others, 2006).
func (m *Model) Correct(words []string, bad bool) {
	const distance = 1
	if m.Own == nil {
		m.Own = map[string]float64{}
	}
	for range 50 { // after one piece is right, another one may be the worst
		z, piece := m.worst(words)
		fs := Features(piece)
		if len(fs) == 0 || bad && z > logit(m.Threshold) || !bad && z < logit(m.Threshold) {
			return
		}
		for _, f := range fs { // new words count from now on
			if _, ok := m.weight(f); !ok {
				m.Own[f] = 0
			}
		}
		move := logit(m.Threshold) - distance - m.sum(fs)
		if bad {
			move += 2 * distance
		}
		for _, f := range fs {
			m.Own[f] += move / math.Sqrt(float64(len(fs)))
		}
	}
}

func sigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

// sum adds the weights of the known features. Dividing by the square root of their number
// keeps long mails from always getting extreme results.
func (m *Model) sum(fs []string) float64 {
	n, z := 0, 0.0
	for _, f := range fs {
		if w, ok := m.weight(f); ok {
			z += w
			n++
		}
	}
	if n == 0 {
		return m.Bias
	}
	return m.Bias + z/math.Sqrt(float64(n))
}

// Train starts with all weights at zero and goes through the examples again and again. After
// each one it moves the weights a little in the direction that makes the error smaller.
// Words that were already moved a lot are moved less (Adagrad).
func Train(ex []Example, rounds int, seed uint64) *Model {
	const rate, shrink = 0.5, 2e-6
	count := map[string]int{}
	for _, e := range ex {
		for _, f := range e.Features {
			count[f]++
		}
	}
	index := map[string]int32{}
	var names []string
	for _, e := range ex { // in order, so that the same data gives the same model
		for _, f := range e.Features {
			if _, ok := index[f]; !ok && count[f] >= 4 {
				index[f] = int32(len(names))
				names = append(names, f)
			}
		}
	}
	rows := make([][]int32, len(ex))
	for i, e := range ex {
		for _, f := range e.Features {
			if k, ok := index[f]; ok {
				rows[i] = append(rows[i], k)
			}
		}
	}
	w, g := make([]float64, len(names)), make([]float64, len(names))
	bias, gb := 0.0, 0.0
	rnd := rand.New(rand.NewPCG(seed, 1))
	for range rounds {
		for _, i := range rnd.Perm(len(ex)) {
			r := rows[i]
			if len(r) == 0 {
				continue
			}
			x := 1 / math.Sqrt(float64(len(r)))
			z := bias
			for _, k := range r {
				z += w[k] * x
			}
			want := 0.0
			if ex[i].Bad {
				want = 1
			}
			miss := (sigmoid(z) - want) * ex[i].Weight
			for _, k := range r {
				d := miss*x + shrink*w[k]
				g[k] += d * d
				w[k] -= rate * d / math.Sqrt(g[k]+1e-8)
			}
			gb += miss * miss
			bias -= rate * miss / math.Sqrt(gb+1e-8)
		}
	}
	m := &Model{Bias: bias, Threshold: 0.5, W: map[string]float64{}}
	for i, n := range names {
		if math.Abs(w[i]) >= 0.02 {
			m.W[n] = math.Round(w[i]*1000) / 1000
		}
	}
	return m
}

type Reason struct {
	Word   string
	Weight float64
}

// Score gives the probability that a text is unwanted, and the words that spoke for it.
// Long texts are read in overlapping pieces and the worst piece counts. So a scam cannot
// hide behind pages of harmless text.
func (m *Model) Score(words []string) (float64, []Reason) {
	best, piece := m.worst(words)
	var why []Reason
	for _, f := range Features(piece) {
		if w, _ := m.weight(f); w > 0 {
			why = append(why, Reason{f, w})
		}
	}
	slices.SortFunc(why, func(a, b Reason) int { return cmpDesc(a.Weight, b.Weight) })
	return sigmoid(best), why[:min(len(why), 5)]
}

// worst finds the piece that looks most like unwanted mail.
func (m *Model) worst(words []string) (best float64, piece []string) {
	best = math.Inf(-1)
	for _, n := range windows {
		for i := 0; ; i += n / 2 {
			p := words[i:min(i+n, len(words))]
			if z := m.sum(Features(p)); z > best {
				best, piece = z, p
			}
			if i+n >= len(words) {
				break
			}
		}
	}
	return best, piece
}

func cmpDesc(a, b float64) int {
	if a > b {
		return -1
	} else if a < b {
		return 1
	}
	return 0
}

// Text gives the words of a message that the model reads.
func Text(m *content.Message) []string {
	return content.Words(m.Subject + "\n" + m.Text)
}

// Save writes one word per line, so that a person can read what the model learned.
func (m *Model) Save(w io.Writer) error {
	b := bufio.NewWriter(w)
	fmt.Fprintf(b, "ownmail-model 1\nbias %g\nthreshold %g\n", m.Bias, m.Threshold)
	keys := make([]string, 0, len(m.W))
	for k := range m.W {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y string) int {
		if c := cmpDesc(m.W[x], m.W[y]); c != 0 {
			return c
		}
		return strings.Compare(x, y)
	})
	for _, k := range keys {
		fmt.Fprintf(b, "%g\t%s\n", m.W[k], k)
	}
	return b.Flush()
}

func Load(r io.Reader) (*Model, error) {
	m := &Model{W: map[string]float64{}}
	s := bufio.NewScanner(r)
	if !s.Scan() || s.Text() != "ownmail-model 1" {
		return nil, fmt.Errorf("this is not a model file")
	}
	for s.Scan() {
		l := s.Text()
		var err error
		if v, ok := strings.CutPrefix(l, "bias "); ok {
			m.Bias, err = strconv.ParseFloat(v, 64)
		} else if v, ok := strings.CutPrefix(l, "threshold "); ok {
			m.Threshold, err = strconv.ParseFloat(v, 64)
		} else {
			v, k, _ := strings.Cut(l, "\t")
			m.W[k], err = strconv.ParseFloat(v, 64)
		}
		if err != nil {
			return nil, err
		}
	}
	return m, s.Err()
}
