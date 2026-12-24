package learn

import (
	"bytes"
	"strings"
	"testing"
)

func TestLearnsAndKeeps(t *testing.T) {
	var ex []Example
	for i := range 200 {
		w := "please pay the prize money now"
		if i%2 == 0 {
			w = "see you at lunch on friday"
		}
		ex = append(ex, Example{Features(strings.Fields(w)), i%2 == 1, 1})
	}
	m := Train(ex, 5, 1)
	bad, _ := m.Score(strings.Fields("pay the prize"))
	good, _ := m.Score(strings.Fields("lunch on friday"))
	if bad < 0.9 || good > 0.1 {
		t.Error(bad, good)
	}
	var b bytes.Buffer
	m.Save(&b)
	n, err := Load(&b)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := n.Score(strings.Fields("pay the prize")); p != bad {
		t.Error("saving changed the model", p, bad)
	}
}

func TestCorrect(t *testing.T) {
	m := &Model{Threshold: 0.9, W: map[string]float64{"offer": 5}}
	w := strings.Fields("weekly offer from my shop")
	if p, _ := m.Score(w); p <= m.Threshold {
		t.Fatal(p)
	}
	m.Correct(w, false)
	if p, _ := m.Score(w); p > m.Threshold {
		t.Error("still wrong", p)
	}
	if m.W["offer"] != 5 {
		t.Error("the shared model was changed")
	}
}
