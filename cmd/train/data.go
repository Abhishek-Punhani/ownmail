package main

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"ownmail/internal/content"
	"ownmail/internal/learn"
)

type mailItem struct {
	source string
	bad    bool
	msg    *content.Message // nil for sources that hold only text
	words  []string
}

// Names of the people who collected the mail, and marks left by their tools. A model would
// happily learn "mail to Jose is phishing".
var traces = regexp.MustCompile(`(?i)\b(jose|nazario|monkey|spamassassin|taint|sa-?talk|jm|netnoteinc|zzzz|yyyy)\b|(?m)^(URL|Date):.*$|\(date\) not supplied`)

// Placeholders of the AI-written mails, such as <<link>> and [Company Name].
var blanks = regexp.MustCompile(`<+[^<>]{0,60}>+|\[[^\]]{0,60}\]|\{+[^{}]{0,60}\}+|\([^()]{0,20}(?i:link|url)\)`)

func item(source string, bad bool, raw []byte) mailItem {
	m := content.Read(bytes.NewReader(raw))
	return mailItem{source, bad, m, content.Words(traces.ReplaceAllString(m.Subject+"\n"+m.Text, " "))}
}

func load(dir string) (out []mailItem, err error) {
	for _, f := range []struct {
		name string
		bad  bool
	}{{"20030228_easy_ham", false}, {"20030228_easy_ham_2", false}, {"20030228_hard_ham", false}, {"20030228_spam", true}, {"20050311_spam_2", true}} {
		h, err := os.Open(filepath.Join(dir, "sa", f.name+".tar.bz2"))
		if err != nil {
			return nil, err
		}
		defer h.Close()
		src := "good 2002"
		if f.bad {
			src = "spam 2002-05"
		} else if strings.Contains(f.name, "hard") {
			src = "newsletters 2002"
		}
		for t := tar.NewReader(bzip2.NewReader(h)); ; {
			e, err := t.Next()
			if err == io.EOF {
				break
			} else if err != nil {
				return nil, err
			}
			if e.Typeflag != tar.TypeReg || strings.HasSuffix(e.Name, "cmds") {
				continue
			}
			raw, err := io.ReadAll(io.LimitReader(t, 4<<20))
			if err != nil {
				return nil, err
			}
			if bytes.HasPrefix(raw, []byte("From ")) { // the mailbox line of old Unix systems
				_, raw, _ = bytes.Cut(raw, []byte("\n"))
			}
			out = append(out, item(src, f.bad, raw))
		}
	}
	for _, y := range []string{"2022", "2023", "2024", "2025"} {
		b, err := os.ReadFile(filepath.Join(dir, "nazario", "phishing-"+y+".mbox"))
		if err != nil {
			return nil, err
		}
		for _, raw := range bytes.Split(append([]byte("\n"), b...), []byte("\nFrom ")) {
			_, raw, _ = bytes.Cut(raw, []byte("\n"))
			if len(raw) > 0 && !bytes.Contains(raw[:min(len(raw), 2000)], []byte("FOLDER INTERNAL DATA")) {
				out = append(out, item("phishing "+y, true, raw))
			}
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "ephish", "ephishLLM.json"))
	if err != nil {
		return nil, err
	}
	var ai []struct {
		Subject, Body, Language string
		Type                    int
	}
	if err := json.Unmarshal(b, &ai); err != nil {
		return nil, err
	}
	for _, e := range ai {
		src := "AI good"
		if e.Type == 1 {
			src = "AI phishing"
		}
		out = append(out, mailItem{src, e.Type == 1, nil, content.Words(blanks.ReplaceAllString(e.Subject+"\n"+e.Body, " "))})
	}
	c, err := os.Open(filepath.Join(dir, "iwspa", "adversarial.csv"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	r := csv.NewReader(c)
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	for _, e := range rows[1:] {
		src := "reworded good"
		if e[1] == "1" {
			src = "reworded attack"
		}
		out = append(out, mailItem{src, e[1] == "1", nil, content.Words(e[0])})
	}
	return out, nil
}

// unique drops copies: a campaign sends the same text again and again, and a copy in both
// the lessons and the exam makes the result look better than it is.
func unique(in []mailItem) (out []mailItem) {
	seen := map[string]bool{}
	for _, m := range in {
		if len(m.words) < 3 {
			continue
		}
		k := strings.Join(m.words[:min(len(m.words), 25)], " ")
		if !seen[k] {
			seen[k] = true
			out = append(out, m)
		}
	}
	return out
}

// lessons cuts long mails into the same pieces that are used for scoring.
func lessons(ms []mailItem) (ex []learn.Example) {
	n := map[bool]float64{}
	for _, m := range ms {
		n[m.bad]++
	}
	for _, m := range ms {
		w := m.words[:min(len(m.words), 150)]
		ex = append(ex, learn.Example{Features: learn.Features(w), Bad: m.bad, Weight: float64(len(ms)) / (2 * n[m.bad])})
	}
	return ex
}
