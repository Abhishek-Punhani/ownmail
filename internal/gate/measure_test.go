package gate

import (
	"archive/tar"
	"compress/bzip2"
	"os"
	"path/filepath"
	"testing"

	"ownmail/internal/content"
)

// TestOrdinaryMail counts how much normal mail the rule for codes hides. It needs the
// training collections, which are not part of the project.
func TestOrdinaryMail(t *testing.T) {
	if os.Getenv("OWNMAIL_MEASURE") == "" {
		t.Skip("a measurement; run it with OWNMAIL_MEASURE=1")
	}
	files, _ := filepath.Glob("../../training/data/sa/*ham*.bz2")
	if len(files) == 0 {
		t.Skip("no collections")
	}
	all, hidden, broken := 0, 0, 0
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		r := tar.NewReader(bzip2.NewReader(f))
		for {
			h, err := r.Next()
			if err != nil {
				break
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			m := content.Read(r)
			all++
			if holdsSecret(m) {
				hidden++
				if m.Broken || m.Truncated {
					broken++
				}
			}
		}
	}
	t.Logf("%d ordinary mails, %d hidden (%.1f%%), %d of them because they were unreadable", all, hidden, 100*float64(hidden)/float64(all), broken)
}
