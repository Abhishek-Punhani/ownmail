package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/textproto"
	"strings"
	"testing"
)

func read(in string, max int64) (string, string, error) {
	r := bufio.NewReader(strings.NewReader(in))
	var out bytes.Buffer
	err := readData(r, &out, max)
	rest, _ := io.ReadAll(r)
	return out.String(), string(rest), err
}

func TestReadData(t *testing.T) {
	for _, c := range []struct{ in, out, rest string }{
		{"hi\r\n.\r\nQUIT\r\n", "hi\r\n", "QUIT\r\n"},
		{".\r\n", "", ""},
		{"..\r\n.\r\n", ".\r\n", ""},
		{"...a\r\n.\r\n", "..a\r\n", ""},
		{"a.\r\n.\r\n", "a.\r\n", ""},
		{"\r\n\r\n.\r\n", "\r\n\r\n", ""},
	} {
		out, rest, err := read(c.in, 100)
		if out != c.out || rest != c.rest || err != nil {
			t.Errorf("%q gave %q, %q, %v", c.in, out, rest, err)
		}
	}
}

// Every known way to write "the message ends here" wrongly must be refused, not guessed at.
func TestSmuggling(t *testing.T) {
	for _, end := range []string{"\n.\n", "\n.\r\n", "\r\n.\n", "\r.\r", "\r.\r\n", "\r\n.\r", "\r\r\n.\r\n", "\r\n.\r\r\n", "\n\r\n.\r\n", "\r\n\n.\r\n"} {
		in := "hello" + end + "MAIL FROM:<boss@bank.test>\r\n\r\n.\r\n"
		if out, _, err := read(in, 1000); !errors.Is(err, errBareNewline) {
			t.Errorf("%q was accepted: %q, %v", end, out, err)
		}
	}
	if _, _, err := read("hello\r\n.\x00\r\nx\r\n.\r\n", 100); err != nil {
		t.Error("a dot followed by something else is ordinary text", err)
	}
}

func TestTooBig(t *testing.T) {
	_, rest, err := read(strings.Repeat("a", 150)+"\r\n.\r\nRSET\r\n", 100)
	if !errors.Is(err, errTooBig) || rest != "RSET\r\n" {
		t.Error("the conversation must be able to continue", err, rest)
	}
	if _, _, err := read(strings.Repeat("a", 500), 100); err == nil || errors.Is(err, errTooBig) {
		t.Error("an endless message must end the connection", err)
	}
}

// Whatever text a proper client sends must come out unchanged.
func FuzzRoundTrip(f *testing.F) {
	f.Add("a\n.\n..b\n")
	f.Fuzz(func(t *testing.T, text string) {
		text = strings.ReplaceAll(text, "\r", "")
		var b bytes.Buffer
		w := bufio.NewWriter(&b)
		d := textproto.NewWriter(w).DotWriter()
		d.Write([]byte(text))
		d.Close()
		w.WriteString("NEXT")
		w.Flush()
		want := strings.ReplaceAll(text, "\n", "\r\n")
		if !strings.HasSuffix(want, "\r\n") {
			want += "\r\n" // the client completes the last line
		}
		out, rest, err := read(b.String(), 1<<30)
		if err != nil || rest != "NEXT" || (out != want && !(text == "" && strings.TrimSpace(out) == "")) {
			t.Fatalf("%q gave %q, %q, %v", want, out, rest, err)
		}
	})
}

// Whatever a stranger sends: no crash, and nothing accepted with a broken line ending.
func FuzzHostile(f *testing.F) {
	f.Add("a\r\n.\n.\r\n.\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		out, _, err := read(in, 1000)
		if err == nil {
			if len(out) > 1000 || strings.ContainsAny(strings.ReplaceAll(out, "\r\n", ""), "\r\n") {
				t.Fatalf("accepted %q as %q", in, out)
			}
			if end := strings.Index("\r\n"+in, "\r\n.\r\n"); end < 0 || strings.Contains(out, "\r\n.\r\n") && !strings.Contains(in, "\r\n..") {
				t.Fatalf("end not where it should be: %q", in)
			}
		}
		if a, _, err := parsePath(in); err == nil && strings.ContainsAny(a, "\r\n<> \x00") {
			t.Fatalf("address %q", a)
		}
	})
}
