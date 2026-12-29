package imap

import (
	"strings"
	"testing"
)

func TestAbout(t *testing.T) {
	for in, want := range map[string]string{"Re: HIII": "hiii", "RE: Fwd: re[2]: Plan  B": "plan b", "Regarding x": "regarding x", "": "", "Re:": ""} {
		if g := about(in); g != want {
			t.Errorf("%q: %q", in, g)
		}
	}
}

func TestLinks(t *testing.T) {
	id, refs := links(parse([]byte("Message-ID: <c@x>\r\nReferences: <a@x>\r\n <b@x>\r\nIn-Reply-To: <b@x>\r\n\r\n")))
	if id != "<c@x>" || strings.Join(refs, "") != "<a@x><b@x>" {
		t.Error(id, refs)
	}
	if _, refs := links(parse([]byte("References: " + strings.Repeat("<a@x> ", 5000) + "\r\n\r\n"))); len(refs) > maxRefs {
		t.Error(len(refs))
	}
}
