package auth

import (
	"bufio"
	"errors"
	"io"
	"net/mail"
	"strings"
)

const maxHeader = 512 << 10

type field struct {
	name string // as written, before the colon
	raw  string // the whole field with its folds, without the last line break
}

func (f field) is(name string) bool { return strings.EqualFold(f.name, name) }
func (f field) value() string       { return f.raw[len(f.name)+1:] }

var errHeader = errors.New("header section is broken or too long")

// readHeader reads the fields and leaves r at the first byte of the body. The front door
// has already made sure that every line ends in CR LF.
func readHeader(r *bufio.Reader) ([]field, error) {
	var out []field
	size := 0
	for {
		var line []byte
		for { // the limit is checked piece by piece, so an endless line cannot fill memory
			b, err := r.ReadSlice('\n')
			if size += len(b); size > maxHeader {
				return nil, errHeader
			}
			line = append(line, b...)
			if err == nil || err == io.EOF {
				break
			} else if err != bufio.ErrBufferFull {
				return nil, err
			}
		}
		l := strings.TrimSuffix(string(line), "\r\n")
		if l == "" {
			return out, nil // the blank line, or the end of a message without a body
		}
		if l[0] == ' ' || l[0] == '\t' {
			if len(out) == 0 {
				return nil, errHeader
			}
			out[len(out)-1].raw += "\r\n" + l
			continue
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok {
			return nil, errHeader
		}
		out = append(out, field{name, l})
	}
}

// Fields that may occur once. A second copy means that two programs could read two
// different emails out of the same bytes, for example another subject than the signed one.
var single = []string{"From", "Sender", "Reply-To", "To", "Cc", "Subject", "Date", "Message-ID",
	"MIME-Version", "Content-Type", "Content-Transfer-Encoding"}

func duplicate(fs []field) string {
	for _, s := range single {
		n := 0
		for _, f := range fs {
			// "From : x" is not legal, but some mail apps read it as From.
			if strings.EqualFold(strings.TrimRight(f.name, " \t"), s) {
				n++
			}
		}
		if n > 1 {
			return s
		}
	}
	return ""
}

// author finds the domain that the reader sees. bad is set when the header is so unclear
// that different mail apps could show different senders.
func author(fs []field) (domain, bad string) {
	var from []field
	for _, f := range fs {
		if strings.EqualFold(strings.TrimRight(f.name, " \t"), "From") {
			from = append(from, f)
		}
	}
	switch {
	case len(from) == 0:
		return "", "no From line"
	case len(from) > 1:
		return "", "more than one From line"
	case !from[0].is("From"):
		return "", "malformed From line"
	}
	list, err := mail.ParseAddressList(strings.ReplaceAll(from[0].value(), "\r\n", ""))
	if err != nil {
		return "", "" // careless, but not a trick; it counts as unproven
	}
	for _, a := range list {
		d := norm(a.Address[strings.LastIndexByte(a.Address, '@')+1:])
		if domain != "" && d != domain {
			return "", "authors from different domains"
		}
		domain = d
	}
	if !hostName(domain) {
		return "", ""
	}
	return domain, ""
}
