package outbox

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime"
	"net/mail"
	"strings"
	"time"
)

// AddRaw accepts a mail that a mail app has written itself. own tells whether an address
// belongs to the mailbox: a stolen phone must not write as somebody else.
func (q *Queue) AddRaw(msg []byte, rcpts []string, own func(addr string) bool, by Who) (*Item, error) {
	if q.Way() == nil {
		return nil, ErrOff
	}
	if len(rcpts) == 0 || len(rcpts) > maxRcpts {
		return nil, ErrInput(fmt.Sprintf("a mail needs 1 to %d recipients", maxRcpts))
	}
	seen := map[string]bool{}
	var to []string
	for _, r := range rcpts {
		a, err := parse(r)
		if err != nil {
			return nil, err
		}
		if k := strings.ToLower(a.Address); !seen[k] {
			seen[k] = true
			to = append(to, a.Address)
		}
	}
	head, body, ok := bytes.Cut(msg, []byte("\r\n\r\n"))
	if !ok {
		return nil, ErrInput("the mail has no empty line after its header")
	}
	n := 0
	for _, c := range msg { // we would have to rewrite these, and other servers refuse them
		if n++; c == '\n' {
			n = 0
		}
		if c == 0 || c > 0x7e || n > 1000 {
			return nil, ErrInput("the mail has lines that are too long or not encoded")
		}
	}
	h := sha256.Sum256(append([]byte(strings.Join(to, "\n")+"\n\n"), msg...))
	now := time.Now()
	var rnd [10]byte
	rand.Read(rnd[:])
	i := &Item{ID: now.UTC().Format(stampForm) + "-" + hex.EncodeToString(rnd[:]), Created: now, Sum: hex.EncodeToString(h[:])}

	var out bytes.Buffer
	froms, date := 0, false
	drop := false
	lines := strings.Split(string(head), "\r\n")
	for k := 0; k < len(lines); k++ {
		if l := lines[k]; l != "" && (l[0] == ' ' || l[0] == '\t') {
			if k == 0 {
				return nil, ErrInput("the header is broken")
			}
			if !drop {
				out.WriteString(l + "\r\n")
			}
			continue
		}
		name, value, ok := strings.Cut(lines[k], ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, ErrInput("the header is broken")
		}
		for j := k + 1; j < len(lines) && lines[j] != "" && (lines[j][0] == ' ' || lines[j][0] == '\t'); j++ {
			value += lines[j]
		}
		value = strings.TrimSpace(value)
		name = strings.ToLower(name)
		// Bcc would show hidden recipients to the others. The rest only a server may say.
		drop = name == "bcc" || name == "return-path" || name == "authentication-results" || name == "received" || strings.HasPrefix(name, "x-ownmail-")
		switch name {
		case "from", "sender":
			l, err := mail.ParseAddressList(value)
			if err != nil || len(l) != 1 || !own(l[0].Address) {
				return nil, ErrInput("the sender must be the address of your mailbox")
			}
			if name == "from" {
				froms++
				i.From = l[0].Address
			}
		case "subject":
			if d, err := new(mime.WordDecoder).DecodeHeader(value); err == nil {
				value = d
			}
			i.Subject = value
		case "message-id":
			i.MessageID = value
		case "date":
			date = true
		}
		if !drop {
			out.WriteString(lines[k] + "\r\n")
		}
	}
	if froms != 1 {
		return nil, ErrInput("the mail needs exactly one From line")
	}
	if !date {
		out.WriteString("Date: " + now.Format("Mon, 02 Jan 2006 15:04:05 -0700") + "\r\n")
	}
	idem := ""
	if i.MessageID == "" {
		i.MessageID = "<" + i.ID + "@" + q.Host + ">"
		out.WriteString("Message-ID: " + i.MessageID + "\r\n")
	} else {
		idem = "same text " + i.Sum // the phone did not hear our "250" and sends it again
	}
	out.WriteString("\r\n")
	out.Write(body)
	return q.put(i, out.Bytes(), to, by, idem)
}
