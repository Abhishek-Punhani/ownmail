// Package smtp is the front door: it speaks SMTP with strangers and trusts none of them.
package smtp

import (
	"bufio"
	"errors"
	"io"
	"net"
	"time"
)

const maxLine = 1024 // RFC 5321 asks for 512; parameters may add to that

var (
	errLineTooLong = errors.New("line too long")
	errBareNewline = errors.New("line ending is not CR LF")
	errTooBig      = errors.New("message too big")
)

// clockConn gives every read a deadline: at most idle from now, and never past end. The
// second limit stops a caller who sends one byte a minute to stay forever.
type clockConn struct {
	net.Conn
	idle time.Duration
	end  time.Time
}

func (c *clockConn) deadline() time.Time {
	if t := time.Now().Add(c.idle); t.Before(c.end) {
		return t
	}
	return c.end
}

func (c *clockConn) Read(p []byte) (int, error) {
	c.Conn.SetReadDeadline(c.deadline())
	return c.Conn.Read(p)
}

func (c *clockConn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(c.deadline())
	return c.Conn.Write(p)
}

// readLine reads one command. Only CR LF ends a line. Servers that accept a lone LF or CR
// can disagree with others about where a message ends; that is what SMTP smuggling uses.
func readLine(r *bufio.Reader) (string, error) {
	var line []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		switch b {
		case '\n':
			return "", errBareNewline
		case '\r':
			if b, err = r.ReadByte(); err != nil {
				return "", err
			}
			if b != '\n' {
				return "", errBareNewline
			}
			return string(line), nil
		}
		if len(line) == maxLine {
			return "", errLineTooLong
		}
		line = append(line, b)
	}
}

// readData copies a message to w until the line that holds only a dot. A line that really
// starts with a dot arrives with a second one in front, which is removed here.
//
// After errTooBig the message was read to its end and the conversation can go on. After any
// other error nobody knows where the message ends, so the connection must be closed.
func readData(r *bufio.Reader, w io.Writer, max int64) error {
	const (
		lineStart = iota
		inLine
		afterCR
		afterDot
		afterDotCR
	)
	state, size, tooBig := lineStart, int64(0), false
	out := bufio.NewWriterSize(w, 32<<10)
	put := func(p ...byte) error {
		size += int64(len(p))
		if size > max {
			tooBig = true
			if size > 4*max {
				return errors.New("far more data than allowed")
			}
			return nil
		}
		_, err := out.Write(p)
		return err
	}
	for {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		switch state {
		case afterCR:
			if b != '\n' {
				return errBareNewline
			}
			err, state = put('\r', '\n'), lineStart
		case afterDotCR:
			if b != '\n' {
				return errBareNewline
			}
			if tooBig {
				return errTooBig
			}
			return out.Flush()
		default:
			switch {
			case b == '\n':
				return errBareNewline
			case b == '\r' && state == afterDot:
				state = afterDotCR
			case b == '\r':
				state = afterCR
			case b == '.' && state == lineStart:
				state = afterDot
			default:
				err, state = put(b), inLine
			}
		}
		if err != nil {
			return err
		}
	}
}
