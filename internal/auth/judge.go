package auth

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"ownmail/internal/smtp"
)

// Judge runs all checks for one message and decides what happens to it.
type Judge struct {
	Host    string // our name, for the report
	DNS     DNS
	Timeout time.Duration
	Now     func() time.Time
}

func (j *Judge) Judge(ctx context.Context, e smtp.Envelope, msg io.Reader) (smtp.Judgement, error) {
	if j.Timeout == 0 {
		j.Timeout = 25 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, j.Timeout)
	defer cancel()
	now := time.Now()
	if j.Now != nil {
		now = j.Now()
	}
	r := bufio.NewReaderSize(msg, 32<<10)
	fs, err := readHeader(r)
	if err == errHeader {
		return smtp.Judgement{Refuse: "550 5.6.0 The header of this mail is broken"}, nil
	} else if err != nil {
		return smtp.Judgement{}, err
	}
	from, bad := author(fs)
	if bad != "" {
		return smtp.Judgement{Refuse: "550 5.7.1 Cannot tell who wrote this: " + bad}, nil
	}
	ip, err := netip.ParseAddr(e.ClientIP)
	if err != nil {
		return smtp.Judgement{}, err
	}
	sr, sd := CheckSPF(ctx, j.DNS, ip, e.From, e.Helo)
	sigs, err := CheckDKIM(ctx, j.DNS, fs, r, now)
	if err != nil {
		return smtp.Judgement{}, err
	}
	var proofs []proof
	uncertain := sr == TempError
	for _, s := range sigs {
		if s.Result == Pass {
			proofs = append(proofs, proof{s.Domain, "signature"})
		}
		uncertain = uncertain || s.Result == TempError
	}
	if sr == Pass {
		proofs = append(proofs, proof{sd, "spf"})
	}
	d := dmarc{result: None}
	if from != "" {
		d = checkDMARC(ctx, j.DNS, from, proofs)
	}

	res := []string{"spf=" + sr}
	if hostName(sd) {
		res[0] += " smtp.mailfrom=" + sd
	}
	for _, s := range sigs {
		x := "dkim=" + s.Result
		if s.Why != "" {
			x += " (" + s.Why + ")" // only our own words
		}
		if s.Domain != "" {
			x += " header.d=" + s.Domain
		}
		if s.Selector != "" {
			x += " header.s=" + s.Selector
		}
		res = append(res, x)
	}
	if len(sigs) == 0 {
		res = append(res, "dkim=none")
	}
	x := "dmarc=" + d.result
	if d.policy != "" {
		x += " (the owner asks for " + d.policy + ")"
	}
	if from != "" {
		x += " header.from=" + from
	}
	res = append(res, x)

	out := smtp.Judgement{}
	strict := d.policy == "quarantine" || d.policy == "reject"
	switch {
	case from == "":
		out.Suspicious, out.Note = true, "suspicious: the From line cannot be read"
	case d.by != "":
		out.Verified = from
		out.Note = fmt.Sprintf("verified %s by %s", from, map[string]string{"spf": "network", "signature": "signature"}[d.by])
	case d.result == TempError, strict && uncertain:
		// "I could not ask" is not "no". The sender keeps the mail and tries again.
		return smtp.Judgement{Refuse: "451 4.7.0 Cannot check the sender now, try again later", Note: strings.Join(res, "; ")}, nil
	case strict:
		// RFC 9989, 7.4: not refused, even for p=reject, because honest mailing lists
		// fail this check too.
		out.Suspicious, out.Note = true, "suspicious: "+from+" says that its real mail passes this check"
	default:
		out.Note = "unproven " + from
	}
	out.Header = "Authentication-Results: " + j.Host + ";\r\n\t" + strings.Join(res, ";\r\n\t") + "\r\nX-Ownmail-Sender: " + out.Note + "\r\n"
	return out, nil
}
