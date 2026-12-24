package auth

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Signer puts our seal (DKIM) on mail that we send. It is the other side of CheckDKIM.
type Signer struct {
	Domain, Selector string
	key              *rsa.PrivateKey
}

// NewSignerKey makes a key. RSA, because many receivers cannot check anything newer yet.
func NewSignerKey() ([]byte, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS1PrivateKey(k), nil
}

func NewSigner(domain, selector string, key []byte) (*Signer, error) {
	k, err := x509.ParsePKCS1PrivateKey(key)
	if err != nil {
		return nil, errors.New("the signing key is damaged")
	}
	return &Signer{norm(domain), selector, k}, nil
}

// Record is what the world needs to check the seal: the public key, for DNS.
func (s *Signer) Record() (name, value string, err error) {
	der, err := x509.MarshalPKIXPublicKey(&s.key.PublicKey)
	return s.Selector + "._domainkey." + s.Domain, "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), err
}

// These fields are sealed. Each is named once more than it occurs: that seals its absence,
// so nobody can add a second Subject later.
var sealed = []string{"From", "To", "Cc", "Subject", "Date", "Message-ID", "Reply-To", "In-Reply-To", "References",
	"MIME-Version", "Content-Type", "Content-Transfer-Encoding"}

// Sign returns the DKIM-Signature field for a complete message.
func (s *Signer) Sign(msg []byte, now time.Time) (string, error) {
	r := bufio.NewReader(bytes.NewReader(msg))
	fs, err := readHeader(r)
	if err != nil {
		return "", err
	}
	if d, bad := author(fs); bad != "" || !under(d, s.Domain) {
		return "", errors.New("this mail is not from our domain")
	}
	if d := duplicate(fs); d != "" {
		return "", errors.New("two " + d + " lines")
	}
	body := newBodyHash(true)
	if _, err := io.Copy(body, r); err != nil {
		return "", err
	}
	t := &sigTags{hCanon: "relaxed"}
	for _, n := range sealed {
		for _, f := range fs {
			if f.is(n) {
				t.signed = append(t.signed, n)
			}
		}
		t.signed = append(t.signed, n)
	}
	raw := fmt.Sprintf("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=%s;\r\n\tt=%d; h=%s;\r\n\tbh=%s;\r\n\tb=",
		s.Domain, s.Selector, now.Unix(), strings.Join(t.signed, ":\r\n\t "), base64.StdEncoding.EncodeToString(body.sum()))
	t.field = field{"DKIM-Signature", raw}
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, t.headerHash(fs))
	if err != nil {
		return "", err
	}
	b := base64.StdEncoding.EncodeToString(sig)
	for len(b) > 70 {
		raw, b = raw+b[:70]+"\r\n\t ", b[70:]
	}
	return raw + b + "\r\n", nil
}
