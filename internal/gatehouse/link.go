// Package gatehouse is the login in front of the mailbox page. It is a program of its own,
// in a container of its own, because strangers can talk to it: whoever breaks into it finds
// no mail, no vault and no list of passwords.
//
// Two halves speak over one encrypted link. Gate is the half that faces the internet. Inside
// is the half in the mail server, which does not trust the gate more than it must.
package gatehouse

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Pair makes the two halves of the link. Each side gets its own key and the certificate of
// the other side. The keys never meet again.
func Pair(core, gate string) error {
	for _, d := range []string{core, gate} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	var certs [2][]byte
	for i, s := range []struct{ dir, name string }{{core, "core"}, {gate, "gate"}} {
		if _, err := os.Stat(filepath.Join(s.dir, s.name+".key")); err == nil {
			return fmt.Errorf("%s has a key already; nothing was changed", s.dir)
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "ownmail " + s.name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(100, 0, 0)}
		c, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
		if err != nil {
			return err
		}
		b, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		certs[i] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})
		if err := os.WriteFile(filepath.Join(s.dir, s.name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), 0o600); err != nil {
			return err
		}
	}
	for _, d := range []string{core, gate} {
		for i, n := range []string{"core.crt", "gate.crt"} {
			if err := os.WriteFile(filepath.Join(d, n), certs[i], 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

// link loads our key and the one certificate that we accept from the other side. Names and
// dates do not count, only this very certificate.
func link(dir, we, they string) (*tls.Config, error) {
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, we+".crt"), filepath.Join(dir, we+".key"))
	if err != nil {
		return nil, fmt.Errorf("the link between gate and mailbox: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, they+".crt"))
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, fmt.Errorf("%s.crt is not a certificate", they)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{c},
		SessionTicketsDisabled: true, // every connection proves itself anew
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || !bytes.Equal(s.PeerCertificates[0].Raw, p.Bytes) {
				return errors.New("this is not the other half of the link")
			}
			return nil
		},
	}, nil
}

// CoreTLS is for the mail server: it lets only the gate in.
func CoreTLS(dir string) (*tls.Config, error) {
	c, err := link(dir, "core", "gate")
	if err == nil {
		c.ClientAuth = tls.RequireAnyClientCert // which one is checked in VerifyConnection
		c.NextProtos = []string{"h2", "http/1.1"}
	}
	return c, err
}

// The gate names what it wants when it connects. A visitor cannot reach the private
// questions, whatever they write, because their requests travel on other connections.
const (
	forMail = "mail.link"
	forAsk  = "ask.link"
)

func gateTLS(dir, purpose string) (*tls.Config, error) {
	c, err := link(dir, "gate", "core")
	if err == nil {
		c.ServerName = purpose
		c.InsecureSkipVerify = true // VerifyConnection is stricter: one certificate only
	}
	return c, err
}
