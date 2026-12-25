package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// autoCert gets a certificate from Let's Encrypt and renews it. The proof that the name is
// ours goes over port 443, where the web page is.
//
// Only one loop asks for certificates. If every visitor could cause a question, strangers
// could use up the few tries that Let's Encrypt allows.
type autoCert struct {
	host  string
	m     *autocert.Manager
	have  atomic.Pointer[tls.Certificate]
	spare *tls.Certificate // our own, until there is a real one: mail servers accept it
}

func newAutoCert(host, home, ca string) (*autoCert, error) {
	c, err := certificate(host)
	if err != nil {
		return nil, err
	}
	a := &autoCert{host: host, spare: &c}
	a.m = &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(host), Cache: autocert.DirCache(filepath.Join(home, "acme"))}
	if ca != "" {
		a.m.Client = &acme.Client{DirectoryURL: ca}
	}
	return a, nil
}

// get serves every visitor. Mail servers often do not say which name they want.
func (a *autoCert) get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if slices.Contains(h.SupportedProtos, acme.ALPNProto) {
		if h.ServerName != a.host || len(h.SupportedProtos) != 1 {
			return nil, errors.New("not our name")
		}
		return a.m.GetCertificate(h) // Let's Encrypt is looking at our proof
	}
	if c := a.have.Load(); c != nil {
		return c, nil
	}
	return a.spare, nil
}

func (a *autoCert) run(ctx context.Context) {
	pause := time.Minute
	ask := &tls.ClientHelloInfo{ServerName: a.host, SupportedCurves: []tls.CurveID{tls.CurveP256},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}}
	for {
		c, err := a.m.GetCertificate(ask)
		wait := time.Hour // the manager renews by itself; we only pick up the result
		if err == nil {
			if a.have.Swap(c) == nil {
				slog.Info("there is a certificate that phones and browsers trust", "until", c.Leaf.NotAfter.Format(time.DateOnly))
			}
		} else {
			slog.Warn("no certificate yet; trying again", "in", pause, "why", err)
			wait, pause = pause, min(2*pause, 6*time.Hour)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
