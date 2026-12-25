package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"ownmail/internal/gatehouse"
)

// A small certificate authority that follows the ACME rules as far as we use them. Like the
// real one, it visits port 443 and gives a certificate only if the proof is there.
func TestAutoCert(t *testing.T) {
	t.Run("direct", func(t *testing.T) { autoCertTest(t, false) })
	t.Run("through the gate", func(t *testing.T) { autoCertTest(t, true) })
}

func autoCertTest(t *testing.T, gated bool) {
	const host = "mail.example.test"
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rt, rt, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	var srv *httptest.Server
	var web, state string
	var leaf []byte
	orders, proven := 0, false
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, code int, loc string, v any) {
		w.Header().Set("Replay-Nonce", "n")
		if loc != "" {
			w.Header().Set("Location", srv.URL+loc)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	order := func() map[string]any {
		o := map[string]any{"status": state, "authorizations": []string{srv.URL + "/authz"}, "finalize": srv.URL + "/finalize", "identifiers": []any{map[string]string{"type": "dns", "value": host}}}
		if state == "valid" {
			o["certificate"] = srv.URL + "/cert"
		}
		return o
	}
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, "", map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/account", "newOrder": srv.URL + "/new", "revokeCert": srv.URL + "/x", "keyChange": srv.URL + "/x"})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, "", nil) })
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 201, "/account/1", map[string]string{"status": "valid"})
	})
	mux.HandleFunc("/new", func(w http.ResponseWriter, r *http.Request) {
		orders++
		state = "pending"
		reply(w, 201, "/order", order())
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, "/order", order()) })
	challenge := func() map[string]string {
		s := "pending"
		if proven {
			s = "valid"
		}
		return map[string]string{"type": "tls-alpn-01", "url": srv.URL + "/chal", "token": "tok", "status": s}
	}
	mux.HandleFunc("/authz", func(w http.ResponseWriter, r *http.Request) {
		s := "pending"
		if proven {
			s = "valid"
		}
		reply(w, 200, "", map[string]any{"status": s, "identifier": map[string]string{"type": "dns", "value": host}, "challenges": []any{challenge()}})
	})
	mux.HandleFunc("/chal", func(w http.ResponseWriter, r *http.Request) {
		c, err := tls.Dial("tcp", web, &tls.Config{ServerName: host, NextProtos: []string{acme.ALPNProto}, InsecureSkipVerify: true})
		if err == nil {
			x := c.ConnectionState()
			for _, e := range x.PeerCertificates[0].Extensions {
				if e.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}) && x.NegotiatedProtocol == acme.ALPNProto {
					proven, state = true, "ready"
				}
			}
			c.Close()
		} else {
			t.Error("the proof:", err)
		}
		reply(w, 200, "", challenge())
	})
	mux.HandleFunc("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var j struct{ Payload string }
		json.NewDecoder(r.Body).Decode(&j)
		b, _ := base64.RawURLEncoding.DecodeString(j.Payload)
		var q struct{ CSR string }
		json.Unmarshal(b, &q)
		der, _ := base64.RawURLEncoding.DecodeString(q.CSR)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || !proven {
			t.Error("asked too early", err)
			return
		}
		ct := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		leaf, _ = x509.CreateCertificate(rand.Reader, ct, root, csr.PublicKey, rootKey)
		state = "valid"
		reply(w, 200, "/order", order())
	})
	mux.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "n")
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	a, err := newAutoCert(host, t.TempDir(), srv.URL+"/dir")
	if err != nil {
		t.Fatal(err)
	}
	if gated {
		web = gateBefore(t, host, a)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: a.get, NextProtos: []string{"h2", "http/1.1", acme.ALPNProto}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !gated {
		web = l.Addr().String()
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	// Strangers come first, with odd names and without one. They must get an answer and cause no order.
	for _, name := range []string{"", "evil.test", host} {
		c, err := tls.Dial("tcp", web, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(name, err)
		}
		c.Close()
	}
	if orders != 0 {
		t.Error("strangers caused orders:", orders)
	}
	if _, err := tls.Dial("tcp", web, &tls.Config{ServerName: "evil.test", NextProtos: []string{acme.ALPNProto}, InsecureSkipVerify: true}); err == nil {
		t.Error("gave a proof for another name")
	}
	go a.run(t.Context())
	pool := x509.NewCertPool()
	pool.AddCert(root)
	for i := 0; ; i++ {
		c, err := tls.Dial("tcp", web, &tls.Config{ServerName: host, RootCAs: pool})
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			t.Fatal("no certificate:", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if orders != 1 {
		t.Error("orders:", orders)
	}
	// A mail server that names nobody gets the real one, too.
	c, err := tls.Dial("tcp", web, &tls.Config{InsecureSkipVerify: true})
	if err != nil || !strings.Contains(strings.Join(c.ConnectionState().PeerCertificates[0].DNSNames, ","), host) || c.ConnectionState().PeerCertificates[0].Issuer.CommonName != "test" {
		t.Error("without a name:", err)
	}
}

// gateBefore puts the gate where the internet arrives. It gets the certificate, and the proof
// for Let's Encrypt, from the mail server behind it.
func gateBefore(t *testing.T, host string, a *autoCert) string {
	core, side := t.TempDir(), t.TempDir()
	if err := gatehouse.Pair(core, side); err != nil {
		t.Fatal(err)
	}
	tc, err := gatehouse.CoreTLS(core)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := tls.Listen("tcp", "127.0.0.1:0", tc)
	s := &http.Server{Handler: &gatehouse.Inside{Passes: &gatehouse.Passes{Dir: t.TempDir()}, Host: host, Cert: a.get}}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	g, err := gatehouse.New(side, l.Addr().String(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g.Every = 50 * time.Millisecond
	out, _ := net.Listen("tcp", "127.0.0.1:0")
	go g.Serve(t.Context(), out)
	for range 100 {
		if c, err := tls.Dial("tcp", out.Addr().String(), &tls.Config{InsecureSkipVerify: true}); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return out.Addr().String()
}
