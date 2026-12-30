package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A server whose clock is behind (no battery clock, time not synced yet) sees
// its good certificate as not valid yet. Visitors have the right time, so it
// must keep serving it instead of ordering anew or using a self-signed one.
func TestClockBehindKeepsServingCertificate(t *testing.T) {
	m := newRenewalManager(t)
	var orders atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		orders.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	m.acme.directory.NewOrder = down.URL

	const host = "clock.test.local"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(24 * time.Hour),
		NotAfter:     time.Now().Add(80 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.saveCertificate(host, der, keyDER); err != nil {
		t.Fatal(err)
	}
	got, err := m.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Certificate[0]) != string(der) {
		t.Error("the stored certificate was replaced")
	}
	if n := orders.Load(); n != 0 {
		t.Errorf("%d orders were sent", n)
	}
}

func TestExpiredLocalCAIssuesNothing(t *testing.T) {
	ca := newTestCA(t)
	p, err := ca.NewLeafProvider("localhost")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	ca.Cert.NotAfter = past
	p.certs["localhost"].Leaf.NotAfter = past
	if _, err := ca.IssueLeaf([]string{"localhost"}); err == nil {
		t.Error("an expired CA issued a certificate")
	}
	if _, err := p.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"}); err == nil {
		t.Error("an expired certificate was served")
	}
}
