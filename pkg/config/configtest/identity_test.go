package configtest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestNewTestClientIdentity(t *testing.T) {
	certPEM, keyPEM, caPEM := NewTestClientIdentity(t)

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("the certificate and key do not form a pair: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("parse client certificate: %v", err)
	}

	block, _ := pem.Decode(caPEM)
	if block == nil {
		t.Fatal("the CA is not PEM encoded")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	if !ca.IsCA {
		t.Error("the issuing certificate is not a CA")
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("the client certificate does not verify against its CA for client authentication: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Error("the client certificate must not be valid for server authentication")
	}

	// Every call is a new identity under its own CA.
	otherCert, _, otherCA := NewTestClientIdentity(t)
	if string(otherCert) == string(certPEM) || string(otherCA) == string(caPEM) {
		t.Error("two calls returned the same identity")
	}
}
