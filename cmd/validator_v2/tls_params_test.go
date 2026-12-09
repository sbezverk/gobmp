package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateTLSParams(t *testing.T) {
	caFile, clientCertFile, clientKeyFile := createTLSParamsTestFiles(t)

	tests := []struct {
		name       string
		enabled    bool
		ca         string
		clientCert string
		clientKey  string
		wantTLS    bool
		wantErr    string
	}{
		{
			name: "plaintext by default",
		},
		{
			name:    "TLS with system roots",
			enabled: true,
			wantTLS: true,
		},
		{
			name:    "TLS with custom CA",
			enabled: true,
			ca:      caFile,
			wantTLS: true,
		},
		{
			name:       "mTLS with client certificate",
			enabled:    true,
			ca:         caFile,
			clientCert: clientCertFile,
			clientKey:  clientKeyFile,
			wantTLS:    true,
		},
		{
			name:    "CA without TLS",
			ca:      caFile,
			wantErr: "CA file specified but TLS is not enabled",
		},
		{
			name:       "client certificate without TLS",
			clientCert: clientCertFile,
			wantErr:    "client certificate or key specified but TLS is not enabled",
		},
		{
			name:      "client key without TLS",
			clientKey: clientKeyFile,
			wantErr:   "client certificate or key specified but TLS is not enabled",
		},
		{
			name:       "client certificate without key",
			enabled:    true,
			clientCert: clientCertFile,
			wantErr:    "client certificate and key must be provided together",
		},
		{
			name:      "client key without certificate",
			enabled:   true,
			clientKey: clientKeyFile,
			wantErr:   "client certificate and key must be provided together",
		},
		{
			name:    "unreadable CA file",
			enabled: true,
			ca:      filepath.Join(t.TempDir(), "missing-ca.pem"),
			wantErr: "cannot read CA file",
		},
		{
			name:    "invalid CA contents",
			enabled: true,
			ca:      writeTLSParamsTestFile(t, "invalid-ca.pem", []byte("not a certificate")),
			wantErr: "no certificates found in CA file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setTLSParamsForTest(t, tt.enabled, tt.ca, tt.clientCert, tt.clientKey)

			got, err := validateTLSParams()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("validateTLSParams() error = %v, want error containing %q", err, tt.wantErr)
				}
				if got != nil {
					t.Fatalf("validateTLSParams() config = %v, want nil on error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateTLSParams() error = %v", err)
			}
			if (got != nil) != tt.wantTLS {
				t.Fatalf("validateTLSParams() config = %v, want TLS enabled %t", got, tt.wantTLS)
			}
			if got == nil {
				return
			}
			if got.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %#x, want TLS 1.2 (%#x)", got.MinVersion, tls.VersionTLS12)
			}
			if tt.ca != "" && got.RootCAs == nil {
				t.Error("RootCAs is nil with a custom CA file")
			}
			if tt.clientCert != "" && len(got.Certificates) != 1 {
				t.Errorf("Certificates has length %d, want 1 for mTLS", len(got.Certificates))
			}
		})
	}
}

func setTLSParamsForTest(t *testing.T, enabled bool, caFile, clientCertFile, clientKeyFile string) {
	t.Helper()
	oldTLS, oldCA, oldCert, oldKey := kafkaTLS, kafkaCA, kafkaClientCert, kafkaClientKey
	t.Cleanup(func() {
		kafkaTLS, kafkaCA, kafkaClientCert, kafkaClientKey = oldTLS, oldCA, oldCert, oldKey
	})
	kafkaTLS, kafkaCA, kafkaClientCert, kafkaClientKey = enabled, caFile, clientCertFile, clientKeyFile
}

func createTLSParamsTestFiles(t *testing.T) (caFile, clientCertFile, clientKeyFile string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "validator-v2-test"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal test private key: %v", err)
	}

	caFile = writeTLSParamsTestFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	clientCertFile = writeTLSParamsTestFile(t, "client-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	clientKeyFile = writeTLSParamsTestFile(t, "client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}))
	return caFile, clientCertFile, clientKeyFile
}

func writeTLSParamsTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write test file %q: %v", path, err)
	}
	return path
}
