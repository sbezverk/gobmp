package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sbezverk/gobmp/pkg/config/configtest"
)

// selfSignedCAPEM returns a PEM-encoded self-signed CA certificate.
func selfSignedCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// keyOnlyPEM returns a PEM block that parses as PEM but holds no certificate —
// the classic "pointed at the key instead of the cert" operator mistake.
func keyOnlyPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func TestNewTLSConfig(t *testing.T) {
	dir := t.TempDir()
	ca := selfSignedCAPEM(t)

	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	valid := write("ca.pem", ca)
	empty := write("empty.pem", nil)
	garbage := write("garbage.pem", []byte("not a pem file at all\n"))
	keyOnly := write("key.pem", keyOnlyPEM(t))
	// A real bundle often carries human-readable text between blocks; openssl
	// and most tooling emit this, so it must not be treated as corruption.
	withPreamble := write("preamble.pem", append([]byte("Issuer: test-ca\nSubject: test-ca\n\n"), ca...))
	truncated := write("truncated.pem", ca[:len(ca)/2])
	chain := write("chain.pem", append(append([]byte{}, ca...), selfSignedCAPEM(t)...))

	tests := []struct {
		name    string
		caFile  string
		wantErr bool
		wantCAs bool // expect a non-nil RootCAs pool
	}{
		{name: "empty path uses system roots", caFile: "", wantErr: false, wantCAs: false},
		{name: "valid CA", caFile: valid, wantErr: false, wantCAs: true},
		{name: "valid chain of two", caFile: chain, wantErr: false, wantCAs: true},
		{name: "certificate with text preamble", caFile: withPreamble, wantErr: false, wantCAs: true},
		{name: "nonexistent path", caFile: filepath.Join(dir, "nope.pem"), wantErr: true},
		{name: "empty file", caFile: empty, wantErr: true},
		{name: "non-PEM garbage", caFile: garbage, wantErr: true},
		{name: "PEM but no certificate", caFile: keyOnly, wantErr: true},
		{name: "truncated certificate", caFile: truncated, wantErr: true},
		{name: "directory instead of file", caFile: dir, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewTLSConfig(tt.caFile, "", "")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got nil (cfg=%v)", cfg)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %#x, want %#x", cfg.MinVersion, tls.VersionTLS12)
			}
			if got := cfg.RootCAs != nil; got != tt.wantCAs {
				t.Errorf("RootCAs set = %v, want %v", got, tt.wantCAs)
			}
			// One-way TLS: the client must never present a certificate.
			if len(cfg.Certificates) != 0 {
				t.Errorf("Certificates = %d, want 0 (one-way TLS)", len(cfg.Certificates))
			}
			if cfg.InsecureSkipVerify {
				t.Error("InsecureSkipVerify must never be set")
			}
		})
	}
}

func TestNewTLSConfigClientCertificate(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, _ := configtest.NewTestClientIdentity(t)
	otherCertPEM, otherKeyPEM, _ := configtest.NewTestClientIdentity(t)
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	certFile := write("client-cert.pem", certPEM)
	keyFile := write("client-key.pem", keyPEM)
	otherCertFile := write("other-client-cert.pem", otherCertPEM)
	otherKeyFile := write("other-client-key.pem", otherKeyPEM)

	t.Run("loads client identity with system broker roots", func(t *testing.T) {
		cfg, err := NewTLSConfig("", certFile, keyFile)
		if err != nil {
			t.Fatalf("NewTLSConfig: %v", err)
		}
		if cfg.RootCAs != nil {
			t.Error("RootCAs is set, want system trust store")
		}
		if len(cfg.Certificates) != 1 {
			t.Fatalf("Certificates = %d, want 1", len(cfg.Certificates))
		}
		if len(cfg.Certificates[0].Certificate) != 1 {
			t.Errorf("client certificate chain has %d certificates, want 1", len(cfg.Certificates[0].Certificate))
		}
	})

	t.Run("loads client identity with custom broker roots", func(t *testing.T) {
		brokerCA := write("broker-ca.pem", selfSignedCAPEM(t))
		cfg, err := NewTLSConfig(brokerCA, certFile, keyFile)
		if err != nil {
			t.Fatalf("NewTLSConfig: %v", err)
		}
		if cfg.RootCAs == nil {
			t.Error("RootCAs is nil, want custom broker CA pool")
		}
		if len(cfg.Certificates) != 1 {
			t.Fatalf("Certificates = %d, want 1", len(cfg.Certificates))
		}
	})

	t.Run("rejects certificate without key", func(t *testing.T) {
		if _, err := NewTLSConfig("", certFile, ""); err == nil {
			t.Fatal("NewTLSConfig succeeded with only a client certificate")
		}
	})

	t.Run("rejects key without certificate", func(t *testing.T) {
		if _, err := NewTLSConfig("", "", keyFile); err == nil {
			t.Fatal("NewTLSConfig succeeded with only a client key")
		}
	})

	t.Run("rejects unreadable client certificate", func(t *testing.T) {
		if _, err := NewTLSConfig("", filepath.Join(dir, "missing.pem"), keyFile); err == nil {
			t.Fatal("NewTLSConfig succeeded with a missing client certificate")
		}
	})

	t.Run("rejects mismatched certificate and key", func(t *testing.T) {
		if _, err := NewTLSConfig("", certFile, otherKeyFile); err == nil {
			t.Fatal("NewTLSConfig succeeded with a mismatched client key")
		}
		if _, err := NewTLSConfig("", otherCertFile, otherKeyFile); err != nil {
			t.Fatalf("control pair should be valid: %v", err)
		}
	})
}

// tlsTestFiles holds the credential files used by the Config.TLSConfig tests.
type tlsTestFiles struct {
	ca, cert, key, otherCA string
}

func newTLSTestFiles(t *testing.T) tlsTestFiles {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	certPEM, keyPEM, _ := configtest.NewTestClientIdentity(t)
	return tlsTestFiles{
		ca:      write("ca.pem", selfSignedCAPEM(t)),
		otherCA: write("other-ca.pem", selfSignedCAPEM(t)),
		cert:    write("client.pem", certPEM),
		key:     write("client-key.pem", keyPEM),
	}
}

func TestConfigTLSConfig(t *testing.T) {
	f := newTLSTestFiles(t)

	tests := []struct {
		name      string
		cfg       Config
		wantTLS   bool
		wantRoots bool
		wantMTLS  bool
		wantErr   string
	}{
		// TLS off.
		{name: "empty config is plaintext", cfg: Config{}},
		{name: "kafka config without TLS", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaSrv: "kafka:9092"}}},
		{name: "nats publisher without TLS", cfg: Config{PublisherType: PublisherTypeNATS}},
		{name: "dump publisher ignores legacy settings", cfg: Config{PublisherType: PublisherTypeDump, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: f.ca}}},

		// Unified keys.
		{name: "unified TLS with system roots", cfg: Config{EnableTLS: true, PublisherType: PublisherTypeKafka}, wantTLS: true},
		{name: "unified TLS with CA", cfg: Config{EnableTLS: true, ServerCA: f.ca, PublisherType: PublisherTypeKafka}, wantTLS: true, wantRoots: true},
		{name: "unified mutual TLS", cfg: Config{EnableTLS: true, ServerCA: f.ca, ClientCert: f.cert, ClientKey: f.key, PublisherType: PublisherTypeKafka}, wantTLS: true, wantRoots: true, wantMTLS: true},
		{name: "unified TLS with NATS", cfg: Config{EnableTLS: true, ServerCA: f.ca, PublisherType: PublisherTypeNATS}, wantTLS: true, wantRoots: true},
		{name: "unified mutual TLS with NATS", cfg: Config{EnableTLS: true, ServerCA: f.ca, ClientCert: f.cert, ClientKey: f.key, PublisherType: PublisherTypeNATS}, wantTLS: true, wantRoots: true, wantMTLS: true},
		{name: "unified values are trimmed", cfg: Config{EnableTLS: true, ServerCA: " " + f.ca + " ", ClientCert: " " + f.cert, ClientKey: f.key + " ", PublisherType: PublisherTypeKafka}, wantTLS: true, wantRoots: true, wantMTLS: true},

		// Legacy Kafka keys.
		{name: "legacy TLS with system roots", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true}}, wantTLS: true},
		{name: "legacy TLS with CA", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: f.ca}}, wantTLS: true, wantRoots: true},
		{name: "legacy mutual TLS", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: f.ca, KafkaClientCert: f.cert, KafkaClientKey: f.key}}, wantTLS: true, wantRoots: true, wantMTLS: true},
		{name: "legacy values are trimmed", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: " " + f.ca + " "}}, wantTLS: true, wantRoots: true},
		{name: "legacy keys are ignored for NATS", cfg: Config{PublisherType: PublisherTypeNATS, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: f.ca}}},

		// Mixing unified and legacy keys.
		{name: "unified TLS enabled, CA from legacy key", cfg: Config{EnableTLS: true, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaCA: f.ca}}, wantTLS: true, wantRoots: true},
		{name: "legacy TLS enabled, CA from unified key", cfg: Config{ServerCA: f.ca, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true}}, wantTLS: true, wantRoots: true},
		{name: "unified and legacy agree", cfg: Config{EnableTLS: true, ServerCA: f.ca, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaCA: " " + f.ca}}, wantTLS: true, wantRoots: true},
		{name: "client certificate from unified, key from legacy", cfg: Config{EnableTLS: true, ClientCert: f.cert, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaClientKey: f.key}}, wantTLS: true, wantMTLS: true},
		{name: "unified and legacy CA differ", cfg: Config{EnableTLS: true, ServerCA: f.ca, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaCA: f.otherCA}}, wantErr: "conflicting"},
		{name: "unified and legacy client certificate differ", cfg: Config{EnableTLS: true, ClientCert: f.cert, ClientKey: f.key, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaClientCert: f.ca}}, wantErr: "conflicting"},
		{name: "unified and legacy client key differ", cfg: Config{EnableTLS: true, ClientCert: f.cert, ClientKey: f.key, PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaClientKey: f.ca}}, wantErr: "conflicting"},

		// Invalid combinations.
		{name: "CA without TLS", cfg: Config{ServerCA: f.ca, PublisherType: PublisherTypeKafka}, wantErr: "not enabled"},
		{name: "client certificate without TLS", cfg: Config{ClientCert: f.cert, ClientKey: f.key, PublisherType: PublisherTypeNATS}, wantErr: "not enabled"},
		{name: "legacy CA without legacy TLS", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaCA: f.ca}}, wantErr: "not enabled"},
		{name: "legacy client key without legacy TLS", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaClientKey: f.key}}, wantErr: "not enabled"},
		{name: "client certificate without key", cfg: Config{EnableTLS: true, ClientCert: f.cert}, wantErr: "together"},
		{name: "client key without certificate", cfg: Config{EnableTLS: true, ClientKey: f.key}, wantErr: "together"},
		{name: "legacy client certificate without key", cfg: Config{PublisherType: PublisherTypeKafka, KafkaConfig: &KafkaConfig{KafkaTLS: true, KafkaClientCert: f.cert}}, wantErr: "together"},
		{name: "missing CA file", cfg: Config{EnableTLS: true, ServerCA: filepath.Join(t.TempDir(), "missing.pem")}, wantErr: "cannot read CA file"},
		{name: "CA file without certificates", cfg: Config{EnableTLS: true, ServerCA: f.key}, wantErr: "no certificates found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := tt.cfg
			if tt.cfg.KafkaConfig != nil {
				k := *tt.cfg.KafkaConfig
				before.KafkaConfig = &k
			}

			got, err := tt.cfg.TLSConfig()

			if tt.cfg.EnableTLS != before.EnableTLS || tt.cfg.ServerCA != before.ServerCA || tt.cfg.ClientCert != before.ClientCert || tt.cfg.ClientKey != before.ClientKey {
				t.Error("TLSConfig modified the unified TLS settings")
			}
			if tt.cfg.KafkaConfig != nil && *tt.cfg.KafkaConfig != *before.KafkaConfig {
				t.Error("TLSConfig modified the Kafka TLS settings")
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("TLSConfig() error = %v, want it to contain %q", err, tt.wantErr)
				}
				if got != nil {
					t.Errorf("TLSConfig() = %v alongside an error, want nil", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("TLSConfig() error = %v", err)
			}
			if (got != nil) != tt.wantTLS {
				t.Fatalf("TLSConfig() returned config = %t, want %t", got != nil, tt.wantTLS)
			}
			if got == nil {
				return
			}
			if got.MinVersion != tls.VersionTLS12 {
				t.Errorf("MinVersion = %#x, want %#x", got.MinVersion, tls.VersionTLS12)
			}
			if got.InsecureSkipVerify {
				t.Error("InsecureSkipVerify must never be set")
			}
			if (got.RootCAs != nil) != tt.wantRoots {
				t.Errorf("RootCAs set = %t, want %t", got.RootCAs != nil, tt.wantRoots)
			}
			if (len(got.Certificates) == 1) != tt.wantMTLS {
				t.Errorf("client certificates = %d, want mutual TLS = %t", len(got.Certificates), tt.wantMTLS)
			}
		})
	}
}

func TestLoadConfig_UnifiedTLS(t *testing.T) {
	yml := `
enable_tls: true
server_ca: "/etc/gobmp/ca.pem"
client_cert: "/etc/gobmp/client.pem"
client_key: "/etc/gobmp/client-key.pem"
nats_config:
  nats_srv: "tls://nats.example:4222"
`
	cfg, err := LoadConfig(writeTemp(t, yml))
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if !cfg.EnableTLS || cfg.ServerCA != "/etc/gobmp/ca.pem" || cfg.ClientCert != "/etc/gobmp/client.pem" || cfg.ClientKey != "/etc/gobmp/client-key.pem" {
		t.Errorf("unified TLS keys were not loaded: %+v", cfg)
	}

	cfg, err = LoadConfig(writeTemp(t, "bmp_listen_port: 5000\n"))
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if cfg.EnableTLS || cfg.ServerCA != "" || cfg.ClientCert != "" || cfg.ClientKey != "" {
		t.Errorf("TLS must default to off and empty: %+v", cfg)
	}
}

// tlsTestServer issues a server certificate for "localhost" from a fresh CA and
// returns the server configuration together with the CA bundle path.
func tlsTestServer(t *testing.T, requireClientCert bool, clientCAPEM []byte) (*tls.Config, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "server-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}},
	}
	if requireClientCert {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(clientCAPEM) {
			t.Fatal("failed to add client CA to the pool")
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}
	caFile := filepath.Join(t.TempDir(), "server-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write server CA: %v", err)
	}
	return cfg, caFile
}

// handshake runs a TLS handshake over a loopback connection between the given
// client configuration and a server, and returns the client and server side
// errors. With TLS 1.3 a client finishes its handshake before the server has
// verified the client certificate, so the server answers with one byte after a
// successful handshake and the client reads it, which surfaces a rejection as an
// error on the client side too.
func handshake(t *testing.T, client, server *tls.Config) (clientErr, serverErr error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = l.Close() }()
	deadline := time.Now().Add(5 * time.Second)

	done := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(deadline)
		srv := tls.Server(conn, server)
		err = srv.Handshake()
		if err == nil {
			_, err = srv.Write([]byte{1})
		}
		done <- err
	}()

	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(deadline)
	cl := tls.Client(conn, client)
	clientErr = cl.Handshake()
	if clientErr == nil {
		_, clientErr = cl.Read(make([]byte, 1))
	}
	serverErr = <-done

	return clientErr, serverErr
}

func TestNewTLSConfigHandshake(t *testing.T) {
	clientCertPEM, clientKeyPEM, clientCAPEM := configtest.NewTestClientIdentity(t)
	dir := t.TempDir()
	clientCertFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client-key.pem")
	if err := os.WriteFile(clientCertFile, clientCertPEM, 0o600); err != nil {
		t.Fatalf("write client certificate: %v", err)
	}
	if err := os.WriteFile(clientKeyFile, clientKeyPEM, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	otherCA := filepath.Join(dir, "other-ca.pem")
	if err := os.WriteFile(otherCA, selfSignedCAPEM(t), 0o600); err != nil {
		t.Fatalf("write other CA: %v", err)
	}

	tests := []struct {
		name              string
		requireClientCert bool
		useServerCA       bool // trust the CA that issued the server certificate
		withClientCert    bool
		wantClientErr     bool
		wantServerErr     bool
	}{
		{name: "server certificate verified against the configured CA", useServerCA: true},
		{name: "server certificate from an untrusted CA is rejected", wantClientErr: true, wantServerErr: true},
		{name: "mutual TLS with a client certificate", requireClientCert: true, useServerCA: true, withClientCert: true},
		{name: "mutual TLS without a client certificate is rejected", requireClientCert: true, useServerCA: true, wantClientErr: true, wantServerErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, serverCA := tlsTestServer(t, tt.requireClientCert, clientCAPEM)
			ca := otherCA
			if tt.useServerCA {
				ca = serverCA
			}
			var cert, key string
			if tt.withClientCert {
				cert, key = clientCertFile, clientKeyFile
			}
			client, err := NewTLSConfig(ca, cert, key)
			if err != nil {
				t.Fatalf("NewTLSConfig() error = %v", err)
			}
			client.ServerName = "localhost"

			clientErr, serverErr := handshake(t, client, server)
			if (clientErr != nil) != tt.wantClientErr {
				t.Errorf("client handshake error = %v, want error: %t", clientErr, tt.wantClientErr)
			}
			if (serverErr != nil) != tt.wantServerErr {
				t.Errorf("server handshake error = %v, want error: %t", serverErr, tt.wantServerErr)
			}
		})
	}
}
