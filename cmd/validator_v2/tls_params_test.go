package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sbezverk/tools/kafka_consumer"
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
			wantErr:    "messaging server client's certificate or key specified but TLS is not enabled",
		},
		{
			name:      "client key without TLS",
			clientKey: clientKeyFile,
			wantErr:   "messaging server client's certificate or key specified but TLS is not enabled",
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
					t.Fatalf("validateParams() error = %v, want error containing %q", err, tt.wantErr)
				}
				if got != nil {
					t.Fatalf("validateParams() config = %v, want nil on error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateParams() error = %v", err)
			}
			if (got != nil) != tt.wantTLS {
				t.Fatalf("validateParams() config = %v, want TLS enabled %t", got, tt.wantTLS)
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

func TestCreateKafkaConsumer(t *testing.T) {
	caFile, clientCertFile, clientKeyFile := createTLSParamsTestFiles(t)

	tests := []struct {
		name       string
		enabled    bool
		ca         string
		clientCert string
		clientKey  string
		wantErr    string
		factoryErr error
		wantOpts   int
	}{
		{
			name: "plaintext",
		},
		{
			name:     "TLS",
			enabled:  true,
			wantOpts: 1,
		},
		{
			name:       "mutual TLS",
			enabled:    true,
			ca:         caFile,
			clientCert: clientCertFile,
			clientKey:  clientKeyFile,
			wantOpts:   1,
		},
		{
			name:    "invalid TLS parameters",
			enabled: true,
			ca:      filepath.Join(t.TempDir(), "missing-ca.pem"),
			wantErr: "TLS validation failed: failed to create a messaging server TLS config",
		},
		{
			name:       "consumer creation error",
			enabled:    true,
			clientCert: clientCertFile,
			clientKey:  clientKeyFile,
			factoryErr: errors.New("broker unavailable"),
			wantErr:    "failed to create Kafka consumer: broker unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setTLSParamsForTest(t, tt.enabled, tt.ca, tt.clientCert, tt.clientKey)

			factoryCalled := false
			var gotConfig *kafka_consumer.KafkaConsumerConfig
			var gotOptions int
			factory := func(_ context.Context, name, group string, cfg *kafka_consumer.KafkaConsumerConfig, opts ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
				factoryCalled = true
				gotConfig = cfg
				gotOptions = len(opts)
				if name != "gobmp_validator" {
					t.Errorf("consumer name = %q, want gobmp_validator", name)
				}
				if !strings.HasPrefix(group, "gobmp_validator_group_") {
					t.Errorf("consumer group = %q, want gobmp_validator_group_ prefix", group)
				}
				if tt.factoryErr != nil {
					return nil, tt.factoryErr
				}
				return &fakeKafkaConsumer{topics: []kafka_consumer.TopicDescr{{Name: "gobmp.parsed.unicast_prefix_v4", BatchChannel: make(chan []kafka_consumer.Message)}}}, nil
			}

			consumer, err := createKafkaConsumer(context.Background(), "kafka:9094", "gobmp.parsed.unicast_prefix_v4", factory)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("createKafkaConsumer() error = %v, want error containing %q", err, tt.wantErr)
				}
				if factoryCalled != (tt.factoryErr != nil) {
					t.Fatalf("consumer factory called = %t, want %t", factoryCalled, tt.factoryErr != nil)
				}
				return
			}
			if err != nil {
				t.Fatalf("createKafkaConsumer() error = %v", err)
			}
			if !factoryCalled {
				t.Fatal("consumer factory was not called")
			}
			if consumer == nil || consumer.Name() != "kafka" {
				t.Fatalf("createKafkaConsumer() = %v, want kafka consumer", consumer)
			}
			if gotOptions != tt.wantOpts {
				t.Fatalf("consumer factory received %d options, want %d", gotOptions, tt.wantOpts)
			}
			if gotConfig == nil || len(gotConfig.Brokers) != 1 || gotConfig.Brokers[0] != "kafka:9094" {
				t.Fatalf("consumer config brokers = %#v, want [kafka:9094]", gotConfig)
			}
			if len(gotConfig.Topics) != 1 || gotConfig.Topics[0] != "gobmp.parsed.unicast_prefix_v4" {
				t.Fatalf("consumer config topics = %#v, want gobmp parsed IPv4 topic", gotConfig.Topics)
			}
			if len(gotConfig.ConsumerGroups) != 1 || gotConfig.ConsumerGroups[0] != "gobmp_validator" {
				t.Fatalf("consumer config groups = %#v, want [gobmp_validator]", gotConfig.ConsumerGroups)
			}
		})
	}
}

func setTLSParamsForTest(t *testing.T, enabled bool, caFile, clientCertFile, clientKeyFile string) {
	t.Helper()
	oldTLS, oldCA, oldCert, oldKey := enableTLS, serverCA, clientCert, clientKey
	t.Cleanup(func() {
		enableTLS, serverCA, clientCert, clientKey = oldTLS, oldCA, oldCert, oldKey
	})
	enableTLS, serverCA, clientCert, clientKey = enabled, caFile, clientCertFile, clientKeyFile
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

type fakeKafkaConsumer struct {
	kafka_consumer.KafkaConsumer
	topics []kafka_consumer.TopicDescr
}

func (f *fakeKafkaConsumer) Start() {}

func (f *fakeKafkaConsumer) Stop() {}

func (f *fakeKafkaConsumer) GetTopics() []kafka_consumer.TopicDescr { return f.topics }

func TestCreateKafkaConsumerNoTopics(t *testing.T) {
	setTLSParamsForTest(t, false, "", "", "")

	factory := func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
		return &fakeKafkaConsumer{}, nil
	}
	_, err := createKafkaConsumer(context.Background(), "kafka:9092", "topic", factory)
	if err == nil || !strings.Contains(err.Error(), "no topics found") {
		t.Fatalf("createKafkaConsumer() error = %v, want no topics error", err)
	}
}
