package config

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// newTLSConfig builds the client TLS configuration used for messaging server
// connections. caFile is an optional path to a PEM bundle to verify the
// messaging server's certificate against; when empty the host's system trust store is
// used.
//
// This is one-way (server-authenticated) TLS by default. If clientCert and clientKey
// are provided, mutual TLS is enabled and the client presents its certificate.
func newTLSConfig(caFile, clientCert, clientKey string) (*tls.Config, error) {
	if (clientCert == "") != (clientKey == "") {
		return nil, fmt.Errorf("messaging: client certificate and key must be provided together")
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("messaging server: cannot read CA file %q: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		// AppendCertsFromPEM reports failure with a bool rather than an error, and
		// silently ignores unparsable blocks. Without this check a typo'd or
		// truncated bundle yields an empty pool and the handshake fails later with
		// an opaque "unknown authority" instead of naming the real problem.
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("messaging server: no certificates found in CA file %q", caFile)
		}
		cfg.RootCAs = pool
	}

	if clientCert != "" && clientKey != "" {
		cert, err := tls.LoadX509KeyPair(clientCert, clientKey)
		if err != nil {
			return nil, fmt.Errorf("messaging server: cannot load client certificate %q and key %q: %w", clientCert, clientKey, err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}

	return cfg, nil
}

// NewTLSConfig builds a client TLS configuration for messaging server connections.
// An empty CA path uses the system trust store. Supplying both clientCert and
// clientKey enables mutual TLS.
func NewTLSConfig(caFile, clientCert, clientKey string) (*tls.Config, error) {
	return newTLSConfig(caFile, clientCert, clientKey)
}
