package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/pub"
	"gopkg.in/yaml.v3"
)

const (
	maxConfigFileSize = 1024 * 1024 // 1 MB
)

var ErrNoConfig = errors.New("no config file provided")

type PublisherType int

const (
	PublisherTypeUnknown PublisherType = iota // 0 — zero value; a fresh Config{} is safe by default
	PublisherTypeDump                         // 1
	PublisherTypeNATS                         // 2
	PublisherTypeKafka                        // 3
)

func (pt PublisherType) String() string {
	switch pt {
	case PublisherTypeDump:
		return "Dump"
	case PublisherTypeNATS:
		return "NATS"
	case PublisherTypeKafka:
		return "Kafka"
	default:
		return "Unknown"
	}
}

type DumpConfig struct {
	File string `yaml:"file"`
}

type NATSConfig struct {
	NatsSrv string `yaml:"nats_srv"`
	// NatsMaxPendingAcks bounds the JetStream publishes awaiting their
	// acknowledgement; at the bound publishing waits. 0 means the default
	// (4096).
	NatsMaxPendingAcks int `yaml:"nats_max_pending_acks"`
	// NatsAckTimeoutMs is how long a publish waits for its JetStream
	// acknowledgement before it is logged as failed and its message
	// dropped. 0 means the default (30000 ms).
	NatsAckTimeoutMs int `yaml:"nats_ack_timeout_ms"`
}

type KafkaConfig struct {
	KafkaSrv          string `yaml:"kafka_srv"`
	KafkaTpRetnTimeMs int    `yaml:"kafka_tp_retn_time_ms"`
	KafkaTopicPrefix  string `yaml:"kafka_topic_prefix"`
	BmpRaw            bool   `yaml:"bmp_raw"`
	AdminID           string `yaml:"admin_id"`
	// SkipTopicCreation disables the Kafka Admin API topic-creation calls on
	// startup. Use with Kafka 4.0+ environments that reject CreateTopics, or
	// clusters where the client lacks CreateTopics permission. Pre-create the
	// required topics before starting gobmp when this is set.
	SkipTopicCreation bool `yaml:"skip_topic_creation"`

	// The four Kafka TLS settings below are deprecated in favor of EnableTLS, ServerCA,
	// ClientCert and ClientKey on Config, and are removed on Dec 24th, 2027. Config.TLSConfig
	// reconciles them with the unified settings.

	// KafkaTLS enables TLS on broker connections. Brokers exposing a TLS-only
	// listener refuse plaintext, so this is required to reach them.
	KafkaTLS bool `yaml:"kafka_tls"`
	// KafkaCA is an optional PEM bundle used to verify the broker certificate.
	// Empty means the host's system trust store. Only used when KafkaTLS is set.
	KafkaCA string `yaml:"kafka_ca"`
	// KafkaClientCert is an optional PEM-encoded client certificate for Mutual TLS authentication.
	KafkaClientCert string `yaml:"kafka_client_cert"`
	// KafkaClientKey is the private key corresponding to KafkaClientCert.
	KafkaClientKey string `yaml:"kafka_client_key"`
}

type Config struct {
	// Computed fields — not persisted to YAML.
	Publisher     pub.Publisher `yaml:"-"`
	PublisherType PublisherType `yaml:"-"` // always inferred, never stored in YAML
	// Fields from config file
	KafkaConfig     *KafkaConfig `yaml:"kafka_config"`
	NATSConfig      *NATSConfig  `yaml:"nats_config"`
	DumpConfig      *DumpConfig  `yaml:"dump_config"`
	SplitAF         *bool        `yaml:"split_af"`
	BmpListenPort   int          `yaml:"bmp_listen_port"`
	PerformancePort int          `yaml:"performance_port"` // > 0 enables pprof collection
	// MaxPassiveConnections caps concurrent passive-mode BMP TCP sessions (0 = unlimited).
	// YAML key is max_passive_connections (not max_connections). Ignored in active_mode.
	MaxPassiveConnections int      `yaml:"max_passive_connections"`
	ActiveMode            bool     `yaml:"active_mode"`
	SpeakersList          []string `yaml:"speakers_list"`
	// TLS settings for the connection to the messaging server, Kafka or NATS.
	// EnableTLS turns TLS on, ServerCA is an optional PEM bundle that verifies the server
	// (empty means the host trust store), and ClientCert with ClientKey, which must be given
	// together, add mutual TLS.
	EnableTLS  bool   `yaml:"enable_tls"`
	ServerCA   string `yaml:"server_ca"`
	ClientCert string `yaml:"client_cert"`
	ClientKey  string `yaml:"client_key"`
}

// TLSConfig returns the TLS configuration for the messaging server connection, or nil
// when TLS is off. The deprecated Kafka settings are merged in only for the Kafka
// publisher: a unified value wins, a value set in both places must be equal, and
// a deprecated value that is used is logged as such. A CA, client certificate or key
// without TLS enabled is an error. It does not modify c.
func (c *Config) TLSConfig() (*tls.Config, error) {
	ca, cert, key := strings.TrimSpace(c.ServerCA), strings.TrimSpace(c.ClientCert), strings.TrimSpace(c.ClientKey)
	on := c.EnableTLS
	var err error
	check := func(newVal, oldVal, name, semantics string) (string, error) {
		if newVal != "" && oldVal != "" && newVal != oldVal {
			return "", fmt.Errorf("conflicting %s values: %q vs %q", name, newVal, oldVal)
		}
		if newVal != "" {
			return newVal, nil
		}
		if oldVal != "" {
			glog.Warningf("Config uses deprecated key %q for %s", name, semantics)
		}
		return oldVal, nil
	}
	if k := c.KafkaConfig; k != nil && c.PublisherType == PublisherTypeKafka {
		// merge legacy into unified (unified wins; differing non-empty values are an error)
		if k.KafkaTLS {
			glog.Warningf("Config uses deprecated key %q for %s", "--kafka-tls/kafka_tls", "enable TLS")
		}
		on = on || k.KafkaTLS
		ca, err = check(ca, strings.TrimSpace(k.KafkaCA), "--kafka-ca/kafka_ca", "CA")
		if err != nil {
			return nil, err
		}
		cert, err = check(cert, strings.TrimSpace(k.KafkaClientCert), "--kafka-client-cert/kafka_client_cert", "client certificate")
		if err != nil {
			return nil, err
		}
		key, err = check(key, strings.TrimSpace(k.KafkaClientKey), "--kafka-client-key/kafka_client_key", "client key")
		if err != nil {
			return nil, err
		}
	}
	if !on {
		if ca != "" || cert != "" || key != "" {
			return nil, errors.New("TLS settings given but TLS is not enabled")
		}
		return nil, nil
	}
	return NewTLSConfig(ca, cert, key)
}

func LoadConfig(path string) (*Config, error) {
	cfg := &Config{}
	if path == "" {
		return nil, ErrNoConfig
	}
	fd, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = fd.Close()
	}()

	fi, err := fd.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxConfigFileSize {
		return nil, fmt.Errorf("config file size exceeds the maximum allowed size of %d bytes", maxConfigFileSize)
	}
	size := int(fi.Size())
	if size == 0 {
		// Empty config file: treat as empty YAML document and load defaults.
		if err := yaml.Unmarshal([]byte{}, cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(fd, b); err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, err
	}
	if cfg.ActiveMode && len(cfg.SpeakersList) == 0 {
		return nil, errors.New("active_mode is true but speakers_list is empty")
	}
	if cfg.ActiveMode {
		if err := ValidateSpeakersList(cfg.SpeakersList); err != nil {
			return nil, err
		}
	}

	return cfg, nil
}

// ValidateSpeakersList verifies that each speaker address is a unique "<ip-literal>:<port>" endpoint.
// The host part must be an IP literal (IPv4 or IPv6), not a hostname or scoped/zone address;
// IPv6 addresses must be in bracket form "[<ipv6-literal>]:<port>" as required by net.SplitHostPort.
// The port must be a decimal integer in the range 1–65535, and duplicate addresses in the list are rejected.
func ValidateSpeakersList(speakers []string) error {
	uniqueAddrs := make(map[string]bool)
	for _, addr := range speakers {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("invalid speaker address %q: must be in the form <ip-literal>:<port>: %v", addr, err)
		}
		if net.ParseIP(host) == nil {
			return fmt.Errorf("invalid speaker address %q: host %q is not a valid IP literal (speakers_list only accepts IP literals, not hostnames or scoped addresses)", addr, host)
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid speaker address %q: invalid port %q (must be between 1 and 65535)", addr, port)
		}
		if _, exists := uniqueAddrs[addr]; exists {
			return fmt.Errorf("duplicate speaker address: %q", addr)
		}
		uniqueAddrs[addr] = true
	}

	return nil
}
