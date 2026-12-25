package main

import (
	"crypto/tls"
	"flag"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/sbezverk/gobmp/pkg/bmp"
	"github.com/sbezverk/gobmp/pkg/config"
)

func TestMain(m *testing.M) {
	flag.Parse()
	_ = flag.Set("logtostderr", "true")
	rc := m.Run()
	os.Exit(rc)

}
func TestCommonHeader(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		expect *bmp.CommonHeader
		fail   bool
	}{
		{
			name:  "valid",
			input: []byte{3, 0, 0, 0, 32, 4},
			expect: &bmp.CommonHeader{
				Version:       3,
				MessageLength: 32,
				MessageType:   4,
			},
			fail: false,
		},
		{
			name:   "invalid version",
			input:  []byte{33, 0, 0, 0, 32, 4},
			expect: nil,
			fail:   true,
		},
		{
			// RFC 7854 §4.1: unknown message types MUST be ignored, not rejected.
			// UnmarshalCommonHeader logs a warning and returns the parsed header.
			name:  "unknown type 10 — accepted per RFC 7854",
			input: []byte{3, 0, 0, 0, 32, 10},
			expect: &bmp.CommonHeader{
				Version:       3,
				MessageLength: 32,
				MessageType:   10,
			},
			fail: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message, err := bmp.UnmarshalCommonHeader(tt.input)
			if err != nil {
				if !tt.fail {
					t.Fatal("expected to succeed but failed")
				}
			}
			if err == nil {
				if tt.fail {
					t.Fatal("expected to fail but succeeded")
				}
			}
			if !reflect.DeepEqual(message, tt.expect) {
				t.Error("unmarshaled and expected messages do not much")
			}
		})
	}
}

func TestInitiationMessage(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		expect *bmp.InitiationMessage
		fail   bool
	}{
		{
			name:  "valid 2 TLVs",
			input: []byte{0, 1, 0, 10, 32, 55, 46, 50, 46, 49, 46, 50, 51, 73, 0, 2, 0, 8, 120, 114, 118, 57, 107, 45, 114, 49},
			expect: &bmp.InitiationMessage{
				TLV: []bmp.InformationalTLV{
					{
						InformationType:   1,
						InformationLength: 10,
						Information:       []byte{32, 55, 46, 50, 46, 49, 46, 50, 51, 73},
					},
					{
						InformationType:   2,
						InformationLength: 8,
						Information:       []byte{120, 114, 118, 57, 107, 45, 114, 49},
					},
				},
			},
			fail: false,
		},
		{
			// RFC 7854 extensibility: unknown TLV types must be silently accepted.
			name:  "unknown TLV type 3 — accepted per RFC 7854 extensibility",
			input: []byte{0, 3, 0, 10, 32, 55, 46, 50, 46, 49, 46, 50, 51, 73, 0, 2, 0, 8, 120, 114, 118, 57, 107, 45, 114, 49},
			expect: &bmp.InitiationMessage{
				TLV: []bmp.InformationalTLV{
					{
						InformationType:   3,
						InformationLength: 10,
						Information:       []byte{32, 55, 46, 50, 46, 49, 46, 50, 51, 73},
					},
					{
						InformationType:   2,
						InformationLength: 8,
						Information:       []byte{120, 114, 118, 57, 107, 45, 114, 49},
					},
				},
			},
			fail: false,
		},
		{
			name:   "invalid 2 TLVs wrong length 100",
			input:  []byte{0, 1, 0, 100, 32, 55, 46, 50, 46, 49, 46, 50, 51, 73, 0, 2, 0, 8, 120, 114, 118, 57, 107, 45, 114, 49},
			expect: nil,
			fail:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message, err := bmp.UnmarshalInitiationMessage(tt.input)
			if err != nil {
				if !tt.fail {
					t.Fatal("expected to succeed but failed")
				}
			}
			if err == nil {
				if tt.fail {
					t.Fatal("expected to fail but succeeded")
				}
			}
			if !reflect.DeepEqual(message, tt.expect) {
				t.Error("unmarshaled and expected messages do not much")
			}
		})
	}
}

// ---- applyConfigDefaults ----------------------------------------------------

func boolPtr(b bool) *bool { return &b }

func TestApplyConfigDefaults_ZeroCfg(t *testing.T) {
	cfg := &config.Config{}
	applyConfigDefaults(cfg)

	if cfg.PublisherType != config.PublisherTypeUnknown {
		t.Errorf("PublisherType = %d, want PublisherTypeUnknown (%d)", cfg.PublisherType, config.PublisherTypeUnknown)
	}
	if cfg.BmpListenPort != defaultSourcePort {
		t.Errorf("BmpListenPort = %d, want %d", cfg.BmpListenPort, defaultSourcePort)
	}
	if cfg.PerformancePort != 0 {
		t.Errorf("PerformancePort = %d, want 0", cfg.PerformancePort)
	}
	if cfg.DumpConfig == nil {
		t.Fatal("DumpConfig is nil, want non-nil")
	}
	if cfg.DumpConfig.File != defaultMsgFile {
		t.Errorf("DumpConfig.File = %q, want %q", cfg.DumpConfig.File, defaultMsgFile)
	}
	// KafkaConfig must remain nil for a zero config: applyConfigDefaults no
	// longer unconditionally creates it so that nil retains its meaning of
	// "Kafka was not configured" in the publisher inference logic.
	if cfg.KafkaConfig != nil {
		t.Error("KafkaConfig should be nil for a zero config; got non-nil")
	}
	// SplitAF nil → default true must be applied.
	if cfg.SplitAF == nil || !*cfg.SplitAF {
		t.Error("SplitAF = nil or false, want *true (default)")
	}
}

func TestApplyConfigDefaults_KafkaConfig_RetentionDefault_Applied(t *testing.T) {
	// When KafkaConfig is already present (e.g. from a YAML kafka_config block)
	// applyConfigDefaults fills in the retention-time default if it is zero.
	cfg := &config.Config{KafkaConfig: &config.KafkaConfig{}}
	applyConfigDefaults(cfg)

	wantRetention := 900000
	if cfg.KafkaConfig.KafkaTpRetnTimeMs != wantRetention {
		t.Errorf("KafkaTpRetnTimeMs = %d, want %d", cfg.KafkaConfig.KafkaTpRetnTimeMs, wantRetention)
	}
}

func TestApplyConfigDefaults_SplitAF_ExplicitFalse_Preserved(t *testing.T) {
	cfg := &config.Config{SplitAF: boolPtr(false)}
	applyConfigDefaults(cfg)

	// An explicit split_af: false from YAML (≠ nil) must not be overwritten.
	if cfg.SplitAF == nil || *cfg.SplitAF {
		t.Error("explicit *false SplitAF was overwritten by defaults")
	}
}

func TestApplyConfigDefaults_PresetValues_NotOverwritten(t *testing.T) {
	cfg := &config.Config{
		// PublisherType is intentionally absent: defaults always resets it to
		// PublisherTypeUnknown — the actual type is inferred later.
		BmpListenPort:   9999,
		PerformancePort: 1234,
		SplitAF:         boolPtr(false), // explicit false from YAML
		DumpConfig:      &config.DumpConfig{File: "custom.json"},
		KafkaConfig:     &config.KafkaConfig{KafkaTpRetnTimeMs: 42},
	}
	applyConfigDefaults(cfg)

	if cfg.PublisherType != config.PublisherTypeUnknown {
		t.Errorf("PublisherType = %d, want PublisherTypeUnknown (defaults always resets it)", cfg.PublisherType)
	}
	if cfg.BmpListenPort != 9999 {
		t.Errorf("BmpListenPort overwritten, got %d", cfg.BmpListenPort)
	}
	if cfg.PerformancePort != 1234 {
		t.Errorf("PerformancePort overwritten, got %d", cfg.PerformancePort)
	}
	if cfg.DumpConfig.File != "custom.json" {
		t.Errorf("DumpConfig.File overwritten, got %q", cfg.DumpConfig.File)
	}
	if cfg.KafkaConfig.KafkaTpRetnTimeMs != 42 {
		t.Errorf("KafkaConfig.KafkaTpRetnTimeMs overwritten, got %d", cfg.KafkaConfig.KafkaTpRetnTimeMs)
	}
	if cfg.SplitAF == nil || *cfg.SplitAF {
		t.Error("SplitAF overwritten to true, expected *false to be preserved")
	}
}

func TestApplyConfigDefaults_SplitAF_AlreadyTrue_NotChanged(t *testing.T) {
	cfg := &config.Config{SplitAF: boolPtr(true)}
	applyConfigDefaults(cfg)
	if cfg.SplitAF == nil || !*cfg.SplitAF {
		t.Error("SplitAF was *true and should remain *true")
	}
}

// ---- applyConfigOverrides ---------------------------------------------------

// newTestFlagSet returns a fresh FlagSet with all applyConfigOverrides flags
// registered against the same module-level globals. Using a per-test FlagSet
// eliminates cross-test contamination: each FlagSet tracks its own "visited"
// set independently of flag.CommandLine, so flags set in one test can never
// bleed into another.
func newTestFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.IntVar(&srcPort, "source-port", defaultSourcePort, "")
	fs.IntVar(&perfPort, "performance-port", 0, "")
	fs.StringVar(&kafkaSrv, "kafka-server", "", "")
	fs.StringVar(&kafkaTpRetnTimeMs, "kafka-topic-retention-time-ms", defaultKafkaTpRetnTimeMs, "")
	fs.StringVar(&kafkaTopicPrefix, "kafka-topic-prefix", "", "")
	fs.StringVar(&kafkaSkipTopicCreation, "kafka-skip-topic-creation", "false", "")
	fs.BoolVar(&kafkaTLS, "kafka-tls", false, "")
	fs.StringVar(&kafkaCA, "kafka-ca", "", "")
	fs.StringVar(&kafkaClientCert, "kafka-client-cert", "", "")
	fs.StringVar(&kafkaClientKey, "kafka-client-key", "", "")
	fs.BoolVar(&enableTLS, "enable-tls", false, "")
	fs.StringVar(&serverCA, "server-ca", "", "")
	fs.StringVar(&clientCert, "client-cert", "", "")
	fs.StringVar(&clientKey, "client-key", "", "")
	fs.StringVar(&natsSrv, "nats-server", "", "")
	fs.IntVar(&natsMaxPendingAcks, "nats-max-pending-acks", defaultNATSMaxPendingAcks, "")
	fs.IntVar(&natsAckTimeoutMs, "nats-ack-timeout-ms", defaultNATSAckTimeoutMs, "")
	fs.StringVar(&splitAF, "split-af", "", "")
	fs.StringVar(&dump, "dump", "", "")
	fs.StringVar(&file, "msg-file", "", "")
	fs.StringVar(&bmpRaw, "bmp-raw", "", "")
	fs.StringVar(&adminID, "admin-id", "", "")
	return fs
}

func TestApplyConfigOverrides_Dump_File(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("dump", "file"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.PublisherType != config.PublisherTypeDump {
		t.Errorf("PublisherType = %d, want PublisherTypeDump (%d)", cfg.PublisherType, config.PublisherTypeDump)
	}
}

func TestApplyConfigOverrides_Dump_Console(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("dump", "console"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.PublisherType != config.PublisherTypeDump {
		t.Errorf("PublisherType = %d, want PublisherTypeDump (%d)", cfg.PublisherType, config.PublisherTypeDump)
	}
}

func TestApplyConfigOverrides_Dump_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("dump", "kafka"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for invalid --dump value, got nil")
	}
}

func TestApplyConfigOverrides_NatsServer_InfersPublisherType(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("nats-server", "nats://127.0.0.1:4222"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PublisherType: config.PublisherTypeUnknown}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.PublisherType != config.PublisherTypeNATS {
		t.Errorf("PublisherType = %d, want PublisherTypeNATS (%d)", cfg.PublisherType, config.PublisherTypeNATS)
	}
}

func TestApplyConfigOverrides_KafkaServer_InfersPublisherType(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-server", "kafka:9092"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PublisherType: config.PublisherTypeUnknown}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.PublisherType != config.PublisherTypeKafka {
		t.Errorf("PublisherType = %d, want PublisherTypeKafka (%d)", cfg.PublisherType, config.PublisherTypeKafka)
	}
}

func TestApplyConfigOverrides_BothServers_WithoutDump_ReturnsError(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-server", "kafka:9092"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}
	if err := fs.Set("nats-server", "nats://127.0.0.1:4222"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PublisherType: config.PublisherTypeUnknown}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error when both --kafka-server and --nats-server are set without --dump, got nil")
	}
}

func TestApplyConfigOverrides_SourcePort(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("source-port", "9000"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.BmpListenPort != 9000 {
		t.Errorf("BmpListenPort = %d, want 9000", cfg.BmpListenPort)
	}
}

func TestApplyConfigOverrides_PerformancePort(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("performance-port", "8080"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.PerformancePort != 8080 {
		t.Errorf("PerformancePort = %d, want 8080", cfg.PerformancePort)
	}
}

func TestApplyConfigOverrides_PerformancePort_Zero_Disables(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("performance-port", "0"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PerformancePort: 56767} // simulate YAML-configured port
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error for --performance-port=0: %v", err)
	}
	if cfg.PerformancePort != 0 {
		t.Errorf("PerformancePort = %d, want 0 (disabled)", cfg.PerformancePort)
	}
}

func TestApplyConfigOverrides_PerformancePort_Negative_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("performance-port", "-1"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for --performance-port=-1, got nil")
	}
}

func TestApplyConfigOverrides_SplitAF(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("split-af", "true"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.SplitAF == nil || !*cfg.SplitAF {
		t.Error("SplitAF = nil or false, want *true")
	}
}

func TestApplyConfigOverrides_SplitAF_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("split-af", "notabool"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for invalid --split-af value, got nil")
	}
}

func TestApplyConfigOverrides_NatsServer_LazyInit(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("nats-server", "nats://127.0.0.1:4222"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{} // NATSConfig starts nil
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.NATSConfig == nil {
		t.Fatal("NATSConfig is nil, want non-nil (lazy init)")
	}
	if cfg.NATSConfig.NatsSrv != "nats://127.0.0.1:4222" {
		t.Errorf("NATSConfig.NatsSrv = %q, want nats://127.0.0.1:4222", cfg.NATSConfig.NatsSrv)
	}
}

func TestApplyConfigOverrides_MsgFile_LazyInit(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("msg-file", "/tmp/override.json"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{} // DumpConfig starts nil
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.DumpConfig == nil {
		t.Fatal("DumpConfig is nil, want non-nil (lazy init)")
	}
	if cfg.DumpConfig.File != "/tmp/override.json" {
		t.Errorf("DumpConfig.File = %q, want /tmp/override.json", cfg.DumpConfig.File)
	}
}

func TestApplyConfigOverrides_KafkaServer_LazyInit(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-server", "kafka:9092"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{} // KafkaConfig starts nil
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil (lazy init)")
	}
	if cfg.KafkaConfig.KafkaSrv != "kafka:9092" {
		t.Errorf("KafkaConfig.KafkaSrv = %q, want kafka:9092", cfg.KafkaConfig.KafkaSrv)
	}
}

func TestApplyConfigOverrides_KafkaRetentionTime(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-topic-retention-time-ms", "1800000"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if cfg.KafkaConfig.KafkaTpRetnTimeMs != 1800000 {
		t.Errorf("KafkaConfig.KafkaTpRetnTimeMs = %d, want 1800000", cfg.KafkaConfig.KafkaTpRetnTimeMs)
	}
}

func TestApplyConfigOverrides_KafkaTopicPrefix(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-topic-prefix", "prod"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if cfg.KafkaConfig.KafkaTopicPrefix != "prod" {
		t.Errorf("KafkaConfig.KafkaTopicPrefix = %q, want prod", cfg.KafkaConfig.KafkaTopicPrefix)
	}
}

func TestApplyConfigOverrides_BmpRaw(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("bmp-raw", "true"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !cfg.KafkaConfig.BmpRaw {
		t.Error("BmpRaw = false, want true")
	}
}

func TestApplyConfigOverrides_AdminID_Explicit(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("admin-id", "my-collector"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig.AdminID != "my-collector" {
		t.Errorf("AdminID = %q, want my-collector", cfg.KafkaConfig.AdminID)
	}
}

func TestApplyConfigOverrides_AdminID_Empty_FallsBackToHostname(t *testing.T) {
	fs := newTestFlagSet()
	// fs.Set marks "admin-id" as visited with an empty value so the case
	// executes and hits the hostname fallback branch.
	if err := fs.Set("admin-id", ""); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The fallback sets AdminID to the OS hostname (or "gobmp-collector" on error).
	// We cannot predict the exact value, so assert it is non-empty.
	if cfg.KafkaConfig.AdminID == "" {
		t.Error("AdminID is empty after hostname fallback, want non-empty")
	}
	wantHostname, _ := os.Hostname()
	if wantHostname != "" && cfg.KafkaConfig.AdminID != wantHostname {
		t.Errorf("AdminID = %q, want hostname %q", cfg.KafkaConfig.AdminID, wantHostname)
	}
}

func TestApplyConfigOverrides_KafkaRetentionTime_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-topic-retention-time-ms", "notanumber"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for non-numeric --kafka-topic-retention-time-ms, got nil")
	}
}

func TestApplyConfigOverrides_BmpRaw_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("bmp-raw", "notabool"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for non-boolean --bmp-raw value, got nil")
	}
}

func TestApplyConfigOverrides_BmpRaw_WithoutKafka_NoError(t *testing.T) {
	// --bmp-raw without --kafka-server is not an error; a warning is logged.
	// Verify applyConfigOverrides succeeds and the flag value is still stored.
	fs := newTestFlagSet()
	if err := fs.Set("bmp-raw", "true"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}
	if err := fs.Set("dump", "console"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PublisherType: config.PublisherTypeUnknown}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// BmpRaw is stored even though the publisher is not Kafka.
	if cfg.KafkaConfig == nil || !cfg.KafkaConfig.BmpRaw {
		t.Error("BmpRaw should be stored in KafkaConfig regardless of publisher selection")
	}
}

func TestApplyConfigOverrides_AdminID_WithoutKafka_NoError(t *testing.T) {
	// --admin-id without --kafka-server is not an error; a warning is logged.
	fs := newTestFlagSet()
	if err := fs.Set("admin-id", "my-collector"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}
	if err := fs.Set("dump", "console"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{PublisherType: config.PublisherTypeUnknown}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.KafkaConfig == nil || cfg.KafkaConfig.AdminID != "my-collector" {
		t.Error("AdminID should be stored in KafkaConfig regardless of publisher selection")
	}
}

func TestApplyConfigOverrides_KafkaSkipTopicCreation(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-skip-topic-creation", "true"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if !cfg.KafkaConfig.SkipTopicCreation {
		t.Error("SkipTopicCreation = false, want true")
	}
}

func TestApplyConfigOverrides_KafkaSkipTopicCreation_Invalid(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-skip-topic-creation", "notabool"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err == nil {
		t.Error("expected error for invalid --kafka-skip-topic-creation value, got nil")
	}
}

func TestApplyConfigOverrides_KafkaTLS(t *testing.T) {
	fs := newTestFlagSet()
	for k, v := range map[string]string{
		"kafka-server": "kafka.example:9094",
		"kafka-tls":    "true",
		"kafka-ca":     "/etc/pki/tls/certs/example-ca.pem",
	} {
		if err := fs.Set(k, v); err != nil {
			t.Fatalf("failed to set flag %s: %v", k, err)
		}
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if !cfg.KafkaConfig.KafkaTLS {
		t.Error("KafkaTLS = false, want true")
	}
	if got, want := cfg.KafkaConfig.KafkaCA, "/etc/pki/tls/certs/example-ca.pem"; got != want {
		t.Errorf("KafkaCA = %q, want %q", got, want)
	}
}

func TestApplyConfigOverrides_KafkaClientCertificate(t *testing.T) {
	fs := newTestFlagSet()
	for name, value := range map[string]string{
		"kafka-client-cert": "/etc/gobmp/client.pem",
		"kafka-client-key":  "/etc/gobmp/client-key.pem",
	} {
		if err := fs.Set(name, value); err != nil {
			t.Fatalf("failed to set flag %s: %v", name, err)
		}
	}

	cfg := &config.Config{KafkaConfig: &config.KafkaConfig{
		KafkaClientCert: "/old/client.pem",
		KafkaClientKey:  "/old/client-key.pem",
	}}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("applyConfigOverrides: %v", err)
	}
	if got, want := cfg.KafkaConfig.KafkaClientCert, "/etc/gobmp/client.pem"; got != want {
		t.Errorf("KafkaClientCert = %q, want %q", got, want)
	}
	if got, want := cfg.KafkaConfig.KafkaClientKey, "/etc/gobmp/client-key.pem"; got != want {
		t.Errorf("KafkaClientKey = %q, want %q", got, want)
	}
}

func TestApplyConfigOverrides_KafkaClientCertificateInitializesConfig(t *testing.T) {
	tests := []struct {
		name     string
		flag     string
		value    string
		wantCert string
		wantKey  string
	}{
		{name: "certificate flag", flag: "kafka-client-cert", value: "/etc/gobmp/client.pem", wantCert: "/etc/gobmp/client.pem"},
		{name: "key flag", flag: "kafka-client-key", value: "/etc/gobmp/client-key.pem", wantKey: "/etc/gobmp/client-key.pem"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := newTestFlagSet()
			if err := fs.Set(tt.flag, tt.value); err != nil {
				t.Fatalf("set %s: %v", tt.flag, err)
			}
			cfg := &config.Config{}
			if err := applyConfigOverrides(cfg, fs); err != nil {
				t.Fatalf("applyConfigOverrides: %v", err)
			}
			if cfg.KafkaConfig == nil {
				t.Fatal("KafkaConfig is nil, want lazy initialization")
			}
			if cfg.KafkaConfig.KafkaClientCert != tt.wantCert {
				t.Errorf("KafkaClientCert = %q, want %q", cfg.KafkaConfig.KafkaClientCert, tt.wantCert)
			}
			if cfg.KafkaConfig.KafkaClientKey != tt.wantKey {
				t.Errorf("KafkaClientKey = %q, want %q", cfg.KafkaConfig.KafkaClientKey, tt.wantKey)
			}
		})
	}
}

func TestToKafkaPublisherConfig(t *testing.T) {
	kafkaConfig := &config.KafkaConfig{
		KafkaSrv:          "kafka.example:9094",
		KafkaTpRetnTimeMs: 1200,
		KafkaTopicPrefix:  "prod",
		SkipTopicCreation: true,
	}

	got := toKafkaPublisherConfig(kafkaConfig, nil)
	if got.ServerAddress != kafkaConfig.KafkaSrv {
		t.Errorf("ServerAddress = %q, want %q", got.ServerAddress, kafkaConfig.KafkaSrv)
	}
	if got.TopicRetentionTimeMs != "1200" {
		t.Errorf("TopicRetentionTimeMs = %q, want %q", got.TopicRetentionTimeMs, "1200")
	}
	if got.TopicPrefix != kafkaConfig.KafkaTopicPrefix || !got.SkipTopicCreation {
		t.Errorf("Kafka publisher options were not copied: %+v", got)
	}
	if got.KafkaTLS != nil {
		t.Errorf("KafkaTLS = %v, want nil without a TLS configuration", got.KafkaTLS)
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if got := toKafkaPublisherConfig(kafkaConfig, tlsCfg); got.KafkaTLS != tlsCfg {
		t.Errorf("KafkaTLS = %v, want the TLS configuration that was passed in", got.KafkaTLS)
	}
}

func TestApplyConfigOverrides_UnifiedTLS(t *testing.T) {
	fs := newTestFlagSet()
	for name, value := range map[string]string{
		"enable-tls":  "true",
		"server-ca":   "/etc/gobmp/ca.pem",
		"client-cert": "/etc/gobmp/client.pem",
		"client-key":  "/etc/gobmp/client-key.pem",
	} {
		if err := fs.Set(name, value); err != nil {
			t.Fatalf("failed to set flag %s: %v", name, err)
		}
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.EnableTLS || cfg.ServerCA != "/etc/gobmp/ca.pem" || cfg.ClientCert != "/etc/gobmp/client.pem" || cfg.ClientKey != "/etc/gobmp/client-key.pem" {
		t.Errorf("unified TLS flags were not applied: %+v", cfg)
	}
	if cfg.KafkaConfig != nil {
		t.Errorf("KafkaConfig = %+v, want nil: unified flags must not create a Kafka configuration", cfg.KafkaConfig)
	}
}

func TestApplyConfigOverrides_UnifiedTLSUnsetKeepsConfigValues(t *testing.T) {
	cfg := &config.Config{EnableTLS: true, ServerCA: "/etc/gobmp/ca.pem"}
	if err := applyConfigOverrides(cfg, newTestFlagSet()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.EnableTLS || cfg.ServerCA != "/etc/gobmp/ca.pem" {
		t.Errorf("config file TLS values were changed without flags: %+v", cfg)
	}
}

// TestApplyConfigOverrides_KafkaTLSWithoutCA covers the common deployment where
// the broker certificate chains to a CA already in the host trust store, so no
// CA file is supplied.
func TestApplyConfigOverrides_KafkaTLSWithoutCA(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-tls", "true"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if !cfg.KafkaConfig.KafkaTLS {
		t.Error("KafkaTLS = false, want true")
	}
	if cfg.KafkaConfig.KafkaCA != "" {
		t.Errorf("KafkaCA = %q, want empty (system trust store)", cfg.KafkaConfig.KafkaCA)
	}
}

// TestApplyConfigOverrides_KafkaTLSUnsetKeepsDefaultOff pins the compatibility
// property: an invocation that does not mention the flags must leave TLS off, so
// existing plaintext deployments are unaffected by this feature.
func TestApplyConfigOverrides_KafkaTLSUnsetKeepsDefaultOff(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-server", "kafka.example:9092"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.KafkaConfig == nil {
		t.Fatal("KafkaConfig is nil, want non-nil")
	}
	if cfg.KafkaConfig.KafkaTLS {
		t.Error("KafkaTLS = true with no flag set, want false")
	}
}

// TestApplyConfigOverrides_KafkaTLSFlagOverridesFileValue proves precedence: a
// config file may enable TLS and an explicit --kafka-tls=false on the command
// line has to win, otherwise an operator cannot turn it off without editing the
// file.
func TestApplyConfigOverrides_KafkaTLSFlagOverridesFileValue(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("kafka-tls", "false"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}

	cfg := &config.Config{KafkaConfig: &config.KafkaConfig{KafkaSrv: "kafka.example:9094", KafkaTLS: true}}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.KafkaConfig.KafkaTLS {
		t.Error("KafkaTLS = true, want false: an explicit --kafka-tls=false must override the file")
	}
}

func TestApplyConfigDefaults_NATSConfig_AckDefaults_Applied(t *testing.T) {
	cfg := &config.Config{NATSConfig: &config.NATSConfig{NatsSrv: "nats://127.0.0.1:4222"}}
	applyConfigDefaults(cfg)
	if got := cfg.NATSConfig.NatsMaxPendingAcks; got != 4096 {
		t.Errorf("NatsMaxPendingAcks = %d, want 4096", got)
	}
	if got := cfg.NATSConfig.NatsAckTimeoutMs; got != 30000 {
		t.Errorf("NatsAckTimeoutMs = %d, want 30000", got)
	}

	cfg = &config.Config{NATSConfig: &config.NATSConfig{NatsMaxPendingAcks: 8, NatsAckTimeoutMs: 500}}
	applyConfigDefaults(cfg)
	if cfg.NATSConfig.NatsMaxPendingAcks != 8 || cfg.NATSConfig.NatsAckTimeoutMs != 500 {
		t.Errorf("NATS ack settings overwritten: %+v", *cfg.NATSConfig)
	}

	cfg = &config.Config{}
	applyConfigDefaults(cfg)
	if cfg.NATSConfig != nil {
		t.Error("NATSConfig should stay nil for a zero config; got non-nil")
	}
}

func TestApplyConfigOverrides_NatsAckOptions(t *testing.T) {
	fs := newTestFlagSet()
	for name, v := range map[string]string{
		"nats-server":           "nats://127.0.0.1:4222",
		"nats-max-pending-acks": "128",
		"nats-ack-timeout-ms":   "5000",
	} {
		if err := fs.Set(name, v); err != nil {
			t.Fatalf("failed to set flag %s: %v", name, err)
		}
	}
	cfg := &config.Config{NATSConfig: &config.NATSConfig{NatsMaxPendingAcks: 64, NatsAckTimeoutMs: 1000}}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.NATSConfig.NatsMaxPendingAcks != 128 {
		t.Errorf("NatsMaxPendingAcks = %d, want 128 (CLI over config file)", cfg.NATSConfig.NatsMaxPendingAcks)
	}
	if cfg.NATSConfig.NatsAckTimeoutMs != 5000 {
		t.Errorf("NatsAckTimeoutMs = %d, want 5000 (CLI over config file)", cfg.NATSConfig.NatsAckTimeoutMs)
	}
}

func TestApplyConfigOverrides_NatsServer_LazyInit_AckDefaults(t *testing.T) {
	fs := newTestFlagSet()
	if err := fs.Set("nats-server", "nats://127.0.0.1:4222"); err != nil {
		t.Fatalf("failed to set flag: %v", err)
	}
	cfg := &config.Config{}
	if err := applyConfigOverrides(cfg, fs); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.NATSConfig == nil {
		t.Fatal("NATSConfig is nil, want non-nil (lazy init)")
	}
	if cfg.NATSConfig.NatsMaxPendingAcks != 4096 || cfg.NATSConfig.NatsAckTimeoutMs != 30000 {
		t.Errorf("lazily created NATSConfig = %+v, want 4096 pending acks and 30000 ms", *cfg.NATSConfig)
	}
}

// TestApplyConfigOverrides_NatsAckOptions_WithoutNats checks that each NATS
// ack flag alone creates NATSConfig and is accepted, with a warning, for a
// publisher other than NATS.
func TestApplyConfigOverrides_NatsAckOptions_WithoutNats(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"nats-max-pending-acks", "128"},
		{"nats-ack-timeout-ms", "5000"},
	} {
		fs := newTestFlagSet()
		if err := fs.Set(tc.name, tc.value); err != nil {
			t.Fatalf("failed to set flag: %v", err)
		}
		if err := fs.Set("dump", "console"); err != nil {
			t.Fatalf("failed to set flag: %v", err)
		}
		cfg := &config.Config{}
		if err := applyConfigOverrides(cfg, fs); err != nil {
			t.Fatalf("--%s=%s: unexpected error: %v", tc.name, tc.value, err)
		}
		if cfg.NATSConfig == nil {
			t.Fatalf("--%s=%s: NATSConfig is nil, want non-nil (lazy init)", tc.name, tc.value)
		}
	}
}

func TestNATSPublisherConfig(t *testing.T) {
	got, err := natsPublisherConfig(&config.NATSConfig{NatsSrv: "nats://127.0.0.1:4222", NatsMaxPendingAcks: 16, NatsAckTimeoutMs: 1500}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.ServerAddress != "nats://127.0.0.1:4222" || got.MaxPendingAcks != 16 || got.AckTimeout != 1500*time.Millisecond {
		t.Errorf("natsPublisherConfig = %+v, want the server, 16 pending acks and 1.5 s", *got)
	}
	if got.OnConnectionLost == nil {
		t.Error("OnConnectionLost is nil: goBMP would keep running with every publish failing")
	}
	if got.NatsTLS != nil {
		t.Errorf("NatsTLS = %v, want nil without a TLS configuration", got.NatsTLS)
	}
	if _, err := natsPublisherConfig(&config.NATSConfig{NatsAckTimeoutMs: maxNATSAckTimeoutMs + 1}, nil); err == nil {
		t.Error("ack timeout over the cap: error = nil, want an error")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	got, err = natsPublisherConfig(&config.NATSConfig{NatsSrv: "tls://127.0.0.1:4222"}, tlsCfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.NatsTLS != tlsCfg {
		t.Errorf("NatsTLS = %v, want the TLS configuration that was passed in", got.NatsTLS)
	}
}

func TestApplyConfigOverrides_NatsAckOptions_Invalid(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"nats-max-pending-acks", "0"},
		{"nats-max-pending-acks", "-1"},
		{"nats-ack-timeout-ms", "0"},
		{"nats-ack-timeout-ms", "-5"},
		{"nats-ack-timeout-ms", "86400001"},
		{"nats-ack-timeout-ms", "9300000000000"},
	} {
		fs := newTestFlagSet()
		if err := fs.Set(tc.name, tc.value); err != nil {
			t.Fatalf("failed to set flag: %v", err)
		}
		if err := applyConfigOverrides(&config.Config{}, fs); err == nil {
			t.Errorf("--%s=%s: expected error, got nil", tc.name, tc.value)
		}
	}
}
