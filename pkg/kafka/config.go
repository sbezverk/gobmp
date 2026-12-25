package kafka

import "crypto/tls"

type Config struct {
	ServerAddress string
	// TopicRetentionTimeMs applies only when creating new topics. Existing topics
	// keep their retention policy, and SkipTopicCreation bypasses this setting.
	TopicRetentionTimeMs string
	// TopicPrefix, when set, is prepended to all Kafka topic names.
	// Example: TopicPrefix="prod" -> "prod.gobmp.parsed.peer"
	TopicPrefix string
	// SkipTopicCreation skips the Admin API topic-creation calls on startup.
	// Use with Kafka 4.0+ or clusters where the client lacks CreateTopics
	// permission. Topics must be pre-created before starting gobmp.
	SkipTopicCreation bool
	// KafkaTLS carries the TLS configuration for Kafka connections. nil means plaintext.
	KafkaTLS *tls.Config
}
