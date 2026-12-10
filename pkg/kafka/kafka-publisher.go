package kafka

import (
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bmp"
	"github.com/sbezverk/gobmp/pkg/pub"
)

// Define constants for each topic name.
const (
	PeerTopic                         = "gobmp.parsed.peer"
	UnicastMessageTopic               = "gobmp.parsed.unicast_prefix"
	UnicastMessageV4Topic             = "gobmp.parsed.unicast_prefix_v4"
	UnicastMessageV6Topic             = "gobmp.parsed.unicast_prefix_v6"
	LSNodeMessageTopic                = "gobmp.parsed.ls_node"
	LSLinkMessageTopic                = "gobmp.parsed.ls_link"
	L3vpnMessageTopic                 = "gobmp.parsed.l3vpn"
	L3vpnMessageV4Topic               = "gobmp.parsed.l3vpn_v4"
	L3vpnMessageV6Topic               = "gobmp.parsed.l3vpn_v6"
	LSPrefixMessageTopic              = "gobmp.parsed.ls_prefix"
	LSSRv6SIDMessageTopic             = "gobmp.parsed.ls_srv6_sid"
	SRPolicyCandidatePathMessageTopic = "gobmp.parsed.sr_policy_candidate_path"
	LSOpaqueMessageTopic              = "gobmp.parsed.ls_opaque"
	EVPNMessageTopic                  = "gobmp.parsed.evpn"
	SRPolicyMessageTopic              = "gobmp.parsed.sr_policy"
	SRPolicyMessageV4Topic            = "gobmp.parsed.sr_policy_v4"
	SRPolicyMessageV6Topic            = "gobmp.parsed.sr_policy_v6"
	FlowspecMessageTopic              = "gobmp.parsed.flowspec"
	FlowspecMessageV4Topic            = "gobmp.parsed.flowspec_v4"
	FlowspecMessageV6Topic            = "gobmp.parsed.flowspec_v6"
	VPLSMessageTopic                  = "gobmp.parsed.vpls"
	MUPMessageTopic                   = "gobmp.parsed.mup"
	MUPMessageV4Topic                 = "gobmp.parsed.mup_v4"
	MUPMessageV6Topic                 = "gobmp.parsed.mup_v6"
	EndOfRIBMessageTopic              = "gobmp.parsed.end_of_rib"
	StatsMessageTopic                 = "gobmp.parsed.statistics"
	RouteMirrorErrorMessageTopic      = "gobmp.parsed.route_mirror_error"
	AttributeErrorMessageTopic        = "gobmp.parsed.attribute_error"
	RawMessageTopic                   = "gobmp.raw"
)

var (
	brockerConnectTimeout = 120 * time.Second
	topicCreateTimeout    = 1 * time.Second
	// adminRetryMax controls sarama ClusterAdmin retry attempts. Exposed as a
	// var so tests can set it to 0 for fast failure without network retries.
	adminRetryMax = 120
	// netReadTimeout sets the TCP read deadline for sarama connections.
	// Defaults to sarama's built-in 30s. Tests set a short value so that
	// an unresponsive mock broker causes a fast read-timeout rather than hanging.
	netReadTimeout = 30 * time.Second
)

var (
	// topics defines a list of topic to initialize and connect,
	// initialization is done as a part of NewKafkaPublisher func.
	topicNames = []string{
		PeerTopic,
		UnicastMessageTopic,
		UnicastMessageV4Topic,
		UnicastMessageV6Topic,
		LSNodeMessageTopic,
		LSLinkMessageTopic,
		L3vpnMessageTopic,
		L3vpnMessageV4Topic,
		L3vpnMessageV6Topic,
		LSPrefixMessageTopic,
		LSSRv6SIDMessageTopic,
		SRPolicyCandidatePathMessageTopic,
		LSOpaqueMessageTopic,
		EVPNMessageTopic,
		SRPolicyMessageTopic,
		SRPolicyMessageV4Topic,
		SRPolicyMessageV6Topic,
		FlowspecMessageTopic,
		FlowspecMessageV4Topic,
		FlowspecMessageV6Topic,
		VPLSMessageTopic,
		MUPMessageTopic,
		MUPMessageV4Topic,
		MUPMessageV6Topic,
		EndOfRIBMessageTopic,
		StatsMessageTopic,
		RouteMirrorErrorMessageTopic,
		AttributeErrorMessageTopic,
		RawMessageTopic,
	}
	// optionalTopics are diagnostics. Existing ACLs may predate them, so a
	// topic which cannot be provisioned is logged and its messages are dropped
	// instead of failing startup.
	optionalTopics = []string{RouteMirrorErrorMessageTopic, AttributeErrorMessageTopic}
)

// TopicSpec describes the options used to create a Kafka topic.
// Nil or empty ConfigEntries leaves topic configuration at broker defaults.
type TopicSpec struct {
	Name              string
	NumPartitions     int32
	ReplicationFactor int16
	ConfigEntries     map[string]string
}

type publisher struct {
	clusterAdmin sarama.ClusterAdmin
	config       *sarama.Config
	producer     sarama.AsyncProducer
	stopCh       chan struct{}
	doneCh       chan struct{}
	stopOnce     sync.Once
	topicPrefix  string
	// unavailableTopics holds the optional topics whose provisioning failed.
	// Their messages are dropped so a missing topic cannot fill Sarama's queue
	// and block Input() for the route topics. The Once logs the first drop.
	unavailableTopics map[string]*sync.Once
}

// topicForMessage maps a BMP message type to its Kafka topic.
// It returns false for unsupported message types.
func topicForMessage(t int) (string, bool) {
	switch t {
	case bmp.PeerStateChangeMsg:
		return PeerTopic, true
	case bmp.UnicastPrefixMsg:
		return UnicastMessageTopic, true
	case bmp.UnicastPrefixV4Msg:
		return UnicastMessageV4Topic, true
	case bmp.UnicastPrefixV6Msg:
		return UnicastMessageV6Topic, true
	case bmp.LSNodeMsg:
		return LSNodeMessageTopic, true
	case bmp.LSLinkMsg:
		return LSLinkMessageTopic, true
	case bmp.L3VPNMsg:
		return L3vpnMessageTopic, true
	case bmp.L3VPNV4Msg:
		return L3vpnMessageV4Topic, true
	case bmp.L3VPNV6Msg:
		return L3vpnMessageV6Topic, true
	case bmp.LSPrefixMsg:
		return LSPrefixMessageTopic, true
	case bmp.LSSRv6SIDMsg:
		return LSSRv6SIDMessageTopic, true
	case bmp.SRPolicyCandidatePathMsg:
		return SRPolicyCandidatePathMessageTopic, true
	case bmp.LSOpaqueMsg:
		return LSOpaqueMessageTopic, true
	case bmp.EVPNMsg:
		return EVPNMessageTopic, true
	case bmp.SRPolicyMsg:
		return SRPolicyMessageTopic, true
	case bmp.SRPolicyV4Msg:
		return SRPolicyMessageV4Topic, true
	case bmp.SRPolicyV6Msg:
		return SRPolicyMessageV6Topic, true
	case bmp.FlowspecMsg:
		return FlowspecMessageTopic, true
	case bmp.FlowspecV4Msg:
		return FlowspecMessageV4Topic, true
	case bmp.FlowspecV6Msg:
		return FlowspecMessageV6Topic, true
	case bmp.VPLSMsg:
		return VPLSMessageTopic, true
	case bmp.MUPMsg:
		return MUPMessageTopic, true
	case bmp.MUPV4Msg:
		return MUPMessageV4Topic, true
	case bmp.MUPV6Msg:
		return MUPMessageV6Topic, true
	case bmp.EndOfRIBMsg:
		return EndOfRIBMessageTopic, true
	case bmp.StatsReportMsg:
		return StatsMessageTopic, true
	case bmp.RouteMirrorErrorMsg:
		return RouteMirrorErrorMessageTopic, true
	case bmp.AttributeErrorMsg:
		return AttributeErrorMessageTopic, true
	case bmp.BMPRawMsg:
		return RawMessageTopic, true
	}
	return "", false
}

func (p *publisher) PublishMessage(t int, key []byte, msg []byte) error {
	topic, ok := topicForMessage(t)
	if !ok {
		return fmt.Errorf("not implemented")
	}
	if dropOnce, unavailable := p.unavailableTopics[topic]; unavailable {
		dropOnce.Do(func() {
			glog.Warningf("Dropping diagnostics: topic %s was not provisioned (further drops are not logged)", WithTopicPrefix(p.topicPrefix, topic))
		})
		return nil
	}
	return p.produceMessage(WithTopicPrefix(p.topicPrefix, topic), key, msg)
}

func (p *publisher) produceMessage(topic string, key []byte, msg []byte) error {
	var k sarama.ByteEncoder
	var m sarama.ByteEncoder
	k = key
	m = msg
	p.producer.Input() <- &sarama.ProducerMessage{
		Topic: topic,
		Key:   k,
		Value: m,
	}

	return nil
}

// Stop waits for queued messages to finish delivery or fail before releasing
// the admin client. Call it after all PublishMessage calls have finished.
// Repeated and concurrent calls wait for the same complete shutdown.
// Completion follows Sarama's retry policy; no separate shutdown deadline applies.
func (p *publisher) Stop() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
		<-p.doneCh
		if p.clusterAdmin != nil {
			if err := p.clusterAdmin.Close(); err != nil {
				glog.Errorf("failed to close Kafka cluster admin: %v", err)
			}
		}
	})
}

// NewKafkaPublisher instantiates a new Kafka publisher. When SkipTopicCreation
// is true, topics must already exist because startup skips Admin API topic
// creation and validation.
func NewKafkaPublisher(kConfig *Config) (pub.Publisher, error) {
	glog.Infof("Initializing Kafka producer client")
	if err := validator(kConfig); err != nil {
		glog.Errorf("Failed to validate Kafka config: %v with error: %+v", kConfig, err)
		return nil, err
	}
	if glog.V(6) {
		sarama.Logger = log.New(os.Stdout, "[sarama]      ", log.LstdFlags)
	}
	config := sarama.NewConfig()
	config.ClientID = "gobmp-producer" + "_" + strconv.Itoa(rand.Intn(1000))
	config.Producer.Return.Successes = true
	config.Producer.Return.Errors = true
	config.Admin.Retry.Max = adminRetryMax
	config.Admin.Retry.Backoff = time.Second
	config.Metadata.Retry.Max = 300
	config.Metadata.Retry.Backoff = time.Second * 10
	config.Net.ReadTimeout = netReadTimeout
	config.Version = sarama.V3_0_0_0

	if kConfig.TLS {
		tlsConfig, err := newTLSConfig(kConfig.CAFile, kConfig.ClientCert, kConfig.ClientKey)
		if err != nil {
			glog.Errorf("failed to build TLS config with error: %+v", err)
			return nil, err
		}
		config.Net.TLS.Enable = true
		config.Net.TLS.Config = tlsConfig
		if kConfig.ClientCert != "" && kConfig.ClientKey != "" {
			glog.V(5).Infof("Kafka Mutual TLS enabled (ca: %q), client cert: %q", kConfig.CAFile, kConfig.ClientCert)
		} else {
			glog.V(5).Infof("Kafka TLS enabled (ca: %q)", kConfig.CAFile)
		}
	}

	kafkaSrvs := strings.Split(kConfig.ServerAddress, ",")
	var (
		ca                    sarama.ClusterAdmin
		err                   error
		adminOwnedByPublisher bool

		unavailableTopics = map[string]*sync.Once{}
	)
	defer func() {
		if ca != nil && !adminOwnedByPublisher {
			_ = ca.Close()
		}
	}()
	if !kConfig.SkipTopicCreation {
		ca, err = sarama.NewClusterAdmin(kafkaSrvs, config)
		if err != nil {
			glog.Errorf("failed to create cluster admin: %+v", err)
			return nil, err
		}
		cb, err := waitForControllerBrokerConnection(ca, config, brockerConnectTimeout)
		if err != nil {
			glog.Errorf("failed to open connection to the controller broker with error: %+v\n", err)
			return nil, err
		}
		glog.V(5).Infof("Connected to controller broker: %s id: %d\n", cb.Addr(), cb.ID())
		_ = cb.Close()
		for _, t := range topicNames {
			spec := &TopicSpec{
				Name:              WithTopicPrefix(kConfig.TopicPrefix, t),
				NumPartitions:     1,
				ReplicationFactor: 1,
				ConfigEntries:     map[string]string{"retention.ms": kConfig.TopicRetentionTimeMs},
			}
			if err := ensureTopic(ca, topicCreateTimeout, spec); err != nil {
				if slices.Contains(optionalTopics, t) {
					glog.Errorf("Failed to ensure optional topic %s, its messages will be dropped: %+v", spec.Name, err)
					unavailableTopics[t] = &sync.Once{}
					continue
				}
				glog.Errorf("New Kafka publisher failed to ensure requested topics with error: %+v", err)
				return nil, err
			}
		}
	} else {
		glog.Infof("Kafka topic creation skipped; topics must be pre-created before publishing")
		for _, t := range optionalTopics {
			topic := WithTopicPrefix(kConfig.TopicPrefix, t)
			if err := checkTopicExists(kafkaSrvs, config, topic); err != nil {
				glog.Errorf("Optional topic %s is not available, its messages will be dropped: %+v", topic, err)
				unavailableTopics[t] = &sync.Once{}
			}
		}
	}
	producer, err := sarama.NewAsyncProducer(kafkaSrvs, config)
	if err != nil {
		glog.Errorf("New Kafka publisher failed to start new async producer with error: %+v", err)
		return nil, err
	}
	glog.V(5).Infof("Initialized Kafka Async producer")
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func(producer sarama.AsyncProducer, stopCh <-chan struct{}) {
		defer close(doneCh)
		for {
			select {
			case <-producer.Successes():
			case err := <-producer.Errors():
				glog.Errorf("failed to produce message with error: %+v", *err)
			case <-stopCh:
				if err := producer.Close(); err != nil {
					glog.Errorf("failed to close Kafka producer: %v", err)
				}
				return
			}
		}
	}(producer, stopCh)

	adminOwnedByPublisher = true
	return &publisher{
		stopCh:       stopCh,
		doneCh:       doneCh,
		clusterAdmin: ca,
		config:       config,
		producer:     producer,
		topicPrefix:  kConfig.TopicPrefix,

		unavailableTopics: unavailableTopics,
	}, nil
}

// checkTopicExists reports an error when the metadata of all topics cannot be
// read or does not list topic. It never creates the topic.
func checkTopicExists(addrs []string, config *sarama.Config, topic string) error {
	client, err := sarama.NewClient(addrs, config)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.RefreshMetadata(); err != nil {
		return fmt.Errorf("refresh metadata: %w", err)
	}
	topics, err := client.Topics()
	if err != nil {
		return fmt.Errorf("list topics: %w", err)
	}
	if !slices.Contains(topics, topic) {
		return errors.New("topic does not exist")
	}
	return nil
}

func validator(kConfig *Config) error {
	if kConfig == nil {
		return errors.New("kafka config cannot be nil")
	}
	addrs := strings.Split(kConfig.ServerAddress, ",")
	for _, addr := range addrs {
		host, port, _ := net.SplitHostPort(addr)
		if host == "" || port == "" {
			return fmt.Errorf("%s: host or port cannot be ''", addr)
		}
		// Try to resolve if the hostname was used in the address
		if ip, err := net.LookupIP(host); err != nil || ip == nil {
			// Check if IP address was used in address instead of a host name
			if net.ParseIP(host) == nil {
				return fmt.Errorf("%s: fail to parse host part of address", addr)
			}
		}
		np, err := strconv.Atoi(port)
		if err != nil {
			return fmt.Errorf("%s: fail to parse port with error: %w", addr, err)
		}
		if np == 0 || np > math.MaxUint16 {
			return fmt.Errorf("%s: the value of port is invalid", addr)
		}
	}
	// validator for topic retention time
	i, err := strconv.Atoi(kConfig.TopicRetentionTimeMs)
	if err != nil {
		return err
	}
	if i < -1 {
		return fmt.Errorf("kafka topic retention time can not be less than 0")
	}
	if kConfig.TLS {
		// For Mutual TLS both must be provided, but if both are absent, then it is a normal TLS connection
		if (kConfig.ClientCert != "") != (kConfig.ClientKey != "") {
			return errors.New("kafka TLS is enabled both KafkaClientCert and KafkaClientKey both must be provided or both absent")
		}
	} else {
		// If TLS is not enabled, neither KafkaClientCert nor KafkaClientKey should be provided
		if kConfig.ClientCert != "" {
			return errors.New("kafka TLS is not enabled but KafkaClientCert is provided")
		}
		if kConfig.ClientKey != "" {
			return errors.New("kafka TLS is not enabled but KafkaClientKey is provided")
		}
	}

	return nil
}

func ensureTopic(ca sarama.ClusterAdmin, timeout time.Duration, spec *TopicSpec) error {
	if ca == nil {
		return errors.New("nil ClusterAdmin provided")
	}
	if spec == nil {
		return errors.New("nil TopicSpec provided")
	}
	topicDetail := &sarama.TopicDetail{
		NumPartitions:     spec.NumPartitions,
		ReplicationFactor: spec.ReplicationFactor,
		ConfigEntries:     make(map[string]*string, len(spec.ConfigEntries)),
	}
	for key, value := range spec.ConfigEntries {
		topicDetail.ConfigEntries[key] = &value
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	tout := time.NewTimer(timeout)
	defer tout.Stop()
	for {
		err := ca.CreateTopic(spec.Name, topicDetail, false)
		if errors.Is(err, sarama.ErrIncompleteResponse) {
			return err
		}
		if errors.Is(err, sarama.ErrTopicAlreadyExists) || errors.Is(err, sarama.ErrNoError) {
			return nil
		}
		if !errors.Is(err, sarama.ErrRequestTimedOut) {
			return err
		}
		select {
		case <-ticker.C:
			continue
		case <-tout.C:
			return fmt.Errorf("timeout waiting for topic %s", spec.Name)
		}
	}
}

func waitForControllerBrokerConnection(ca sarama.ClusterAdmin, config *sarama.Config, timeout time.Duration) (*sarama.Broker, error) {
	if ca == nil {
		return nil, errors.New("nil ClusterAdmin provided")
	}
	ticker := time.NewTicker(10 * time.Second)
	tout := time.NewTimer(timeout)
	defer func() {
		ticker.Stop()
		tout.Stop()
	}()
	cb, err := ca.Controller()
	if err != nil {
		return nil, err
	}
	if cb == nil {
		return nil, errors.New("nil controller broker returned")
	}
	for {
		if err := cb.Open(config); err == nil {
			if ok, err := cb.Connected(); err != nil {
				glog.Errorf("failed to connect to the controller broker with error: %+v, will retry in 10 seconds", err)
			} else {
				if ok {
					return cb, nil
				} else {
					glog.Errorf("kafka controller broker %s is not ready yet, will retry in 10 seconds", cb.Addr())
				}
			}
		} else {
			if errors.Is(err, sarama.ErrAlreadyConnected) {
				return cb, nil
			}
		}
		select {
		case <-ticker.C:
			continue
		case <-tout.C:
			return nil, fmt.Errorf("timeout waiting for the connection to the broker %s", cb.Addr())
		}
	}

}
