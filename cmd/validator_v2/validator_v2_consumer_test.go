package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/IBM/sarama"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/sbezverk/tools/kafka_consumer"
	"github.com/sbezverk/tools/nats_consumer"
)

func TestMsgAccessors(t *testing.T) {
	ts := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	body := map[string]any{"action": "add"}
	raw := []byte(`{"action":"add"}`)

	tests := []struct {
		name string
		msg  Msg
	}{
		{name: "kafka", msg: &observedKafkaMessage{Timestamp: ts, Topic: "gobmp.parsed.peer", Body: body, Raw: raw}},
		{name: "nats", msg: &observedNATSMessage{Timestamp: ts, Topic: "gobmp.parsed.peer", Body: body, Raw: raw}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !tt.msg.GetTimestamp().Equal(ts) {
				t.Errorf("GetTimestamp() = %v, want %v", tt.msg.GetTimestamp(), ts)
			}
			if tt.msg.GetTopic() != "gobmp.parsed.peer" {
				t.Errorf("GetTopic() = %q, want gobmp.parsed.peer", tt.msg.GetTopic())
			}
			if tt.msg.GetBody()["action"] != "add" {
				t.Errorf("GetBody() = %v, want action=add", tt.msg.GetBody())
			}
			if string(tt.msg.GetRaw()) != string(raw) {
				t.Errorf("GetRaw() = %q, want %q", tt.msg.GetRaw(), raw)
			}
		})
	}
}

type fakeJSMsg struct {
	jetstream.Msg
	data    []byte
	subject string
	meta    *jetstream.MsgMetadata
	metaErr error
}

func (f *fakeJSMsg) Data() []byte    { return f.data }
func (f *fakeJSMsg) Subject() string { return f.subject }
func (f *fakeJSMsg) Metadata() (*jetstream.MsgMetadata, error) {
	return f.meta, f.metaErr
}

func TestProcessNATSMsg(t *testing.T) {
	ts := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	valid := func(meta *jetstream.MsgMetadata) jetstream.Msg {
		return &fakeJSMsg{data: []byte(`{"action":"add","prefix_len":24}`), subject: "gobmp.parsed.unicast_prefix_v4", meta: meta}
	}

	tests := []struct {
		name    string
		msg     jetstream.Msg
		wantErr string
		wantTS  time.Time
	}{
		{name: "valid message", msg: valid(&jetstream.MsgMetadata{Timestamp: ts}), wantTS: ts},
		{name: "zero timestamp falls back to now", msg: valid(&jetstream.MsgMetadata{})},
		{name: "nil message", msg: nil, wantErr: "empty message value"},
		{name: "empty data", msg: &fakeJSMsg{meta: &jetstream.MsgMetadata{}}, wantErr: "empty message data"},
		{name: "metadata error", msg: &fakeJSMsg{data: []byte(`{}`), metaErr: errors.New("no metadata")}, wantErr: "failed to get message metadata"},
		{name: "nil metadata", msg: &fakeJSMsg{data: []byte(`{}`)}, wantErr: "failed to get message metadata"},
		{name: "invalid JSON", msg: &fakeJSMsg{data: []byte(`{`), meta: &jetstream.MsgMetadata{}}, wantErr: "failed to unmarshal nats message"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			batchCh := make(chan []nats_consumer.Message, 1)
			msgCh := make(chan Msg, 1)
			errCh := make(chan error, 1)
			go processNATSMsg(ctx, batchCh, msgCh, errCh)

			before := time.Now().UTC()
			ackCh := make(chan error, 1)
			batchCh <- []nats_consumer.Message{{Msg: tt.msg, AckCh: ackCh}}

			ackErr := <-ackCh
			if tt.wantErr != "" {
				if ackErr == nil || !strings.Contains(ackErr.Error(), tt.wantErr) {
					t.Fatalf("ack error = %v, want it to contain %q", ackErr, tt.wantErr)
				}
				if err := <-errCh; err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("errCh error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if ackErr != nil {
				t.Fatalf("ack error = %v, want nil", ackErr)
			}
			got := <-msgCh
			if got.GetTopic() != "gobmp.parsed.unicast_prefix_v4" {
				t.Errorf("topic = %q, want gobmp.parsed.unicast_prefix_v4", got.GetTopic())
			}
			if _, ok := got.GetBody()["prefix_len"].(interface{ String() string }); !ok {
				t.Errorf("prefix_len type = %T, want json.Number", got.GetBody()["prefix_len"])
			}
			if tt.wantTS.IsZero() {
				if got.GetTimestamp().Before(before) {
					t.Errorf("timestamp = %v, want >= %v", got.GetTimestamp(), before)
				}
			} else if !got.GetTimestamp().Equal(tt.wantTS) {
				t.Errorf("timestamp = %v, want %v", got.GetTimestamp(), tt.wantTS)
			}
		})
	}
}

func TestProcessNATSMsgClosedBatchChannel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	batchCh := make(chan []nats_consumer.Message)
	errCh := make(chan error, 1)
	go processNATSMsg(ctx, batchCh, make(chan Msg, 1), errCh)
	close(batchCh)

	if err := <-errCh; err == nil || !strings.Contains(err.Error(), "batch channel closed") {
		t.Fatalf("errCh = %v, want batch channel closed", err)
	}
}

func TestProcessMsgStopsOnContextCancel(t *testing.T) {
	tests := []struct {
		name string
		run  func(ctx context.Context, done chan<- struct{})
	}{
		{name: "nats", run: func(ctx context.Context, done chan<- struct{}) {
			processNATSMsg(ctx, make(chan []nats_consumer.Message), make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "kafka", run: func(ctx context.Context, done chan<- struct{}) {
			processKafkaMsg(ctx, make(chan []kafka_consumer.Message), make(chan Msg), make(chan error))
			close(done)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go tt.run(ctx, done)
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("process did not stop after context cancellation")
			}
		})
	}
}

type fakeNATSConsumer struct {
	nats_consumer.NATSConsumer
	topics   []nats_consumer.TopicDescr
	startErr error
	started  bool
	stopped  bool
}

func (f *fakeNATSConsumer) Start() error {
	f.started = true
	return f.startErr
}
func (f *fakeNATSConsumer) Stop()                                 { f.stopped = true }
func (f *fakeNATSConsumer) GetTopics() []nats_consumer.TopicDescr { return f.topics }

func TestNATSConsumerLifecycle(t *testing.T) {
	tests := []struct {
		name        string
		topics      []nats_consumer.TopicDescr
		startErr    error
		wantErr     string
		wantStarted bool
	}{
		{name: "no topics", wantErr: "no topics found"},
		{name: "start error", topics: []nats_consumer.TopicDescr{{Name: "t", BatchChannel: make(chan []nats_consumer.Message)}}, startErr: errors.New("connect failed"), wantErr: "connect failed", wantStarted: true},
		{name: "success", topics: []nats_consumer.TopicDescr{{Name: "t", BatchChannel: make(chan []nats_consumer.Message, 1)}}, wantStarted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			fake := &fakeNATSConsumer{topics: tt.topics, startErr: tt.startErr}
			var c Consumer = &natsConsumer{ctx: ctx, consumer: fake, msgCh: make(chan Msg, 1), errCh: make(chan error, 1)}

			err := c.Start()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Start() error = %v, want it to contain %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			if fake.started != tt.wantStarted {
				t.Errorf("underlying consumer started = %t, want %t", fake.started, tt.wantStarted)
			}
			if c.Name() != "nats" {
				t.Errorf("Name() = %q, want nats", c.Name())
			}
			if c.GetMsgCh() == nil || c.GetErrCh() == nil {
				t.Error("message or error channel is nil")
			}
			if tt.wantErr != "" {
				return
			}

			ackCh := make(chan error, 1)
			tt.topics[0].BatchChannel <- []nats_consumer.Message{{
				Msg:   &fakeJSMsg{data: []byte(`{"action":"add"}`), subject: "t", meta: &jetstream.MsgMetadata{Timestamp: time.Now()}},
				AckCh: ackCh,
			}}
			select {
			case got := <-c.GetMsgCh():
				if got.GetTopic() != "t" {
					t.Errorf("topic = %q, want t", got.GetTopic())
				}
			case <-time.After(time.Second):
				t.Fatal("no message received through the consumer")
			}
			c.Stop()
			if !fake.stopped {
				t.Error("Stop() did not stop the underlying consumer")
			}
		})
	}
}

func TestCreateNATSConsumer(t *testing.T) {
	caFile, clientCertFile, clientKeyFile := createTLSParamsTestFiles(t)

	tests := []struct {
		name       string
		server     string
		tls        bool
		ca         string
		clientCert string
		clientKey  string
		wantErr    string
	}{
		{name: "plain", server: "nats://127.0.0.1:4222"},
		{name: "unsupported scheme", server: "http://127.0.0.1:4222", wantErr: "unsupported scheme"},
		{name: "tls scheme without TLS enabled", server: "tls://127.0.0.1:4222", wantErr: "no TLS config provided"},
		{name: "TLS", server: "tls://127.0.0.1:4222", tls: true, ca: caFile},
		{name: "mutual TLS", server: "tls://127.0.0.1:4222", tls: true, ca: caFile, clientCert: clientCertFile, clientKey: clientKeyFile},
		{name: "TLS with plain scheme", server: "nats://127.0.0.1:4222", tls: true, ca: caFile, wantErr: "is not secure"},
		{name: "invalid TLS parameters", server: "tls://127.0.0.1:4222", tls: true, ca: "/nonexistent/ca.pem", wantErr: "TLS config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setTLSParamsForTest(t, tt.tls, tt.ca, tt.clientCert, tt.clientKey)

			c, err := createNATSConsumer(context.Background(), tt.server, "gobmp.parsed.unicast_prefix_v4")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("createNATSConsumer() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("createNATSConsumer() error = %v", err)
			}
			if c == nil || c.Name() != "nats" {
				t.Fatalf("createNATSConsumer() = %v, want nats consumer", c)
			}
		})
	}
}

func TestKafkaConsumerLifecycle(t *testing.T) {
	setTLSParamsForTest(t, false, "", "", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	batchCh := make(chan []kafka_consumer.Message, 1)
	factory := func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
		return &fakeKafkaConsumer{topics: []kafka_consumer.TopicDescr{{Name: "t", BatchChannel: batchCh}}}, nil
	}
	c, err := createKafkaConsumer(ctx, "kafka:9092", "t", factory)
	if err != nil {
		t.Fatalf("createKafkaConsumer() error = %v", err)
	}
	if err := c.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer c.Stop()

	ackCh := make(chan error, 1)
	batchCh <- []kafka_consumer.Message{{
		Msg:   &sarama.ConsumerMessage{Topic: "t", Value: []byte(`{"action":"add"}`), Timestamp: time.Now()},
		AckCh: ackCh,
	}}
	select {
	case got := <-c.GetMsgCh():
		if got.GetTopic() != "t" {
			t.Errorf("topic = %q, want t", got.GetTopic())
		}
	case err := <-c.GetErrCh():
		t.Fatalf("unexpected consumer error: %v", err)
	case <-time.After(time.Second):
		t.Fatal("no message received through the consumer")
	}
}

func TestValidateInputParamsNATS(t *testing.T) {
	origTestFile, origAPISrv, origKafkaSrv, origNATSSrv, origTLS, origDelay := testFile, apiSrv, kafkaSrv, natsSrv, enableTLS, cleanupDelaySec
	t.Cleanup(func() {
		testFile, apiSrv, kafkaSrv, natsSrv, enableTLS, cleanupDelaySec = origTestFile, origAPISrv, origKafkaSrv, origNATSSrv, origTLS, origDelay
	})

	tests := []struct {
		name    string
		kafka   string
		nats    string
		tls     bool
		wantErr string
	}{
		{name: "nats server", nats: "nats://127.0.0.1:4222"},
		{name: "nats server is trimmed", nats: "  nats://127.0.0.1:4222 "},
		{name: "tls server with TLS enabled", nats: "tls://127.0.0.1:4222", tls: true},
		{name: "tls scheme without TLS flag", nats: "tls://127.0.0.1:4222"},
		{name: "both servers", kafka: "kafka:9092", nats: "nats://127.0.0.1:4222", wantErr: "cannot specify both"},
		{name: "no servers", wantErr: "missing required messaging server address"},
		{name: "unparsable nats address", nats: "://bad", wantErr: "invalid NATS server address"},
		{name: "unsupported nats scheme", nats: "http://127.0.0.1:4222", wantErr: "invalid NATS server scheme"},
		{name: "address without scheme", nats: "127.0.0.1:4222", wantErr: "invalid NATS server address"},
		{name: "TLS enabled with nats scheme", nats: "nats://127.0.0.1:4222", tls: true, wantErr: "must be 'tls'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testFile, apiSrv, kafkaSrv, natsSrv, enableTLS, cleanupDelaySec = "case.json", "http://127.0.0.1:8080", tt.kafka, tt.nats, tt.tls, 60

			err := validateInputParams()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateInputParams() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateInputParams() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestStartConsumer(t *testing.T) {
	origKafkaSrv, origNATSSrv := kafkaSrv, natsSrv
	t.Cleanup(func() { kafkaSrv, natsSrv = origKafkaSrv, origNATSSrv })
	setTLSParamsForTest(t, false, "", "", "")

	okFactory := func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
		return &fakeKafkaConsumer{topics: []kafka_consumer.TopicDescr{{Name: "t", BatchChannel: make(chan []kafka_consumer.Message)}}}, nil
	}
	errFactory := func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
		return nil, errors.New("broker unavailable")
	}
	nilFactory := func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error) {
		return nil, nil
	}

	tests := []struct {
		name     string
		kafka    string
		nats     string
		factory  kafkaConsumerFactory
		wantName string
		wantErr  string
	}{
		{name: "kafka", kafka: "kafka:9092", factory: okFactory, wantName: "kafka"},
		{name: "kafka factory error", kafka: "kafka:9092", factory: errFactory, wantErr: "broker unavailable"},
		{name: "kafka factory returns no consumer", kafka: "kafka:9092", factory: nilFactory, wantErr: "failed to create Kafka consumer"},
		{name: "nats invalid address", nats: "http://127.0.0.1:4222", factory: okFactory, wantErr: "unsupported scheme"},
		{name: "nats server unreachable", nats: "nats://127.0.0.1:1", factory: okFactory, wantErr: "failed to start nats consumer"},
		{name: "no server", factory: okFactory, wantErr: "no valid messaging server specified"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kafkaSrv, natsSrv = tt.kafka, tt.nats
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			c, err := startConsumer(ctx, "t", tt.factory)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("startConsumer() error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("startConsumer() error = %v", err)
			}
			defer c.Stop()
			if c.Name() != tt.wantName {
				t.Errorf("Name() = %q, want %q", c.Name(), tt.wantName)
			}
		})
	}
}

func TestProcessMsgStopsWhenResultsCannotBeDelivered(t *testing.T) {
	validJSON := []byte(`{"action":"add"}`)
	tests := []struct {
		name       string
		wantAckErr bool
		run        func(ctx context.Context, ackCh chan error, done chan<- struct{})
	}{
		{name: "kafka empty value", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []kafka_consumer.Message, 1)
			batchCh <- []kafka_consumer.Message{{Msg: &sarama.ConsumerMessage{}, AckCh: ackCh}}
			processKafkaMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "kafka invalid JSON", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []kafka_consumer.Message, 1)
			batchCh <- []kafka_consumer.Message{{Msg: &sarama.ConsumerMessage{Value: []byte(`{`)}, AckCh: ackCh}}
			processKafkaMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "kafka valid message", wantAckErr: false, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []kafka_consumer.Message, 1)
			batchCh <- []kafka_consumer.Message{{Msg: &sarama.ConsumerMessage{Value: validJSON}, AckCh: ackCh}}
			processKafkaMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "nats nil message", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []nats_consumer.Message, 1)
			batchCh <- []nats_consumer.Message{{AckCh: ackCh}}
			processNATSMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "nats empty data", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []nats_consumer.Message, 1)
			batchCh <- []nats_consumer.Message{{Msg: &fakeJSMsg{}, AckCh: ackCh}}
			processNATSMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "nats metadata error", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []nats_consumer.Message, 1)
			batchCh <- []nats_consumer.Message{{Msg: &fakeJSMsg{data: validJSON, metaErr: errors.New("no metadata")}, AckCh: ackCh}}
			processNATSMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "nats invalid JSON", wantAckErr: true, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []nats_consumer.Message, 1)
			batchCh <- []nats_consumer.Message{{Msg: &fakeJSMsg{data: []byte(`{`), meta: &jetstream.MsgMetadata{}}, AckCh: ackCh}}
			processNATSMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
		{name: "nats valid message", wantAckErr: false, run: func(ctx context.Context, ackCh chan error, done chan<- struct{}) {
			batchCh := make(chan []nats_consumer.Message, 1)
			batchCh <- []nats_consumer.Message{{Msg: &fakeJSMsg{data: validJSON, meta: &jetstream.MsgMetadata{}}, AckCh: ackCh}}
			processNATSMsg(ctx, batchCh, make(chan Msg), make(chan error))
			close(done)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			// The result channels have no readers, so the process blocks until the context is canceled.
			ackCh := make(chan error, 1)
			done := make(chan struct{})
			go tt.run(ctx, ackCh, done)
			if ackErr := <-ackCh; (ackErr != nil) != tt.wantAckErr {
				t.Fatalf("ack error = %v, want error: %t", ackErr, tt.wantAckErr)
			}
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("process did not stop after context cancellation")
			}
		})
	}
}

func TestKafkaMessageWithoutTimestampUsesCurrentTime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	batchCh := make(chan []kafka_consumer.Message, 1)
	msgCh := make(chan Msg, 1)
	go processKafkaMsg(ctx, batchCh, msgCh, make(chan error, 1))

	before := time.Now().UTC()
	ackCh := make(chan error, 1)
	batchCh <- []kafka_consumer.Message{{Msg: &sarama.ConsumerMessage{Topic: "t", Value: []byte(`{"action":"add"}`)}, AckCh: ackCh}}
	if err := <-ackCh; err != nil {
		t.Fatalf("ack error = %v, want nil", err)
	}
	if got := <-msgCh; got.GetTimestamp().Before(before) {
		t.Fatalf("timestamp = %v, want >= %v", got.GetTimestamp(), before)
	}
}

func TestWaitForMessageIgnoresNilMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	msgCh := make(chan Msg, 2)
	msgCh <- nil
	msgCh <- &observedNATSMessage{Timestamp: time.Now().Add(time.Second), Body: map[string]any{"action": "add"}}

	got, err := waitForMessage(ctx, msgCh, make(chan error), time.Now(), map[string]any{"action": "add"})
	if err != nil || got == nil {
		t.Fatalf("waitForMessage() = %v, %v, want the non-nil message", got, err)
	}
}
