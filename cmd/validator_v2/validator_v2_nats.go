package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/golang/glog"
	nats_publisher "github.com/sbezverk/gobmp/pkg/nats"
	"github.com/sbezverk/tools/nats_consumer"
)

func processNATSMsg(ctx context.Context, batchCh <-chan []nats_consumer.Message, msgCh chan<- Msg, errCh chan<- error) {
	for {
		select {
		case <-ctx.Done():
			glog.Info("shutdown signal received")
			return

		case batch, ok := <-batchCh:
			if !ok {
				glog.Info("batch channel closed")
				select {
				case errCh <- fmt.Errorf("batch channel closed"):
				case <-ctx.Done():
				}
				return
			}

			// Process each message individually (not bulk) since we need Read-Modify-Write
			for _, msg := range batch {
				if msg.Msg == nil {
					msg.AckCh <- fmt.Errorf("empty message value") // Acknowledge message even if we fail to process it to avoid blocking the consumer
					select {
					case errCh <- fmt.Errorf("empty message value"):
					case <-ctx.Done():
						return
					}
					continue
				}
				data := msg.Msg.Data()
				if len(data) == 0 {
					msg.AckCh <- fmt.Errorf("empty message data")
					select {
					case errCh <- fmt.Errorf("empty message data"):
					case <-ctx.Done():
						return
					}
					continue
				}
				meta, err := msg.Msg.Metadata()
				if err != nil || meta == nil {
					msg.AckCh <- fmt.Errorf("failed to get message metadata: %v", err)
					select {
					case errCh <- fmt.Errorf("failed to get message metadata: %v", err):
					case <-ctx.Done():
						return
					}
					continue
				}

				bmpMsg, err := decodeJSON(data)
				if err != nil {
					msg.AckCh <- fmt.Errorf("failed to unmarshal nats message (len=%d): %v", len(data), err) // Acknowledge message even if we fail to process it to avoid blocking the consumer
					select {
					case errCh <- fmt.Errorf("failed to unmarshal nats message (len=%d): %v", len(data), err):
					case <-ctx.Done():
						return
					}
					continue
				}

				ts := meta.Timestamp

				if ts.IsZero() {
					ts = time.Now()
				}
				msg.AckCh <- nil
				select {
				case msgCh <- &observedNATSMessage{
					Topic:     msg.Msg.Subject(),
					Body:      bmpMsg,
					Timestamp: ts.UTC(),
					Raw:       data,
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

var _ Consumer = &natsConsumer{}

type natsConsumer struct {
	ctx      context.Context
	consumer nats_consumer.NATSConsumer
	msgCh    chan Msg
	errCh    chan error
}

func (nc *natsConsumer) Start() error {
	topics := nc.consumer.GetTopics()
	if len(topics) == 0 {
		nc.consumer.Stop()
		return fmt.Errorf("no topics found")
	}
	if err := nc.consumer.Start(); err != nil {
		return err
	}
	for _, topic := range topics {
		go processNATSMsg(nc.ctx, topic.BatchChannel, nc.msgCh, nc.errCh)
	}

	return nil
}

func (nc *natsConsumer) Stop() {
	nc.consumer.Stop()
}

func (nc *natsConsumer) GetMsgCh() chan Msg {
	return nc.msgCh
}

func (nc *natsConsumer) GetErrCh() chan error {
	return nc.errCh
}

func (nc *natsConsumer) Name() string {
	return "nats"
}

func createNATSConsumer(ctx context.Context, natsServer, topic string) (Consumer, error) {

	cfg := &nats_consumer.NATSConsumerConfig{
		Servers:          []string{natsServer},
		Stream:           nats_publisher.NATSgoBMPStreamName,
		Topics:           []string{topic},
		Durable:          nats_publisher.NATSgoBMPStreamName + "_consumer_" + strconv.FormatInt(time.Now().UnixNano(), 10),
		ReliableDelivery: false,
	}
	opts := []nats_consumer.NATSConsumerOption{}
	if enableTLS {
		tlsCfg, err := validateTLSParams()
		if err != nil {
			return nil, err
		}
		opts = append(opts, nats_consumer.WithTLSConfig(tlsCfg))
	}
	consumer, err := nats_consumer.NewNATSConsumerWithOpts(ctx, nats_publisher.NATSgoBMPStreamName+"-validator_v2", cfg, opts...)
	if err != nil {
		return nil, err
	}

	return &natsConsumer{
		ctx:      ctx,
		consumer: consumer,
		msgCh:    make(chan Msg, 100),
		errCh:    make(chan error, 1),
	}, nil
}
