package main

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/golang/glog"
	"github.com/sbezverk/tools/kafka_consumer"
)

func processKafkaMsg(ctx context.Context, batchCh <-chan []kafka_consumer.Message, msgCh chan<- Msg, errCh chan<- error) {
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
				if len(msg.Msg.Value) == 0 {
					msg.AckCh <- fmt.Errorf("empty message value") // Acknowledge message even if we fail to process it to avoid blocking the consumer
					select {
					case errCh <- fmt.Errorf("empty message value"):
					case <-ctx.Done():
						return
					}
					continue
				}
				bmpMsg, err := decodeJSON(msg.Msg.Value)
				if err != nil {
					msg.AckCh <- fmt.Errorf("failed to unmarshal kafka message (len=%d): %v", len(msg.Msg.Value), err) // Acknowledge message even if we fail to process it to avoid blocking the consumer
					select {
					case errCh <- fmt.Errorf("failed to unmarshal kafka message (len=%d): %v", len(msg.Msg.Value), err):
					case <-ctx.Done():
						return
					}
					continue
				}
				ts := msg.Msg.Timestamp
				if ts.IsZero() {
					ts = time.Now()
				}
				msg.AckCh <- nil
				select {
				case msgCh <- &observedKafkaMessage{
					Topic:     msg.Msg.Topic,
					Partition: msg.Msg.Partition,
					Offset:    msg.Msg.Offset,
					Body:      bmpMsg,
					Timestamp: ts.UTC(),
					Raw:       msg.Msg.Value,
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

func kafkaConsumerOptions() ([]kafka_consumer.KafkaConsumerOption, error) {
	tlsCfg, err := validateTLSParams()
	if err != nil {
		return nil, err
	}
	if tlsCfg == nil {
		return nil, nil
	}
	return []kafka_consumer.KafkaConsumerOption{kafka_consumer.WithTLSConfig(tlsCfg)}, nil
}

type kafkaConsumerFactory func(context.Context, string, string, *kafka_consumer.KafkaConsumerConfig, ...kafka_consumer.KafkaConsumerOption) (kafka_consumer.KafkaConsumer, error)

var _ Consumer = &kafkaConsumer{}

type kafkaConsumer struct {
	ctx      context.Context
	consumer kafka_consumer.KafkaConsumer
	batchCh  chan []kafka_consumer.Message
	msgCh    chan Msg
	errCh    chan error
}

func (kc *kafkaConsumer) Start() error {
	kc.consumer.Start()
	go processKafkaMsg(kc.ctx, kc.batchCh, kc.msgCh, kc.errCh)
	return nil
}

func (kc *kafkaConsumer) Stop() {
	kc.consumer.Stop()
}

func (kc *kafkaConsumer) GetMsgCh() chan Msg {
	return kc.msgCh
}

func (kc *kafkaConsumer) GetErrCh() chan error {
	return kc.errCh
}

func (kc *kafkaConsumer) Name() string {
	return "kafka"
}

func createKafkaConsumer(ctx context.Context, broker, topic string, factory kafkaConsumerFactory) (Consumer, error) {
	opts, err := kafkaConsumerOptions()
	if err != nil {
		return nil, fmt.Errorf("TLS validation failed: %w", err)
	}
	kafkaCfg := kafka_consumer.KafkaConsumerConfig{
		Brokers:        []string{broker},
		ConsumerGroups: []string{"gobmp_validator"},
		Topics:         []string{topic},
	}
	consumer, err := factory(ctx, "gobmp_validator", "gobmp_validator_group_"+strconv.FormatInt(time.Now().UnixNano(), 10), &kafkaCfg, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create Kafka consumer: %w", err)
	}
	if consumer == nil {
		return nil, fmt.Errorf("failed to create Kafka consumer")
	}
	newConsumer := &kafkaConsumer{
		ctx:      ctx,
		consumer: consumer,
		msgCh:    make(chan Msg, 100),
		errCh:    make(chan error, 1),
	}
	topicsDescr := consumer.GetTopics()
	if len(topicsDescr) == 0 {
		consumer.Stop()
		return nil, fmt.Errorf("no topics found for Kafka consumer")
	}
	newConsumer.batchCh = topicsDescr[0].BatchChannel

	return newConsumer, nil
}
