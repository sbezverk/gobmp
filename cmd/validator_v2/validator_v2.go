package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/config"
	"github.com/sbezverk/tools/kafka_consumer"
)

var (
	testFile        string
	apiSrv          string
	kafkaSrv        string
	natsSrv         string
	enableTLS       bool
	serverCA        string
	clientCert      string
	clientKey       string
	cleanupDelaySec int
)

type Msg interface {
	GetTimestamp() time.Time
	GetBody() map[string]any
	GetTopic() string
	GetRaw() []byte
}

type Consumer interface {
	Name() string
	Start() error
	Stop()
	GetMsgCh() chan Msg
	GetErrCh() chan error
}

func init() {
	flag.StringVar(&testFile, "test-file", "", "Path to the test file")
	flag.StringVar(&apiSrv, "api-srv", "", "API server address")
	flag.StringVar(&kafkaSrv, "kafka-srv", "", "Kafka server address")
	flag.StringVar(&natsSrv, "nats-srv", "", "NATS server address")
	flag.BoolVar(&enableTLS, "enable-tls", false, "Enable TLS for a connection to the messaging server")
	flag.StringVar(&serverCA, "server-ca", "", "Path to the messaging server CA certificate")
	flag.StringVar(&clientCert, "client-cert", "", "Path to the messaging server client certificate")
	flag.StringVar(&clientKey, "client-key", "", "Path to the messaging server client key")
	flag.IntVar(&cleanupDelaySec, "cleanup-delay-sec", 60, "Delay in seconds before cleanup")
}

func validateAndNormalize(f *Fixture) error {
	if f.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema version: %d", f.SchemaVersion)
	}
	f.Name = strings.TrimSpace(f.Name)
	if f.Name == "" {
		return fmt.Errorf("name is required")
	}
	f.Inject.Path = strings.TrimSpace(f.Inject.Path)
	if f.Inject.Path == "" {
		f.Inject.Path = injectPath
	}
	f.Observe.Source = strings.TrimSpace(f.Observe.Source)
	if f.Observe.Source == "" {
		return fmt.Errorf("observe.source is required")
	}
	f.Observe.Topic = strings.TrimSpace(f.Observe.Topic)
	if f.Observe.Topic == "" {
		return fmt.Errorf("observe.topic is required")
	}
	f.Observe.timeoutSec = 120
	if f.Observe.Timeout != "" {
		t, err := strconv.ParseInt(f.Observe.Timeout, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid observe.timeout: %v", err)
		}
		if t <= 0 {
			return fmt.Errorf("observe.timeout must be positive")
		}
		f.Observe.timeoutSec = int(t)
	}
	var body any
	dec := json.NewDecoder(bytes.NewReader(f.Inject.Body))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return fmt.Errorf("invalid inject.body: %v", err)
	}
	if len(f.Observe.Match) == 0 {
		return fmt.Errorf("observe.match is required")
	}
	switch {
	case len(f.Expect.Equals) > 0:
	case len(f.Expect.Contains) > 0:
	case len(f.Expect.Present) > 0:
	case len(f.Expect.Absent) > 0:
	case len(f.Expect.NonEmpty) > 0:
	default:
		return fmt.Errorf("expect is required for a successful test")
	}
	if f.Cleanup != nil {
		f.Cleanup.Path = strings.TrimSpace(f.Cleanup.Path)
		if f.Cleanup.Path == "" {
			f.Cleanup.Path = injectPath
		}
		var body any
		dec := json.NewDecoder(bytes.NewReader(f.Cleanup.Body))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			return fmt.Errorf("invalid cleanup.body: %v", err)
		}
	}

	return nil
}

func injectBody(apiSrv, path string, body json.RawMessage) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	apiPath, err := url.JoinPath(apiSrv, path)
	if err != nil {
		return fmt.Errorf("failed to join API path: %v", err)
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		apiPath,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		Timeout: 15 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to execute request: %v", err)
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("POST failed: status=%s body=%s", resp.Status, string(respBody))
	}

	var out InjectResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("failed to decode response: %v", err)
	}

	if out.Accepted == len(out.Updates) {
		for _, update := range out.Updates {
			if err != nil {
				break
			}
			if !update.Queued {
				err = fmt.Errorf("injected update not queued: prefix=%s action=%s bytes=%d", update.Prefix, update.Action, update.Bytes)
				glog.Infof("Injected update: prefix=%s action=%s bytes=%d", update.Prefix, update.Action, update.Bytes)
			} else {
				if glog.V(3) {
					glog.Infof("Injected update queued: prefix=%s action=%s", update.Prefix, update.Action)
				}
			}
		}
	} else {
		return fmt.Errorf("inject not accepted: %v", out)
	}

	return err
}

func checkSession(apiSrv, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	apiPath, err := url.JoinPath(apiSrv, path)
	if err != nil {
		return fmt.Errorf("failed to join API path: %v", err)
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		apiPath,
		nil,
	)
	if err != nil {
		return fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		Timeout: 15 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to execute request: %v", err)
	}
	defer func() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET failed: status=%s body=%s", resp.Status, string(respBody))
	}

	var out SessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("failed to decode response: %v", err)
	}

	return nil
}

func validateInputParams() error {
	testFile = strings.TrimSpace(testFile)
	if testFile == "" {
		return fmt.Errorf("missing required test file name")
	}
	apiSrv = strings.TrimSpace(apiSrv)
	if apiSrv == "" {
		return fmt.Errorf("missing required API server address")
	}
	if _, err := url.Parse(apiSrv); err != nil {
		return fmt.Errorf("invalid API server address: %v", err)
	}
	kafkaSrv = strings.TrimSpace(kafkaSrv)
	natsSrv = strings.TrimSpace(natsSrv)
	if kafkaSrv == "" && natsSrv == "" {
		return fmt.Errorf("missing required messaging server address")
	}
	if kafkaSrv != "" && natsSrv != "" {
		return fmt.Errorf("cannot specify both Kafka and NATS server addresses")
	}
	if natsSrv != "" {
		url, err := url.Parse(natsSrv)
		if err != nil {
			return fmt.Errorf("invalid NATS server address: %v", err)
		}
		if url.Scheme != "nats" && url.Scheme != "tls" {
			return fmt.Errorf("invalid NATS server scheme: %s", url.Scheme)
		}
		if enableTLS && url.Scheme != "tls" {
			return fmt.Errorf("NATS server scheme must be 'tls' when TLS is enabled")
		}
	}
	if cleanupDelaySec < 0 || cleanupDelaySec > 120 {
		return fmt.Errorf("cleanup delay must be positive number of seconds between 0 and 120")
	}

	return nil
}

func main() {
	_ = flag.Set("logtostderr", "true")
	flag.Parse()

	if err := validateInputParams(); err != nil {
		glog.Errorf("invalid input parameters: %v", err)
		os.Exit(1)
	}
	f, err := os.Open(testFile)
	if err != nil {
		glog.Errorf("failed to open test file: %v", err)
		os.Exit(1)
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	b, err := io.ReadAll(f)
	if err != nil {
		glog.Errorf("failed to read test file: %v", err)
		os.Exit(1)
	}
	var fixture Fixture
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	if err := dec.Decode(&fixture); err != nil {
		glog.Errorf("failed to unmarshal test file: %v", err)
		os.Exit(1)
	}

	if err := validateAndNormalize(&fixture); err != nil {
		glog.Errorf("validation failed: %v", err)
		os.Exit(1)
	}

	if err := checkSession(apiSrv, "/readyz"); err != nil {
		glog.Errorf("session check failed: %v", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(fixture.Observe.timeoutSec)*time.Second)
	defer cancel()

	consumer, err := startConsumer(ctx, fixture.Observe.Topic, kafka_consumer.NewKafkaConsumerWithOpts)
	if err != nil {
		glog.Errorf("%v", err)
		os.Exit(1)
	}
	defer consumer.Stop()

	msgCh := consumer.GetMsgCh()
	errCh := consumer.GetErrCh()

	notBefore := time.Now().UTC()

	if err := injectBody(apiSrv, fixture.Inject.Path, fixture.Inject.Body); err != nil {
		glog.Errorf("inject failed: %v", err)
		os.Exit(1)
	}

	msg, err := waitForMessage(ctx, msgCh, errCh, notBefore, fixture.Observe.Match)
	if err != nil {
		glog.Errorf("failed to receive message: %v", err)
		os.Exit(1)
	}

	if glog.V(3) {
		glog.Infof("Received message: topic=%s timestamp=%s body=%s", msg.GetTopic(), msg.GetTimestamp().Format(time.RFC3339), string(msg.GetRaw()))
	}

	testErr := validateExpected(msg.GetBody(), fixture.Expect)

	if fixture.Cleanup != nil {
		// For now just sleep for cleanupDelaySec seconds before clean up to check the router
		time.Sleep(time.Second * time.Duration(cleanupDelaySec))

		if err := injectBody(apiSrv, fixture.Cleanup.Path, fixture.Cleanup.Body); err != nil {
			glog.Errorf("cleanup failed: %v", err)
			os.Exit(1)
		}
	}
	if testErr != nil {
		glog.Errorf("validation failed: %v", testErr)
		os.Exit(1)
	} else {
		glog.Infof("Test '%s' executed successfully", fixture.Name)
		os.Exit(0)
	}
}

// startConsumer creates and starts the consumer for the messaging server selected by
// the --kafka-srv or --nats-srv flag.
func startConsumer(ctx context.Context, topic string, factory kafkaConsumerFactory) (Consumer, error) {
	var consumer Consumer
	var err error
	switch {
	case kafkaSrv != "":
		consumer, err = createKafkaConsumer(ctx, kafkaSrv, topic, factory)
	case natsSrv != "":
		consumer, err = createNATSConsumer(ctx, natsSrv, topic)
	default:
		return nil, fmt.Errorf("no valid messaging server specified")
	}
	if err != nil {
		return nil, err
	}
	if err := consumer.Start(); err != nil {
		return nil, fmt.Errorf("failed to start %s consumer: %v", consumer.Name(), err)
	}

	return consumer, nil
}

func waitForMessage(ctx context.Context, msgCh <-chan Msg, errCh <-chan error, notBefore time.Time, match map[string]any) (Msg, error) {
messages:
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("timeout waiting for message")
		case err := <-errCh:
			return nil, fmt.Errorf("error from consumer: %v", err)
		case msg, ok := <-msgCh:
			if !ok {
				return nil, fmt.Errorf("consumer message channel closed")
			}
			if msg == nil {
				continue // Ignore nil messages
			}
			if msg.GetTimestamp().Before(notBefore) {
				continue // Ignore messages that were received before the injection
			}
			for k, v := range match {
				if msgVal, ok := msg.GetBody()[k]; !ok || !valueEqual(msgVal, v) {
					continue messages // This message does not match the criteria, keep waiting
				}
			}
			return msg, nil
		}
	}
}

func matchSubset(actual, expected any) bool {
	switch exp := expected.(type) {
	case map[string]any:
		act, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for k, expVal := range exp {
			actVal, ok := act[k]
			if !ok || !matchSubset(actVal, expVal) {
				return false
			}
		}
		return true

	case []any:
		act, ok := actual.([]any)
		if !ok {
			return false
		}
		for _, expItem := range exp {
			found := false
			for _, actItem := range act {
				if matchSubset(actItem, expItem) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true

	default:
		return scalarEqual(actual, expected)
	}
}

func scalarEqual(actual, expected any) bool {
	if reflect.DeepEqual(actual, expected) {
		return true
	}

	av, aok := numberAsString(actual)
	ev, eok := numberAsString(expected)
	return aok && eok && av == ev
}

func numberAsString(v any) (string, bool) {
	switch x := v.(type) {
	case json.Number:
		return x.String(), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int:
		return strconv.Itoa(x), true
	case int64:
		return strconv.FormatInt(x, 10), true
	default:
		return "", false
	}
}

func valueEqual(actual, expected any) bool {
	switch exp := expected.(type) {
	case map[string]any:
		act, ok := actual.(map[string]any)
		if !ok || len(act) != len(exp) {
			return false
		}
		for k, expVal := range exp {
			actVal, ok := act[k]
			if !ok || !valueEqual(actVal, expVal) {
				return false
			}
		}
		return true

	case []any:
		act, ok := actual.([]any)
		if !ok || len(act) != len(exp) {
			return false
		}
		for i := range exp {
			if !valueEqual(act[i], exp[i]) {
				return false
			}
		}
		return true

	default:
		return scalarEqual(actual, expected)
	}
}

func validateExpected(msg map[string]any, expect ExpectSpec) error {
	if len(expect.Equals) > 0 {
		for k, v := range expect.Equals {
			if msgVal, ok := msg[k]; !ok || !valueEqual(msgVal, v) {
				return fmt.Errorf("expected equals: key=%s expected=%v got=%v", k, v, msgVal)
			}
		}
	}
	if len(expect.Contains) > 0 {
		for k, v := range expect.Contains {
			if msgVal, ok := msg[k]; !ok || !contains(msgVal, v) {
				return fmt.Errorf("expected contains: key=%s expected=%v got=%v", k, v, msgVal)
			}
		}
	}
	if len(expect.Present) > 0 {
		for _, k := range expect.Present {
			if _, ok := valueAtPath(msg, k); !ok {
				return fmt.Errorf("expected present: key=%s not found", k)
			}
		}
	}
	if len(expect.NonEmpty) > 0 {
		for _, k := range expect.NonEmpty {
			val, ok := valueAtPath(msg, k)
			if !ok {
				return fmt.Errorf("expected non-empty: key=%s not found", k)
			}
			if isEmptyValue(val) {
				return fmt.Errorf("expected non-empty: key=%s is empty", k)
			}
		}
	}
	if len(expect.Absent) > 0 {
		for _, k := range expect.Absent {
			if _, ok := valueAtPath(msg, k); ok {
				return fmt.Errorf("expected absent: key=%s found", k)
			}
		}
	}
	return nil
}

func contains(msgVal, expected any) bool {
	return matchSubset(msgVal, expected)
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val) == ""
	case []any:
		return len(val) == 0
	case map[string]any:
		return len(val) == 0
	default:
		return false
	}
}

func valueAtPath(msg map[string]any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	var cur any = msg
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func validateTLSParams() (*tls.Config, error) {
	var tlsCfg *tls.Config
	if enableTLS {
		var err error
		tlsCfg, err = config.NewTLSConfig(serverCA, clientCert, clientKey)
		if err != nil {
			return nil, fmt.Errorf("failed to create a messaging server TLS config: %v", err)
		}
	} else {
		if serverCA != "" {
			return nil, fmt.Errorf("messaging server CA file specified but TLS is not enabled")
		}
		if clientCert != "" || clientKey != "" {
			return nil, fmt.Errorf("messaging server client's certificate or key specified but TLS is not enabled")
		}
	}

	return tlsCfg, nil
}

func decodeJSON(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()

	var msg map[string]any
	if err := dec.Decode(&msg); err != nil {
		return nil, err
	}
	return msg, nil
}
