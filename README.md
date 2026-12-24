<p align="center">
  <img src="https://github.com/sbezverk/gobmp/blob/master/Hudson_Go_BMP_logo.png?raw=true" width="40%" height="40%">
</p>

<h1 align="center">goBMP</h1>

<p align="center">
  <strong>High-performance BGP Monitoring Protocol (BMP) Collector</strong>
</p>

<p align="center">
  <a href="https://github.com/sbezverk/gobmp/actions/workflows/cicd.yml">
    <img src="https://github.com/sbezverk/gobmp/actions/workflows/cicd.yml/badge.svg" alt="CI/CD">
  </a>
  <a href="https://codecov.io/gh/sbezverk/gobmp">
    <img src="https://codecov.io/gh/sbezverk/gobmp/branch/master/graph/badge.svg" alt="codecov">
  </a>
  <a href="https://goreportcard.com/report/github.com/sbezverk/gobmp">
    <img src="https://goreportcard.com/badge/github.com/sbezverk/gobmp" alt="Go Report Card">
  </a>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#supported-protocols">Supported Protocols</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#deployment">Deployment</a>
</p>

> **📦 Container registry update**
> goBMP images are now published at `ghcr.io/sbezverk/gobmp`. Please use this
> registry for the latest updates, fixes, and features.

---

## Overview

goBMP is a production-ready implementation of the BGP Monitoring Protocol ([RFC 7854](https://tools.ietf.org/html/rfc7854)) collector written in Go. It receives BGP routing information from BMP-enabled routers, parses the data, and publishes structured messages to various outputs including Kafka, NATS, files, or stdout.

**Key Characteristics:**
- **RFC Compliant:** Implements RFC 7854 (BMP), RFC 8671 (BMP TLV), and numerous BGP extensions
- **Production Ready:** Battle-tested in large-scale network monitoring deployments
- **Flexible Deployment:** Run as standalone binary, Docker container, or Kubernetes workload
- **Multiple Outputs:** Kafka, NATS, file, console, or OpenBMP-compatible binary format
- **High Performance:** Efficient parsing and concurrent message processing

## Features

- ✅ **Comprehensive BGP Support:** IPv4/IPv6 Unicast, Labeled Unicast, L3VPN, EVPN, BGP-LS, SR Policy, FlowSpec
- ✅ **Segment Routing:** SR Policy segment types A–K (RFC 9256/9831), full SRv6 support with BGP-LS extensions (Flex Algo, Application-Specific attributes)
- ✅ **Multiple Publishers:** Kafka, NATS, file-based storage, console output
- ✅ **OpenBMP Compatibility:** RAW mode publishes binary messages compatible with OpenBMP consumers
- ✅ **Intercept Mode:** Transparent proxy mode for inserting into existing BMP pipelines
- ✅ **Topic Flexibility:** Separate or combined topics for IPv4/IPv6 address families
- ✅ **Active Mode:** Initiate outbound BMP sessions to routers — no inbound listener required
- ✅ **Performance Monitoring:** Built-in pprof endpoints for profiling and debugging
- ✅ **Kubernetes Native:** Ready-to-use deployment manifests included

## Supported Protocols

### BGP Address Families (AFI/SAFI)

| **Protocol** | **AFI/SAFI** | **Description** |
|--------------|--------------|-----------------|
| IPv4 Unicast | 1/1 | Standard IPv4 routing table |
| IPv6 Unicast | 2/1 | Standard IPv6 routing table |
| IPv4 Labeled Unicast | 1/4 | MPLS-labeled IPv4 prefixes |
| IPv6 Labeled Unicast | 2/4 | MPLS-labeled IPv6 prefixes |
| IPv4 Multicast | 1/2 | IPv4 multicast routing |
| IPv6 Multicast | 2/2 | IPv6 multicast routing |
| VPNv4 | 1/128 | MPLS L3VPN IPv4 |
| VPNv6 | 2/128 | MPLS L3VPN IPv6 |
| MCAST-VPN v4 | 1/5 | Multicast VPN for IPv4 |
| MCAST-VPN v6 | 2/5 | Multicast VPN for IPv6 |
| MVPN v4 | 1/129 | Multicast VPN (AFI 1) |
| MVPN v6 | 2/129 | Multicast VPN (AFI 2) |
| RTC v4 | 1/132 | Route Target Constraint for IPv4 |
| RTC v6 | 2/132 | Route Target Constraint for IPv6 |
| BGP-LS | 16388/71 | Link-State routing (IGP topology) |
| L2VPN VPLS | 25/65 | Virtual Private LAN Service |
| L2VPN EVPN | 25/70 | Ethernet VPN |
| SR Policy v4 | 1/73 | Segment Routing Policy for IPv4 |
| SR Policy v6 | 2/73 | Segment Routing Policy for IPv6 |
| FlowSpec v4 | 1/133 | Flow Specification for IPv4 |
| FlowSpec v6 | 2/133 | Flow Specification for IPv6 |
| BGP-MUP v4 | 1/85 | Mobile User Plane for IPv4 |
| BGP-MUP v6 | 2/85 | Mobile User Plane for IPv6 |

### Advanced Features

goBMP implements numerous protocol extensions including:
- **SR Policy Segments:** All 11 segment types (A–K) per RFC 9256 and RFC 9831 — MPLS label, SRv6 SID, IPv4/IPv6 adjacency and node variants
- **SRv6 Support:** BGP-LS extensions for SRv6 SIDs, Endpoint Behaviors, SID Structure TLVs
- **Flex Algorithm:** IGP Flexible Algorithm support in BGP-LS
- **Application-Specific Attributes:** Extended community and attribute parsing
- **BMP Statistics:** Full RFC 7854 and RFC 8671 statistics message support
- **FlowSpec:** Traffic filtering and DDoS mitigation rule distribution
- **EVPN Route Types 1–11:** All EVPN route types per RFC 7432, RFC 8365, RFC 9251, and RFC 9572

📋 **Complete RFC/Draft Support:** See [BMP.md](https://github.com/sbezverk/gobmp/blob/master/BMP.md) for detailed protocol compliance information.

📊 **Message Schemas:** Output message structures are defined in [`pkg/message/types.go`](https://github.com/sbezverk/gobmp/blob/master/pkg/message/types.go)

---

## Quick Start

### Option 1: Using Docker (Fastest)

Monitor live BGP data from RIPE RIS:

```bash
# Start goBMP collector
docker run --net=host ghcr.io/sbezverk/gobmp --dump=console

# In another terminal, start RIPE RIS feed
docker run --net=host sbezverk/ris2bmp:1
```

Expected output:
```json
{"msg_type":0,"msg_hash":"some_hash","msg_data":{"action":"add","prefix":"1.1.1.0","prefix_len":24,"peer_ip":"2.2.2.2","peer_asn":65530,"nexthop":"3.3.3.3","as_path":[1,2,3],"origin":"igp"...}}
```

### Option 2: Build from Source

**Prerequisites:** Go 1.24 or later

```bash
git clone https://github.com/sbezverk/gobmp
cd gobmp
make gobmp
```

The statically-linked binary will be created at `./bin/gobmp`.

### Option 3: Kubernetes Deployment

```bash
kubectl create -f ./deployment/gobmp-standalone.yaml
kubectl get pods -l app=gobmp
```

---

## Usage Examples

### Basic Console Output
```bash
./bin/gobmp --source-port=5000 --dump=console --v=3
```

### Kafka Publishing
```bash
./bin/gobmp --source-port=5000 \
  --kafka-server=kafka.example.com:9092 \
  --kafka-topic-retention-time-ms=900000 \
  --split-af=true
```

### Kafka Publishing over TLS
Brokers that terminate TLS on a dedicated listener (commonly `:9094`) refuse
plaintext connections, so `--kafka-tls` is required to reach them:
```bash
./bin/gobmp --source-port=5000 \
  --kafka-server=kafka.example.com:9094 \
  --kafka-tls \
  --kafka-ca=/etc/pki/tls/certs/example-root-ca.pem \
  --split-af=true
```
`--kafka-ca` is optional. Omit it when the broker certificate chains to a CA
already in the host trust store:
```bash
./bin/gobmp --source-port=5000 --kafka-server=kafka.example.com:9094 --kafka-tls
```

### Kafka Mutual TLS (mTLS)
Mutual TLS adds a client identity check to TLS: goBMP verifies the broker
certificate, and the broker verifies goBMP's client certificate. Supply both
the client certificate chain and its matching private key, and keep
`--kafka-tls` enabled:

```bash
./bin/gobmp --source-port=5000 \
  --kafka-server=kafka.example.com:9094 \
  --kafka-tls \
  --kafka-ca=/etc/gobmp/certs/kafka-broker-ca.pem \
  --kafka-client-cert=/etc/gobmp/certs/gobmp-client-chain.pem \
  --kafka-client-key=/etc/gobmp/secrets/gobmp-client-key.pem
```

The broker CA (`--kafka-ca`) verifies the broker to goBMP. The client
certificate and key identify goBMP to the broker; the broker must trust the CA
that issued that client certificate. These are separate trust settings. The
broker listener must be configured to request or require client certificates.
Kafka ACLs may also need to grant the certificate's identity permission to
create topics and publish messages; a valid TLS handshake alone does not grant
topic access.

For a YAML deployment, configure the same paths under `kafka_config`:

```yaml
kafka_config:
  kafka_srv: "kafka.example.com:9094"
  kafka_tls: true
  kafka_ca: "/etc/gobmp/certs/kafka-broker-ca.pem"
  kafka_client_cert: "/etc/gobmp/certs/gobmp-client-chain.pem"
  kafka_client_key: "/etc/gobmp/secrets/gobmp-client-key.pem"
```

The client certificate and key must be provided together. If both are omitted,
goBMP uses server-authenticated TLS as before. If `kafka_ca` is omitted, the
host trust store is used to verify the broker.

**Protect the private key.** Store it in your deployment's secret manager or
mount it from a protected secret volume. Restrict file access to the goBMP
process and administrators (for example, owner-only read permissions where
appropriate). The flags and YAML contain file paths, not key contents; never
put private key contents in the README, YAML, command line, logs, or source
control. The client key must match the certificate. goBMP loads credentials at
startup, so restart or redeploy it after certificate rotation, and monitor
certificate expiry.

### NATS Publishing
```bash
./bin/gobmp --source-port=5000 \
  --nats-server=nats://nats.example.com:4222
```

Read the messages with a JetStream consumer on the `goBMP` stream. A core NATS
subscription on `gobmp.>` receives them as fast as goBMP publishes; if it falls
behind, for example during a router's initial table dump, it is a slow consumer
and loses messages, dropped by its client or by the server disconnecting it.

If the connection to NATS is lost, goBMP tries to reconnect for about 5 minutes
and then exits with an error rather than drop every later message. Run it under
a supervisor such as systemd or Kubernetes: once restarted, goBMP receives each
router's full table again.

### Using a YAML Config File
```bash
./bin/gobmp --config=/etc/gobmp/config.yaml --v=3
```

### OpenBMP Binary Format (RAW Mode)
```bash
./bin/gobmp --source-port=5000 \
  --kafka-server=kafka.example.com:9092 \
  --bmp-raw=true \
  --admin-id=collector-01
```

---

## Configuration

### YAML Configuration File

goBMP supports an optional YAML configuration file specified with `--config`. CLI flags always take precedence over values in the file.

**Publisher selection is automatic** — there is no `publisher_type` field. goBMP infers the publisher from whichever server block is populated:
- `kafka_config.kafka_srv` present → Kafka publisher
- `nats_config.nats_srv` present → NATS publisher
- CLI `--dump` flag → Dump publisher (console or file)

Providing both `kafka_config` and `nats_config` in the same config file (or via CLI flags) is treated as an error only when goBMP must choose between Kafka and NATS (i.e., when `--dump` is not set). When `--dump=console` or `--dump=file` is used, any `kafka_config`/`nats_config` blocks are ignored.

**Kafka example (`config.yaml`):**
```yaml
bmp_listen_port: 5000
split_af: true
kafka_config:
  kafka_srv: "kafka.example.com:9092"
  kafka_tp_retn_time_ms: 900000
  kafka_topic_prefix: "prod"
  bmp_raw: false
  admin_id: "collector-01"
```

**Kafka over TLS (`config.yaml`):**
```yaml
bmp_listen_port: 5000
kafka_config:
  kafka_srv: "kafka.example.com:9094"
  kafka_tls: true
  # Optional. Omit to verify against the host trust store.
  kafka_ca: "/etc/pki/tls/certs/example-root-ca.pem"
```

**NATS example:**
```yaml
bmp_listen_port: 5000
split_af: true
nats_config:
  nats_srv: "nats://nats.example.com:4222"
  nats_max_pending_acks: 4096   # optional, default 4096
  nats_ack_timeout_ms: 30000    # optional, default 30000
```

**All available fields:**
```yaml
# Listening
bmp_listen_port: 5000        # TCP port for BMP sessions (default: 5000)
max_passive_connections: 0   # max concurrent inbound BMP sessions; 0 = unlimited (passive mode only, ignored when active_mode: true)

# Performance monitoring (disabled when omitted or 0)
performance_port: 56767      # pprof port; any value > 0 enables collection

# BGP address-family handling
split_af: true               # true = separate v4/v6 topics (default: true)

# Kafka publisher (mutually exclusive with nats_config)
kafka_config:
  kafka_srv: "host:port"     # required to activate Kafka publisher
  kafka_tp_retn_time_ms: 900000
  kafka_topic_prefix: ""     # optional topic name prefix
  kafka_tls: false           # true = connect to the broker over TLS
  kafka_ca: ""               # PEM CA bundle; empty = host trust store
  bmp_raw: false             # OpenBMP RAW mode
  admin_id: ""               # defaults to OS hostname

# NATS publisher (mutually exclusive with kafka_config)
nats_config:
  nats_srv: "nats://host:port"  # required to activate NATS publisher
  nats_max_pending_acks: 4096   # max JetStream publishes awaiting acknowledgement
  nats_ack_timeout_ms: 30000    # acknowledgement wait; a timed-out message may be lost

# Dump publisher configuration (console/file); requires --dump on the CLI to activate
dump_config:
  file: "/path/to/dump.json"    # dump destination file used when --dump is enabled

# By default goBMP runs in passive mode (active_mode: false), where routers initiate BMP sessions to goBMP.
active_mode: false
speakers_list: []           # default: no dial-out speakers configured
```

**Enable active mode example:**
```yaml
# Active mode / speaker list
# When active_mode is true, goBMP dials out to the listed speakers instead of
# binding a listener. speakers_list must be non-empty; bmp_listen_port is ignored.
#
# Each entry must be an IP literal and port in "ip:port" form:
#   - IPv4: "192.0.2.1:57000"
#   - IPv6: "[2001:db8::1]:57000"  (brackets required for IPv6)
# Hostnames and IPv6 scoped/zone addresses (e.g. "fe80::1%eth0") are rejected
# at startup. Duplicate entries are also rejected.
# Example: Active mode with a list of BMP speaker routers that goBMP will dial out to.
active_mode: true
speakers_list:
  - "192.0.2.1:57000"       # router-1 (IPv4)
  - "[2001:db8::1]:57000"   # router-2 (IPv6)
```

### Command-Line Parameters

### Network and Port Configuration

```
--config={path}
```
**Default:** none (disabled)

Path to a YAML configuration file. All settings in the file can be overridden by the corresponding CLI flags. See [YAML Configuration File](#yaml-configuration-file) above for the full field reference.

```
--source-port={port}
```
**Default:** 5000

TCP port where goBMP listens for incoming BMP sessions from routers. This is the primary listening port that routers should connect to for sending BMP messages.

```
--performance-port={port}
```
**Default:** 0 (disabled)

Port for performance monitoring using Go's pprof endpoints. Performance collection is **disabled by default** and must be explicitly enabled by specifying a port greater than 0. When enabled, pprof endpoints are available at `http://localhost:{port}/debug/pprof/`. Useful for debugging memory usage, CPU profiling, and goroutine analysis.

### Output and Publishing Configuration

goBMP has three publisher types: **dump** (console or file), **kafka**, and **nats**.

```
--dump={console|file}
```
**Default:** none (disabled)

Activates the dump publisher:
- `console`: Print JSON messages to stdout
- `file`: Write JSON messages to the file specified by `--msg-file`. If `--msg-file` is not provided, output falls back to console (stdout).

Kafka and NATS are separate publishers activated via `--kafka-server` and `--nats-server` respectively — do not use `--dump` to select them.

```
--msg-file={path}
```
**Default:** none (empty)

Full path and filename for storing processed messages when `--dump=file` is used. Each message is written as a JSON object on its own line.

> **Note:** If `--dump=file` is specified without `--msg-file`, goBMP falls back to console (stdout) output. To write to a file, always pair `--dump=file` with an explicit `--msg-file` path.

### Message Broker Configuration

> **Publisher inference:** goBMP selects the publisher automatically based on which server flag or config block is populated. Specifying both `--kafka-server` and `--nats-server` at the same time is an error.

```
--kafka-server={server:port}
```
**Default:** none (Kafka disabled)

Kafka broker address for publishing BMP messages. When specified, goBMP publishes parsed messages to topic-specific Kafka topics. Example: `--kafka-server=kafka.example.com:9092`

```
--kafka-tls
```
**Default:** false (plaintext)

Connect to the Kafka broker over TLS. Required for brokers that expose a
TLS-only listener, conventionally `:9094`, since those refuse plaintext
connections outright.

By default this is server-authenticated TLS: goBMP verifies the broker
certificate and presents no client certificate. To use mutual TLS, also set
both `--kafka-client-cert` and `--kafka-client-key` below. The negotiated
protocol floor is TLS 1.2, and broker certificate and hostname verification
remain enabled.

```
--kafka-ca={path}
```
**Default:** empty (host trust store)

Path to a PEM bundle used to verify the broker certificate. Only consulted when
`--kafka-tls` is set.

Leave it empty when the broker certificate chains to a CA the host already
trusts; supply it when the broker uses a private CA that is not installed as a
system trust anchor. An unreadable file, or one containing no certificate, is
rejected at startup before any connection is attempted.

```
--kafka-client-cert={path}
```
**Default:** empty (client certificate authentication disabled)

Path to a PEM-encoded Kafka client certificate chain. Use with
`--kafka-client-key` and `--kafka-tls`. The Kafka broker must trust the CA that
issued this certificate.

```
--kafka-client-key={path}
```
**Default:** empty (client certificate authentication disabled)

Path to the private key matching `--kafka-client-cert`. Both client paths must
be set together. Keep the key file secret and readable only by the goBMP
service and administrators. Supply the path only; do not put the private key
contents in configuration or command-line arguments.

```
--kafka-topic-prefix={prefix}
```
**Default:** empty (no prefix)

Optional prefix prepended to all Kafka topic names. This is useful to isolate environments/tenants in a shared Kafka cluster.

Examples:
- default: `gobmp.parsed.peer`
- `--kafka-topic-prefix=prod`: `prod.gobmp.parsed.peer`

```
--kafka-topic-retention-time-ms={milliseconds}
```
**Default:** 900000 (15 minutes)

Kafka topic retention time in milliseconds. Topics are created with this retention policy to manage storage for high-volume BGP data. Adjust based on your storage capacity and retention requirements.

```
--kafka-skip-topic-creation={true|false}
```
**Default:** false

When `true`, gobmp skips the Kafka Admin API `CreateTopics` call on startup and connects directly as an async producer. Use this with Kafka 4.0+ environments that reject `CreateTopics`, or with clusters where the client lacks `CreateTopics` permission (e.g. Confluent Cloud, MSK with restricted IAM policies).

> **Important:** Topics must be pre-created before starting gobmp. If the required topics do not exist, publishing will fail with unclear broker errors.

YAML equivalent:
```yaml
kafka_config:
  kafka_srv: "kafka.example.com:9092"
  kafka_tp_retn_time_ms: 900000
  skip_topic_creation: true
```

```
--nats-server={url}
```
**Default:** none (NATS disabled)

NATS server URL for publishing messages. Example: `--nats-server=nats://nats.example.com:4222`

```
--nats-max-pending-acks={count}
```
**Default:** 4096

Maximum JetStream publishes awaiting acknowledgement. goBMP publishes to NATS
asynchronously, in order; at this limit a publish waits for an acknowledgement,
which stalls reads from that BMP connection (backpressure), for example during
a JetStream outage. YAML: `nats_config.nats_max_pending_acks`.

```
--nats-ack-timeout-ms={milliseconds}
```
**Default:** 30000 (30 seconds)

How long a publish waits for its JetStream acknowledgement. A failed or
timed-out publish is logged (at most once a second) and its message may be lost
(it can still be stored from the reconnect buffer after the server returns); the
error does not reach the BMP pipeline. It also bounds shutdown during a
JetStream outage: a stalled publish waits for acknowledgements to time out, so
goBMP can take up to this timeout plus 10 s to stop. YAML:
`nats_config.nats_ack_timeout_ms`.

### BMP Processing Modes

```
--split-af={true|false}
```
**Default:** true

Controls Kafka topic separation by address family:
- `true`: Separate topics for IPv4 and IPv6 (e.g., `gobmp.parsed.unicast_prefix_v4`, `gobmp.parsed.unicast_prefix_v6`)
- `false`: Combined topic for both address families (e.g., `gobmp.parsed.unicast_prefix`, `gobmp.parsed.mup`)

Useful for optimizing downstream consumers that only handle specific address families.

```
--bmp-raw={true|false}
```
**Default:** false

**RAW mode (OpenBMP compatibility):** When enabled, goBMP publishes BMP messages in OpenBMP v2 binary format without parsing the BGP content. This mode:
- Preserves the original BMP message in binary format
- Includes OpenBMP-compatible headers (version, collector hash, message length)
- Publishes to `gobmp.raw` topic
- Allows integration with existing OpenBMP-based pipelines

Use this when you need OpenBMP compatibility or want to defer BGP parsing to downstream consumers.

```
--admin-id={string}
```
**Default:** hostname

Collector administrator identifier used in RAW mode messages. This string is hashed (MD5) to generate the collector hash in OpenBMP binary headers. Useful for identifying which collector instance produced a message in multi-collector deployments.

### Logging and Debugging

```
--v={1-7}
```
**Default:** varies

Log verbosity level (1=errors only, 7=most verbose):
- `--v=1`: Critical errors only
- `--v=3`: Normal operational logging
- `--v=6`: **Debug mode** - includes hexadecimal dumps of BMP messages, useful for troubleshooting parsing issues
- `--v=7`: Maximum verbosity

Higher levels include all messages from lower levels.

---

## Deployment

### Kubernetes

goBMP includes production-ready Kubernetes manifests in the `./deployment` folder. The deployment exposes two ports:
- **Port 5000:** BMP session listener (configurable via `--source-port`)
- **Port 56767:** Performance monitoring (pprof endpoints)

**Deploy to cluster:**
```bash
kubectl create -f ./deployment/gobmp-standalone.yaml
```

**Verify deployment:**
```bash
kubectl get pods -l app=gobmp
# Expected output:
# NAME                     READY   STATUS    RESTARTS   AGE
# gobmp-765db4dcd9-6nh2c   1/1     Running   0          12h

kubectl get svc gobmp
# Expected output:
# NAME    TYPE        CLUSTER-IP      EXTERNAL-IP      PORT(S)                  AGE
# gobmp   ClusterIP   10.224.249.86   192.168.80.254   5000/TCP,56767/TCP       17h
```

**External access:** To connect routers from outside the cluster, ensure the service is exposed externally (LoadBalancer or NodePort). In the example above, routers would connect to `192.168.80.254:5000`.

### Docker

**Pre-built images:** Available on GHCR as `ghcr.io/sbezverk/gobmp`

**Run standalone:**
```bash
docker run --net=host ghcr.io/sbezverk/gobmp \
  --source-port=5000 \
  --kafka-server=kafka:9092 \
  --v=3
```

**Docker Compose example:**
```yaml
version: '3'
services:
  gobmp:
    image: ghcr.io/sbezverk/gobmp
    network_mode: host
    command:
      - "--source-port=5000"
      - "--kafka-server=kafka:9092"
      - "--split-af=true"
      - "--v=3"
```

---

## Kafka Topics

When publishing to Kafka, goBMP creates the following topics. Address-family-specific
topics in this table are shown for `--split-af=true` (the default):

| Topic | Description |
|-------|-------------|
| `gobmp.parsed.peer` | BMP Peer Up/Down events |
| `gobmp.parsed.unicast_prefix_v4` | IPv4 Unicast prefixes |
| `gobmp.parsed.unicast_prefix_v6` | IPv6 Unicast prefixes |
| `gobmp.parsed.l3vpn_v4` | L3VPN IPv4 routes |
| `gobmp.parsed.l3vpn_v6` | L3VPN IPv6 routes |
| `gobmp.parsed.evpn` | EVPN routes |
| `gobmp.parsed.ls_node` | BGP-LS Node NLRIs |
| `gobmp.parsed.ls_link` | BGP-LS Link NLRIs |
| `gobmp.parsed.ls_prefix` | BGP-LS Prefix NLRIs |
| `gobmp.parsed.ls_srv6_sid` | BGP-LS SRv6 SID NLRIs |
| `gobmp.parsed.ls_opaque` | BGP-LS NLRIs of types gobmp does not decode, raw hex (RFC 9552 §5.2) |
| `gobmp.parsed.sr_policy_v4` | SR Policy v4 NLRIs |
| `gobmp.parsed.sr_policy_v6` | SR Policy v6 NLRIs |
| `gobmp.parsed.flowspec_v4` | FlowSpec v4 rules |
| `gobmp.parsed.flowspec_v6` | FlowSpec v6 rules |
| `gobmp.parsed.mup_v4` | MUP v4 routes |
| `gobmp.parsed.mup_v6` | MUP v6 routes |
| `gobmp.parsed.mup` | Combined MUP v4/v6 routes (when `--split-af=false`) |
| `gobmp.parsed.route_mirror_error` | Diagnostics for BMP Route Mirroring messages with the Errored PDU code (RFC 7854 §4.7) |
| `gobmp.parsed.attribute_error` | Diagnostics for UPDATEs whose BGP Prefix-SID attribute cannot be decoded |
| `gobmp.raw` | RAW OpenBMP binary messages (when `--bmp-raw=true`) |

Opaque SAFI 72 records carry the eight wire bytes of the Route Distinguisher
as lowercase hex in `route_distinguisher_raw`. Compare that field byte for
byte. The display value `route_distinguisher` can be identical for distinct
RD encodings such as types 0 and 2 ([RFC 4364 §4.2](https://www.rfc-editor.org/rfc/rfc4364.html#section-4.2)).

A Route Mirroring message with Information code 0 "Errored PDU" produces one
message on `gobmp.parsed.route_mirror_error` and nothing on any route topic.
NATS consumers subscribed to `gobmp.parsed.*` also receive the
`gobmp.parsed.route_mirror_error` subject and should filter by subject if they
do not want it. On Kafka, a failure to create this topic is logged and does not
stop startup. With `--kafka-skip-topic-creation=true`, gobmp checks once at
startup that this topic and `gobmp.parsed.attribute_error` exist, and no other
topic. If the topic is missing or cannot be created, the diagnostics are
dropped, with one warning, until gobmp restarts and the topic is available.
Consumers must not change route state from it. Code 0 without a BGP Message TLV
is logged and produces no diagnostic. The diagnostic carries `info_code` (0),
`bgp_message` (the BGP Message TLV as received, base64) and, when gobmp can
decode the UPDATE, `update`. `bgp_message` is authoritative: `update` is best
effort and can be wrong for a malformed UPDATE (for example after the 2-byte AS
retry on a bad AS_PATH), and its keys are the Go field names of `bgp.Update`.
The peer and `timestamp` keys are copied from the per-peer header. The
timestamp is a hint, not a join key: it can be zero and Route Monitoring need
not carry the same value. Route Mirroring messages for Loc-RIB peers are
ignored (RFC 9069 §5.5). A diagnostic received before the router's first Peer
Up carries `router_ip` and `router_hash` from the BMP connection's source
address.

An UPDATE whose first BGP Prefix-SID attribute (type 40) cannot be decoded
produces one message on `gobmp.parsed.attribute_error`, from Route Monitoring
and from Route Mirroring which is not errored: a malformed SRv6 L3 or L2 Service
TLV ([RFC 9252 §7](https://www.rfc-editor.org/rfc/rfc9252.html#section-7)), a
TLV running past the end of the attribute, or a Label-Index or Originator SRGB
TLV of an invalid length: a Label-Index other than 7 octets, or an Originator
SRGB other than 2 plus a non-zero multiple of 6 octets
([RFC 8669 §3](https://www.rfc-editor.org/rfc/rfc8669.html#section-3)).
For a repeated Label-Index or Originator SRGB TLV only the first is used, even
if its length is invalid ([RFC 8669 §6](https://www.rfc-editor.org/rfc/rfc8669.html#section-6)).
The routes of the UPDATE keep their operation, announcements as `add` and
withdrawals as `del`, as the router conveyed them in BMP; treat-as-withdraw is
the action of the router that received the UPDATE. An attribute which cannot be
parsed or holds a malformed SRv6 Service TLV is left out of `prefix_sid` and
`base_attrs.prefix_sid`. Any Prefix-SID error leaves `base_attrs.bgp_prefix_sid`
out of every route, so the malformed value is not published. On labeled unicast
routes, any Prefix-SID error, including an invalid Label-Index or Originator
SRGB length, discards the whole attribute (RFC 8669 §6). The exception is MUP ISD and
DSD announcements whose Prefix-SID is dropped, malformed or empty: they are
still not published, as before. Consumers must not change
route state from this topic. A Prefix-SID embedded in an ATTR_SET is not
reported. The message carries `attribute_type` (40), `attribute` (the value as
received, base64), `error`, and the peer and `timestamp` keys of the
`gobmp.parsed.route_mirror_error` message. NATS consumers subscribed to
`gobmp.parsed.*` also receive the `gobmp.parsed.attribute_error` subject and
should filter by subject if they do not want it. Like `route_mirror_error`, the
topic is optional on Kafka: a failure to create it is logged and does not stop
startup, and with `--kafka-skip-topic-creation=true` a missing topic drops its
diagnostics, with one warning, until gobmp restarts.

When `--split-af=false`, MUP IPv4 and IPv6 messages are published to
`gobmp.parsed.mup` instead of the split `gobmp.parsed.mup_v4` and
`gobmp.parsed.mup_v6` topics.

---

## Performance Monitoring

goBMP exposes Go's native pprof endpoints on the performance port (default: 56767):

```bash
# CPU profiling
curl http://localhost:56767/debug/pprof/profile?seconds=30 > cpu.prof

# Memory profiling
curl http://localhost:56767/debug/pprof/heap > mem.prof

# Goroutine analysis
curl http://localhost:56767/debug/pprof/goroutine > goroutine.prof

# Interactive profiling
go tool pprof http://localhost:56767/debug/pprof/heap
```

---

## Contributing

Contributions are welcome! goBMP is actively developed with ongoing work to expand protocol support and RFC compliance.

**Areas for contribution:**
- Additional BGP AFI/SAFI support
- Enhanced RFC compliance
- Performance optimizations
- Documentation improvements
- Bug fixes and testing

**Development workflow:**
1. Fork the repository
2. Create a feature branch
3. Make your changes with tests
4. Submit a pull request

See [CHANGELOG.md](https://github.com/sbezverk/gobmp/blob/master/CHANGELOG.md) for recent updates and release notes.

---

## License

This project follows the licensing terms of the original repository.

---

## Support & Resources

- **Mailing List:** [gobmp@googlegroups.com](mailto:gobmp@googlegroups.com) — announcements, Q&A, and general discussion
- **Issues:** [GitHub Issues](https://github.com/sbezverk/gobmp/issues)
- **Pull Requests:** [GitHub PRs](https://github.com/sbezverk/gobmp/pulls)
- **Documentation:** [BMP Protocol Details](https://github.com/sbezverk/gobmp/blob/master/BMP.md)
- **Message Schemas:** [types.go](https://github.com/sbezverk/gobmp/blob/master/pkg/message/types.go)

---

## Migration Guide

> **⚠️ Upgrading from an older version?** Publisher selection via `--dump=nats`
> and `--dump=kafka` has been removed. See [Publisher Selection](#publisher-selection-dumpnats-and-dumpkafka-removed)
> for the required configuration changes.

### BGP Prefix-SID field migration

`BaseAttributes.BGPPrefixSID` and the root-level `PrefixSID` fields on
`UnicastPrefix`, `MUPPrefix`, and `L3VPNPrefix` are deprecated and scheduled
for removal on September 16, 2027. The authoritative source for all
Prefix-SID references is now `BaseAttributes.PrefixSID`.

Applications should migrate any Prefix-SID reads and processing to
`BaseAttributes.PrefixSID`. The legacy `BGPPrefixSID` and root-level
`PrefixSID` fields remain available until the removal date for compatibility
with existing consumers.

### Publisher Selection: `--dump=nats` and `--dump=kafka` removed

In previous versions the `--dump` flag accepted `nats` and `kafka` as values to select the message broker. These values are **no longer valid**. `--dump` is now restricted to `console` and `file` only.

Kafka and NATS publishers are now selected by specifying their server address directly. This makes the configuration unambiguous and removes the need for a separate publisher-type selector.

**Before (no longer works):**
```bash
# Old: selecting Kafka via --dump
gobmp --source-port=5000 --dump=kafka --kafka-server=kafka.example.com:9092

# Old: selecting NATS via --dump
gobmp --source-port=5000 --dump=nats --nats-server=nats://nats.example.com:4222
```

**After (current):**
```bash
# New: Kafka publisher is activated by providing --kafka-server
gobmp --source-port=5000 --kafka-server=kafka.example.com:9092

# New: NATS publisher is activated by providing --nats-server
gobmp --source-port=5000 --nats-server=nats://nats.example.com:4222
```

The same applies to YAML configuration files — there is no `publisher_type` field. The publisher is inferred automatically from whichever server block is populated:

```yaml
# Kafka (kafka_config.kafka_srv present → Kafka publisher selected automatically)
kafka_config:
  kafka_srv: "kafka.example.com:9092"

# NATS (nats_config.nats_srv present → NATS publisher selected automatically)
nats_config:
  nats_srv: "nats://nats.example.com:4222"
```

> **Note:** Specifying both `--kafka-server` and `--nats-server` at the same time (or having both blocks populated in the config file without `--dump`) is now an explicit error.
