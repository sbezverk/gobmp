# Changelog

Message updates and major project changes should be documented here.

## [Unreleased]

### 2026-12-25

#### Added

- TLS and mutual TLS for the NATS publisher, and one set of TLS settings for both messaging servers: `--enable-tls`, `--server-ca`, `--client-cert` and `--client-key`, with the YAML keys `enable_tls`, `server_ca`, `client_cert` and `client_key` at the top level of the configuration file. TLS 1.2 is the minimum, and the server certificate and host name are always verified. An empty `server_ca` uses the host trust store, and a client certificate and key must be given together

#### Changed

- The Kafka only settings `--kafka-tls`, `--kafka-ca`, `--kafka-client-cert`, `--kafka-client-key` and the YAML keys `kafka_tls`, `kafka_ca`, `kafka_client_cert`, `kafka_client_key` are deprecated, to be removed on Dec 24th, 2027. They keep working for the Kafka publisher and log a deprecation warning. When a deprecated setting and its replacement are both given with different values, goBMP exits with a "conflicting" error. The deprecated settings are ignored when the NATS publisher is used
- A CA file, client certificate or client key given without TLS enabled is now an error at startup. Before, `kafka_ca` without `kafka_tls` was silently ignored. Remove the unused setting or enable TLS
- The `kafka` package no longer provides `NewTLSConfig`, and its `Config` carries a ready `*tls.Config` in `KafkaTLS` instead of the TLS file paths. Use `config.NewTLSConfig` from `pkg/config`

### 2026-12-24

#### Added

- Peer Up and Peer Down messages now carry `peer_hash`, the same value route messages carry. `hash` is unchanged
- `validator_v2` can consume messages from NATS JetStream as well as Kafka. Use `--nats-srv=<nats://host:port>` instead of `--kafka-srv`; exactly one of the two must be set. The tool reads the `goBMP` stream with a per-run durable consumer, and `observe.topic` is the NATS subject, for example `gobmp.parsed.unicast_prefix_v4`. The exported `NATSgoBMPStreamName` constant in `pkg/nats` names the stream
- Integration test beds and CI jobs for FRR with Kafka without TLS and with NATS without TLS, next to the existing Kafka mTLS one. The FRR test beds now live under `cmd/validator_v2/testbed/frr/<kafka|nats>/<mtls|no_tls>`, and the integration jobs run in two waves of at most four jobs

#### Changed

- `validator_v2` TLS flags are no longer Kafka specific, as they apply to whichever messaging server is used. `--kafka-tls`, `--kafka-ca`, `--kafka-client-cert` and `--kafka-client-key` are now `--enable-tls`, `--server-ca`, `--client-cert` and `--client-key`. The `gobmp` flags and configuration keys are unchanged. TLS for the NATS consumer requires a `tls://` server URL; `gobmp` does not yet publish to NATS over TLS

### 2026-12-23

#### Added

- NHC attribute (RFC 10093): `base_attrs.nhc` now carries `elcv3` (draft-ietf-idr-elc) and `nnhn`, with `next_hop_bgp_id` and `next_next_hop_bgp_ids` (draft-ietf-idr-next-next-hop-nodes). Both are omitted when absent, and the raw TLVs stay in `characteristics`

#### Changed

- A malformed or repeated ELCv3 or NNHN, and an ELCv3 on a route whose address family has no embedded labels, is removed from `characteristics` and counted in `discarded_characteristics`. If nothing is left, `nhc` is omitted and `nhc_empty` is set. `nhc_attr` still has the received octets

### 2026-12-16

#### Fixed

- Statistics Report messages left out a scalar counter that the router sent as 0 (for example `ads_rib_in`, `local_rib`), so it looked like a counter that was not sent (RFC 9972 §5). A counter in the report is now published even when it is 0, and a counter not in the report stays absent. No new JSON keys, and the Go `Stats` type is unchanged

### 2026-12-11

#### Added

- BGP Role capability support (RFC 9234): IPv4/IPv6 unicast and VPNv4/VPNv6 route messages now include `local_route_role` and `peer_route_role` when both peers advertise compatible roles. Invalid role values and conflicting duplicate Role capabilities are rejected; incompatible peer roles are logged as a warning and the roles are omitted from route messages; identical duplicate capabilities are collapsed

### 2026-11-27

#### Fixed

- SRv6 SID Structure TLV 1252 (RFC 9514 §8) with a length other than 4 is rejected. A value shorter than 4 octets previously crashed the process
- A malformed SRv6 TLV (1038, 1106, 1162, 1250, 1251, 1252, or a sub-TLV of 1107/1108) in a BGP-LS Attribute now discards the whole attribute, with an error log naming the TLV, instead of publishing the other fields without it. RFC 9552 §8.2.2 requires this for invalid sub-TLV lengths; a wrong value length is discarded the same way so consumers never see a partial set of SIDs. The NLRI is still published without attribute fields, except BGP-LS-SPF, where it is treated as withdraw (RFC 9815 §7.1)
- BGP-LS link messages dropped the IPv6 interface and neighbor addresses (TLVs 261/262, RFC 9552 §5.2.2) of a dual-stack link: `ls_link` now carries `local_link_ipv4`, `remote_link_ipv4`, `local_link_ipv6` and `remote_link_ipv6`, as Inter-AS links already do, and a single-family link also carries the keys for its family; `local_link_ip` and `remote_link_ip` are unchanged
- A truncated Sub-Sub-TLV inside an SRv6 SID Information Sub-TLV no longer panics or reads the octets that follow it. The decoded Prefix-SID is rejected instead
- BGP-LS SR Segment List TLV 1205 (RFC 9857 §5.7) flags were read one octet late, so `d_flag` reported the M bit and the other flags did not match the wire: `d_flag` to `m_flag` in `policy_state.segment_lists` are now read from bits 0-8
- Now also rejected: an SRv6 SID Information Sub-TLV of 20 octets (RFC 9252 §7), and one or two octets left after its 21 fixed octets
- `ls_link` lost the IPv6 router IDs of a dual-stack link (RFC 9552 §5.3.2.1): the first instance of each of TLVs 1028-1031 is now also published as `local_ipv4_router_id`, `local_ipv6_router_id`, `remote_ipv4_router_id` and `remote_ipv6_router_id`, omitted unless it has a 4-octet (IPv4) or 16-octet (IPv6) value; `router_id` and `remote_router_id` are unchanged
- A SID Structure Sub-Sub-TLV whose length is not 6 (RFC 9252 §3.2.1) but fits in its Sub-TLV is logged and left out of the output, and the rest of the attribute is kept (RFC 9252 §7). Before, a shorter one rejected the attribute and a longer one was decoded from its first 6 octets
- A rejected attribute drops only the decoded `prefix_sid` and `base_attrs.prefix_sid`, including any Label-Index and SRGB in it. `base_attrs.bgp_prefix_sid` is not affected by these checks. Announcements are still published as `add`, because treat-as-withdraw is not implemented. MUP ISD and DSD announcements with a rejected attribute are not published
- Only the first SRv6 L3 Service TLV in the attribute is used; later ones are ignored, even if empty or malformed, but must still fit within the attribute (RFC 9252 §7)

### 2026-11-16

#### Fixed

- `path_id` (RFC 7911 §3, a 4-octet field) in unicast, labeled unicast, multicast, L3VPN and MUP messages was published as a signed number, so IDs of 2^31 and above came out negative; it is now a `uint32`, as in BGP-LS messages. The route `hash` is unchanged, so withdrawals match announcements across an upgrade or rollback. The message types read both the historical signed value and the unsigned one (`-1` and `4294967295` are the same ID). Consumers with their own `int32` fields or schemas should accept values up to 4294967295 before the producer is upgraded

### 2026-11-13

#### Added

- Peer Up and Peer Down messages on the parsed peer topic carry `speaker_ip`, the remote address of the BMP TCP connection; it is omitted when the address is unknown, and `router_ip` and `router_hash` are unchanged, so a consumer that only knows the TCP source can map the connection to `router_ip` even when the router sends BMP from a loopback different from its BGP local address

### 2026-11-12

#### Added

- Peer Up and Peer Down messages on the parsed peer topic carry `router_name` and `router_descr`, the sysName and sysDescr from the BMP Initiation message; both are omitted until the router sends an Initiation

### 2026-11-11

#### Fixed

- SRv6 BGP PeerNode SID TLV 1251 (RFC 9514 §7.2) skipped one of its two reserved octets, so `peer_asn` and `peer_id` were read one byte early and came out wrong: they are now read from offsets 4-7 and 8-11, and a TLV whose length is not 12 is rejected
- BGP-LS IGP Flags TLV 1152 (RFC 9552 §5.3.3.1) was read from the low four bits, so set flags came out false in `igp_flags`: D, N, L and P are now read from 0x80, 0x40, 0x20 and 0x10, e.g. IS-IS `0x80` reads `d_flag: true` and OSPFv2 `0x50` reads `n_flag` and `p_flag` true

### 2026-11-09

#### Changed

- Producer hot paths allocate less, with unchanged JSON output: the Prefix-SID attribute and next hop are read once per UPDATE, route keys are hashed in one MD5 call, and EVPN ESI/MAC, extended and large communities are formatted without `fmt`
- SR Policy sub-TLVs are logged only at verbosity 5
- `base_attrs.unknown_attributes` now includes path attribute types 11–13, 19–21, 24, 28, 30, 31, 33, 34, 37, 38, 41 and 42, which were dropped
- `base_attrs.unknown_attributes` now includes an ATTR_SET that is truncated, holds MP_REACH_NLRI/MP_UNREACH_NLRI, or holds an attribute the parser flags as malformed, published raw as type 128; its routes are treated as withdrawn (RFC 7606 §7.16)
- NATS publisher publishes to JetStream asynchronously in call order instead of waiting for each message's acknowledgement, with at most `nats_max_pending_acks` (`--nats-max-pending-acks`, default 4096) messages awaiting one and `nats_ack_timeout_ms` (`--nats-ack-timeout-ms`, default 30000, at most 24 h) to wait for each. Acknowledgement failures and timeouts no longer reach the caller: they are logged, at most once a second, and the message may be lost (one buffered during a reconnect can still be stored). During a JetStream outage publishing blocks once the limit is reached, stalling BMP reads (backpressure), and messages whose acknowledgement times out may be lost. Stop waits up to 10 s for outstanding acknowledgements (during an outage, shutdown can take up to the ack timeout plus 10 s), and a publish after Stop returns an error

#### Fixed

- Publish failures no longer report `to kafka` when the publisher is NATS: they read `failed to publish a message of type N with error: ...`
- NATS publisher closing its connection for good after 10 failed reconnects, failing every later publish while gobmp kept running: it now tries to reconnect for about 5 minutes, then gobmp exits with an error so that a supervisor restarts it and routers re-send their tables; disconnects and reconnects are logged

### 2026-10-30

#### Added

- Generic Transitive extended community (type 0x80) sub-types 0x0b and 0x0c are decoded instead of printing `Subtype unknown=[ ... ]`: E-Tree Info (RFC 7796 §6.2) reads `e-tree-info=RootVLAN=100 LeafVLAN=200 P=true V=true`, traffic-rate-packets (RFC 8955 §7.2) reads `flowspec-traffic-rate-packets=AS: 65000 Rate: 1000 pps` (fractional rates kept, negative reads 0)
- Tunnel Encapsulation sub-TLV `type_name` names every code in the IANA BGP Tunnel Encapsulation Attribute Sub-TLVs registry; e.g. 14 `ENLP`, 15 `Priority`, 20 `SRv6 Binding SID`, 128 `Segment List`, 129 `SR Policy Candidate Path Name`, 130 `SR Policy Name`, 131 `Reverse Segment List (TEMPORARY)`, 7 `DS Field`, 10 `MPLS Label Stack`, 11 `Prefix-SID` (all were `Unknown`); unassigned codes still read `Unknown`
- Tunnel Encapsulation `type_name` names every code in the IANA BGP Tunnel Encapsulation Attribute Tunnel Types registry; e.g. 7 `IP in IP`, 10 `MPLS`, 12 `VXLAN GPE`, 19 `Geneve` (RFC 8926), 17 `SR Tunnel (DEPRECATED)` (all were `Unknown`); unassigned codes still read `Unknown`

#### Changed

- **Breaking:** `tunnel.TypeSRPolicy` value changes from 13 to 15 (RFC 9830 §6.2); new `tunnel.TypeMPLSinUDP` is 13 (RFC 7510); published `tunnel_encap` `type_name` for 13 and 15 changes (see Fixed)
- **Breaking:** `tunnel.SubTLVColor` changes from 3 to 4, `tunnel.SubTLVEgressEndpoint` from 4 to 6 and `tunnel.SubTLVUDPDestPort` from 6 to 8 (RFC 9012 §3.1, §3.3.2, §3.4.2); new `tunnel.SubTLVIPsecTunnelAuth` is 3; published sub-TLV `type_name` for 3, 4, 6 and 8 changes (see Fixed)

#### Deprecated

- `tunnel.TypeSRv6`: IANA has no SRv6 tunnel type; it is now an alias of `tunnel.TypeSRPolicy` (15)

#### Fixed

- Extended communities of type 0x81 and 0x82 with sub-types other than 0x08 no longer borrow type 0x80 flowspec names (e.g. `81 06 ...` printed `flowspec-traffic-rate=[ ... ]`); per the IANA Generic Transitive Part 2/Part 3 registries they print `Subtype unknown=[ ... ]`
- Flowspec traffic-rate-bytes (type 0x80, sub-type 0x06) with a negative rate is treated as zero (RFC 8955 §7.1): `80 06 00 00 c4 7a 00 00` (-1000) reads `flowspec-traffic-rate=AS: 0 Rate: 0 bps` instead of `Rate: 4294959296 bps`
- Flowspec traffic-rate-bytes (type 0x80, sub-type 0x06) is no longer truncated to an integer or wrapped above 536,870,880 B/s: a 10G policer (1.25e9 B/s) reads `Rate: 10000000000 bps` instead of `Rate: 1410065408 bps`, and 0.5 B/s reads `Rate: 4 bps` instead of `0`; NaN and +Inf read `NaN` / `+Inf` instead of `0 bps`
- Tunnel Encapsulation (attribute 23) `type_name` follows the IANA BGP Tunnel Encapsulation Attribute Tunnel Types registry: type 13 reads `MPLS-in-UDP` (was `SR Policy`), type 15 reads `SR Policy` (was `SRv6`)
- Tunnel Encapsulation sub-TLV `type_name` follows the IANA BGP Tunnel Encapsulation Attribute Sub-TLVs registry (RFC 9012 §14.6): sub-TLV 4 reads `Color` (was `Tunnel Egress Endpoint`), 6 reads `Tunnel Egress Endpoint` (was `UDP Destination Port`), 8 reads `UDP Destination Port` (was `Unknown`), 3 reads `IPsec Tunnel Authenticator (DEPRECATED)` (was `Color`)

### 2026-03-01

#### Added

- SR Policy Type I segment support (IPv6 node address with SRv6 endpoint behavior) per RFC 9831 Section 2.4.9
- SR Policy Type J segment support (IPv6 link-local adjacency with SRv6 SID) per RFC 9831 Section 2.4.10
- SR Policy Type K segment support (IPv6 Local/Remote adjacency with SRv6 SID) per RFC 9831 Section 2.4.11
- BGP-LS SR Policy TLV types 1201–1205 wired to NLRI Get methods for structured segment list access

#### Fixed

- Error wrapping and silent suppression of non-nil errors across BMP parsing pipeline
- Append aliasing in MCAST-VPN test helpers causing slice corruption
- `os.Exit` in cmd binaries bypassing deferred cleanup including glog buffer flush
- Exhaustive `ProtoID` switch cases across 8 packages to eliminate unreachable default branches
- Exhaustive `SpecType` switch in FlowSpec `UnmarshalJSON` for complete type coverage
- `typeSwitchVar` and `singleCaseSwitch` gocritic findings in SR and BGP packages
- Unnecessary type conversions in `pkg/base` Label and Prefix Descriptor types
- Missing godot periods on exported comments throughout codebase
- Unsafe type assertions in FlowSpec JSON unmarshaling replaced with comma-ok checks
- Dead `done` channel removed from validator store
- Bounds validation restored in `makePrefixSpec` after unparam linter regression

### 2026-02-28

#### Added

- SR Policy Type H segment support (IPv6 Local/Remote adjacency) per RFC 9831 Section 2.4.8

#### Fixed

- BMP Stats Report TLV count validation against actual buffer size to prevent silent truncation
- Bounds checks in BMP Peer Up message parser to prevent panic on truncated messages

### 2026-02-27

#### Added

- SR Policy Type G segment support (IPv6 link-local adjacency) per RFC 9831 Section 2.4.7

#### Fixed

- Timestamp decoding in BMP messages

### 2026-02-25

#### Added

- SR Policy Type F segment support (IPv4 Local/Remote adjacency) per RFC 9256 Section 2.4.6
- RFC 9012 Tunnel Encapsulation Attribute parsing
- EVPN Type 7 Multicast Membership Report Synch route support per RFC 9251 Section 9.2
- EVPN Type 10 S-PMSI A-D route support per RFC 9572 Section 3.2

### 2026-02-23

#### Added

- EVPN Type 8 Multicast Leave Synch route parsing per RFC 9251 Section 9.3
- EVPN Type 11 Leaf A-D route parsing per RFC 9572 Section 3.3
- SR Policy Type E segment support per RFC 9256 Section 2.4.5

#### Fixed

- L3VPN CIDR rounding that corrupted prefix lengths (e.g. /30 → /32)

### 2026-02-18

#### Added

- SR Policy Type C segment support (IPv4 node address + index) per RFC 9256 Section 2.4.3
- EVPN Type 6 Selective Multicast Ethernet Tag (SMET) route parsing per RFC 9251 Section 9.1

### 2026-02-08

#### Added

- EVPN Type 9 Per-Region I-PMSI A-D route support per RFC 9572 Section 3.1

### 2026-02-03

#### Added

- SR Policy Type B segment support (SRv6 SID only) per RFC 9831 Section 2.4.2

### 2026-01-16

#### Added

- L2VPN EVPN support (AFI 25, SAFI 70) per RFC 7432 and RFC 8365
  - All 11 EVPN route types (Types 1–5 per RFC 7432, Types 6–11 per RFC 9251/9572)
  - MAC/IP Advertisement, Inclusive Multicast, Ethernet Segment, IP Prefix routes
  - 14 test functions covering all route types

### 2026-01-08

#### Added

- Route Target Constraint support for IPv4 (AFI 1, SAFI 132) per RFC 4684
- Route Target Constraint support for IPv6 (AFI 2, SAFI 132) per RFC 4684

### 2025-12-16

#### Added

- Route Target Constraint support for IPv4 (AFI 1, SAFI 132) per RFC 4684
- Route Target Constraint support for IPv6 (AFI 2, SAFI 132) per RFC 4684

- RFC 8669 support: BGP Prefix-SID path attribute
- BGP Prefix-SID Label-Index TLV (Type 1)
- BGP Prefix-SID Originator SRGB TLV (Type 3)
- Enables Segment Routing prefix SID distribution via BGP
- RFC 7311 support: AIGP (Accumulated IGP Metric) path attribute
- AIGP attribute parsing for IGP metric propagation across AS boundaries
- AIGP field in BaseAttributes for traffic engineering applications
- Enables IGP metric visibility in large service provider networks
- RFC 9723 support: BGP Colored Prefix Routing (CPR) for SRv6
- Color Extended Community extraction in IPv4 and IPv6 Unicast prefixes
- Color field in UnicastPrefix message type for intent-aware routing
- RFC 5701 support: IPv6 Address Specific Extended Community
- IPv6-based Route Target and Route Origin extended communities
- Type 0x05 Extended Community parsing
- Enables IPv6 VPN route target filtering
- RFC 8097 support: BGP Prefix Origin Validation State Extended Community
- RPKI origin validation state extraction in Unicast and L3VPN prefixes
- Origin validation state field in UnicastPrefix and L3VPNPrefix message types
- Enables RPKI route validation monitoring and security analysis
- MCAST-VPN support for IPv4 (AFI 1, SAFI 5) per RFC 6514
- MCAST-VPN support for IPv6 (AFI 2, SAFI 5) per RFC 6514
- Support for all 7 MCAST-VPN route types: Intra-AS I-PMSI A-D, Inter-AS I-PMSI A-D, S-PMSI A-D, Leaf A-D, Source Active A-D, Shared Tree Join, Source Tree Join
- MVPN support for IPv4 (AFI 1, SAFI 129) per RFC 6514
- MVPN support for IPv6 (AFI 2, SAFI 129) per RFC 6514
- Support for all 7 MVPN route types (reusing MCAST-VPN parser): Intra-AS I-PMSI A-D, Inter-AS I-PMSI A-D, S-PMSI A-D, Leaf A-D, Source Active A-D, Shared Tree Join, Source Tree Join

### 2025-12-15

#### Added

- IPv4 Multicast support (AFI 1, SAFI 2) per RFC 4760
- IPv6 Multicast support (AFI 2, SAFI 2) per RFC 4760
- **VPLS Support (AFI 25, SAFI 65):** RFC 4761, RFC 6074, RFC 7854, RFC 4360 compliant
  - **RFC 4761** (VPLS-BGP): 17-byte NLRI format with VE ID and MPLS label blocks
  - **RFC 6074** (BGP-AD): 12-byte NLRI format with PE IPv4 address
  - **RFC 7854** (BMP): BMP protocol integration with error handling
  - **RFC 4360** (Extended Communities): Layer2 Info and Route Target parsing

  **NLRI Parsing:**
  - Length-based demultiplexing (12 vs 17 bytes)
  - MPLS label block calculation for RFC 4761
  - Both RFC formats supported in single BGP session

  **Extended Communities:**
  - Layer2 Info (Type 0x800A): Encapsulation type, control flags, MTU
  - Route Target (Types 0x0002, 0x0102, 0x0202): 3 RT format types
  - 19 encapsulation types (Ethernet, VLAN, ATM, Frame Relay, etc.)

  **Implementation:**
  - New package: `pkg/vpls/` with 9 test functions, 48 sub-tests
  - Performance benchmarks: 8 functions, <200 ns/op per operation
  - Message structure: `VPLSPrefix` in `pkg/message/types.go`
  - Kafka topic: `gobmp.parsed.vpls` (topic ID 17)

  **Test Results:**
  - 13 test functions, 52 tests
  - RFC 4761 parsing: 93.86 ns/op, 160 B/op
  - RFC 6074 parsing: 96.37 ns/op, 176 B/op
  - Route Target parsing: 12.73 ns/op, 32 B/op

### 2023-04-13

#### Changed

- SR value "prefix_sid" was previous configured with "omitempty" json tag option, this option is now removed. A valid
  SID index of 0 is now explicit in the json output.

### 2023-03-20

#### Fixed

- unresv\_bw\_kbps data structure was appending a slice, leaving initial 0 values and growing beyond the expected length.
  Updated function to index the slice to overwrite initial values and keep the expected length.
  [\#215](https://github.com/sbezverk/gobmp/issues/215)

### 2023-02-23

#### Added

- ls\_link attribute max\_link\_bw\_kbps BGP-LS TLV Type 1089 stored as an uint64 integer in kbps
  [\#213](https://github.com/sbezverk/gobmp/issues/213)
- ls\_link attribute max\_resv\_bw\_kbps BGP-LS TLV Type 1090 stored as uint64 integer in kbps
  [\#213](https://github.com/sbezverk/gobmp/issues/213)
- ls\_link attribute unresv\_bw\_kbps BGP-LS TLV Type 1091 stored as a slice of 8 uint64 integers in kbps
  [\#213](https://github.com/sbezverk/gobmp/issues/213)

#### Deprecated

- ls\_link attribute max\_link\_bw BGP-LS TLV Type 1089 statically set to 0
  [\#213](https://github.com/sbezverk/gobmp/issues/213)
- ls\_link attribute max\_resv\_bw BGP-LS TLV Type 1090 statically set to 0
  [\#213](https://github.com/sbezverk/gobmp/issues/213)
- ls\_link attribute unresv\_bw BGP-LS TLV Type 1091 statically set to nil
  [\#213](https://github.com/sbezverk/gobmp/issues/213)
