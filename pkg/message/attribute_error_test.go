package message

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

// srv6Publish publishes the BGP UPDATE body update, received on a session which
// negotiated ADD-PATH for addPath, and returns the messages it produced.
func srv6Publish(t *testing.T, update []byte, addPath ...bgp.AFISAFI) []recordedMsg {
	t.Helper()
	modes := map[bgp.AFISAFI]uint8{}
	for _, family := range addPath {
		modes[family] = 3 // send and receive (RFC 7911 §4)
	}
	pub := &recordingPublisher{}
	p := NewProducer(pub, true).(*producer)
	ph := benchPeerHeader()
	addPathPeerUp(t, p, ph, addPathOpen(t, nil, modes), addPathOpen(t, nil, modes))
	pub.msgs = nil
	p.producingWorker(routeMonitor(t, ph, afiBenchCase{name: "srv6", update: update}))
	return pub.msgs
}

// splitAttributeErrors separates the attribute error diagnostics from the
// other published messages.
func splitAttributeErrors(t *testing.T, msgs []recordedMsg) (others []recordedMsg, diagnostics []AttributeError, keys [][]byte) {
	t.Helper()
	for _, m := range msgs {
		if m.msgType != bmp.AttributeErrorMsg {
			others = append(others, m)
			continue
		}
		var d AttributeError
		if err := json.Unmarshal(m.payload, &d); err != nil {
			t.Fatalf("json.Unmarshal(%s) error = %v, want nil", m.payload, err)
		}
		diagnostics = append(diagnostics, d)
		keys = append(keys, m.hash)
	}
	return others, diagnostics, keys
}

// prefixSIDUpdate returns an UPDATE body carrying the Prefix-SID attribute
// values and the legacy IPv4 fields nlri and withdrawn, plus the MP_REACH or
// MP_UNREACH attribute in extra.
func prefixSIDUpdate(withdrawn, nlri []byte, extra [][]byte, values ...[]byte) []byte {
	attrs := slices.Clone(extra)
	for _, value := range values {
		attrs = append(attrs, benchPathAttr(benchOptionalTra, 40, value))
	}
	// Replace the empty Withdrawn Routes field benchUpdate writes.
	update := binary.BigEndian.AppendUint16(nil, uint16(len(withdrawn)))
	return append(append(update, withdrawn...), benchUpdate(attrs, nlri)[2:]...)
}

var (
	// badL3Service is an SRv6 L3 Service TLV of length zero (RFC 9252 §7).
	badL3Service = []byte{0x05, 0x00, 0x00}
	// truncatedTLV is a TLV which runs past the end of the attribute.
	truncatedTLV = []byte{0x09, 0x00, 0x04}
	// shortLabelIndex is a Label-Index TLV of length 6 instead of 7 (RFC 8669 §3.1).
	shortLabelIndex = []byte{0x01, 0x00, 0x06, 0, 0, 0, 0, 0, 0}
	// shortSRGB is an Originator SRGB TLV of length 1 (RFC 8669 §3.2).
	shortSRGB = []byte{0x03, 0x00, 0x01, 0}
)

func TestAttributeErrorIsPublishedBesideAnUnchangedAnnouncement(t *testing.T) {
	update := prefixSIDUpdate(nil, benchV4Prefix(0), benchCommonAttrs(benchV4NH), badL3Service)

	others, diagnostics, keys := splitAttributeErrors(t, srv6Publish(t, update))

	if len(others) != 1 || others[0].msgType != bmp.UnicastPrefixV4Msg {
		t.Fatalf("route messages = %+v, want one on the IPv4 unicast topic", others)
	}
	var route UnicastPrefix
	if err := json.Unmarshal(others[0].payload, &route); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v, want nil", others[0].payload, err)
	}
	if route.Action != "add" || route.Prefix != "10.0.0.0" {
		t.Errorf("route = %s %s, want add 10.0.0.0", route.Action, route.Prefix)
	}
	if len(diagnostics) != 1 {
		t.Fatalf("attribute errors = %d, want 1", len(diagnostics))
	}
	got := diagnostics[0]
	if !strings.Contains(got.Error, "malformed SRv6 Service TLV") {
		t.Errorf("error = %q, want it to name the malformed SRv6 Service TLV", got.Error)
	}
	want := AttributeError{
		RouterHash:    route.RouterHash,
		RouterIP:      route.RouterIP,
		PeerHash:      route.PeerHash,
		PeerRD:        benchPeerHeader().GetPeerDistinguisherString(),
		PeerIP:        "192.0.2.1",
		RemoteBGPID:   "10.0.0.1",
		PeerASN:       65000,
		PeerType:      0,
		Timestamp:     route.Timestamp,
		AttributeType: 40,
		Attribute:     badL3Service,
		Error:         got.Error,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("attribute error = %+v, want %+v", got, want)
	}
	if got.RouterHash == "" || got.PeerHash == "" || got.Timestamp == "" {
		t.Errorf("attribute error = %+v, want router_hash, peer_hash and timestamp set", got)
	}
	if string(keys[0]) != route.RouterHash {
		t.Errorf("broker key = %q, want the router hash %q", keys[0], route.RouterHash)
	}
}

func TestAttributeErrorJSONHasExactlyTheDocumentedKeys(t *testing.T) {
	update := prefixSIDUpdate(nil, benchV4Prefix(0), benchCommonAttrs(benchV4NH), badL3Service)
	var payload []byte
	for _, m := range srv6Publish(t, update) {
		if m.msgType == bmp.AttributeErrorMsg {
			payload = m.payload
		}
	}

	var members map[string]json.RawMessage
	if err := json.Unmarshal(payload, &members); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v, want nil", payload, err)
	}

	got := make([]string, 0, len(members))
	for key := range members {
		got = append(got, key)
	}
	slices.Sort(got)
	want := []string{"attribute", "attribute_type", "error", "peer_asn", "peer_hash", "peer_ip", "peer_rd",
		"peer_type", "remote_bgp_id", "router_hash", "router_ip", "timestamp"}
	if !slices.Equal(got, want) {
		t.Errorf("attribute error keys = %v, want %v", got, want)
	}
	if string(members["attribute"]) != `"BQAA"` || string(members["attribute_type"]) != "40" {
		t.Errorf("attribute, attribute_type = %s, %s, want \"BQAA\", 40", members["attribute"], members["attribute_type"])
	}
}

// A received withdrawal keeps its operation whatever its Prefix-SID holds
// (RFC 7854 §5: the router sends its own withdrawals).
func TestAttributeErrorLeavesReceivedWithdrawalsAsWithdrawals(t *testing.T) {
	v4Unreach := benchPathAttr(benchOptional, bgp.MP_UNREACH_NLRI, append([]byte{0x00, 0x01, 0x01}, benchV4Prefix(0)...))
	vpnUnreach := benchPathAttr(benchOptional, bgp.MP_UNREACH_NLRI,
		append([]byte{0x00, 0x01, 128}, srv6VPNPrefix(1, []byte{0x80, 0x00, 0x00})(0)...))
	tests := []struct {
		name      string
		update    []byte
		wantType  int
		wantCount int
	}{
		{"an MP_UNREACH_NLRI withdrawal", prefixSIDUpdate(nil, nil, [][]byte{v4Unreach}, badL3Service),
			bmp.UnicastPrefixV4Msg, 1},
		{"a VPN MP_UNREACH_NLRI withdrawal", prefixSIDUpdate(nil, nil, [][]byte{vpnUnreach}, badL3Service),
			bmp.L3VPNV4Msg, 1},
		{"legacy withdrawn routes", prefixSIDUpdate(benchV4Prefix(1), nil, benchCommonAttrs(benchV4NH), badL3Service),
			bmp.UnicastPrefixV4Msg, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name+" stays a withdrawal and is reported once", func(t *testing.T) {
			others, diagnostics, _ := splitAttributeErrors(t, srv6Publish(t, tt.update))

			if len(others) != tt.wantCount || others[0].msgType != tt.wantType {
				t.Fatalf("route messages = %+v, want %d of type %d", others, tt.wantCount, tt.wantType)
			}
			var route struct {
				Action string `json:"action"`
				IsEOR  bool   `json:"is_eor"`
			}
			if err := json.Unmarshal(others[0].payload, &route); err != nil {
				t.Fatalf("json.Unmarshal(%s) error = %v, want nil", others[0].payload, err)
			}
			if route.Action != "del" || route.IsEOR {
				t.Errorf("route action, is_eor = %q, %t, want del, false", route.Action, route.IsEOR)
			}
			if len(diagnostics) != 1 {
				t.Errorf("attribute errors = %d, want 1", len(diagnostics))
			}
		})
	}
}

// An empty MP_UNREACH_NLRI with another attribute is not an End-of-RIB marker
// (RFC 4724 §2) and withdraws nothing, but the attribute is still reported.
func TestAttributeErrorOfAnUpdateWithoutRoutesIsStillReported(t *testing.T) {
	empty := benchPathAttr(benchOptional, bgp.MP_UNREACH_NLRI, []byte{0, 1, 1})

	others, diagnostics, _ := splitAttributeErrors(t, srv6Publish(t, prefixSIDUpdate(nil, nil, [][]byte{empty}, badL3Service)))

	if len(others) != 0 || len(diagnostics) != 1 {
		t.Errorf("route messages, attribute errors = %d, %d, want 0, 1", len(others), len(diagnostics))
	}
}

func TestAttributeErrorIsPublishedOnlyForAnErrorInTheFirstPrefixSID(t *testing.T) {
	goodSID := srv6PrefixSIDValue(srv6InfoSubTLV(srv6InfoFixed()))
	labelIndex := []byte{0x01, 0x00, 0x07, 0, 0, 0, 0, 0, 0, 0xa4}
	tests := []struct {
		name      string
		values    [][]byte
		wantAttr  []byte // the attribute reported, none when nil
		wantError string
	}{
		{name: "a valid Prefix-SID is not reported", values: [][]byte{goodSID}},
		{name: "a Label-Index Prefix-SID is not reported", values: [][]byte{labelIndex}},
		{name: "no Prefix-SID is not reported"},
		{name: "a malformed SRv6 L3 Service TLV is reported", values: [][]byte{badL3Service},
			wantAttr: badL3Service, wantError: "malformed SRv6 Service TLV"},
		{name: "a malformed SRv6 L2 Service TLV is reported", values: [][]byte{{0x06, 0x00, 0x00}},
			wantAttr: []byte{0x06, 0x00, 0x00}, wantError: "malformed SRv6 Service TLV"},
		{name: "an unparseable attribute is reported", values: [][]byte{truncatedTLV},
			wantAttr: truncatedTLV, wantError: "truncated"},
		{name: "a Label-Index of the wrong length is reported", values: [][]byte{shortLabelIndex},
			wantAttr: shortLabelIndex, wantError: "label index"},
		{name: "an Originator SRGB of the wrong length is reported", values: [][]byte{shortSRGB},
			wantAttr: shortSRGB, wantError: "originator SRGB"},
		{name: "a later malformed Prefix-SID is ignored", values: [][]byte{goodSID, badL3Service}},
		{name: "a malformed Prefix-SID is reported although a later one is valid", values: [][]byte{badL3Service, goodSID},
			wantAttr: badL3Service, wantError: "malformed SRv6 Service TLV"},
		{name: "only the first of two malformed Prefix-SIDs is reported", values: [][]byte{shortLabelIndex, badL3Service},
			wantAttr: shortLabelIndex, wantError: "label index"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			update := prefixSIDUpdate(nil, benchV4Prefix(0), benchCommonAttrs(benchV4NH), tt.values...)

			others, diagnostics, _ := splitAttributeErrors(t, srv6Publish(t, update))

			if len(others) != 1 {
				t.Errorf("route messages = %d, want 1", len(others))
			}
			if tt.wantAttr == nil {
				if len(diagnostics) != 0 {
					t.Fatalf("attribute errors = %+v, want none", diagnostics)
				}
				return
			}
			if len(diagnostics) != 1 {
				t.Fatalf("attribute errors = %d, want 1", len(diagnostics))
			}
			if !bytes.Equal(diagnostics[0].Attribute, tt.wantAttr) || diagnostics[0].AttributeType != 40 {
				t.Errorf("attribute type, attribute = %d, %x, want 40, %x", diagnostics[0].AttributeType, diagnostics[0].Attribute, tt.wantAttr)
			}
			if !strings.Contains(diagnostics[0].Error, tt.wantError) {
				t.Errorf("error = %q, want it to contain %q", diagnostics[0].Error, tt.wantError)
			}
		})
	}
}

// RFC 8669 §3.2: the Originator SRGB Length is 2 plus a non-zero multiple of 6,
// so 9 is invalid. A labeled unicast route then loses the whole attribute
// (RFC 8669 §6), stays announced, and the error is published once.
func TestAttributeErrorOfAnOriginatorSRGBOfLengthNineDiscardsTheLabeledUnicastPrefixSID(t *testing.T) {
	psid := []byte{
		0x01, 0x00, 0x07, 0, 0, 0, 0, 0, 0, 0xa4, // a valid Label-Index
		0x03, 0x00, 0x09, 0x00, 0x01, 0, 0, 0x64, 0, 0x03, 0xe8, 0x00, // Originator SRGB of length 9
	}
	body := benchUpdate(append(benchCommonAttrs(benchV4NH), benchMPReach(1, 4, benchV4NH, benchRepeat(2, benchLUPrefix)),
		benchPathAttr(benchOptionalTra, 40, psid)), nil)

	routes, diagnostics, _ := splitAttributeErrors(t, srv6Publish(t, body))

	if len(routes) != 2 || len(diagnostics) != 1 {
		t.Fatalf("producingWorker(%x) published %d routes, %d attribute errors, want 2, 1", body, len(routes), len(diagnostics))
	}
	for i, m := range routes {
		got := decodeSRv6Route(t, m.payload)
		if got.Action != "add" || got.PrefixSID != nil || got.BaseAttrs["prefix_sid"] != nil || got.BaseAttrs["bgp_prefix_sid"] != nil {
			t.Errorf("route %d action, prefix_sid, base_attrs.prefix_sid, base_attrs.bgp_prefix_sid = %q, %v, %v, %v, want add, none, none, none",
				i, got.Action, got.PrefixSID, got.BaseAttrs["prefix_sid"], got.BaseAttrs["bgp_prefix_sid"])
		}
	}
	if !bytes.Equal(diagnostics[0].Attribute, psid) || diagnostics[0].AttributeType != 40 ||
		!strings.Contains(diagnostics[0].Error, "originator SRGB TLV length 9") {
		t.Errorf("attribute error = %+v, want attribute 40 %x naming the SRGB length 9", diagnostics[0], psid)
	}
}

// RFC 8669 §6 ignores the whole attribute on labeled unicast, so the legacy
// bgp_prefix_sid, which accepts a Label-Index of length 8, is left out too.
func TestLabeledUnicastDiscardLeavesOutTheLegacyPrefixSID(t *testing.T) {
	psid := []byte{0x01, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0x05, 0x09} // Label-Index of length 8
	body := benchUpdate(append(benchCommonAttrs(benchV4NH), benchMPReach(1, 4, benchV4NH, benchRepeat(1, benchLUPrefix)),
		benchPathAttr(benchOptionalTra, 40, psid)), nil)

	routes, diagnostics, _ := splitAttributeErrors(t, srv6Publish(t, body))

	if len(routes) != 1 || len(diagnostics) != 1 {
		t.Fatalf("producingWorker(%x) published %d routes, %d attribute errors, want 1, 1", body, len(routes), len(diagnostics))
	}
	got := decodeSRv6Route(t, routes[0].payload)
	if got.Action != "add" || got.BaseAttrs["bgp_prefix_sid"] != nil || got.BaseAttrs["prefix_sid"] != nil {
		t.Errorf("action, base_attrs.bgp_prefix_sid, base_attrs.prefix_sid = %q, %v, %v, want add, none, none",
			got.Action, got.BaseAttrs["bgp_prefix_sid"], got.BaseAttrs["prefix_sid"])
	}
}

// A Route Mirroring message which is not errored carries an ordinary UPDATE, so
// its Prefix-SID error is reported like one of Route Monitoring.
func TestAttributeErrorIsPublishedForARouteMirroredUpdate(t *testing.T) {
	update := prefixSIDUpdate(nil, benchV4Prefix(0), benchCommonAttrs(benchV4NH), badL3Service)
	pdu := slices.Concat(bytes.Repeat([]byte{0xff}, 16), binary.BigEndian.AppendUint16(nil, uint16(19+len(update))), []byte{2}, update)
	mirror, err := bmp.UnmarshalBMPRouteMirrorMessage(routeMirrorWire(pdu))
	if err != nil {
		t.Fatalf("UnmarshalBMPRouteMirrorMessage() error = %v, want nil", err)
	}
	pub := &recordingPublisher{}
	p := NewProducer(pub, true).(*producer)
	p.producingWorker(benchPeerUp(benchPeerHeader()))
	pub.msgs = nil

	p.producingWorker(bmp.Message{PeerHeader: benchPeerHeader(), Payload: mirror, SpeakerIP: "10.2.1.3"})

	others, diagnostics, _ := splitAttributeErrors(t, pub.msgs)
	if len(others) != 1 || len(diagnostics) != 1 {
		t.Errorf("route messages, attribute errors = %d, %d, want 1, 1", len(others), len(diagnostics))
	}
}

// The diagnostic travels with its UPDATE through the pre-Peer Up buffer: it is
// published once when the replay runs. The buffered UPDATE of a peer whose Peer
// Up has not arrived is dropped by the replay, with its diagnostic, and a later
// Peer Up of that peer neither republishes nor adds anything.
func TestAttributeErrorIsPublishedOnceAfterThePrePeerUpReplay(t *testing.T) {
	const peerA, peerB, local = "192.0.2.10", "192.0.2.20", "203.0.113.5"
	body := prefixSIDUpdate(nil, benchV4Prefix(0), benchCommonAttrs(benchV4NH), badL3Service)
	update, err := bgp.UnmarshalBGPUpdateWithAS4Hint(body, true)
	if err != nil {
		t.Fatalf("UnmarshalBGPUpdateWithAS4Hint(%x) error = %v, want nil", body, err)
	}
	pub := &recordingPublisher{}
	p := NewProducer(pub, true).(*producer)
	count := func() (routes, diagnostics int) {
		for _, m := range pub.msgs {
			switch m.msgType {
			case bmp.AttributeErrorMsg:
				diagnostics++
			case bmp.UnicastPrefixV4Msg:
				routes++
			}
		}
		return routes, diagnostics
	}
	// The replay needs the IPv4 unicast family negotiated by the Peer Up.
	peerUp := func(peerIP string) bmp.Message {
		msg := peerUpFor(t, peerIP, local)
		open := addPathOpen(t, []bgp.AFISAFI{{AFI: 1, SAFI: 1}}, nil)
		msg.Payload.(*bmp.PeerUpMessage).SentOpen = open
		msg.Payload.(*bmp.PeerUpMessage).ReceivedOpen = open
		return msg
	}

	for _, peerIP := range []string{peerA, peerB} {
		p.producingWorker(bmp.Message{SpeakerIP: mirrorSpeakerIP, PeerHeader: mirrorPeerHeader(t, peerIP),
			Payload: &bmp.RouteMonitor{Update: update}})
	}
	if routes, diagnostics := count(); routes != 0 || diagnostics != 0 {
		t.Fatalf("before any Peer Up routes, attribute errors = %d, %d, want 0, 0", routes, diagnostics)
	}
	p.producingWorker(peerUp(peerA))
	if routes, diagnostics := count(); routes != 1 || diagnostics != 1 {
		t.Fatalf("after the Peer Up of the first peer routes, attribute errors = %d, %d, want 1, 1", routes, diagnostics)
	}
	p.producingWorker(peerUp(peerB))

	if routes, diagnostics := count(); routes != 1 || diagnostics != 1 {
		t.Fatalf("after the Peer Up of the second peer routes, attribute errors = %d, %d, want 1, 1", routes, diagnostics)
	}
	_, diagnostics, _ := splitAttributeErrors(t, pub.msgs)
	if diagnostics[0].PeerIP != peerA || diagnostics[0].RouterIP != local {
		t.Errorf("attribute error peer_ip, router_ip = %q, %q, want %q, %q", diagnostics[0].PeerIP, diagnostics[0].RouterIP, peerA, local)
	}
	if len(p.prePeerUp) != 0 {
		t.Errorf("buffered messages after the replay = %d, want 0", len(p.prePeerUp))
	}
}
