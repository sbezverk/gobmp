package message

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
	"github.com/sbezverk/gobmp/pkg/parser"
)

func routeMirrorLSUpdatePDU() []byte {
	// AFI 16388 / SAFI 71 MP_REACH carrying a valid BGP-LS node NLRI.
	nlri := []byte{
		0x00, 0x01, 0x00, 0x1d,
		0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x10,
		0x02, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfd, 0xe8,
		0x02, 0x04, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x01,
	}
	mpReach := []byte{
		0x40, 0x04, 0x47, // AFI 16388, SAFI 71
		0x04, 0xc0, 0x00, 0x02, 0x02, // IPv4 next hop
		0x00, // reserved
	}
	mpReach = append(mpReach, nlri...)
	attrs := []byte{
		0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8, // 4-byte AS_PATH, AS_SEQUENCE 65000
		0x80, 0x0e, byte(len(mpReach)), // MP_REACH_NLRI
	}
	attrs = append(attrs, mpReach...)
	body := []byte{0, 0}
	body = binary.BigEndian.AppendUint16(body, uint16(len(attrs)))
	body = append(body, attrs...)
	pdu := make([]byte, 19+len(body))
	for i := 0; i < 16; i++ {
		pdu[i] = 0xff
	}
	binary.BigEndian.PutUint16(pdu[16:18], uint16(len(pdu)))
	pdu[18] = 2 // UPDATE
	copy(pdu[19:], body)
	return pdu
}

func routeMirrorPayloadFromPDU(t *testing.T, pdu []byte) *bmp.RouteMirror {
	t.Helper()
	wire := make([]byte, 4+len(pdu))
	binary.BigEndian.PutUint16(wire[:2], uint16(bmp.RouteMirrorBGPMsgTLV))
	binary.BigEndian.PutUint16(wire[2:4], uint16(len(pdu)))
	copy(wire[4:], pdu)
	rm, err := bmp.UnmarshalBMPRouteMirrorMessage(wire)
	if err != nil {
		t.Fatalf("UnmarshalBMPRouteMirrorMessage() error = %v", err)
	}
	return rm
}

func TestProducerDecodesRouteMirrorBGPLinkStateUpdate(t *testing.T) {
	publisher := &recordingPublisher{}
	p := NewProducer(publisher, false).(*producer)
	close(p.speakerReady) // exercise the RouteMirror producer path after Peer Up
	peer := makePeerHeader(t, bmp.PeerType0, 0)

	p.producingWorker(bmp.Message{
		PeerHeader: peer,
		Payload:    routeMirrorPayloadFromPDU(t, routeMirrorLSUpdatePDU()),
	})

	if len(publisher.msgs) != 1 {
		t.Fatalf("published %d messages, want one BGP-LS node", len(publisher.msgs))
	}
	if publisher.msgs[0].msgType != bmp.LSNodeMsg {
		t.Fatalf("message type = %d, want LSNodeMsg (%d)", publisher.msgs[0].msgType, bmp.LSNodeMsg)
	}
	var got LSNode
	if err := json.Unmarshal(publisher.msgs[0].payload, &got); err != nil {
		t.Fatalf("unmarshal published LSNode: %v", err)
	}
	if got.Action != "add" || got.ProtocolID != base.Direct || got.ASN != 65000 {
		t.Fatalf("decoded LSNode = action %q protocol %d ASN %d, want add/%d/65000", got.Action, got.ProtocolID, got.ASN, base.Direct)
	}
}

func routeMirrorUpdatePDU(withdrawn, attrs, nlri []byte) []byte {
	body := binary.BigEndian.AppendUint16(nil, uint16(len(withdrawn)))
	body = append(body, withdrawn...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(attrs)))
	body = append(body, attrs...)
	body = append(body, nlri...)
	pdu := make([]byte, 19+len(body))
	for i := 0; i < 16; i++ {
		pdu[i] = 0xff
	}
	binary.BigEndian.PutUint16(pdu[16:18], uint16(len(pdu)))
	pdu[18] = 2 // UPDATE
	copy(pdu[19:], body)
	return pdu
}

func routeMirrorWire(pdu []byte, info ...uint16) []byte {
	var wire []byte
	for _, code := range info {
		wire = binary.BigEndian.AppendUint16(wire, uint16(bmp.RouteMirrorInfoTLV))
		wire = binary.BigEndian.AppendUint16(wire, 2)
		wire = binary.BigEndian.AppendUint16(wire, code)
	}
	if pdu != nil {
		wire = binary.BigEndian.AppendUint16(wire, uint16(bmp.RouteMirrorBGPMsgTLV))
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(pdu)))
		wire = append(wire, pdu...)
	}
	return wire
}

// routePublications splits what a producer published into route events,
// route mirror diagnostics and every other message type except Peer Up/Down.
type routePublications struct {
	routes      []UnicastPrefix
	diagnostics []RouteMirrorError
	otherTypes  []int
}

func collectPublications(t *testing.T, msgs []recordedMsg) routePublications {
	t.Helper()
	var got routePublications
	for _, m := range msgs {
		switch m.msgType {
		case bmp.PeerStateChangeMsg:
		case bmp.UnicastPrefixMsg, bmp.UnicastPrefixV4Msg, bmp.UnicastPrefixV6Msg:
			var route UnicastPrefix
			if err := json.Unmarshal(m.payload, &route); err != nil {
				t.Fatalf("unmarshal published route: %v", err)
			}
			got.routes = append(got.routes, route)
		case bmp.RouteMirrorErrorMsg:
			var diagnostic RouteMirrorError
			if err := json.Unmarshal(m.payload, &diagnostic); err != nil {
				t.Fatalf("unmarshal published route mirror error: %v", err)
			}
			got.diagnostics = append(got.diagnostics, diagnostic)
		default:
			got.otherTypes = append(got.otherTypes, m.msgType)
		}
	}
	return got
}

func routeActions(routes []UnicastPrefix) []string {
	var actions []string
	for _, route := range routes {
		actions = append(actions, route.Action)
	}
	return actions
}

func TestRouteMirrorErroredPDUPublishesOnlyDiagnostic(t *testing.T) {
	base := []byte{
		0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8, // AS_PATH 65000
	}
	v4Attrs := append(append([]byte{}, base...), 0x40, 0x03, 0x04, 192, 0, 2, 1) // NEXT_HOP
	v4NLRI := []byte{24, 198, 51, 100}                                           // 198.51.100.0/24
	mpReach := []byte{0x00, 0x02, 0x01, 0x10}                                    // AFI 2, SAFI 1, next hop length 16
	mpReach = append(mpReach, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	mpReach = append(mpReach, 0x00, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01) // reserved, 2001:db8:1::/48
	v6Attrs := append(append([]byte{}, base...), 0x80, 0x0e, byte(len(mpReach)))
	v6Attrs = append(v6Attrs, mpReach...)
	v4Withdrawn := []byte{24, 203, 0, 113} // 203.0.113.0/24

	tests := []struct {
		name           string
		pdu            []byte // nil means no BGP Message TLV
		info           []uint16
		wantActions    []string // action per published route
		wantDiagnostic bool
	}{
		{"errored IPv4 NLRI", routeMirrorUpdatePDU(nil, v4Attrs, v4NLRI), []uint16{0}, nil, true},
		{"errored IPv6 MP_REACH", routeMirrorUpdatePDU(nil, v6Attrs, nil), []uint16{0}, nil, true},
		{"errored IPv4 withdrawn and NLRI", routeMirrorUpdatePDU(v4Withdrawn, v4Attrs, v4NLRI), []uint16{0}, nil, true},
		{"errored End-of-RIB shaped UPDATE", routeMirrorUpdatePDU(nil, nil, nil), []uint16{0}, nil, true},
		{"BGP message only IPv4", routeMirrorUpdatePDU(nil, v4Attrs, v4NLRI), nil, []string{"add"}, false},
		{"BGP message only IPv6", routeMirrorUpdatePDU(nil, v6Attrs, nil), nil, []string{"add"}, false},
		{"messages lost with BGP message", routeMirrorUpdatePDU(nil, v4Attrs, v4NLRI), []uint16{1}, []string{"add"}, false},
		{"messages lost without BGP message", nil, []uint16{1}, nil, false},
		{"errored without BGP message", nil, []uint16{0}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rm, err := bmp.UnmarshalBMPRouteMirrorMessage(routeMirrorWire(tt.pdu, tt.info...))
			if err != nil {
				t.Fatalf("UnmarshalBMPRouteMirrorMessage() error = %v", err)
			}
			publisher := &recordingPublisher{}
			p := NewProducer(publisher, false).(*producer)

			p.produceRouteMessage(bmp.Message{PeerHeader: makePeerHeader(t, bmp.PeerType0, 0), Payload: rm})

			got := collectPublications(t, publisher.msgs)
			if !reflect.DeepEqual(routeActions(got.routes), tt.wantActions) {
				t.Errorf("route actions = %v, want %v", routeActions(got.routes), tt.wantActions)
			}
			if len(got.otherTypes) != 0 {
				t.Errorf("other message types = %v, want none", got.otherTypes)
			}
			if !tt.wantDiagnostic {
				if len(got.diagnostics) != 0 {
					t.Fatalf("diagnostics = %d, want none", len(got.diagnostics))
				}
				return
			}
			if len(got.diagnostics) != 1 {
				t.Fatalf("diagnostics = %d, want 1", len(got.diagnostics))
			}
			if d := got.diagnostics[0]; d.InfoCode != 0 || !bytes.Equal(d.BGPMessage, tt.pdu) || d.Update == nil {
				t.Errorf("diagnostic = info_code %d, bgp_message %x, update %v; want 0, %x and a decoded update", d.InfoCode, d.BGPMessage, d.Update, tt.pdu)
			}
		})
	}
}

// stampedFrame sets a peer distinguisher (65000:1), a peer address and a
// timestamp in the Per-Peer Header of a frame made by bmpFrame, so that the
// same peer can be recognized across messages.
func stampedFrame(frame []byte) []byte {
	perPeer := frame[bmp.CommonHeaderLength:]
	copy(perPeer[2:10], []byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 1})
	copy(perPeer[22:26], []byte{192, 0, 2, 10}) // last four bytes of the peer address
	binary.BigEndian.PutUint32(perPeer[34:38], 1700000000)
	binary.BigEndian.PutUint32(perPeer[38:42], 123456)
	return frame
}

// TestRouteMirrorErroredPDULinksToRouteMonitoringWithdrawal replays a Peer Up,
// an announcement, an errored mirror of the same prefix and the withdrawal the
// router sent for it, from an RD Instance peer. The mirror may arrive before or
// after the withdrawal.
func TestRouteMirrorErroredPDULinksToRouteMonitoringWithdrawal(t *testing.T) {
	attrs := []byte{
		0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8, // AS_PATH 65000
		0x40, 0x03, 0x04, 192, 0, 2, 1, // NEXT_HOP
	}
	v4NLRI := []byte{24, 198, 51, 100} // 198.51.100.0/24
	announce := routeMirrorUpdatePDU(nil, attrs, v4NLRI)
	withdraw := routeMirrorUpdatePDU(v4NLRI, nil, nil)
	monitorAnnounce := stampedFrame(bmpFrame(byte(bmp.RouteMonitorMsg), bmp.PeerType1, 0, announce))
	monitorWithdraw := stampedFrame(bmpFrame(byte(bmp.RouteMonitorMsg), bmp.PeerType1, 0, withdraw))
	erroredMirror := stampedFrame(bmpFrame(byte(bmp.RouteMirrorMsg), bmp.PeerType1, 0, routeMirrorWire(announce, 0)))

	tests := []struct {
		name   string
		frames [][]byte
	}{
		{"mirror arrives before the withdrawal", [][]byte{monitorAnnounce, erroredMirror, monitorWithdraw}},
		{"mirror arrives after the withdrawal", [][]byte{monitorAnnounce, monitorWithdraw, erroredMirror}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &recordingPublisher{}
			p := NewProducer(rec, false).(*producer)
			msgs := parseFrames(t, tt.frames...)
			peerUp := bmp.Message{PeerHeader: msgs[0].PeerHeader, Payload: buildPeerUpMessage(t, "192.0.2.1")}

			p.producingWorker(peerUp)
			for _, msg := range msgs {
				p.producingWorker(msg)
			}

			got := collectPublications(t, rec.msgs)
			if want := []string{"add", "del"}; !reflect.DeepEqual(routeActions(got.routes), want) {
				t.Fatalf("route actions = %v, want %v", routeActions(got.routes), want)
			}
			if len(got.diagnostics) != 1 {
				t.Fatalf("diagnostics = %d, want 1", len(got.diagnostics))
			}
			d, withdrawal := got.diagnostics[0], got.routes[1]
			if d.InfoCode != 0 || !bytes.Equal(d.BGPMessage, announce) {
				t.Errorf("diagnostic = info_code %d, bgp_message %x; want 0 and %x", d.InfoCode, d.BGPMessage, announce)
			}
			if withdrawal.Timestamp == "" {
				t.Fatal("withdrawal has no timestamp, want the per-peer header timestamp")
			}
			gotID := [6]string{d.PeerHash, d.PeerIP, d.RemoteBGPID, d.Timestamp, d.RouterHash, d.RouterIP}
			wantID := [6]string{withdrawal.PeerHash, withdrawal.PeerIP, withdrawal.RemoteBGPID, withdrawal.Timestamp, withdrawal.RouterHash, withdrawal.RouterIP}
			if gotID != wantID || d.PeerASN != withdrawal.PeerASN || d.PeerType != withdrawal.PeerType {
				t.Errorf("diagnostic peer identity = %v, want the withdrawal's %v", gotID, wantID)
			}
			if d.RouterHash == "" || d.RouterIP != "192.0.2.1" {
				t.Errorf("diagnostic router = %q %q, want a hash and 192.0.2.1", d.RouterHash, d.RouterIP)
			}
			if d.PeerRD != "65000:1" || d.PeerType != uint8(bmp.PeerType1) {
				t.Errorf("diagnostic peer_rd = %q, peer_type = %d; want 65000:1 and %d", d.PeerRD, d.PeerType, bmp.PeerType1)
			}
			for _, m := range rec.msgs {
				if m.msgType == bmp.RouteMirrorErrorMsg && string(m.hash) != d.RouterHash {
					t.Errorf("publish key = %q, want router_hash %q", m.hash, d.RouterHash)
				}
			}
		})
	}
}

func TestRouteMirrorErroredPDUDiagnosticJSONKeys(t *testing.T) {
	pdu := routeMirrorUpdatePDU(nil, nil, nil)
	rec := &recordingPublisher{}
	p := NewProducer(rec, false).(*producer)
	close(p.speakerReady)

	p.producingWorker(parseFrames(t, stampedFrame(bmpFrame(byte(bmp.RouteMirrorMsg), bmp.PeerType0, 0, routeMirrorWire(pdu, 0))))[0])

	if len(rec.msgs) != 1 || rec.msgs[0].msgType != bmp.RouteMirrorErrorMsg {
		t.Fatalf("published %+v, want one route mirror error message", rec.msgs)
	}
	got := diagnosticKeys(t, rec.msgs[0].payload)
	wantKeys := []string{
		"bgp_message", "info_code", "peer_asn", "peer_hash", "peer_ip", "peer_rd", "peer_type",
		"remote_bgp_id", "router_hash", "router_ip", "timestamp", "update",
	}
	if gotKeys := sortedKeys(got); !slices.Equal(gotKeys, wantKeys) {
		t.Errorf("diagnostic keys = %v, want %v", gotKeys, wantKeys)
	}
	if string(got["info_code"]) != "0" || string(got["timestamp"]) != `"2023-11-14T22:13:20.123456Z"` {
		t.Errorf("info_code = %s, timestamp = %s; want 0 and \"2023-11-14T22:13:20.123456Z\"", got["info_code"], got["timestamp"])
	}
}

func diagnosticKeys(t *testing.T, payload []byte) map[string]json.RawMessage {
	t.Helper()
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(payload, &keys); err != nil {
		t.Fatalf("unmarshal diagnostic: %v", err)
	}
	return keys
}

func sortedKeys(m map[string]json.RawMessage) []string {
	var keys []string
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// An errored PDU that gobmp cannot decode, or that is not an UPDATE, still
// produces a diagnostic with the original bytes and no update.
func TestRouteMirrorErroredPDUWithoutUpdateStillProducesDiagnostic(t *testing.T) {
	badASPath := []byte{0x40, 0x02, 0x03, 0x02, 0x05, 0x00} // AS_SEQUENCE claims 5 ASNs, has none
	keepalive := routeMirrorUpdatePDU(nil, nil, nil)[:19]
	keepalive[18] = 4
	binary.BigEndian.PutUint16(keepalive[16:18], 19)
	tests := []struct {
		name string
		pdu  []byte
	}{
		{"UPDATE that cannot be decoded", routeMirrorUpdatePDU(nil, badASPath, []byte{24, 198, 51, 100})},
		{"KEEPALIVE instead of an UPDATE", keepalive},
		{"PDU shorter than a BGP header", []byte{0xff, 0xff, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := bmp.UnmarshalBMPRouteMirrorMessage(routeMirrorWire(tt.pdu)); err == nil {
				t.Fatal("without the Errored PDU code the parser accepted this message, want today's rejection")
			}
			rec := &recordingPublisher{}
			p := NewProducer(rec, false).(*producer)
			close(p.speakerReady)

			p.producingWorker(parseFrames(t, bmpFrame(byte(bmp.RouteMirrorMsg), bmp.PeerType0, 0, routeMirrorWire(tt.pdu, 0)))[0])

			got := collectPublications(t, rec.msgs)
			if len(got.routes) != 0 || len(got.otherTypes) != 0 || len(got.diagnostics) != 1 {
				t.Fatalf("published routes %d, other %v, diagnostics %d; want only one diagnostic", len(got.routes), got.otherTypes, len(got.diagnostics))
			}
			if d := got.diagnostics[0]; !bytes.Equal(d.BGPMessage, tt.pdu) || d.Update != nil || d.InfoCode != 0 {
				t.Errorf("diagnostic = info_code %d, bgp_message %x, update %v; want 0, %x and no update", d.InfoCode, d.BGPMessage, d.Update, tt.pdu)
			}
			if _, hasUpdate := diagnosticKeys(t, rec.msgs[0].payload)["update"]; hasUpdate {
				t.Errorf("payload = %s, want no update key", rec.msgs[0].payload)
			}
		})
	}
}

// bmpFrame returns a BMP message of msgType (RFC 7854 Section 4.1) whose
// Per-Peer Header matches makePeerHeader(t, peerType, flags), followed by body.
func bmpFrame(msgType byte, peerType bmp.PeerType, flags byte, body []byte) []byte {
	ph := make([]byte, bmp.PerPeerHeaderLength)
	ph[0], ph[1] = byte(peerType), flags
	binary.BigEndian.PutUint32(ph[26:30], 65000)
	copy(ph[30:34], []byte{10, 0, 0, 1})
	frame := append([]byte{3, 0, 0, 0, 0, msgType}, ph...)
	frame = append(frame, body...)
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(frame)))
	return frame
}

// parseFrames runs frames through the BMP parser and returns its output.
func parseFrames(t *testing.T, frames ...[]byte) []bmp.Message {
	t.Helper()
	queue := make(chan []byte, len(frames))
	out := make(chan bmp.Message, len(frames))
	for _, f := range frames {
		queue <- f
	}
	close(queue)
	parser.NewParser(queue, out, make(chan struct{}), nil).Start()
	close(out)
	var msgs []bmp.Message
	for m := range out {
		msgs = append(msgs, m)
	}
	if len(msgs) != len(frames) {
		t.Fatalf("parser produced %d messages from %d frames", len(msgs), len(frames))
	}
	return msgs
}

// TestRouteMirrorParserToProducer sends Route Mirroring and Route Monitoring
// frames through the parser and producer, both after Peer Up and through the
// pre-Peer Up replay, and checks the route events published.
func TestRouteMirrorParserToProducer(t *testing.T) {
	const (
		flagL   = 0x40 // RFC 7854 Section 4.2
		mirror  = byte(bmp.RouteMirrorMsg)
		monitor = byte(bmp.RouteMonitorMsg)
	)
	attrs := []byte{
		0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xe8, // AS_PATH 65000
	}
	v4Attrs := append(append([]byte{}, attrs...), 0x40, 0x03, 0x04, 192, 0, 2, 1) // NEXT_HOP
	v4NLRI := []byte{24, 198, 51, 100}                                            // 198.51.100.0/24
	mpReach := []byte{0x00, 0x02, 0x01, 0x10}                                     // AFI 2, SAFI 1, next hop length 16
	mpReach = append(mpReach, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	mpReach = append(mpReach, 0x00, 48, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01) // reserved, 2001:db8:1::/48
	v6Attrs := append(append([]byte{}, attrs...), 0x80, 0x0e, byte(len(mpReach)))
	v6Attrs = append(v6Attrs, mpReach...)
	v4Update := routeMirrorUpdatePDU(nil, v4Attrs, v4NLRI)
	v4Withdraw := routeMirrorUpdatePDU(v4NLRI, nil, nil)
	// An Information TLV with a 3-byte value starting with code 0.
	overlongInfo := []byte{0, byte(bmp.RouteMirrorInfoTLV), 0, 3, 0, 0, 0}

	type event struct {
		action   string
		postPol  bool
		isLocRIB bool
	}
	tests := []struct {
		name            string
		msgType         byte
		peerType        bmp.PeerType
		flags           byte
		body            []byte
		want            []event
		wantDiagnostics int
	}{
		{"errored IPv4 NLRI", mirror, bmp.PeerType0, 0, routeMirrorWire(v4Update, 0), nil, 1},
		{"errored IPv6 MP_REACH", mirror, bmp.PeerType0, 0, routeMirrorWire(routeMirrorUpdatePDU(nil, v6Attrs, nil), 0), nil, 1},
		{"errored End-of-RIB shaped UPDATE", mirror, bmp.PeerType0, 0, routeMirrorWire(routeMirrorUpdatePDU(nil, nil, nil), 0), nil, 1},
		{"overlong Information TLV is not Errored PDU", mirror, bmp.PeerType0, 0, append(overlongInfo, routeMirrorWire(v4Update)...), []event{{action: "add"}}, 0},
		{"messages lost mirror keeps its add", mirror, bmp.PeerType0, 0, routeMirrorWire(v4Update, 1), []event{{action: "add"}}, 0},
		{"errored Loc-RIB mirror ignored", mirror, bmp.PeerType3, 0, routeMirrorWire(v4Update, 0), nil, 0},
		{"Loc-RIB mirror ignored", mirror, bmp.PeerType3, 0, routeMirrorWire(v4Update), nil, 0},
		{"mirror with L set has no post-policy label", mirror, bmp.PeerType0, flagL, routeMirrorWire(v4Update), []event{{action: "add"}}, 0},
		{"errored mirror with L set publishes only a diagnostic", mirror, bmp.PeerType0, flagL, routeMirrorWire(v4Update, 0), nil, 1},
		{"post-policy Route Monitoring withdrawal", monitor, bmp.PeerType0, flagL, v4Withdraw, []event{{action: "del", postPol: true}}, 0},
		{"Loc-RIB Route Monitoring withdrawal", monitor, bmp.PeerType3, 0, v4Withdraw, []event{{action: "del", isLocRIB: true}}, 0},
	}
	for _, tt := range tests {
		for _, replay := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replay=%v", tt.name, replay), func(t *testing.T) {
				msg := parseFrames(t, bmpFrame(tt.msgType, tt.peerType, tt.flags, tt.body))[0]
				rec := &recordingPublisher{}
				p := NewProducer(rec, false).(*producer)
				if replay {
					// A Loc-RIB message replays only for a family its Peer Up
					// declares (RFC 9069 Section 5.2).
					up := buildPeerUpMessage(t, "198.51.100.1")
					up.SentOpen = addPathOpen(t, []bgp.AFISAFI{{AFI: 1, SAFI: 1}, {AFI: 2, SAFI: 1}}, nil)
					up.ReceivedOpen = up.SentOpen
					p.producingWorker(msg)
					p.producingWorker(bmp.Message{PeerHeader: makePeerHeader(t, tt.peerType, 0), Payload: up})
				} else {
					close(p.speakerReady)
					p.producingWorker(msg)
				}
				published := collectPublications(t, rec.msgs)
				var got []event
				for _, route := range published.routes {
					got = append(got, event{route.Action, route.IsAdjRIBInPost, route.IsLocRIB})
				}
				if !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("events = %+v, want %+v", got, tt.want)
				}
				if len(published.diagnostics) != tt.wantDiagnostics || len(published.otherTypes) != 0 {
					t.Fatalf("diagnostics = %d, other message types = %v; want %d diagnostics and none", len(published.diagnostics), published.otherTypes, tt.wantDiagnostics)
				}
			})
		}
	}
}

func TestPrePeerUpRouteMirrorByteAccounting(t *testing.T) {
	payload := &bmp.RouteMirror{TLVs: []bmp.TLV{{
		Type:  bmp.RouteMirrorBGPMsgTLV,
		Value: make([]byte, maxPrePeerUpBytes),
	}}}
	p := NewProducer(&recordingPublisher{}, false).(*producer)
	p.producingWorker(bmp.Message{
		PeerHeader: makePeerHeader(t, bmp.PeerType0, 0),
		Payload:    payload,
	})
	if len(p.prePeerUp) != 0 || p.prePeerUpBytes != 0 {
		t.Fatalf("oversized mirror retained: messages=%d bytes=%d", len(p.prePeerUp), p.prePeerUpBytes)
	}
}

// A Loc-RIB Route Mirroring message is dropped before the pre-Peer Up buffer,
// so it takes no buffer space (RFC 9069 Section 5.5).
func TestPrePeerUpLocRIBRouteMirrorNotBuffered(t *testing.T) {
	p := NewProducer(&recordingPublisher{}, false).(*producer)
	p.producingWorker(bmp.Message{
		PeerHeader: makePeerHeader(t, bmp.PeerType3, 0),
		Payload:    &bmp.RouteMirror{TLVs: []bmp.TLV{{Type: bmp.RouteMirrorInfoTLV, Value: []byte{0, 0}}}},
	})
	if len(p.prePeerUp) != 0 || p.prePeerUpBytes != 0 {
		t.Fatalf("Loc-RIB mirror buffered: messages=%d bytes=%d", len(p.prePeerUp), p.prePeerUpBytes)
	}
}

func TestProduceRouteMessageRejectsInvalidPayloads(t *testing.T) {
	peer := makePeerHeader(t, bmp.PeerType0, 0)
	var nilRouteMonitor *bmp.RouteMonitor
	var nilRouteMirror *bmp.RouteMirror
	tests := []struct {
		name string
		msg  bmp.Message
	}{
		{name: "missing peer header", msg: bmp.Message{Payload: &bmp.RouteMonitor{}}},
		{name: "nil route monitor", msg: bmp.Message{PeerHeader: peer, Payload: nilRouteMonitor}},
		{name: "route monitor without update", msg: bmp.Message{PeerHeader: peer, Payload: &bmp.RouteMonitor{}}},
		{name: "nil route mirror", msg: bmp.Message{PeerHeader: peer, Payload: nilRouteMirror}},
		{name: "route mirror without BGP update", msg: bmp.Message{PeerHeader: peer, Payload: &bmp.RouteMirror{}}},
		{name: "unsupported payload", msg: bmp.Message{PeerHeader: peer, Payload: &bmp.StatsReport{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			publisher := &recordingPublisher{}
			p := NewProducer(publisher, false).(*producer)
			p.produceRouteMessage(tt.msg)
			if len(publisher.msgs) != 0 {
				t.Fatalf("published %d messages for invalid route input, want 0", len(publisher.msgs))
			}
		})
	}
}

const mirrorSpeakerIP = "198.51.100.1"

func mirrorPeerHeader(t *testing.T, peerIP string) *bmp.PerPeerHeader {
	t.Helper()
	ph := makePeerHeader(t, bmp.PeerType0, 0)
	copy(ph.PeerAddress[12:], parseIPv4(t, peerIP))
	return ph
}

func erroredMirrorMessage(t *testing.T, peerIP string) bmp.Message {
	t.Helper()
	pdu := routeMirrorUpdatePDU(nil, nil, nil)
	rm, err := bmp.UnmarshalBMPRouteMirrorMessage(routeMirrorWire(pdu, 0))
	if err != nil {
		t.Fatalf("UnmarshalBMPRouteMirrorMessage() error = %v", err)
	}
	return bmp.Message{SpeakerIP: mirrorSpeakerIP, PeerHeader: mirrorPeerHeader(t, peerIP), Payload: rm}
}

func peerUpFor(t *testing.T, peerIP, localIP string) bmp.Message {
	t.Helper()
	return bmp.Message{SpeakerIP: mirrorSpeakerIP, PeerHeader: mirrorPeerHeader(t, peerIP), Payload: buildPeerUpMessage(t, localIP)}
}

func md5HexOf(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// RFC 7854 Section 4.7: an errored mirror may arrive before any Peer Up. It is
// published once at once, and neither Peer Up (B's, then A's) republishes or
// loses it.
func TestPrePeerUpErroredRouteMirrorPublishedOnceImmediately(t *testing.T) {
	const peerA, peerB = "192.0.2.10", "192.0.2.20"
	publisher := &recordingPublisher{}
	p := NewProducer(publisher, false).(*producer)

	p.producingWorker(erroredMirrorMessage(t, peerA))

	if got := collectPublications(t, publisher.msgs); len(got.diagnostics) != 1 {
		t.Fatalf("diagnostics after the errored mirror = %d, want 1", len(got.diagnostics))
	}
	if len(p.prePeerUp) != 0 {
		t.Errorf("buffered messages = %d, want 0", len(p.prePeerUp))
	}

	p.producingWorker(peerUpFor(t, peerB, "203.0.113.5"))
	p.producingWorker(peerUpFor(t, peerA, "203.0.113.5"))

	got := collectPublications(t, publisher.msgs)
	if len(got.diagnostics) != 1 {
		t.Fatalf("diagnostics after both Peer Ups = %d, want 1", len(got.diagnostics))
	}
	if len(got.routes) != 0 || len(got.otherTypes) != 0 {
		t.Errorf("routes = %d, other types = %v, want none", len(got.routes), got.otherTypes)
	}
	d := got.diagnostics[0]
	wantHash := md5HexOf(mirrorSpeakerIP)
	if d.RouterIP != mirrorSpeakerIP {
		t.Errorf("router_ip = %q, want %q", d.RouterIP, mirrorSpeakerIP)
	}
	if d.RouterHash != wantHash {
		t.Errorf("router_hash = %q, want %q", d.RouterHash, wantHash)
	}
	if d.PeerIP != peerA {
		t.Errorf("peer_ip = %q, want %q", d.PeerIP, peerA)
	}
	for _, m := range publisher.msgs {
		if m.msgType == bmp.RouteMirrorErrorMsg && string(m.hash) != wantHash {
			t.Errorf("publish key = %q, want %q", m.hash, wantHash)
		}
	}
	if len(p.prePeerUp) != 0 {
		t.Errorf("buffered messages after Peer Ups = %d, want 0", len(p.prePeerUp))
	}
}

// After B's Peer Up the router identity is known, so an errored mirror for A,
// which has no Peer Up yet, carries B's Peer Up local address as router_ip.
func TestErroredRouteMirrorAfterOtherPeerUpUsesRouterLocalAddress(t *testing.T) {
	const peerA, peerB, local = "192.0.2.10", "192.0.2.20", "203.0.113.5"
	publisher := &recordingPublisher{}
	p := NewProducer(publisher, false).(*producer)

	p.producingWorker(peerUpFor(t, peerB, local))
	p.producingWorker(erroredMirrorMessage(t, peerA))

	got := collectPublications(t, publisher.msgs)
	if len(got.diagnostics) != 1 {
		t.Fatalf("diagnostics = %d, want 1", len(got.diagnostics))
	}
	d := got.diagnostics[0]
	if d.RouterIP != local {
		t.Errorf("router_ip = %q, want %q", d.RouterIP, local)
	}
	if d.RouterHash != md5HexOf(local) {
		t.Errorf("router_hash = %q, want %q", d.RouterHash, md5HexOf(local))
	}
	if d.PeerIP != peerA {
		t.Errorf("peer_ip = %q, want %q", d.PeerIP, peerA)
	}
}

func TestProducingWorkerRouteMirrorNilInputsPublishNothing(t *testing.T) {
	const peer = "192.0.2.10"
	erroredNilHeader := erroredMirrorMessage(t, peer)
	erroredNilHeader.PeerHeader = nil
	nilPayload := bmp.Message{SpeakerIP: mirrorSpeakerIP, PeerHeader: mirrorPeerHeader(t, peer), Payload: (*bmp.RouteMirror)(nil)}
	tests := []struct {
		name   string
		msg    bmp.Message
		peerUp bool
	}{
		{name: "nil payload before Peer Up", msg: nilPayload},
		{name: "nil payload after Peer Up", msg: nilPayload, peerUp: true},
		{name: "errored mirror without peer header before Peer Up", msg: erroredNilHeader},
		{name: "errored mirror without peer header after Peer Up", msg: erroredNilHeader, peerUp: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			publisher := &recordingPublisher{}
			p := NewProducer(publisher, false).(*producer)
			if tt.peerUp {
				p.producingWorker(peerUpFor(t, peer, "203.0.113.5"))
			}
			published := len(publisher.msgs)

			p.producingWorker(tt.msg)

			if got := len(publisher.msgs) - published; got != 0 {
				t.Errorf("messages published = %d, want 0", got)
			}
		})
	}
}
