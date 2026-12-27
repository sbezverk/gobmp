package message

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bmp"
)

// peerHeaderWire parses an RFC 7854 Section 4.2 per-peer header. Only the peer
// type and the last octet of the Peer Distinguisher vary between peers.
func peerHeaderWire(t *testing.T, peerType, distinguisher byte, address []byte) *bmp.PerPeerHeader {
	t.Helper()
	wire := make([]byte, 42)
	wire[0] = peerType
	wire[9] = distinguisher
	copy(wire[22:26], address)
	binary.BigEndian.PutUint32(wire[26:30], 65000)
	copy(wire[30:34], []byte{192, 0, 2, 2})
	ph, err := bmp.UnmarshalPerPeerHeader(wire)
	if err != nil {
		t.Fatalf("UnmarshalPerPeerHeader: %v", err)
	}
	return ph
}

// locRIBPeerUp is the Peer Up of RFC 9069 Section 5.2: zero-filled Local
// Address, ports 0, and a Received OPEN that repeats the fabricated Sent OPEN.
func locRIBPeerUp(t *testing.T) *bmp.PeerUpMessage {
	t.Helper()
	// 4-octet ASN 65000 and Multiprotocol IPv4 unicast.
	caps := []byte{65, 4, 0, 0, 0xfd, 0xe8, 1, 4, 0, 1, 0, 1}
	body := []byte{4, 0xfd, 0xe8, 0, 0, 192, 0, 2, 2, byte(2 + len(caps)), 2, byte(len(caps))}
	open := routeHashFrame(1, append(body, caps...))
	wire := make([]byte, 20)
	wire = append(wire, open...)
	wire = append(wire, open...)
	up, err := bmp.UnmarshalPeerUpMessage(wire, false)
	if err != nil {
		t.Fatalf("UnmarshalPeerUpMessage: %v", err)
	}
	return up
}

func TestPeerUpAndPeerDownPublishThePeerHashOfTheirHeader(t *testing.T) {
	const speakerIP = "198.51.100.1"
	rdPeerUp := func(t *testing.T) *bmp.PeerUpMessage {
		return routeHashPeerUp(t, routeHashFamily{afi: 1, safi: 1}, false)
	}
	for _, tc := range []struct {
		name     string
		peerType byte
		address  []byte
		peerUp   func(*testing.T) *bmp.PeerUpMessage
		// RFC 7854 Section 4.9 reason 4; RFC 9069 Section 5.3 requires 6.
		reason byte
		// The address router_hash is built from: the Peer Up Local Address,
		// or the speaker address where RFC 9069 zero-fills it.
		routerIP string
	}{
		{"two RD instance peers with one address", 1, []byte{192, 0, 2, 2}, rdPeerUp, 4, "192.0.2.1"},
		{"two Loc-RIB peers with address zero", 3, []byte{0, 0, 0, 0}, locRIBPeerUp, 6, speakerIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub := &recordingPublisher{}
			p := NewProducer(pub, false).(*producer)
			headers := []*bmp.PerPeerHeader{
				peerHeaderWire(t, tc.peerType, 1, tc.address),
				peerHeaderWire(t, tc.peerType, 2, tc.address),
			}
			down, err := bmp.UnmarshalPeerDownMessage([]byte{tc.reason})
			if err != nil {
				t.Fatalf("UnmarshalPeerDownMessage: %v", err)
			}
			for _, ph := range headers {
				p.producingWorker(bmp.Message{PeerHeader: ph, Payload: tc.peerUp(t), SpeakerIP: speakerIP})
			}
			for _, ph := range headers {
				p.producingWorker(bmp.Message{PeerHeader: ph, Payload: down, SpeakerIP: speakerIP})
			}
			sum := md5.Sum([]byte(tc.routerIP))
			routerHash := hex.EncodeToString(sum[:])

			if len(pub.msgs) != 4 {
				t.Fatalf("published %d messages, want 4", len(pub.msgs))
			}
			for i, msg := range pub.msgs {
				var got PeerStateChange
				if err := json.Unmarshal(msg.payload, &got); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				want := headers[i%2].GetPeerHash()
				if got.PeerHash != want {
					t.Errorf("message %d peer_hash = %q, want %q", i, got.PeerHash, want)
				}
				if got.RouterHash != routerHash || string(msg.hash) != routerHash {
					t.Errorf("message %d router_hash = %q, broker key = %q, want %q", i, got.RouterHash, msg.hash, routerHash)
				}
				// hash stays what it is built from without peer_hash.
				rebuilt := got
				rebuilt.Hash, rebuilt.PeerHash = "", ""
				setPeerStateChangeHash(&rebuilt)
				if got.Hash != rebuilt.Hash {
					t.Errorf("message %d hash = %q, want %q", i, got.Hash, rebuilt.Hash)
				}
			}
			if headers[0].GetPeerHash() == headers[1].GetPeerHash() {
				t.Error("peers with different distinguishers share a peer hash")
			}
		})
	}
}
