package message

import (
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bmp"
)

func TestEveryFlowspecRouteInAnUpdatePublishesThePeerHashOfItsHeader(t *testing.T) {
	// Three IPv4 FlowSpec NLRIs, each a destination /8 (RFC 8955 Section 4).
	nlri := []byte{3, 1, 8, 10, 3, 1, 8, 11, 3, 1, 8, 12}
	for _, tc := range []struct {
		name     string
		peerType byte
		address  []byte
	}{
		{"two RD instance peers with one address", 1, []byte{192, 0, 2, 2}},
		{"two Loc-RIB peers with address zero", 3, []byte{0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hashes := map[string]bool{}
			for distinguisher := byte(1); distinguisher <= 2; distinguisher++ {
				// RFC 7854 Section 4.2 per-peer header.
				wire := make([]byte, 42)
				wire[0] = tc.peerType
				wire[9] = distinguisher
				copy(wire[22:26], tc.address)
				binary.BigEndian.PutUint32(wire[26:30], 65000)
				copy(wire[30:34], []byte{192, 0, 2, 2})
				ph, err := bmp.UnmarshalPerPeerHeader(wire)
				if err != nil {
					t.Fatalf("UnmarshalPerPeerHeader: %v", err)
				}
				attrs := []byte{0x40, 1, 1, 0, 0x40, 2, 0}
				for _, update := range []*bmp.RouteMonitor{
					eorWire(t, nil, append(attrs, dPathReach(1, 133, nil, nlri)...), nil),
					eorWire(t, nil, dPathUnreach(1, 133, nlri), nil),
				} {
					pub := &recordingPublisher{}
					p := NewProducer(pub, false).(*producer)
					p.produceRouteMessage(bmp.Message{PeerHeader: ph, Payload: update})
					if len(pub.msgs) != 3 {
						t.Fatalf("published %d messages, want 3", len(pub.msgs))
					}
					specHashes := map[string]bool{}
					for i, msg := range pub.msgs {
						var got Flowspec
						if err := json.Unmarshal(msg.payload, &got); err != nil {
							t.Fatalf("message %d: %v", i, err)
						}
						if want := ph.GetPeerHash(); got.PeerHash != want {
							t.Errorf("%s message %d peer_hash = %q, want %q", got.Action, i, got.PeerHash, want)
						}
						if string(msg.hash) != got.SpecHash {
							t.Errorf("message %d broker key = %q, want spec_hash %q", i, msg.hash, got.SpecHash)
						}
						if got.SpecHash == "" {
							t.Errorf("%s message %d spec_hash is empty", got.Action, i)
						}
						specHashes[got.SpecHash] = true
					}
					if len(specHashes) != 3 {
						t.Errorf("3 rules published %d distinct spec_hash values, want 3", len(specHashes))
					}
				}
				hashes[ph.GetPeerHash()] = true
			}
			if len(hashes) != 2 {
				t.Error("peers with different distinguishers share a peer hash")
			}
		})
	}
}
