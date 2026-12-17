package message

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

func TestIdentityFromPeerUpLocalASN(t *testing.T) {
	tests := []struct {
		name     string
		peerType bmp.PeerType
		mutate   func(*bmp.PeerUpMessage)
		expect   uint32
	}{
		{name: "normal peer 2-byte ASN", peerType: bmp.PeerType0, expect: 65000},
		{
			name:     "normal peer 4-byte ASN capability",
			peerType: bmp.PeerType0,
			mutate: func(up *bmp.PeerUpMessage) {
				up.SentOpen.Capabilities = bgp.Capability{65: {{Value: []byte{0xfa, 0x56, 0xea, 0x00}}}}
			},
			expect: 4200000000,
		},
		{name: "loc-rib peer keeps local ASN", peerType: bmp.PeerType3, expect: 65000},
		{
			name:     "loc-rib peer 4-byte ASN capability",
			peerType: bmp.PeerType3,
			mutate: func(up *bmp.PeerUpMessage) {
				up.SentOpen.Capabilities = bgp.Capability{65: {{Value: []byte{0xfa, 0x56, 0xea, 0x00}}}}
			},
			expect: 4200000000,
		},
		{
			name:     "missing sent open leaves ASN unset",
			peerType: bmp.PeerType0,
			mutate:   func(up *bmp.PeerUpMessage) { up.SentOpen = nil },
			expect:   0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			up := buildPeerUpMessage(t, "192.0.2.10")
			if tt.mutate != nil {
				tt.mutate(up)
			}
			got := bmp.IdentityFromPeerUp(bmp.Message{
				PeerHeader: makePeerHeader(t, tt.peerType, 0),
				Payload:    up,
				SpeakerIP:  "10.2.1.3",
			})
			if got.LocalASN != tt.expect {
				t.Errorf("LocalASN = %d, want %d", got.LocalASN, tt.expect)
			}
		})
	}
}

func TestPeerIdentityLocalASNEqualAndString(t *testing.T) {
	a := bmp.PeerIdentity{RouterIP: "10.0.0.1", LocalASN: 65000}
	same := a
	other := a
	other.LocalASN = 65001

	if !a.IsEqual(same) {
		t.Error("identities with the same LocalASN must be equal")
	}
	if a.IsEqual(other) {
		t.Error("identities with different LocalASN must not be equal")
	}
	if got := a.String(); !strings.Contains(got, ", LocalASN: 65000") {
		t.Errorf("String() = %q, want it to contain %q", got, ", LocalASN: 65000")
	}
}

// TestMessagesCarryLocalASN verifies builders copy the local ASN from the cached peer identity.
func TestMessagesCarryLocalASN(t *testing.T) {
	const localASN = 4200000000
	newHeader := func(t *testing.T, peerType bmp.PeerType) *bmp.PerPeerHeader {
		ph := makePeerHeader(t, peerType, 0)
		ph.Identity.LocalASN = localASN
		return ph
	}
	update := func() *bgp.Update { return &bgp.Update{BaseAttributes: &bgp.BaseAttributes{Nexthop: "10.0.0.1"}} }

	tests := []struct {
		name  string
		build func(t *testing.T, p *producer) uint32
	}{
		{
			name: "legacy unicast",
			build: func(t *testing.T, p *producer) uint32 {
				u := update()
				u.NLRI = []byte{0x18, 0xc0, 0xa8, 0x01}
				msgs, err := p.nlri(0, newHeader(t, bmp.PeerType0), u)
				if err != nil || len(msgs) == 0 {
					t.Fatalf("nlri() = %d messages, error %v", len(msgs), err)
				}
				return msgs[0].LocalASN
			},
		},
		{
			name: "legacy unicast withdraw",
			build: func(t *testing.T, p *producer) uint32 {
				u := update()
				u.WithdrawnRoutes = []byte{0x18, 0xc0, 0xa8, 0x01}
				msgs, err := p.nlri(1, newHeader(t, bmp.PeerType0), u)
				if err != nil || len(msgs) == 0 {
					t.Fatalf("nlri() = %d messages, error %v", len(msgs), err)
				}
				return msgs[0].LocalASN
			},
		},
		{
			name: "mp unicast",
			build: func(t *testing.T, p *producer) uint32 {
				nlri, err := bgp.UnmarshalMPReachNLRI([]byte{
					0x00, 0x01, 0x01, 0x04, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x18, 0xc0, 0xa8, 0x01,
				}, false, map[int]bool{})
				if err != nil {
					t.Fatalf("UnmarshalMPReachNLRI: %v", err)
				}
				msgs, err := p.unicast(nlri, 0, newHeader(t, bmp.PeerType0), update(), false)
				if err != nil || len(msgs) == 0 {
					t.Fatalf("unicast() = %d messages, error %v", len(msgs), err)
				}
				return msgs[0].LocalASN
			},
		},
		{
			name: "l3vpn",
			build: func(t *testing.T, p *producer) uint32 {
				nlri, err := bgp.UnmarshalMPReachNLRI([]byte{
					0x00, 0x01, 0x80, 0x0c,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x0a, 0x00, 0x00, 0x01, 0x00,
					0x58, 0x00, 0x01, 0x01,
					0x00, 0x02, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x64,
				}, false, map[int]bool{})
				if err != nil {
					t.Fatalf("UnmarshalMPReachNLRI: %v", err)
				}
				msgs, err := p.l3vpn(nlri, 0, newHeader(t, bmp.PeerType0), update())
				if err != nil || len(msgs) == 0 {
					t.Fatalf("l3vpn() = %d messages, error %v", len(msgs), err)
				}
				return msgs[0].LocalASN
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewProducer(&mockPublisher{}, false).(*producer)
			if got := tt.build(t, p); got != localASN {
				t.Errorf("LocalASN = %d, want %d", got, localASN)
			}
		})
	}
}

func TestStatsMessageCarriesLocalASN(t *testing.T) {
	pub := &recordingPublisher{}
	p := NewProducer(pub, false).(*producer)
	ph := statsTestPeerHeader()
	ph.Identity.LocalASN = 65010

	p.produceStatsMessage(bmp.Message{
		PeerHeader: ph,
		Payload: &bmp.StatsReport{StatsTLV: []bmp.InformationalTLV{
			{InformationType: 0, InformationLength: 4, Information: []byte{0, 0, 0, 1}},
		}},
	})

	if len(pub.msgs) != 1 {
		t.Fatalf("published %d messages, want 1", len(pub.msgs))
	}
	var got Stats
	if err := json.Unmarshal(pub.msgs[0].payload, &got); err != nil {
		t.Fatalf("unmarshal stats message: %v", err)
	}
	if got.LocalASN != 65010 {
		t.Errorf("LocalASN = %d, want 65010", got.LocalASN)
	}
}
