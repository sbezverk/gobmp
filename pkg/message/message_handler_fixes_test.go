package message

import (
	"net"
	"testing"

	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
	"github.com/sbezverk/gobmp/pkg/l3vpn"
	"github.com/sbezverk/gobmp/pkg/srpolicy"
)

// TestEqual_NilReceiver verifies Equal() does not panic on nil receiver (N10).
func TestEqual_NilReceiver(t *testing.T) {
	var u *UnicastPrefix
	nonNil := &UnicastPrefix{Prefix: "10.0.0.0"}

	// nil.Equal(non-nil) should return false, not panic
	eq, _ := u.Equal(nonNil)
	if eq {
		t.Error("nil.Equal(non-nil) = true, want false")
	}

	// nil.Equal(nil) should return true
	eq, _ = u.Equal(nil)
	if !eq {
		t.Error("nil.Equal(nil) = false, want true")
	}

	// non-nil.Equal(nil) should return false
	eq, _ = nonNil.Equal(nil)
	if eq {
		t.Error("non-nil.Equal(nil) = true, want false")
	}
}

// TestEqual_BaseAttributesNilMismatch verifies Equal() does not panic when one side
// has BaseAttributes set and the other is nil.
func TestEqual_BaseAttributesNilMismatch(t *testing.T) {
	withAttrs := &UnicastPrefix{BaseAttributes: &bgp.BaseAttributes{}}
	noAttrs := &UnicastPrefix{}

	eq, diffs := withAttrs.Equal(noAttrs)
	if eq {
		t.Error("Equal() = true, want false when u has BaseAttributes but ou does not")
	}
	if len(diffs) == 0 {
		t.Error("Equal() returned no diffs, want at least one")
	}

	eq, diffs = noAttrs.Equal(withAttrs)
	if eq {
		t.Error("Equal() = true, want false when u has no BaseAttributes but ou does")
	}
	if len(diffs) == 0 {
		t.Error("Equal() returned no diffs, want at least one")
	}
}

// TestFlowspec_RouterHash verifies flowspec messages include RouterHash (P3-20).
func TestFlowspec_RouterHash(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := attachTestIdentity(makePeerHeader(t, bmp.PeerType0, 0x00), "10.0.0.1", "abcdef123456")
	update := &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}}

	// Build a flowspec message with nil NLRI (withdraw-all path)
	fs := p.buildFlowspecMessage("del", &mockMPNLRI{isIPv6: false}, ph, update, nil)
	if fs.RouterHash != "abcdef123456" {
		t.Errorf("RouterHash = %q, want %q", fs.RouterHash, "abcdef123456")
	}
	if fs.RouterIP != "10.0.0.1" {
		t.Errorf("RouterIP = %q, want %q", fs.RouterIP, "10.0.0.1")
	}
}

// TestL3VPN_EoR verifies L3VPN produces an EoR message for empty NLRI (N6).
func TestL3VPN_EoR(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)

	nlri := &mockMPNLRI{
		l3vpnErr: l3vpn.ErrEmptyNLRI,
		isIPv6:   false,
	}

	msgs, err := p.l3vpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("l3vpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("l3vpn() returned %d messages, want 1", len(msgs))
	}
	r := msgs[0]
	if !r.IsEOR {
		t.Error("IsEOR = false, want true")
	}
	if r.Action != "del" {
		t.Errorf("Action = %q, want %q", r.Action, "del")
	}
	if !r.IsIPv4 {
		t.Error("IsIPv4 = false, want true for IPv4")
	}
	if r.RouterHash != "abc123" {
		t.Errorf("RouterHash = %q, want %q", r.RouterHash, "abc123")
	}
}

// TestL3VPN_EoR_LocRIB verifies L3VPN EoR sets TableName for LocRIB peers.
func TestL3VPN_EoR_LocRIB(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType3, 0x00)
	tableKey := ph.GetTableKey()
	p.tableLock.Lock()
	p.tableProperties[tableKey] = PerTableProperties{
		tableInfoTLVs: []bmp.InformationalTLV{
			{InformationType: 3, Information: []byte("VRF-L3VPN-EoR")},
		},
	}
	p.tableLock.Unlock()

	nlri := &mockMPNLRI{
		l3vpnErr: l3vpn.ErrEmptyNLRI,
		isIPv6:   false,
	}

	msgs, err := p.l3vpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("l3vpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("l3vpn() returned %d messages, want 1", len(msgs))
	}
	if msgs[0].Action != "del" {
		t.Errorf("Action = %q, want \"del\"", msgs[0].Action)
	}
	if !msgs[0].IsLocRIB {
		t.Error("IsLocRIB = false, want true")
	}
	if msgs[0].TableName != "VRF-L3VPN-EoR" {
		t.Errorf("TableName = %q, want %q", msgs[0].TableName, "VRF-L3VPN-EoR")
	}
}

// TestL3VPN_EoR_IPv6 verifies L3VPN IPv6 EoR sets IsIPv4 = false.
func TestL3VPN_EoR_IPv6(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)

	nlri := &mockMPNLRI{
		l3vpnErr: l3vpn.ErrEmptyNLRI,
		isIPv6:   true,
	}

	msgs, err := p.l3vpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("l3vpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("l3vpn() returned %d messages, want 1", len(msgs))
	}
	if msgs[0].Action != "del" {
		t.Errorf("Action = %q, want \"del\"", msgs[0].Action)
	}
	if msgs[0].IsIPv4 {
		t.Error("IsIPv4 = true, want false for IPv6")
	}
}

func TestL3VPN_WithdrawIPv6WithoutNextHop(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)
	rd, err := base.MakeRD([]byte{0x00, 0x00, 0xc3, 0xcb, 0x00, 0x00, 0x00, 0xc8})
	if err != nil {
		t.Fatalf("MakeRD failed: %v", err)
	}
	nlri := &mockMPNLRI{
		isIPv6: true,
		l3vpnRoute: &base.MPNLRI{
			NLRI: []base.Route{{
				Length: 64,
				Label:  []*base.Label{{Value: 1000, BoS: true}},
				RD:     rd,
				Prefix: []byte{0x20, 0x01, 0x0d, 0xb8, 0x50, 0x12, 0x02, 0x00},
			}},
		},
	}

	msgs, err := p.l3vpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("l3vpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("l3vpn() returned %d messages, want 1", len(msgs))
	}
	if msgs[0].Action != "del" {
		t.Errorf("Action = %q, want \"del\"", msgs[0].Action)
	}
	if msgs[0].Nexthop != "" {
		t.Errorf("Nexthop = %q, want empty for MP_UNREACH", msgs[0].Nexthop)
	}
	if msgs[0].IsIPv4 {
		t.Error("IsIPv4 = true, want false for VPNv6 withdrawal")
	}
	if msgs[0].IsNexthopIPv4 {
		t.Error("IsNexthopIPv4 = true, want false for VPNv6 withdrawal without next hop")
	}
}

// TestSRPolicy_NexthopIPv4_IndependentOfAFI verifies IsNexthopIPv4 is derived
// from actual nexthop, not from AFI (N21).
func TestSRPolicy_NexthopIPv4_IndependentOfAFI(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)
	update := &bgp.Update{BaseAttributes: &bgp.BaseAttributes{
		TunnelEncapAttr: nil,
	}}

	// IPv4 AFI with IPv6 nexthop
	nlri := &mockMPNLRI{
		isIPv6:        false,
		isNextHopIPv6: true,
		srpolicyRoute: &srpolicy.NLRI73{Endpoint: []byte{10, 0, 0, 1}},
	}

	msgs, err := p.srpolicy(nlri, 0, ph, update)
	if err != nil {
		t.Fatalf("srpolicy() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("srpolicy() returned %d messages, want 1", len(msgs))
	}
	if !msgs[0].IsIPv4 {
		t.Error("IsIPv4 = false, want true (IPv4 AFI)")
	}
	if msgs[0].IsNexthopIPv4 {
		t.Error("IsNexthopIPv4 = true, want false (IPv6 nexthop with IPv4 AFI)")
	}
}

// TestPeerIdentity_ChangedPeerUpUpdatesCache verifies a later PeerUp for the
// same peer key updates the cached identity used by subsequent messages.
func TestPeerIdentity_ChangedPeerUpUpdatesCache(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	// Build two PeerUp messages with different local IPs
	peerUpMsg1 := buildPeerUpMessage(t, "192.168.1.1")
	peerUpMsg2 := buildPeerUpMessage(t, "192.168.2.2")

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)

	msg1 := bmp.Message{PeerHeader: ph, Payload: peerUpMsg1, SpeakerIP: "10.2.1.3"}
	msg2 := bmp.Message{PeerHeader: ph, Payload: peerUpMsg2, SpeakerIP: "10.2.1.3"}

	p.producingWorker(msg1)
	p.producingWorker(msg2)

	peer, ok := p.identities[ph.PeerIdentity()]
	if !ok {
		t.Fatal("peer identity was not cached")
	}
	if peer.RouterIP != "192.168.2.2" {
		t.Errorf("RouterIP = %q, want %q", peer.RouterIP, "192.168.2.2")
	}
}

func TestPeerIdentity_PeerUpRouteRolesUpdateCache(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)
	peerUp := buildPeerUpMessage(t, "192.168.1.1")
	peerUp.SentOpen.Capabilities = bgp.Capability{
		9: []*bgp.CapabilityData{{Value: []byte{byte(bgp.BGPRoleProvider)}}},
	}
	peerUp.ReceivedOpen.Capabilities = bgp.Capability{
		9: []*bgp.CapabilityData{{Value: []byte{byte(bgp.BGPRoleCustomer)}}},
	}
	ph := makePeerHeader(t, bmp.PeerType0, 0x00)
	p.producingWorker(bmp.Message{PeerHeader: ph, Payload: peerUp, SpeakerIP: "10.2.1.3"})

	peer, ok := p.identities[ph.PeerIdentity()]
	if !ok {
		t.Fatal("peer identity was not cached")
	}
	if peer.LocalRouteRole == nil || *peer.LocalRouteRole != bgp.BGPRoleProvider {
		t.Errorf("LocalRouteRole = %v, want Provider", peer.LocalRouteRole)
	}
	if peer.PeerRouteRole == nil || *peer.PeerRouteRole != bgp.BGPRoleCustomer {
		t.Errorf("PeerRouteRole = %v, want Customer", peer.PeerRouteRole)
	}
}

// TestPeerIdentity_RouteRolesAcrossPeerUps verifies that route roles in the cached
// identity, and in route messages built from it, always reflect the latest PeerUp
// for the peer, including when a later PeerUp carries no Role capability.
func TestPeerIdentity_RouteRolesAcrossPeerUps(t *testing.T) {
	roleCap := func(r bgp.BGPRole) bgp.Capability {
		return bgp.Capability{9: []*bgp.CapabilityData{{Value: []byte{byte(r)}}}}
	}
	type roles struct{ sent, recv *bgp.BGPRole }
	tests := []struct {
		name      string
		peerUps   []roles
		wantLocal *bgp.BGPRole
		wantPeer  *bgp.BGPRole
	}{
		{
			name:    "no roles",
			peerUps: []roles{{}},
		},
		{
			name:      "roles advertised by both sides",
			peerUps:   []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleCustomer)}},
			wantLocal: rolePointer(bgp.BGPRoleProvider),
			wantPeer:  rolePointer(bgp.BGPRoleCustomer),
		},
		{
			name:      "duplicate PeerUp with same roles",
			peerUps:   []roles{{rolePointer(bgp.BGPRolePeer), rolePointer(bgp.BGPRolePeer)}, {rolePointer(bgp.BGPRolePeer), rolePointer(bgp.BGPRolePeer)}},
			wantLocal: rolePointer(bgp.BGPRolePeer),
			wantPeer:  rolePointer(bgp.BGPRolePeer),
		},
		{
			name:    "incompatible roles are not attached",
			peerUps: []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleProvider)}},
		},
		{
			name:    "later PeerUp with incompatible roles clears stale roles",
			peerUps: []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleCustomer)}, {rolePointer(bgp.BGPRoleCustomer), rolePointer(bgp.BGPRoleCustomer)}},
		},
		{
			name:    "later PeerUp without roles clears stale roles",
			peerUps: []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleCustomer)}, {}},
		},
		{
			name:    "later PeerUp with only one side carrying a role clears stale roles",
			peerUps: []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleCustomer)}, {sent: rolePointer(bgp.BGPRoleProvider)}},
		},
		{
			name:      "later PeerUp with different roles replaces them",
			peerUps:   []roles{{rolePointer(bgp.BGPRoleProvider), rolePointer(bgp.BGPRoleCustomer)}, {rolePointer(bgp.BGPRoleCustomer), rolePointer(bgp.BGPRoleProvider)}},
			wantLocal: rolePointer(bgp.BGPRoleCustomer),
			wantPeer:  rolePointer(bgp.BGPRoleProvider),
		},
		{
			name:      "roles appear on a later PeerUp",
			peerUps:   []roles{{}, {rolePointer(bgp.BGPRoleRS), rolePointer(bgp.BGPRoleRSClient)}},
			wantLocal: rolePointer(bgp.BGPRoleRS),
			wantPeer:  rolePointer(bgp.BGPRoleRSClient),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewProducer(&mockPublisher{}, false).(*producer)
			ph := makePeerHeader(t, bmp.PeerType0, 0x00)
			for _, r := range tt.peerUps {
				peerUp := buildPeerUpMessage(t, "192.168.1.1")
				if r.sent != nil {
					peerUp.SentOpen.Capabilities = roleCap(*r.sent)
				}
				if r.recv != nil {
					peerUp.ReceivedOpen.Capabilities = roleCap(*r.recv)
				}
				p.producingWorker(bmp.Message{PeerHeader: ph, Payload: peerUp, SpeakerIP: "10.2.1.3"})
			}

			// Route messages take their identity from the cache snapshot.
			msg := bmp.Message{PeerHeader: ph, SpeakerIP: "10.2.1.3"}
			p.attachIdentitySnapshot(&msg)
			update := &bgp.Update{
				BaseAttributes:  &bgp.BaseAttributes{},
				NLRI:            []byte{24, 10, 0, 0},
				WithdrawnRoutes: []byte{24, 10, 0, 0},
			}
			for _, op := range []int{0, 1} {
				msgs, err := p.nlri(op, msg.PeerHeader, update)
				if err != nil {
					t.Fatalf("nlri(op=%d) error: %v", op, err)
				}
				if len(msgs) != 1 {
					t.Fatalf("nlri(op=%d) returned %d messages, want 1", op, len(msgs))
				}
				if !equalRoleValues(msgs[0].LocalRouteRole, tt.wantLocal) {
					t.Errorf("op=%d LocalRouteRole = %v, want %v", op, msgs[0].LocalRouteRole, tt.wantLocal)
				}
				if !equalRoleValues(msgs[0].PeerRouteRole, tt.wantPeer) {
					t.Errorf("op=%d PeerRouteRole = %v, want %v", op, msgs[0].PeerRouteRole, tt.wantPeer)
				}
			}
		})
	}
}

func equalRoleValues(a, b *bgp.BGPRole) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// buildPeerUpMessage constructs a minimal PeerUpMessage for testing.
func buildPeerUpMessage(t *testing.T, localIP string) *bmp.PeerUpMessage {
	t.Helper()
	// Build a minimal PeerUp with SentOpen and ReceivedOpen
	sentOpen := bgp.OpenMessage{
		Version:  4,
		MyAS:     65000,
		HoldTime: 90,
		BGPID:    []byte{10, 0, 0, 1},
	}
	recvOpen := bgp.OpenMessage{
		Version:  4,
		MyAS:     65001,
		HoldTime: 90,
		BGPID:    []byte{10, 0, 0, 2},
	}
	localAddr := make([]byte, 16)
	ip := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}
	// Parse localIP as IPv4
	parts := parseIPv4(t, localIP)
	ip = append(ip, parts...)
	copy(localAddr, ip)

	return &bmp.PeerUpMessage{
		LocalAddress: localAddr,
		LocalPort:    179,
		RemotePort:   45678,
		SentOpen:     &sentOpen,
		ReceivedOpen: &recvOpen,
	}
}

// parseIPv4 parses a dotted-quad IPv4 into 4 bytes.
func parseIPv4(t *testing.T, s string) []byte {
	t.Helper()
	ip := net.ParseIP(s).To4()
	if ip == nil {
		t.Fatalf("parseIPv4: invalid address %q", s)
	}
	return []byte(ip)
}

// TestUnicast_ValidNLRI_Publishes verifies a valid unicast NLRI produces a
// message with correct fields, exercising the non-error publish path (H2).
func TestUnicast_ValidNLRI_Publishes(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType0, 0x00)
	update := &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}}

	reachBytes := []byte{
		0x00, 0x01, // AFI: 1
		0x01,                   // SAFI: 1
		0x04,                   // NH Length: 4
		0x0a, 0x00, 0x00, 0x01, // NextHop
		0x00,                   // Reserved
		0x18, 0xc0, 0xa8, 0x01, // /24 prefix: 192.168.1.0/24
	}
	nlri, err := bgp.UnmarshalMPReachNLRI(reachBytes, false, map[int]bool{})
	if err != nil {
		t.Fatalf("UnmarshalMPReachNLRI: %v", err)
	}

	msgs, err := p.unicast(nlri, 0, ph, update, false)
	if err != nil {
		t.Fatalf("unicast() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("unicast() returned %d messages, want 1", len(msgs))
	}
	if msgs[0].Prefix != "192.168.1.0" {
		t.Errorf("Prefix = %q, want %q", msgs[0].Prefix, "192.168.1.0")
	}
	if msgs[0].PrefixLen != 24 {
		t.Errorf("PrefixLen = %d, want 24", msgs[0].PrefixLen)
	}
	if !msgs[0].IsIPv4 {
		t.Error("IsIPv4 = false, want true")
	}
	if msgs[0].RouterHash != "abc123" {
		t.Errorf("RouterHash = %q, want %q", msgs[0].RouterHash, "abc123")
	}
}

// TestEVPN_EoR verifies an empty EVPN MP_UNREACH is published as End-of-RIB
// (RFC 4724 §2) instead of failing as a parse error.
func TestEVPN_EoR(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)
	// Adj-RIB-In post-policy (L=1)
	ph := makePeerHeader(t, bmp.PeerType0, 0x40)
	nlri, err := bgp.UnmarshalMPUnReachNLRI([]byte{0x00, 0x19, 0x46}, map[int]bool{})
	if err != nil {
		t.Fatalf("UnmarshalMPUnReachNLRI: %v", err)
	}

	msgs, err := p.evpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("evpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("evpn() returned %d messages, want 1", len(msgs))
	}
	r := msgs[0]
	if !r.IsEOR {
		t.Error("IsEOR = false, want true")
	}
	if r.Action != "del" {
		t.Errorf("Action = %q, want %q", r.Action, "del")
	}
	if !r.IsAdjRIBInPost {
		t.Error("IsAdjRIBInPost = false, want true")
	}
	if r.PeerIP != ph.GetPeerAddrString() {
		t.Errorf("PeerIP = %q, want %q", r.PeerIP, ph.GetPeerAddrString())
	}
}

// TestEVPN_EmptyMPReachIsNotEoR verifies only an empty MP_UNREACH is End-of-RIB (RFC 4724 §2).
func TestEVPN_EmptyMPReachIsNotEoR(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)
	ph := makePeerHeader(t, bmp.PeerType0, 0x40)
	nlri, err := bgp.UnmarshalMPUnReachNLRI([]byte{0x00, 0x19, 0x46}, map[int]bool{})
	if err != nil {
		t.Fatalf("UnmarshalMPUnReachNLRI: %v", err)
	}

	msgs, err := p.evpn(nlri, AddPrefix, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err == nil {
		t.Error("evpn() error = nil, want error for empty MP_REACH")
	}
	if len(msgs) != 0 {
		t.Errorf("evpn() returned %d messages, want 0", len(msgs))
	}
}

// TestEVPN_EoR_LocRIB verifies an EVPN End-of-RIB from a Loc-RIB peer carries
// IsLocRIB and the table name (RFC 9069).
func TestEVPN_EoR_LocRIB(t *testing.T) {
	p := NewProducer(&mockPublisher{}, false).(*producer)

	ph := makePeerHeader(t, bmp.PeerType3, 0x00)
	tableKey := ph.GetTableKey()
	p.tableLock.Lock()
	p.tableProperties[tableKey] = PerTableProperties{
		tableInfoTLVs: []bmp.InformationalTLV{
			{InformationType: 3, Information: []byte("VRF-EVPN-EoR")},
		},
	}
	p.tableLock.Unlock()
	nlri, err := bgp.UnmarshalMPUnReachNLRI([]byte{0x00, 0x19, 0x46}, map[int]bool{})
	if err != nil {
		t.Fatalf("UnmarshalMPUnReachNLRI: %v", err)
	}

	msgs, err := p.evpn(nlri, 1, ph, &bgp.Update{BaseAttributes: &bgp.BaseAttributes{}})
	if err != nil {
		t.Fatalf("evpn() error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("evpn() returned %d messages, want 1", len(msgs))
	}
	if !msgs[0].IsEOR {
		t.Error("IsEOR = false, want true")
	}
	if !msgs[0].IsLocRIB {
		t.Error("IsLocRIB = false, want true")
	}
	if msgs[0].TableName != "VRF-EVPN-EoR" {
		t.Errorf("TableName = %q, want %q", msgs[0].TableName, "VRF-EVPN-EoR")
	}
}
