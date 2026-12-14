package bmp

import (
	"encoding/binary"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bgp"
)

func TestUnmarshalPeerUpMessageRouteRoles(t *testing.T) {
	tests := []struct {
		name      string
		sentRole  *byte
		recvRole  *byte
		wantRoles bool
	}{
		{name: "compatible provider customer", sentRole: bytePointer(byte(bgp.BGPRoleProvider)), recvRole: bytePointer(byte(bgp.BGPRoleCustomer)), wantRoles: true},
		{name: "compatible customer provider", sentRole: bytePointer(byte(bgp.BGPRoleCustomer)), recvRole: bytePointer(byte(bgp.BGPRoleProvider)), wantRoles: true},
		{name: "incompatible roles are decoded without error", sentRole: bytePointer(byte(bgp.BGPRoleProvider)), recvRole: bytePointer(byte(bgp.BGPRoleProvider)), wantRoles: true},
		{name: "only sent role", sentRole: bytePointer(byte(bgp.BGPRoleProvider))},
		{name: "only received role", recvRole: bytePointer(byte(bgp.BGPRoleCustomer))},
		{name: "no roles"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			input := peerUpBytesWithRoles(tt.sentRole, tt.recvRole)
			msg, err := UnmarshalPeerUpMessage(input, false)
			if err != nil {
				t.Fatalf("UnmarshalPeerUpMessage() error = %v", err)
			}
			_, sentOK := msg.SentOpen.BGPRoleCapability()
			_, recvOK := msg.ReceivedOpen.BGPRoleCapability()
			if sentOK != (tt.sentRole != nil) || recvOK != (tt.recvRole != nil) {
				t.Fatalf("decoded roles present = (%v, %v), want (%v, %v)", sentOK, recvOK, tt.sentRole != nil, tt.recvRole != nil)
			}
			if tt.wantRoles && (!sentOK || !recvOK) {
				t.Fatal("roles were not decoded")
			}
		})
	}
}

// TestIdentityFromPeerUpRouteRoles verifies that roles are only attached to the
// peer identity when both OPEN messages carry a Role capability and the roles
// are compatible (RFC 9234 §4.2).
func TestIdentityFromPeerUpRouteRoles(t *testing.T) {
	tests := []struct {
		name      string
		sentRole  *byte
		recvRole  *byte
		wantLocal *bgp.BGPRole
		wantPeer  *bgp.BGPRole
	}{
		{name: "provider customer", sentRole: bytePointer(byte(bgp.BGPRoleProvider)), recvRole: bytePointer(byte(bgp.BGPRoleCustomer)), wantLocal: rolePtr(bgp.BGPRoleProvider), wantPeer: rolePtr(bgp.BGPRoleCustomer)},
		{name: "peer peer", sentRole: bytePointer(byte(bgp.BGPRolePeer)), recvRole: bytePointer(byte(bgp.BGPRolePeer)), wantLocal: rolePtr(bgp.BGPRolePeer), wantPeer: rolePtr(bgp.BGPRolePeer)},
		{name: "incompatible provider provider", sentRole: bytePointer(byte(bgp.BGPRoleProvider)), recvRole: bytePointer(byte(bgp.BGPRoleProvider))},
		{name: "incompatible customer customer", sentRole: bytePointer(byte(bgp.BGPRoleCustomer)), recvRole: bytePointer(byte(bgp.BGPRoleCustomer))},
		{name: "incompatible peer provider", sentRole: bytePointer(byte(bgp.BGPRolePeer)), recvRole: bytePointer(byte(bgp.BGPRoleProvider))},
		{name: "only sent role", sentRole: bytePointer(byte(bgp.BGPRoleProvider))},
		{name: "only received role", recvRole: bytePointer(byte(bgp.BGPRoleCustomer))},
		{name: "no roles"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pu, err := UnmarshalPeerUpMessage(peerUpBytesWithRoles(tt.sentRole, tt.recvRole), false)
			if err != nil {
				t.Fatalf("UnmarshalPeerUpMessage() error = %v", err)
			}
			ph := &PerPeerHeader{PeerType: PeerType0}
			id := IdentityFromPeerUp(Message{PeerHeader: ph, Payload: pu, SpeakerIP: "10.2.1.3"})
			if !equalRoles(id.LocalRouteRole, tt.wantLocal) {
				t.Errorf("LocalRouteRole = %v, want %v", id.LocalRouteRole, tt.wantLocal)
			}
			if !equalRoles(id.PeerRouteRole, tt.wantPeer) {
				t.Errorf("PeerRouteRole = %v, want %v", id.PeerRouteRole, tt.wantPeer)
			}
		})
	}
}

func rolePtr(r bgp.BGPRole) *bgp.BGPRole { return &r }

func peerUpBytesWithRoles(sentRole, recvRole *byte) []byte {
	data := make([]byte, 20) // local address and ports
	data = append(data, bgpMessageMarker()...)
	data = append(data, openBytesWithRole(sentRole)...)
	data = append(data, bgpMessageMarker()...)
	data = append(data, openBytesWithRole(recvRole)...)
	return data
}

func openBytesWithRole(role *byte) []byte {
	var optional []byte
	if role != nil {
		optional = []byte{2, 3, 9, 1, *role} // capabilities parameter with BGP Role capability
	}
	open := []byte{0, 0, 1, 4, 0xfd, 0xe8, 0, 90, 10, 0, 0, 1, byte(len(optional))}
	open = append(open, optional...)
	// BMP's OPEN delimiter uses the complete marker plus OPEN length.
	length := uint16(len(open) + bgp.BGPMessageMarkerLength)
	binary.BigEndian.PutUint16(open[:2], length)
	return open
}

func bytePointer(v byte) *byte { return &v }

func bgpMessageMarker() []byte {
	marker := make([]byte, bgp.BGPMessageMarkerLength)
	for i := range marker {
		marker[i] = 0xff
	}
	return marker
}
