package bgp

import (
	"reflect"
	"testing"

	"github.com/go-test/deep"
)

func TestUnmarshalBGPOpenMessage(t *testing.T) {
	tests := []struct {
		name   string
		input  []byte
		expect *OpenMessage
		fail   bool
	}{
		{
			name:  "valid",
			input: []byte{0, 99, 1, 4, 19, 206, 0, 90, 192, 168, 8, 8, 70, 2, 6, 1, 4, 0, 1, 0, 1, 2, 6, 1, 4, 0, 1, 0, 4, 2, 6, 1, 4, 0, 1, 0, 128, 2, 2, 128, 0, 2, 2, 2, 0, 2, 6, 65, 4, 0, 0, 19, 206, 2, 6, 69, 4, 1, 0, 134, 3, 2, 20, 5, 18, 0, 1, 0, 1, 0, 2, 0, 1, 0, 2, 0, 2, 0, 1, 0, 128, 0, 2},
			expect: &OpenMessage{
				Length:  99,
				Type:    1,
				Version: 4,
				MyAS:    5070, HoldTime: 90,
				BGPID:              []byte{192, 168, 8, 8},
				OptParamLen:        70,
				OptionalParameters: []InformationalTLV{},
				Capabilities: Capability{
					1: []*CapabilityData{
						{
							Description: "Multiprotocol Extensions for BGP-4 : afi=1 safi=1 Unicast IPv4",
							Value:       []byte{0, 1, 0, 1},
						},
						{
							Description: "Multiprotocol Extensions for BGP-4 : afi=1 safi=4 MPLS Labels IPv4",
							Value:       []byte{0, 1, 0, 4},
						},
						{
							Description: "Multiprotocol Extensions for BGP-4 : afi=1 safi=128 MPLS-labeled VPN IPv4",
							Value:       []byte{0, 1, 0, 128},
						},
					},
					2: []*CapabilityData{
						{
							Description: "Route Refresh Capability for BGP-4",
							Value:       []byte{},
						},
					},
					5: []*CapabilityData{
						{
							Description: "Extended Next Hop Encoding",
							Value:       []byte{0, 1, 0, 1, 0, 2, 0, 1, 0, 2, 0, 2, 0, 1, 0, 128, 0, 2},
						},
					},
					65: []*CapabilityData{
						{
							Description: "Support for 4-octet AS number capability",
							Value:       []byte{0, 0, 19, 206},
						},
					},
					69: []*CapabilityData{
						{
							Description: "ADD-PATH Capability",
							Value:       []byte{1, 0, 134, 3},
						},
					},
					128: []*CapabilityData{
						{
							Description: "Prestandard Route Refresh (deprecated)",
							Value:       []byte{},
						},
					},
				},
			},
			fail: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message, err := UnmarshalBGPOpenMessage(tt.input)
			if err != nil && !tt.fail {
				t.Fatalf("expected to succeed but failed with: %v", err)
			}
			if err == nil && tt.fail {
				t.Fatal("expected to fail but succeeded")
			}
			if err != nil {
				return
			}
			if !reflect.DeepEqual(message, tt.expect) {
				t.Logf("Diffs: %+v", deep.Equal(message, tt.expect))
				t.Fatal("unmarshaled and expected messages do not much")
			}
		})
	}
}

func TestAddPathCapability(t *testing.T) {
	tests := []struct {
		name          string
		openMsgRaw    []byte
		expectAddPath map[int]bool
		fail          bool
	}{
		{
			name:       "test 1",
			openMsgRaw: []byte{0x00, 0x7B, 0x01, 0x04, 0x5B, 0xA0, 0x00, 0xB4, 0x0A, 0x00, 0x00, 0x0A, 0x5E, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x04, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x80, 0x02, 0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x80, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x49, 0x02, 0x02, 0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x01, 0x86, 0xA0, 0x02, 0x0E, 0x45, 0x0C, 0x00, 0x01, 0x01, 0x01, 0x00, 0x01, 0x04, 0x01, 0x00, 0x01, 0x80, 0x03, 0x02, 0x14, 0x05, 0x12, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x80, 0x00, 0x02},
			expectAddPath: map[int]bool{
				NLRIMessageType(1, 1):   false,
				NLRIMessageType(1, 4):   false,
				NLRIMessageType(1, 128): true,
			},
			fail: false,
		},
		{
			name:       "test 2",
			openMsgRaw: []byte{0x00, 0x6F, 0x01, 0x04, 0x5B, 0xA0, 0x00, 0xB4, 0x0A, 0x00, 0x00, 0x10, 0x52, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x04, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x80, 0x02, 0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x80, 0x02, 0x02, 0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x01, 0x86, 0xA0, 0x02, 0x0A, 0x45, 0x08, 0x00, 0x01, 0x01, 0x01, 0x00, 0x01, 0x04, 0x01, 0x02, 0x14, 0x05, 0x12, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x80, 0x00, 0x02},
			expectAddPath: map[int]bool{
				NLRIMessageType(1, 1): false,
				NLRIMessageType(1, 4): false,
			},
			fail: false,
		},
		{
			name:       "test 3",
			openMsgRaw: []byte{0x00, 0x7F, 0x01, 0x04, 0x5B, 0xA0, 0x00, 0xB4, 0x0A, 0x00, 0x00, 0x09, 0x62, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x04, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x80, 0x02, 0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x01, 0x02, 0x06, 0x01, 0x04, 0x00, 0x02, 0x00, 0x80, 0x02, 0x02, 0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x01, 0x86, 0xA0, 0x02, 0x12, 0x45, 0x10, 0x00, 0x01, 0x01, 0x01, 0x00, 0x01, 0x04, 0x01, 0x00, 0x01, 0x80, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x14, 0x05, 0x12, 0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x80, 0x00, 0x02},
			expectAddPath: map[int]bool{
				NLRIMessageType(1, 1):   false,
				NLRIMessageType(1, 4):   false,
				NLRIMessageType(1, 128): false,
				NLRIMessageType(2, 1):   false,
			},
			fail: false,
		},
		{
			name:       "test 4",
			openMsgRaw: []byte{0x00, 0x5F, 0x01, 0x04, 0x00, 0x01, 0x00, 0xB4, 0x01, 0x01, 0x01, 0x01, 0x42, 0x02, 0x06, 0x01, 0x04, 0x00, 0x01, 0x00, 0x01, 0x02, 0x02, 0x80, 0x00, 0x02, 0x02, 0x02, 0x00, 0x02, 0x02, 0x46, 0x00, 0x02, 0x06, 0x41, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x02, 0x06, 0x00, 0x02, 0x06, 0x45, 0x04, 0x00, 0x01, 0x01, 0x01, 0x02, 0x07, 0x49, 0x05, 0x03, 0x66, 0x72, 0x72, 0x00, 0x02, 0x04, 0x40, 0x02, 0x80, 0x78, 0x02, 0x09, 0x47, 0x07, 0x00, 0x01, 0x01, 0x80, 0x00, 0x00, 0x00},
			fail:       false,
			expectAddPath: map[int]bool{
				NLRIMessageType(1, 1): false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			om, err := UnmarshalBGPOpenMessage(tt.openMsgRaw)
			if err != nil && !tt.fail {
				t.Fatal("expected to succeed but failed")
			}
			if err == nil && tt.fail {
				t.Fatal("expected to fail but succeeded")
			}
			if err != nil {
				return
			}
			apc := om.AddPathCapability()
			if !reflect.DeepEqual(apc, tt.expectAddPath) {
				t.Logf("Diffs: %+v", deep.Equal(apc, tt.expectAddPath))
				t.Fatal("unmarshaled and expected messages do not much")
			}
		})
	}
}

func TestBGPRoleCapability(t *testing.T) {
	tests := []struct {
		name       string
		openMsgRaw []byte
		expectRole BGPRole
		expectOK   bool
		fail       bool
	}{
		{
			name: "role Provider",
			// Open: type=1, version=4, AS=65000, HoldTime=90, BGPID=10.0.0.1
			// OptParams: cap code=9, len=1, value=0x00 (Provider)
			//            cap code=65, len=4, value=0x0000FDE8 (4-byte AS 65000)
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,       // OptParamLen=13
				0x02, 0x0B, // Capabilities param, len=11
				0x09, 0x01, 0x00, // BGP Role: Provider
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8, // 4-byte AS: 65000
				0x02, 0x00, // Route Refresh
			},
			expectRole: BGPRoleProvider,
			expectOK:   true,
		},
		{
			name: "role Customer",
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,
				0x02, 0x0B,
				0x09, 0x01, 0x03, // BGP Role: Customer
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			expectRole: BGPRoleCustomer,
			expectOK:   true,
		},
		{
			name: "role RS",
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,
				0x02, 0x0B,
				0x09, 0x01, 0x01, // BGP Role: RS
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			expectRole: BGPRoleRS,
			expectOK:   true,
		},
		{
			name: "role RS-Client",
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,
				0x02, 0x0B,
				0x09, 0x01, 0x02, // BGP Role: RS-Client
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			expectRole: BGPRoleRSClient,
			expectOK:   true,
		},
		{
			name: "role Peer",
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,
				0x02, 0x0B,
				0x09, 0x01, 0x04, // BGP Role: Peer
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			expectRole: BGPRolePeer,
			expectOK:   true,
		},
		{
			name: "no role capability",
			openMsgRaw: []byte{
				0x00, 0x17, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0A,
				0x02, 0x08,
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8, // 4-byte AS only
				0x02, 0x00, // Route Refresh
			},
			expectRole: BGPRole(0), // sentinel, not BGPRoleProvider
			expectOK:   false,
		},
		{
			name: "identical duplicate role capability is deduplicated",
			openMsgRaw: []byte{
				0x00, 0x1D, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x10,
				0x02, 0x0E,
				0x09, 0x01, 0x00, // BGP Role: Provider
				0x09, 0x01, 0x00, // Identical duplicate is collapsed
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			expectRole: BGPRoleProvider,
			expectOK:   true,
		},
		{
			name: "conflicting duplicate role capability is rejected",
			openMsgRaw: []byte{
				0x00, 0x1D, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x10,       // OptParamLen=16
				0x02, 0x0E, // Capabilities param, len=14
				0x09, 0x01, 0x00, // BGP Role: Provider
				0x09, 0x01, 0x03, // BGP Role: Customer (duplicate code 9)
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			fail: true,
		},
		{
			name: "invalid role capability length 0",
			openMsgRaw: []byte{
				0x00, 0x19, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0C,
				0x02, 0x0A,
				0x09, 0x00, // BGP Role: code=9, length=0 (invalid)
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			fail: true,
		},
		{
			name: "invalid role capability length 2",
			openMsgRaw: []byte{
				0x00, 0x1B, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0E,
				0x02, 0x0C,
				0x09, 0x02, 0x00, 0x03, // BGP Role: code=9, length=2 (invalid)
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			fail: true,
		},
		{
			name: "invalid role value",
			openMsgRaw: []byte{
				0x00, 0x1A, 0x01, 0x04, 0xFD, 0xE8, 0x00, 0x5A, 0x0A, 0x00, 0x00, 0x01,
				0x0D,
				0x02, 0x0B,
				0x09, 0x01, 0x05, // Role values 5 and above are invalid
				0x41, 0x04, 0x00, 0x00, 0xFD, 0xE8,
				0x02, 0x00,
			},
			fail: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			om, err := UnmarshalBGPOpenMessage(tt.openMsgRaw)
			if err != nil && !tt.fail {
				t.Fatalf("expected to succeed but failed with: %v", err)
			}
			if err == nil && tt.fail {
				t.Fatal("expected to fail but succeeded")
			}
			if err != nil {
				return
			}
			role, ok := om.BGPRoleCapability()
			if ok != tt.expectOK {
				t.Fatalf("expected ok=%v, got ok=%v", tt.expectOK, ok)
			}
			if role != tt.expectRole {
				t.Fatalf("expected role=%v, got role=%v", tt.expectRole, role)
			}
		})
	}
}

func TestBGPRoleValidationAndCompatibility(t *testing.T) {
	roles := []BGPRole{BGPRoleProvider, BGPRoleRS, BGPRoleRSClient, BGPRoleCustomer, BGPRolePeer}
	for _, role := range roles {
		if err := role.Validate(); err != nil {
			t.Errorf("Validate(%s) returned unexpected error: %v", role, err)
		}
		if !role.IsEqual(role) {
			t.Errorf("IsEqual(%s) = false, want true", role)
		}
	}
	if err := BGPRole(5).Validate(); err == nil {
		t.Error("Validate(5) succeeded, want invalid-role error")
	}
	customerRole := BGPRoleCustomer
	providerRole := BGPRoleProvider
	if providerRole.IsEqual(customerRole) {
		t.Error("Provider and Customer roles compare equal")
	}

	tests := []struct {
		local, remote BGPRole
		want          bool
	}{
		{BGPRoleProvider, BGPRoleCustomer, true},
		{BGPRoleCustomer, BGPRoleProvider, true},
		{BGPRoleRS, BGPRoleRSClient, true},
		{BGPRoleRSClient, BGPRoleRS, true},
		{BGPRolePeer, BGPRolePeer, true},
		{BGPRoleProvider, BGPRoleProvider, false},
		{BGPRoleRS, BGPRoleRS, false},
		{BGPRoleRSClient, BGPRoleRSClient, false},
		{BGPRoleCustomer, BGPRoleCustomer, false},
		{BGPRoleProvider, BGPRolePeer, false},
		{BGPRole(5), BGPRoleCustomer, false},
	}
	for _, tt := range tests {
		if got := tt.local.IsCompatible(tt.remote); got != tt.want {
			t.Errorf("IsCompatible(%s, %s) = %t, want %t", tt.local, tt.remote, got, tt.want)
		}
	}
}

func TestBGPRoleString(t *testing.T) {
	tests := []struct {
		role   BGPRole
		expect string
	}{
		{BGPRoleProvider, "Provider"},
		{BGPRoleRS, "RS"},
		{BGPRoleRSClient, "RS-Client"},
		{BGPRoleCustomer, "Customer"},
		{BGPRolePeer, "Peer"},
		{BGPRole(255), "Unknown(255)"},
	}
	for _, tt := range tests {
		t.Run(tt.expect, func(t *testing.T) {
			if got := tt.role.String(); got != tt.expect {
				t.Errorf("expected %q, got %q", tt.expect, got)
			}
		})
	}
}

func TestOpenMessageLocalASN(t *testing.T) {
	tests := []struct {
		name   string
		open   *OpenMessage
		expect uint32
	}{
		{name: "nil open message", open: nil, expect: 0},
		{name: "2-byte ASN without capability", open: &OpenMessage{MyAS: 65000}, expect: 65000},
		{
			name: "4-byte ASN capability wins over MyAS",
			open: &OpenMessage{
				MyAS:         23456,
				Capabilities: Capability{65: {{Value: []byte{0xfa, 0x56, 0xea, 0x00}}}},
			},
			expect: 4200000000,
		},
		{
			name: "short 4-byte capability falls back to MyAS",
			open: &OpenMessage{
				MyAS:         65000,
				Capabilities: Capability{65: {{Value: []byte{0x01}}}},
			},
			expect: 65000,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.open.LocalASN(); got != tt.expect {
				t.Errorf("expected %d, got %d", tt.expect, got)
			}
		})
	}
}
