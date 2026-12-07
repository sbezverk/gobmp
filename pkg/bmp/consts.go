package bmp

const (
	// CommonHeaderLength defines the length of BMP's Common header
	CommonHeaderLength = 6
	// PerPeerHeaderLength defines the length of BMP's Per Peer Header
	PerPeerHeaderLength = 42

	// RouteMonitorMsg defines BMP Route Monitor message type
	RouteMonitorMsg = 0
	// StatsReportMsg defines BMP Statistics Report message
	StatsReportMsg = 1
	// PeerDownMsg defines BMP Peer Down message
	PeerDownMsg = 2
	// PeerUpMsg defines BMP Peer Up message
	PeerUpMsg = 3
	// InitiationMsg defines BMP Initiation message
	InitiationMsg = 4
	// TerminationMsg defines BMP Termination message
	TerminationMsg = 5
	// RouteMirrorMsg defines BMP Route Mirror message type
	RouteMirrorMsg = 6
	// UnicastPrefixMsg defines a subtype of BMP Route Monitoring message
	UnicastPrefixMsg = 7
	// UnicastPrefixV4Msg defines a subtype of BMP Route Monitoring message
	UnicastPrefixV4Msg = 74
	// UnicastPrefixV6Msg defines a subtype of BMP Route Monitoring message
	UnicastPrefixV6Msg = 76
	// LSNodeMsg defines a subtype of BMP Route Monitoring message
	LSNodeMsg = 8
	// LSLinkMsg defines a subtype of BMP Route Monitoring message
	LSLinkMsg = 9
	// PeerStateChangeMsg defines BMP Peer Up/Down message
	PeerStateChangeMsg = 10
	// L3VPNMsg defines BMP Peer Layer 3 VPN message
	L3VPNMsg = 11
	// L3VPNV4Msg defines BMP Peer Layer 3 VPN message
	L3VPNV4Msg = 114
	// L3VPNV6Msg defines BMP Peer Layer 3 VPN message
	L3VPNV6Msg = 116
	// LSPrefixMsg defines BMP Route Monitoring message carrying Prefix NLRI
	LSPrefixMsg = 12
	// LSSRv6SIDMsg defines BMP Route Monitoring message carrying SRv6 SID NLRI
	LSSRv6SIDMsg = 13
	// EVPNMsg defines BMP Route Monitoring message carrying EVPN NLRI
	EVPNMsg = 14
	// SRPolicyMsg defines a subtype of BMP Route Monitoring message for SR Policy NLRI
	SRPolicyMsg = 15
	// SRPolicyV4Msg defines a subtype of BMP Route Monitoring message for SR Policy NLRI AFI 1 SAFI 73
	SRPolicyV4Msg = 154
	// SRPolicyV6Msg defines a subtype of BMP Route Monitoring message for SR Policy NLRI AFI 2 SAFI 73
	SRPolicyV6Msg = 156
	// FlowspecMsg efines BMP Route Monitoring message carrying Flowspec NLRI
	FlowspecMsg = 16
	// FlowspecV4Msg defines BMP Route Monitoring message carrying Flowspec NLRI
	FlowspecV4Msg = 164
	// FlowspecV6Msg defines BMP Route Monitoring message carrying Flowspec NLRI
	FlowspecV6Msg = 166
	// VPLSMsg defines BMP Route Monitoring message carrying VPLS NLRI AFI 25 SAFI 65
	VPLSMsg = 17
	// MulticastV4Msg defines BMP Route Monitoring message carrying Multicast IPv4 NLRI
	MulticastV4Msg = 184
	// MulticastV6Msg defines BMP Route Monitoring message carrying Multicast IPv6 NLRI
	MulticastV6Msg = 186
	// RTCV4Msg defines BMP Route Monitoring message carrying Route Target Constraint IPv4 NLRI
	RTCV4Msg = 194
	// RTCV6Msg defines BMP Route Monitoring message carrying Route Target Constraint IPv6 NLRI
	RTCV6Msg = 196
	// MCASTVPNV4Msg defines BMP Route Monitoring message carrying MCAST-VPN IPv4 NLRI
	MCASTVPNV4Msg = 204
	// MCASTVPNV6Msg defines BMP Route Monitoring message carrying MCAST-VPN IPv6 NLRI
	MCASTVPNV6Msg = 206
	// MVPNV4Msg defines BMP Route Monitoring message carrying MVPN IPv4 NLRI
	MVPNV4Msg = 208
	// MVPNV6Msg defines BMP Route Monitoring message carrying MVPN IPv6 NLRI
	MVPNV6Msg = 210
	// MUPMsg defines BMP Route Monitoring message carrying BGP-MUP NLRI
	MUPMsg = 22
	// MUPV4Msg defines BMP Route Monitoring message carrying BGP-MUP IPv4 NLRI
	MUPV4Msg = 224
	// MUPV6Msg defines BMP Route Monitoring message carrying BGP-MUP IPv6 NLRI
	MUPV6Msg = 226
	// LSOpaqueMsg defines BMP Route Monitoring message carrying a BGP-LS NLRI
	// of a type gobmp does not decode, published raw per RFC 9552 §5.2
	LSOpaqueMsg = 23
	// EndOfRIBMsg identifies a received End-of-RIB control marker.
	EndOfRIBMsg = 24
	// SSRPolicyCandidatePathMsg defines BMP Route Monitoring message carrying SR Policy Candidate Path NLRI
	SRPolicyCandidatePathMsg = 25
	// RouteMirrorErrorMsg identifies a diagnostic for an errored Route Mirroring message
	RouteMirrorErrorMsg = 26
	// AttributeErrorMsg identifies a diagnostic for a path attribute that could not be decoded
	AttributeErrorMsg = 27
	// BMPRawMsg defines BMP RAW message type for unprocessed BMP messages
	BMPRawMsg = 255
)

// Peer Up Informational TLV types per RFC 9069 §4.4
const (
	// PeerUpTLVVRFTableName identifies a VRF/Table Name Informational TLV (type 3) per RFC 9069 §4.4
	PeerUpTLVVRFTableName = 3
	// PeerUpTLVAdminLabel identifies an Administrative Label Informational TLV (type 4) per RFC 9069 §4.4
	PeerUpTLVAdminLabel = 4
)

// Termination message reason codes per RFC 7854 §10.7
const (
	// TermReasonAdminClosed indicates the session was administratively closed and may be re-initiated
	TermReasonAdminClosed = 0
	// TermReasonUnspecified indicates an unspecified termination reason
	TermReasonUnspecified = 1
	// TermReasonOutOfResources indicates the router has exhausted resources for the BMP session
	TermReasonOutOfResources = 2
	// TermReasonRedundant indicates the router determined this connection is redundant
	TermReasonRedundant = 3
	// TermReasonPermAdminClosed indicates permanently administratively closed; monitoring station should reduce reconnection rate
	TermReasonPermAdminClosed = 4
)
