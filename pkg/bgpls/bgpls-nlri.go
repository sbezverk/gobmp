package bgpls

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/sr"
	"github.com/sbezverk/gobmp/pkg/srv6"
	"github.com/sbezverk/tools"
)

// NLRI defines BGP-LS NLRI object as collection of BGP-LS TLVs
// https://tools.ietf.org/html/rfc7752#section-3.3
type NLRI struct {
	LS []TLV
}

// GetLinkID returns Local and Remote Link ID as a slice of uint32
func (ls *NLRI) GetLinkID() ([]uint32, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 258 {
			continue
		}
		if tlv.Length < 8 {
			return nil, fmt.Errorf("not enough bytes to decode Local Remote Id TLV")
		}
		return []uint32{binary.BigEndian.Uint32(tlv.Value[:4]), binary.BigEndian.Uint32(tlv.Value[4:])}, nil
	}

	return nil, fmt.Errorf("tlv 258 not found")
}

// GetMTID returns string of MT-ID TLV containing the array of MT-IDs of all
// topologies where the node is reachable is allowed
func (ls *NLRI) GetMTID() []*base.MultiTopologyIdentifier {
	for _, tlv := range ls.LS {
		if tlv.Type != 263 {
			continue
		}
		if len(tlv.Value) == 0 {
			return nil
		}
		mtid, err := base.UnmarshalMultiTopologyIdentifierTLV(tlv.Value)
		if err != nil {
			return nil
		}
		return mtid
	}

	return nil
}

// GetNodeFlags returns Flag Bits TLV carries a bit mask describing node attributes.
func (ls *NLRI) GetNodeFlags() (*NodeAttrFlags, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1024 {
			continue
		}
		return UnmarshalNodeAttrFlags(tlv.Value)
	}
	return nil, fmt.Errorf("TLV 1024 not found")
}

// GetNodeName returns Value field identifies the symbolic name of the router node
func (ls *NLRI) GetNodeName() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1026 {
			continue
		}
		return string(tlv.Value)
	}
	return ""
}

// GetISISAreaID returns a string IS-IS Area Identifier TLVs
func (ls *NLRI) GetISISAreaID() string {
	var s string
	for _, tlv := range ls.LS {
		if tlv.Type != 1027 {
			continue
		}
		for p := 0; p < len(tlv.Value); {
			s += fmt.Sprintf("%02x", tlv.Value[p])
			p++
			if p >= len(tlv.Value) {
				break
			}
			s += "."
			s += fmt.Sprintf("%02x", tlv.Value[p])
			p++
			if p >= len(tlv.Value) {
				break
			}
			s += fmt.Sprintf("%02x", tlv.Value[p])
			p++
			if p >= len(tlv.Value) {
				break
			}
			if p < len(tlv.Value) {
				s += ","
			}
		}
	}

	return s
}

// GetISISAreaIDs returns each IS-IS Area Identifier TLV as a lowercase hex string
// in wire order (RFC 9552 §5.3.1.2). Invalid area address lengths are skipped.
func (ls *NLRI) GetISISAreaIDs() []string {
	var ids []string
	for _, tlv := range ls.LS {
		// An IS-IS area address is 1–13 octets (RFC 7898 §3.2.2).
		if tlv.Type == 1027 && len(tlv.Value) >= 1 && len(tlv.Value) <= 13 {
			ids = append(ids, hex.EncodeToString(tlv.Value))
		}
	}
	return ids
}

// GetLocalIPv4RouterID returns string with local Node IPv4 router ID
func (ls *NLRI) GetLocalIPv4RouterID() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1028 {
			continue
		}
		if len(tlv.Value) != 4 {
			return ""
		}
		return net.IP(tlv.Value).To4().String()
	}

	return ""
}

// GetLocalIPv6RouterID returns string with local Node IPv6 router ID
func (ls *NLRI) GetLocalIPv6RouterID() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1029 {
			continue
		}
		if len(tlv.Value) != 16 {
			return ""
		}
		return net.IP(tlv.Value).To16().String()
	}

	return ""
}

// GetRemoteIPv4RouterID returns string with remote Node IPv4 router ID
func (ls *NLRI) GetRemoteIPv4RouterID() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1030 {
			continue
		}
		if len(tlv.Value) != 4 {
			return ""
		}
		return net.IP(tlv.Value).To4().String()
	}

	return ""
}

// GetRemoteIPv6RouterID returns string with remote Node IPv6 router ID
func (ls *NLRI) GetRemoteIPv6RouterID() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1031 {
			continue
		}
		if len(tlv.Value) != 16 {
			return ""
		}
		return net.IP(tlv.Value).To16().String()
	}

	return ""
}

// GetNodeSBFDDiscriminators returns the discriminators from well-formed S-BFD
// Discriminators TLVs (RFC 9247 §3), in wire order.
func (ls *NLRI) GetNodeSBFDDiscriminators() []uint32 {
	var discriminators []uint32
	for _, tlv := range ls.LS {
		if tlv.Type != 1032 || len(tlv.Value) < 4 || len(tlv.Value)%4 != 0 {
			continue
		}
		for offset := 0; offset < len(tlv.Value); offset += 4 {
			discriminators = append(discriminators, binary.BigEndian.Uint32(tlv.Value[offset:offset+4]))
		}
	}

	return discriminators
}

// GetNodeMSD returns Node's MSD object
func (ls *NLRI) GetNodeMSD() ([]*base.MSDTV, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 266 {
			continue
		}
		return base.UnmarshalMSDTV(tlv.Value)
	}

	return nil, fmt.Errorf("MSD TLV 266 not found")
}

// GetLinkMSD returns Link's MSD object
func (ls *NLRI) GetLinkMSD() ([]*base.MSDTV, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 267 {
			continue
		}
		return base.UnmarshalMSDTV(tlv.Value)
	}

	return nil, fmt.Errorf("MSD TLV 267 not found")
}

// GetNodeSRCapabilities returns string representation of SR Capabilities
func (ls *NLRI) GetNodeSRCapabilities(proto base.ProtoID) (*sr.Capability, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1034 {
			continue
		}
		return sr.UnmarshalSRCapability(tlv.Value, proto)
	}

	return nil, fmt.Errorf("SR Capability TLV 1034 not found")
}

// GetSRAlgorithm returns a list of SR Algorithms
func (ls *NLRI) GetSRAlgorithm() []int {
	a := make([]int, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1035 {
			continue
		}
		for p := 0; p < len(tlv.Value); p++ {
			a = append(a, int(tlv.Value[p]))
		}
		break
	}

	return a
}

// GetNodeSRLocalBlock returns SR LocalBlock object
func (ls *NLRI) GetNodeSRLocalBlock() *sr.LocalBlock {
	for _, tlv := range ls.LS {
		if tlv.Type != 1036 {
			continue
		}
		lb, err := sr.UnmarshalSRLocalBlock(tlv.Value)
		if err != nil {
			return nil
		}
		return lb
	}

	return nil
}

// GetNodeSRMSPreference returns the first well-formed SRMS Preference TLV
// (RFC 9085 §2.1.5), or nil when none is present.
func (ls *NLRI) GetNodeSRMSPreference() *uint8 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1037 || len(tlv.Value) != 1 {
			continue
		}
		preference := tlv.Value[0]
		return &preference
	}

	return nil
}

// GetFlexAlgoDefinition returns node's FlexAlgo Definition object
func (ls *NLRI) GetFlexAlgoDefinition() ([]*FlexAlgoDefinition, error) {
	fads := make([]*FlexAlgoDefinition, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1039 {
			continue
		}
		fad, err := UnmarshalFlexAlgoDefinition(tlv.Value)
		if err != nil {
			return nil, err
		}
		fads = append(fads, fad)
	}

	return fads, nil
}

// GetFlexAlgoPrefixMetric returns prefix's FlexAlgo Metric object
func (ls *NLRI) GetFlexAlgoPrefixMetric() ([]*FlexAlgoPrefixMetric, error) {
	faps := make([]*FlexAlgoPrefixMetric, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1044 {
			continue
		}
		fap, err := UnmarshalFlexAlgoPrefixMetric(tlv.Value)
		if err != nil {
			return nil, err
		}
		faps = append(faps, fap)
	}

	return faps, nil
}

// GetLSPrefixSID returns a slice of  Prefix SID TLV objects
func (ls *NLRI) GetLSPrefixSID(proto base.ProtoID) ([]*sr.PrefixSIDTLV, error) {
	ps := make([]*sr.PrefixSIDTLV, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1158 {
			continue
		}
		p, err := sr.UnmarshalPrefixSIDTLV(tlv.Value, proto)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}

	return ps, nil
}

// GetLSRangeTLV returns Range TLV object (RFC 9085 Section 2.3.5)
func (ls *NLRI) GetLSRangeTLV(proto base.ProtoID) (*RangeTLV, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1159 {
			continue
		}
		return UnmarshalRangeTLV(tlv.Value, proto)
	}
	return nil, fmt.Errorf("range TLV 1159 not found")
}

// GetLSSRv6Locator returns a slice of SRv6 locator objects
func (ls *NLRI) GetLSSRv6Locator() (*srv6.LocatorTLV, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1162 {
			continue
		}
		return srv6.UnmarshalSRv6LocatorTLV(tlv.Value)
	}

	return nil, fmt.Errorf("SRv6 Locator TLV 1162 not found")
}

// GetLSPrefixAttrFlags returns a Prefix Attribute Flags interface
func (ls *NLRI) GetLSPrefixAttrFlags(proto base.ProtoID) (PrefixAttrFlags, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1170 {
			continue
		}
		return UnmarshalPrefixAttrFlags(tlv.Value, proto)
	}

	return nil, fmt.Errorf("prefix Attribute Flags TLV 1170 not found")
}

var errSourceOSPFRouterIDNotFound = errors.New("source OSPF Router-ID TLV 1174 not found")

// GetLSSourceRouterID returns the Source OSPF Router-ID if present, otherwise
// the Source Router Identifier. A malformed Source OSPF Router-ID returns an error.
func (ls *NLRI) GetLSSourceRouterID() (string, error) {
	id, err := ls.GetLSSourceOSPFRouterID()
	if err != errSourceOSPFRouterIDNotFound {
		return id, err
	}
	return ls.GetLSSourceRouterIdentifier()
}

// GetLSSourceOSPFRouterID returns the Source OSPF Router-ID (RFC 9085 §2.3.4, TLV 1174).
func (ls *NLRI) GetLSSourceOSPFRouterID() (string, error) {
	for _, tlv := range ls.LS {
		if tlv.Type == 1174 {
			if len(tlv.Value) != 4 {
				return "", fmt.Errorf("invalid length %d for OSPF Router-ID TLV 1174, expected 4", len(tlv.Value))
			}
			return net.IP(tlv.Value).To4().String(), nil
		}
	}

	return "", errSourceOSPFRouterIDNotFound
}

// GetLSSourceRouterIdentifier returns the Source Router Identifier (RFC 9085 §2.3.3, TLV 1171).
func (ls *NLRI) GetLSSourceRouterIdentifier() (string, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1171 {
			continue
		}
		switch len(tlv.Value) {
		case 4:
			return net.IP(tlv.Value).To4().String(), nil
		case 16:
			return net.IP(tlv.Value).To16().String(), nil
		default:
			return "", fmt.Errorf("invalid length %d of Source Router ID TLV 1171", len(tlv.Value))
		}
	}

	return "", fmt.Errorf("source Router ID TLV 1171 not found")
}

// GetLSSRv6ENDXSID returns SRv6 END.X SID TLV
func (ls *NLRI) GetLSSRv6ENDXSID() ([]*srv6.EndXSIDTLV, error) {
	endxs := make([]*srv6.EndXSIDTLV, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1106 {
			continue
		}
		endx, err := srv6.UnmarshalSRv6EndXSIDTLV(tlv.Value)
		if err != nil {
			return nil, err
		}
		endxs = append(endxs, endx)
	}
	return endxs, nil
}

// GetLANSRv6EndXSID returns the valid LAN End.X SID TLVs in wire order.
func (ls *NLRI) GetLANSRv6EndXSID(proto base.ProtoID) []*srv6.LANEndXSIDTLV {
	var sids []*srv6.LANEndXSIDTLV
	for _, tlv := range ls.LS {
		if tlv.Type != srv6.ISISLANEndXSIDType && tlv.Type != srv6.OSPFv3LANEndXSIDType {
			continue
		}
		sid, err := srv6.UnmarshalLANEndXSIDTLV(tlv.Value, tlv.Type, proto)
		if err != nil {
			glog.V(4).Infof("skipping invalid LAN End.X SID TLV %d: %v", tlv.Type, err)
			continue
		}
		sids = append(sids, sid)
	}
	return sids
}

// GetNodeSRv6CapabilitiesTLV returns string representation of SRv6 Capabilities TLV
func (ls *NLRI) GetNodeSRv6CapabilitiesTLV() (*srv6.CapabilityTLV, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1038 {
			continue
		}
		return srv6.UnmarshalSRv6CapabilityTLV(tlv.Value)
	}
	return nil, fmt.Errorf("SRv6 Capability TLV 1038 not found")
}

// GetAdminGroup returns Administrative group (color)
func (ls *NLRI) GetAdminGroup() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1088 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetTEDefaultMetric returns value of TE Default Metric
func (ls *NLRI) GetTEDefaultMetric() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1092 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetIGPMetric returns IGP Metric
func (ls *NLRI) GetIGPMetric() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1095 {
			continue
		}
		m := make([]byte, 4)
		// 1095 TLV has variable length
		// 1, 2 or 3 bytes, depending on the length copying the actual value into the right position.
		if tlv.Length < 1 || tlv.Length > 3 || len(tlv.Value) < int(tlv.Length) {
			glog.Errorf("Invalid length %d (value %d bytes) for IGP Metric TLV 1095, expected 1, 2 or 3", tlv.Length, len(tlv.Value))
			return 0
		}
		copy(m[4-tlv.Length:], tlv.Value[:tlv.Length])
		return binary.BigEndian.Uint32(m)
	}

	return 0
}

// GetIGPMetricSPF returns the IGP Metric using the four-octet form mandated
// by RFC 9815 Section 5.2.2 for BGP-LS-SPF (AFI 16388 / SAFI 80). Unlike
// GetIGPMetric, it does not accept the shorter RFC 9552 encodings.
func (ls *NLRI) GetIGPMetricSPF() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1095 {
			continue
		}
		if tlv.Length != 4 || len(tlv.Value) != 4 {
			glog.Errorf("Invalid length %d (value %d bytes) for BGP-LS-SPF IGP Metric TLV 1095, expected 4", tlv.Length, len(tlv.Value))
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetPrefixMetric returns  Prefix Metric
func (ls *NLRI) GetPrefixMetric() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1155 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// Deprecated per issue #213 - https://github.com/sbezverk/gobmp/issues/213
// Returns 0 - TLV data moved to GetMaxLinkBandwidthKbps
// GetMaxLinkBandwidth returns value of Maximum Link Bandwidth in bps
func (ls *NLRI) GetMaxLinkBandwidth() uint32 {
	return 0
}

// Deprecated per issue #213 - https://github.com/sbezverk/gobmp/issues/213
// Returns 0 - TLV data moved to GetMaxReservableLinkBandwidthKbps
// GetMaxReservableLinkBandwidth returns value of Maximum Reservable Link Bandwidth in bps
func (ls *NLRI) GetMaxReservableLinkBandwidth() uint32 {
	return 0
}

// Deprecated per issue #213 - https://github.com/sbezverk/gobmp/issues/213
// Returns nil - TLV data moved to GetUnreservedLinkBandwidthKbps
// GetUnreservedLinkBandwidth returns eight 32-bit number in bps
func (ls *NLRI) GetUnreservedLinkBandwidth() []uint32 {
	return nil
}

// GetMaxLinkBandwidthKbps returns value of Maximum Link Bandwidth in kbps
func (ls *NLRI) GetMaxLinkBandwidthKbps() uint64 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1089 {
			continue
		}
		if len(tlv.Value) < 4 {
			continue
		}
		return uint64(math.Float32frombits(binary.BigEndian.Uint32(tlv.Value)) * 8 / 1000)
	}

	return 0
}

// GetMaxReservableLinkBandwidthKbps returns value of Maximum Reservable Link Bandwidth in kbps
func (ls *NLRI) GetMaxReservableLinkBandwidthKbps() uint64 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1090 {
			continue
		}
		if len(tlv.Value) < 4 {
			continue
		}
		return uint64(math.Float32frombits(binary.BigEndian.Uint32(tlv.Value)) * 8 / 1000)
	}

	return 0
}

// GetUnreservedLinkBandwidthKbps returns eight 64-bit number in kbps
func (ls *NLRI) GetUnreservedLinkBandwidthKbps() []uint64 {
	unResrved := make([]uint64, 8)
	for _, tlv := range ls.LS {
		if tlv.Type != 1091 {
			continue
		}
		tlvLen := len(tlv.Value)
		if tlvLen != 32 {
			glog.Errorf("BGP-LS TLV 1091 invalid length: %d, returning default\n", tlvLen)
			return unResrved
		}
		for i, p := 0, 0; p < tlvLen; i, p = i+1, p+4 {
			unResrved[i] = uint64(math.Float32frombits(binary.BigEndian.Uint32(tlv.Value[p:p+4])) * 8 / 1000)
		}
		return unResrved
	}

	return nil
}

// GetLinkProtectionType returns value of Link Protection Type
func (ls *NLRI) GetLinkProtectionType() uint16 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1093 {
			continue
		}
		if len(tlv.Value) < 2 {
			return 0
		}
		return binary.BigEndian.Uint16(tlv.Value)
	}

	return 0
}

// GetLinkMPLSProtocolMask returns value of MPLS Protocol Mask
func (ls *NLRI) GetLinkMPLSProtocolMask() uint8 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1094 {
			continue
		}
		if len(tlv.Value) < 1 {
			return 0
		}
		return uint8(tlv.Value[0])
	}

	return 0
}

// GetSRLG returns slice of uint32 carrying data structure
// consisting of a (variable) list of SRLG values
func (ls *NLRI) GetSRLG() []uint32 {
	srlg := make([]uint32, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != 1096 {
			continue
		}
		if tlv.Length%4 != 0 {
			glog.Errorf("BGP-LS TLV 1096 invalid length: %d, returning empty SRLG\n", tlv.Length)
			return srlg
		}
		for p := 0; p < len(tlv.Value); {
			srlg = append(srlg, binary.BigEndian.Uint32(tlv.Value[p:p+4]))
			p += 4
		}
		return srlg
	}

	return nil
}

// GetLinkName returns Link's name
func (ls *NLRI) GetLinkName() string {
	for _, tlv := range ls.LS {
		if tlv.Type != 1098 {
			continue
		}
		return string(tlv.Value)
	}

	return ""
}

// GetPeerNodeSID returns PeerNode SID TLV includes a SID associated with the BGP peer node
// that is described by a BGP-LS Link NLRI
func (ls *NLRI) GetPeerNodeSID() (*sr.PeerSID, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1101 {
			continue
		}
		return sr.UnmarshalPeerSID(tlv.Value)
	}

	return nil, fmt.Errorf("not found")
}

// GetPeerAdjSID returns PeerAdj SID TLV includes a SID associated with the BGP peer node
// that is described by a BGP-LS Link NLRI
func (ls *NLRI) GetPeerAdjSID() (*sr.PeerSID, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1102 {
			continue
		}
		return sr.UnmarshalPeerSID(tlv.Value)
	}

	return nil, fmt.Errorf("not found")
}

// GetPeerSetSID returns PeerSet SID TLV includes a SID associated with the BGP peer node
// that is described by a BGP-LS Link NLRI
func (ls *NLRI) GetPeerSetSID() (*sr.PeerSID, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != 1103 {
			continue
		}
		return sr.UnmarshalPeerSID(tlv.Value)
	}

	return nil, fmt.Errorf("not found")
}

// GetSRv6EndpointBehavior returns SRv6 SID NLRI Endpoint behavior object
func (ls *NLRI) GetSRv6EndpointBehavior() *srv6.EndpointBehavior {
	for _, tlv := range ls.LS {
		if tlv.Type != 1250 {
			continue
		}
		ep, err := srv6.UnmarshalSRv6EndpointBehaviorTLV(tlv.Value)
		if err != nil {
			return nil
		}
		return ep
	}

	return nil
}

// GetSRv6BGPPeerNodeSID returns Peer Node SID object
func (ls *NLRI) GetSRv6BGPPeerNodeSID() *srv6.BGPPeerNodeSID {
	for _, tlv := range ls.LS {
		if tlv.Type != 1251 {
			continue
		}
		sid, err := srv6.UnmarshalSRv6BGPPeerNodeSIDTLV(tlv.Value)
		if err != nil {
			return nil
		}
		return sid
	}

	return nil
}

// GetSRv6SIDStructure returns SID Structure object
func (ls *NLRI) GetSRv6SIDStructure() *srv6.SIDStructure {
	for _, tlv := range ls.LS {
		if tlv.Type != 1252 {
			continue
		}
		sid, err := srv6.UnmarshalSRv6SIDStructureTLV(tlv.Value)
		if err != nil {
			return nil
		}
		return sid
	}

	return nil
}

// GetUnidirLinkDelay returns value of Unidirectional Link Delay
func (ls *NLRI) GetUnidirLinkDelay() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1114 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirLinkDelayMinMax returns minimum and maximum delay values between two
//
//	directly connected IGP link-state neighbors of MUnidirectional Link Delay
func (ls *NLRI) GetUnidirLinkDelayMinMax() []uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1115 {
			continue
		}
		if len(tlv.Value) < 8 {
			return nil
		}
		return []uint32{binary.BigEndian.Uint32(tlv.Value[:4]), binary.BigEndian.Uint32(tlv.Value[4:])}
	}

	return nil
}

// GetUnidirDelayVariation returns a value of the link delay variation between two
// directly connected IGP link-state neighbor
func (ls *NLRI) GetUnidirDelayVariation() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1116 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirLinkLoss returns a value of the the loss (as a packet percentage) between two
// directly connected IGP link-state neighbor
func (ls *NLRI) GetUnidirLinkLoss() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1117 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirResidualBandwidth returns the raw IEEE 754 bits of the residual bandwidth.
// Use GetUnidirResidualBandwidthKbps for the decoded value.
func (ls *NLRI) GetUnidirResidualBandwidth() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1118 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirAvailableBandwidth returns the raw IEEE 754 bits of the available bandwidth.
// Use GetUnidirAvailableBandwidthKbps for the decoded value.
func (ls *NLRI) GetUnidirAvailableBandwidth() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1119 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirUtilizedBandwidth returns the raw IEEE 754 bits of the utilized bandwidth.
// Use GetUnidirUtilizedBandwidthKbps for the decoded value.
func (ls *NLRI) GetUnidirUtilizedBandwidth() uint32 {
	for _, tlv := range ls.LS {
		if tlv.Type != 1120 {
			continue
		}
		if len(tlv.Value) < 4 {
			return 0
		}
		return binary.BigEndian.Uint32(tlv.Value)
	}

	return 0
}

// GetUnidirResidualBandwidthKbps returns the residual bandwidth in whole kbps,
// or nil if TLV 1118 is absent or invalid.
func (ls *NLRI) GetUnidirResidualBandwidthKbps() *uint64 {
	return ls.getUnidirBandwidthKbps(1118)
}

// GetUnidirAvailableBandwidthKbps returns the available bandwidth in whole kbps,
// or nil if TLV 1119 is absent or invalid.
func (ls *NLRI) GetUnidirAvailableBandwidthKbps() *uint64 {
	return ls.getUnidirBandwidthKbps(1119)
}

// GetUnidirUtilizedBandwidthKbps returns the utilized bandwidth in whole kbps,
// or nil if TLV 1120 is absent or invalid.
func (ls *NLRI) GetUnidirUtilizedBandwidthKbps() *uint64 {
	return ls.getUnidirBandwidthKbps(1120)
}

func (ls *NLRI) getUnidirBandwidthKbps(tlvType uint16) *uint64 {
	for _, tlv := range ls.LS {
		if tlv.Type != tlvType {
			continue
		}
		if len(tlv.Value) != 4 {
			return nil
		}
		// RFC 8571 Sections 2.5–2.7 and RFC 8570 Sections 4.5–4.7:
		// bandwidth is an IEEE 754 single-precision value in bytes/s.
		bytesPerSecond := float64(math.Float32frombits(binary.BigEndian.Uint32(tlv.Value)))
		const bytesPerKilobit = 125
		const twoTo64 = 0x1p64
		if math.IsNaN(bytesPerSecond) || bytesPerSecond < 0 || bytesPerSecond >= twoTo64*bytesPerKilobit {
			return nil
		}
		// Integer division truncates exactly. A valid bytes/s value can exceed
		// uint64 before the division, so split it into high and low words.
		high := uint64(bytesPerSecond / twoTo64)
		low := uint64(bytesPerSecond - float64(high)*twoTo64)
		kbps, _ := bits.Div64(high, low, bytesPerKilobit)
		return &kbps
	}
	return nil
}

// GetAppSpecLinkAttr returns a slice of Application Specifc Link Attributes
func (ls *NLRI) GetAppSpecLinkAttr() ([]*AppSpecLinkAttr, error) {
	aslas := make([]*AppSpecLinkAttr, 0)
	// It appears Path Attributes can carry multiple entries of SR Adjacency SID
	for _, tlv := range ls.LS {
		if tlv.Type != 1122 {
			continue
		}
		asla, err := UnmarshalAppSpecLinkAttr(tlv.Value)
		if err != nil {
			return nil, err
		}
		aslas = append(aslas, asla)
	}

	return aslas, nil
}

// GetSRAdjacencySID returns SR Adjacency SID object
func (ls *NLRI) GetSRAdjacencySID(proto base.ProtoID) ([]*sr.AdjacencySIDTLV, error) {
	adjs := make([]*sr.AdjacencySIDTLV, 0)
	// It appears Path Attributes can carry multiple entries of SR Adjacency SID
	for _, tlv := range ls.LS {
		if tlv.Type != 1099 {
			continue
		}
		adj, err := sr.UnmarshalAdjacencySIDTLV(tlv.Value, proto)
		if err != nil {
			return nil, err
		}
		adjs = append(adjs, adj)
	}

	return adjs, nil
}

// GetSRLANAdjacencySID returns the valid LAN Adjacency SID TLVs in wire order.
func (ls *NLRI) GetSRLANAdjacencySID(proto base.ProtoID) []*sr.LANAdjacencySIDTLV {
	var sids []*sr.LANAdjacencySIDTLV
	for _, tlv := range ls.LS {
		if tlv.Type != 1100 {
			continue
		}
		sid, err := sr.UnmarshalLANAdjacencySIDTLV(tlv.Value, proto)
		if err != nil {
			glog.V(4).Infof("skipping invalid LAN Adjacency SID TLV 1100: %v", err)
			continue
		}
		sids = append(sids, sid)
	}
	return sids
}

// GetSRBindingSID returns the SR Binding SID TLV (type 1201)
func (ls *NLRI) GetSRBindingSID() (*SRBindingSID, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != BindingSIDType {
			continue
		}
		return UnmarshalSRBindingSID(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRCandidatePathState returns the SR Candidate Path State TLV (type 1202)
func (ls *NLRI) GetSRCandidatePathState() (*SRCandidatePathState, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != SRCandidatePathStateType {
			continue
		}
		return UnmarshalSRCandidatePathState(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRCandidatePathName returns the SR Candidate Path Name TLV (type 1203)
func (ls *NLRI) GetSRCandidatePathName() (*SRCandidatePathName, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != SRCandidatePathNameType {
			continue
		}
		return UnmarshalSRCandidatePathName(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRPolicyName returns the SR Policy Name TLV (type 1213).
func (ls *NLRI) GetSRPolicyName() (*SRPolicyName, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != SRPolicyNameType {
			continue
		}
		return UnmarshalSRPolicyName(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRv6BindingSID returns the SRv6 Binding SID TLV (type 1212).
func (ls *NLRI) GetSRv6BindingSID() (*SRv6BindingSID, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != SRv6BindingSIDType {
			continue
		}
		return UnmarshalSRv6BindingSID(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRPolicyState decodes all SR Policy State TLVs from the BGP-LS
// attribute. A state object is returned even when no recognized TLV is
// present, allowing callers to distinguish a valid empty attribute from a
// missing/malformed attribute.
func (ls *NLRI) GetSRPolicyState() (*SRPolicyState, error) {
	if ls == nil {
		return nil, fmt.Errorf("BGP-LS attribute is nil")
	}
	state := &SRPolicyState{}
	for _, tlv := range ls.LS {
		var err error
		switch tlv.Type {
		case BindingSIDType:
			state.BindingSID, err = UnmarshalSRBindingSID(tlv.Value)
		case SRv6BindingSIDType:
			state.SRv6BindingSID, err = UnmarshalSRv6BindingSID(tlv.Value)
		case SRCandidatePathStateType:
			state.CandidatePathState, err = UnmarshalSRCandidatePathState(tlv.Value)
		case SRCandidatePathNameType:
			state.CandidatePathName, err = UnmarshalSRCandidatePathName(tlv.Value)
		case SRPolicyNameType:
			state.PolicyName, err = UnmarshalSRPolicyName(tlv.Value)
		case SRCandidatePathConstraintsType:
			state.Constraints, err = UnmarshalSRCandidatePathConstraints(tlv.Value)
		case SRSegmentListType:
			var segmentList *SRSegmentList
			segmentList, err = UnmarshalSRSegmentList(tlv.Value)
			if err == nil {
				state.SegmentLists = append(state.SegmentLists, segmentList)
			}
		default:
			if state.UnknownTLV == nil {
				state.UnknownTLV = make([]TLV, 0)
			}
			if len(tlv.Value) > math.MaxUint16 {
				glog.Warningf("Unknown TLV %d has value length of %d bytes, which is exceeding max allowed %d bytes", tlv.Type, len(tlv.Value), math.MaxUint16)
				continue
			}
			state.UnknownTLV = append(state.UnknownTLV, TLV{
				Type:   tlv.Type,
				Length: uint16(len(tlv.Value)),
				Value:  make([]byte, len(tlv.Value)),
			})
			copy(state.UnknownTLV[len(state.UnknownTLV)-1].Value, tlv.Value)
		}
		if err != nil {
			return nil, fmt.Errorf("failed to decode SR Policy State TLV %d: %w", tlv.Type, err)
		}
	}
	return state, nil
}

// GetSRCandidatePathConstraints returns the SR Candidate Path Constraints TLV (type 1204)
func (ls *NLRI) GetSRCandidatePathConstraints() (*SRCandidatePathConstraints, error) {
	for _, tlv := range ls.LS {
		if tlv.Type != SRCandidatePathConstraintsType {
			continue
		}
		return UnmarshalSRCandidatePathConstraints(tlv.Value)
	}
	return nil, fmt.Errorf("not found")
}

// GetSRSegmentList returns all SR Segment List TLVs (type 1205)
func (ls *NLRI) GetSRSegmentList() ([]*SRSegmentList, error) {
	lists := make([]*SRSegmentList, 0)
	for _, tlv := range ls.LS {
		if tlv.Type != SRSegmentListType {
			continue
		}
		sl, err := UnmarshalSRSegmentList(tlv.Value)
		if err != nil {
			return nil, err
		}
		lists = append(lists, sl)
	}
	return lists, nil
}

// GetOpaqueNodeAttribute returns all Opaque Node Attribute TLVs (type 1025)
// per RFC 9552 §5.3.1.5. Each entry is the raw TLV value, hex-encoded.
// The TLV is an envelope carrying IGP-protocol-specific attributes that
// BGP-LS does not interpret; multiple TLVs may be present.
func (ls *NLRI) GetOpaqueNodeAttribute() []string {
	return ls.collectOpaqueTLVValues(1025)
}

// GetOpaqueLinkAttribute returns all Opaque Link Attribute TLVs (type 1097)
// per RFC 9552 §5.3.2.6. See GetOpaqueNodeAttribute for semantics.
func (ls *NLRI) GetOpaqueLinkAttribute() []string {
	return ls.collectOpaqueTLVValues(1097)
}

// GetOpaquePrefixAttribute returns all Opaque Prefix Attribute TLVs (type 1157)
// per RFC 9552 §5.3.3.6. See GetOpaqueNodeAttribute for semantics.
func (ls *NLRI) GetOpaquePrefixAttribute() []string {
	return ls.collectOpaqueTLVValues(1157)
}

// collectOpaqueTLVValues returns hex-encoded raw values of every TLV with the
// given type per RFC 9552 §5.3.1.5/§5.3.2.6/§5.3.3.6. Returns nil when no
// qualifying TLV is present; a zero-length TLV is preserved as "" in the
// returned slice so callers can distinguish a present-but-empty envelope from
// an absent one (JSON then carries [""] vs being omitted by omitempty).
func (ls *NLRI) collectOpaqueTLVValues(tlvType uint16) []string {
	var out []string
	for _, tlv := range ls.LS {
		if tlv.Type != tlvType {
			continue
		}
		out = append(out, hex.EncodeToString(tlv.Value))
	}
	return out
}

// UnmarshalBGPLSNLRI builds Prefix NLRI object
func UnmarshalBGPLSNLRI(b []byte) (*NLRI, error) {
	if glog.V(6) {
		glog.Infof("BGPLSNLRI Raw: %s", tools.MessageHex(b))
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("NLRI length is 0")
	}
	bgpls := NLRI{}
	ls, err := UnmarshalBGPLSTLV(b)
	if err != nil {
		return nil, err
	}
	if err := validateSRv6TLVs(ls); err != nil {
		return nil, err
	}
	bgpls.LS = ls

	return &bgpls, nil
}

// validateSRv6TLVs decodes the SRv6 TLVs (RFC 9514) up front, so a malformed
// one discards the whole BGP-LS Attribute instead of publishing a partial view
// of the router's SIDs. RFC 9552 §8.2.2 requires Attribute Discard for invalid
// sub-TLV lengths; discarding for a wrong value length is a consumer policy the
// RFC leaves to the application. For LAN End.X SIDs (1107/1108) only the
// sub-TLVs are checked here: the rest depends on the NLRI's Protocol-ID.
func validateSRv6TLVs(tlvs []TLV) error {
	for _, tlv := range tlvs {
		var err error
		switch tlv.Type {
		case 1038:
			_, err = srv6.UnmarshalSRv6CapabilityTLV(tlv.Value)
		case 1106:
			_, err = srv6.UnmarshalSRv6EndXSIDTLV(tlv.Value)
		case srv6.ISISLANEndXSIDType, srv6.OSPFv3LANEndXSIDType:
			err = srv6.ValidateLANEndXSIDSubTLVs(tlv.Value, tlv.Type)
		case 1162:
			_, err = srv6.UnmarshalSRv6LocatorTLV(tlv.Value)
		case 1250:
			_, err = srv6.UnmarshalSRv6EndpointBehaviorTLV(tlv.Value)
		case 1251:
			_, err = srv6.UnmarshalSRv6BGPPeerNodeSIDTLV(tlv.Value)
		case 1252:
			_, err = srv6.UnmarshalSRv6SIDStructureTLV(tlv.Value)
		}
		if err != nil {
			return fmt.Errorf("malformed SRv6 TLV %d: %w", tlv.Type, err)
		}
	}
	return nil
}
