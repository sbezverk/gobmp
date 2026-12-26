package message

import (
	"fmt"
	"net"
	"strconv"

	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

func (p *producer) lsLink(link *base.LinkNLRI, nextHop string, op int, ph *bmp.PerPeerHeader, update *bgp.Update, spf bool) (*LSLink, error) {
	var operation string
	switch op {
	case 0:
		operation = "add"
	case 1:
		operation = "del"
	default:
		return nil, fmt.Errorf("unknown operation %d", op)
	}
	msg := LSLink{
		Action:     operation,
		RouterHash: ph.Identity.RouterHash,
		RouterIP:   ph.Identity.RouterIP,
		PeerType:   uint8(ph.PeerType),
		PeerHash:   ph.GetPeerHash(),
		PeerASN:    ph.PeerAS,
		LocalASN:   ph.Identity.LocalASN,
		Timestamp:  ph.GetPeerTimestamp(),
		DomainID:   link.GetIdentifier(),
	}
	if f, err := ph.IsAdjRIBInPost(); err == nil {
		msg.IsAdjRIBInPost = f
	}
	if f, err := ph.IsAdjRIBOutPost(); err == nil {
		msg.IsAdjRIBOutPost = f
	}
	if f, err := ph.IsAdjRIBOut(); err == nil {
		msg.IsAdjRIBOut = f
	}
	if f, err := ph.IsLocRIB(); err == nil {
		msg.IsLocRIB = f
	}
	if f, err := ph.IsLocRIBFiltered(); err == nil {
		msg.IsLocRIBFiltered = f
	}
	// RFC 9069: Set TableName for LocRIB peers
	if msg.IsLocRIB {
		msg.TableName = p.getTableName(ph)
	}
	msg.Nexthop = nextHop
	msg.PeerIP = ph.GetPeerAddrString()
	msg.Protocol = link.GetLinkProtocolID()
	msg.ProtocolID = link.ProtocolID
	msg.LSID = link.GetLinkLSID(true)
	// Attempting to get Link IDs from Link Descriptor TLVs
	if ids, err := link.GetLinkID(); err == nil {
		msg.LocalLinkID = ids[0]
		msg.RemoteLinkID = ids[1]
	}
	if a := link.GetLinkInterfaceAddr(); a != nil {
		msg.LocalLinkIP = a.String()
	}
	if a := link.GetLinkNeighborAddr(); a != nil {
		msg.RemoteLinkIP = a.String()
	}
	// RFC 9552 Section 5.2.2: IPv4 (259/260) and IPv6 (261/262) addresses are
	// separate Link Descriptor TLVs, so each family is published on its own.
	msg.LocalLinkIPv4 = linkDescriptorAddress(link.Link, 259, net.IPv4len)
	msg.RemoteLinkIPv4 = linkDescriptorAddress(link.Link, 260, net.IPv4len)
	msg.LocalLinkIPv6 = linkDescriptorAddress(link.Link, 261, net.IPv6len)
	msg.RemoteLinkIPv6 = linkDescriptorAddress(link.Link, 262, net.IPv6len)
	msg.LocalNodeHash = link.LocalNodeHash
	msg.RemoteNodeHash = link.RemoteNodeHash
	msg.LocalNodeASN = link.GetLocalASN()
	msg.RemoteNodeASN = link.GetRemoteASN()
	msg.RemoteIGPRouterID = link.GetRemoteIGPRouterID()
	msg.IGPRouterID = link.GetLocalIGPRouterID()
	msg.MTID = link.Link.GetLinkMTID()
	switch link.ProtocolID {
	case base.ISISL1:
		fallthrough
	case base.ISISL2:
		// Proposed by Peter Psenak <ppsenak@cisco.com>
		// 1027 TLV is not sent for ISIS links/prefixes, because ISIS has no
		// concept of areas. The proposal is to use generic representation,
		// so include area-id and always set to 0 for ISIS.
		msg.AreaID = "0"
	case base.OSPFv2:
		fallthrough
	case base.OSPFv3:
		msg.AreaID = link.LocalNode.GetOSPFAreaID()
	case base.BGP:
		msg.AreaID = strconv.Itoa(int(link.LocalNode.GetASN()))
		if id := link.LocalNode.GetBGPRouterID(); len(id) >= 4 {
			if v4 := net.IP(id).To4(); v4 != nil {
				msg.BGPRouterID = v4.String()
			}
		}
		if link.RemoteNode != nil {
			if id := link.RemoteNode.GetBGPRouterID(); len(id) >= 4 {
				if v4 := net.IP(id).To4(); v4 != nil {
					msg.BGPRemoteRouterID = v4.String()
				}
			}
		}
		msg.MemberAS = link.LocalNode.GetConfedMemberASN()
	case base.Direct, base.Static, base.RSVPTE, base.SR:
		msg.AreaID = "0"
	default:
		msg.AreaID = "0"
	}
	populateLSLinkAttributes(&msg, update, spf)

	return &msg, nil
}

// linkDescriptorAddress returns the address in the Link Descriptor TLV of the
// given type, or "" unless the value is exactly size octets (4 octets per
// RFC 5305 Sections 3.2 and 3.3, 16 per RFC 6119 Sections 4.2 and 4.3).
func linkDescriptorAddress(link *base.LinkDescriptor, typ uint16, size int) string {
	value := link.LinkTLV[typ].Value
	if len(value) != size {
		return ""
	}
	return net.IP(value).String()
}

// populateLSLinkAttributes applies BGP-LS path-attribute metrics and properties shared by intra-AS and Inter-AS links.
func populateLSLinkAttributes(msg *LSLink, update *bgp.Update, spf bool) {
	if msg == nil || update == nil {
		return
	}
	if lslink, err := update.GetBGPLSAttribute(); err == nil {
		// RFC 9552 Section 5.3.2.1: local/remote IPv4 (1028/1030) and IPv6
		// (1029/1031) router-ID TLVs are chosen by which TLV is present, never
		// by the BMP peer's address family (V-flag) - both local and remote
		// auxiliary router-IDs MUST be included independently of peer
		// transport. Each TLV has its own field; router_id and
		// remote_router_id prefer IPv4 and fall back to IPv6.
		msg.LocalIPv4RouterID = lslink.GetLocalIPv4RouterID()
		msg.LocalIPv6RouterID = lslink.GetLocalIPv6RouterID()
		msg.RemoteIPv4RouterID = lslink.GetRemoteIPv4RouterID()
		msg.RemoteIPv6RouterID = lslink.GetRemoteIPv6RouterID()
		msg.RouterID = msg.LocalIPv4RouterID
		if msg.RouterID == "" {
			msg.RouterID = msg.LocalIPv6RouterID
		}
		msg.RemoteRouterID = msg.RemoteIPv4RouterID
		if msg.RemoteRouterID == "" {
			msg.RemoteRouterID = msg.RemoteIPv6RouterID
		}
		if msd, err := lslink.GetLinkMSD(); err == nil {
			msg.LinkMSD = msd
		}
		// Check if Local and Remote Link ID are already non 0
		if msg.LocalLinkID == 0 && msg.RemoteLinkID == 0 {
			// Attempting to get Local and Remote Link IDs from BGP-LS
			if ids, err := lslink.GetLinkID(); err == nil {
				msg.LocalLinkID = ids[0]
				msg.RemoteLinkID = ids[1]
			}
		}
		if spf {
			msg.IGPMetric = lslink.GetIGPMetricSPF()
		} else {
			msg.IGPMetric = lslink.GetIGPMetric()
		}
		msg.TEDefaultMetric = lslink.GetTEDefaultMetric()
		msg.AdminGroup = lslink.GetAdminGroup()
		msg.MaxLinkBW = lslink.GetMaxLinkBandwidth()
		msg.MaxResvBW = lslink.GetMaxReservableLinkBandwidth()
		msg.UnResvBW = lslink.GetUnreservedLinkBandwidth()
		msg.MaxLinkBWKbps = lslink.GetMaxLinkBandwidthKbps()
		msg.MaxResvBWKbps = lslink.GetMaxReservableLinkBandwidthKbps()
		msg.UnResvBWKbps = lslink.GetUnreservedLinkBandwidthKbps()
		msg.TEDefaultMetric = lslink.GetTEDefaultMetric()
		msg.LinkProtection = lslink.GetLinkProtectionType()
		msg.MPLSProtoMask = lslink.GetLinkMPLSProtocolMask()
		msg.SRLG = lslink.GetSRLG()
		msg.LinkName = lslink.GetLinkName()
		msg.SRv6BGPPeerNodeSID = lslink.GetSRv6BGPPeerNodeSID()
		if sid, err := lslink.GetLSSRv6ENDXSID(); err == nil {
			msg.SRv6ENDXSID = sid
		}
		msg.SRv6LANEndXSID = lslink.GetLANSRv6EndXSID(msg.ProtocolID)
		if aslas, err := lslink.GetAppSpecLinkAttr(); err == nil {
			msg.AppSpecLinkAttr = aslas
		}
		msg.UnidirDelayVariation = lslink.GetUnidirDelayVariation()
		msg.UnidirLinkDelay = lslink.GetUnidirLinkDelay()
		msg.UnidirLinkDelayMinMax = lslink.GetUnidirLinkDelayMinMax()
		msg.UnidirPacketLoss = lslink.GetUnidirLinkLoss()
		msg.UnidirResidualBW = lslink.GetUnidirResidualBandwidth()
		msg.UnidirAvailableBW = lslink.GetUnidirAvailableBandwidth()
		msg.UnidirBWUtilization = lslink.GetUnidirUtilizedBandwidth()
		msg.UnidirResidualBWKbps = lslink.GetUnidirResidualBandwidthKbps()
		msg.UnidirAvailableBWKbps = lslink.GetUnidirAvailableBandwidthKbps()
		msg.UnidirBWUtilizationKbps = lslink.GetUnidirUtilizedBandwidthKbps()
		if adj, err := lslink.GetSRAdjacencySID(msg.ProtocolID); err == nil {
			msg.LSAdjacencySID = adj
		}
		msg.LSLANAdjacencySID = lslink.GetSRLANAdjacencySID(msg.ProtocolID)
		if msg.ProtocolID == base.BGP {
			if sid, err := lslink.GetPeerNodeSID(); err == nil {
				msg.PeerNodeSID = sid
			}
			if sid, err := lslink.GetPeerAdjSID(); err == nil {
				msg.PeerAdjSID = sid
			}
			if sid, err := lslink.GetPeerSetSID(); err == nil {
				msg.PeerSetSID = sid
			}
		}
		msg.OpaqueLinkAttribute = lslink.GetOpaqueLinkAttribute()
		msg.UnknownBGPLSTLVs = collectUnknownBGPLSTLVs(lslink.LS, func(typ uint16) bool {
			return isModeledLinkTLV(typ, msg.ProtocolID)
		})
	}
}

// isModeledLinkTLV mirrors the path-attribute fields populated by populateLSLinkAttributes.
func isModeledLinkTLV(typ uint16, protocol base.ProtoID) bool {
	switch typ {
	case 258, 267, 1028, 1029, 1030, 1031,
		1088, 1089, 1090, 1091, 1092, 1093, 1094, 1095, 1096, 1097, 1098, 1099,
		1106, 1114, 1115, 1116, 1117, 1118, 1119, 1120, 1122, 1251:
		return true
	case 1101, 1102, 1103:
		return protocol == base.BGP
	case 1100:
		return protocol == base.ISISL1 || protocol == base.ISISL2 ||
			protocol == base.OSPFv2 || protocol == base.OSPFv3
	case 1107:
		return protocol == base.ISISL1 || protocol == base.ISISL2
	case 1108:
		return protocol == base.OSPFv3
	default:
		return false
	}
}
