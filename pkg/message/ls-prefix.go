package message

import (
	"fmt"
	"net"

	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

func (p *producer) lsPrefix(prfx *base.PrefixNLRI, nextHop string, op int, ph *bmp.PerPeerHeader, update *bgp.Update, ipv4 bool) (*LSPrefix, error) {
	var operation string
	switch op {
	case 0:
		operation = "add"
	case 1:
		operation = "del"
	default:
		return nil, fmt.Errorf("unknown operation %d", op)
	}
	msg := LSPrefix{
		Action:     operation,
		RouterHash: ph.Identity.RouterHash,
		RouterIP:   ph.Identity.RouterIP,
		PeerType:   uint8(ph.PeerType),
		PeerHash:   ph.GetPeerHash(),
		PeerASN:    ph.PeerAS,
		LocalASN:   ph.Identity.LocalASN,
		Timestamp:  ph.GetPeerTimestamp(),
		DomainID:   prfx.GetIdentifier(),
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
	msg.ProtocolID = prfx.ProtocolID
	msg.Protocol = prfx.GetPrefixProtocolID()
	msg.LSID = prfx.GetPrefixLSID()
	msg.LocalNodeHash = prfx.LocalNodeHash
	msg.IGPRouterID = prfx.GetLocalIGPRouterID()
	msg.MTID = prfx.Prefix.GetPrefixMTID()
	route := prfx.Prefix.GetPrefixIPReachability(ipv4)
	if route == nil {
		return nil, fmt.Errorf("no IP reachability TLV for prefix NLRI (ipv4=%v)", ipv4)
	}
	msg.PrefixLen = int32(route.Length)
	pr := route.Prefix
	if !ipv4 {
		if ip := net.IP(pr).To16(); ip != nil {
			msg.Prefix = ip.String()
		}
	} else {
		if ip := net.IP(pr).To4(); ip != nil {
			msg.Prefix = ip.String()
		}
	}
	switch prfx.ProtocolID {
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
		msg.OSPFRouteType = prfx.Prefix.GetPrefixOSPFRouteType()
		msg.AreaID = prfx.LocalNode.GetOSPFAreaID()
	case base.Direct, base.Static, base.BGP, base.RSVPTE, base.SR:
		msg.AreaID = "0"
	default:
		msg.AreaID = "0"
	}
	lsprefix, err := update.GetBGPLSAttribute()
	if err == nil {
		// The router-ID TLV (RFC 9552 Section 5.3.1.4, TLV 1028/1029) is
		// chosen by which TLV is present, not by the prefix NLRI type.
		// Prefer IPv4, fall back to IPv6.
		msg.RouterID = lsprefix.GetLocalIPv4RouterID()
		if msg.RouterID == "" {
			msg.RouterID = lsprefix.GetLocalIPv6RouterID()
		}
		msg.PrefixMetric = lsprefix.GetPrefixMetric()
		msg.IGPRouteTag = lsprefix.GetPrefixIGPRouteTag()
		if f, err := lsprefix.GetPrefixIGPFlags(); err == nil {
			msg.IGPFlags = f
		}
		msg.IGPExtRouteTag = lsprefix.GetPrefixIGPExtRouteTag()
		msg.OSPFFwdAddr = lsprefix.GetPrefixOSPFForwardAddr()
		if s, err := lsprefix.GetPrefixAttrTLVs(prfx.ProtocolID); err == nil {
			msg.PrefixAttrTLVs = s
		}
		if fap, err := lsprefix.GetFlexAlgoPrefixMetric(); err == nil {
			msg.FlexAlgoPrefixMetric = fap
		}
		if loc, err := lsprefix.GetLSSRv6Locator(); err == nil {
			msg.SRv6Locator = loc
		}
		msg.OpaquePrefixAttribute = lsprefix.GetOpaquePrefixAttribute()
		msg.UnknownBGPLSTLVs = collectUnknownBGPLSTLVs(lsprefix.LS, isModeledPrefixTLV)
	}

	return &msg, nil
}

// isModeledPrefixTLV mirrors the path-attribute fields populated by lsPrefix.
func isModeledPrefixTLV(typ uint16) bool {
	switch typ {
	case 1028, 1029, 1044, 1152, 1153, 1154, 1155, 1156, 1157, 1158, 1159, 1162, 1170, 1171, 1174:
		return true
	default:
		return false
	}
}
