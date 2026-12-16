package message

import (
	"reflect"
	"strconv"

	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bgpls"
	"github.com/sbezverk/gobmp/pkg/flowspec"
	"github.com/sbezverk/gobmp/pkg/mup"
	"github.com/sbezverk/gobmp/pkg/pmsi"
	"github.com/sbezverk/gobmp/pkg/prefixsid"
	"github.com/sbezverk/gobmp/pkg/sr"
	"github.com/sbezverk/gobmp/pkg/srpolicy"
	"github.com/sbezverk/gobmp/pkg/srpolicycp"
	"github.com/sbezverk/gobmp/pkg/srv6"
	"github.com/sbezverk/tools/sort"
)

// PeerStateChange defines a message format sent to as a result of BMP Peer Up or Peer Down message
type PeerStateChange struct {
	Key             string         `json:"_key,omitempty"`
	ID              string         `json:"_id,omitempty"`
	Rev             string         `json:"_rev,omitempty"`
	Action          string         `json:"action,omitempty"` // Action can be "add" for peer up and "del" for peer down message
	Sequence        int            `json:"sequence,omitempty"`
	Hash            string         `json:"hash,omitempty"`
	RouterHash      string         `json:"router_hash,omitempty"`
	SpeakerIP       string         `json:"speaker_ip,omitempty"`   // remote address of the BMP TCP connection
	RouterName      string         `json:"router_name,omitempty"`  // sysName from the BMP Initiation message
	RouterDescr     string         `json:"router_descr,omitempty"` // sysDescr from the BMP Initiation message
	Name            string         `json:"name,omitempty"`
	RemoteBGPID     string         `json:"remote_bgp_id,omitempty"`
	RouterIP        string         `json:"router_ip,omitempty"`
	Timestamp       string         `json:"timestamp,omitempty"`
	RemoteASN       uint32         `json:"remote_asn,omitempty"`
	RemoteIP        string         `json:"remote_ip,omitempty"`
	PeerType        uint8          `json:"peer_type"`
	PeerRD          string         `json:"peer_rd,omitempty"`
	RemotePort      int            `json:"remote_port,omitempty"`
	LocalASN        uint32         `json:"local_asn,omitempty"`
	LocalIP         string         `json:"local_ip,omitempty"`
	LocalPort       int            `json:"local_port,omitempty"`
	LocalBGPID      string         `json:"local_bgp_id,omitempty"`
	InfoData        []byte         `json:"info_data,omitempty"`
	AdvCapabilities bgp.Capability `json:"adv_cap,omitempty"`
	RcvCapabilities bgp.Capability `json:"recv_cap,omitempty"`
	RemoteHolddown  int            `json:"remote_holddown,omitempty"`
	AdvHolddown     int            `json:"adv_holddown,omitempty"`
	BMPReason       int            `json:"bmp_reason,omitempty"`
	BMPErrorCode    int            `json:"bmp_error_code,omitempty"`
	BMPErrorSubCode int            `json:"bmp_error_sub_code,omitempty"`
	ErrorText       string         `json:"error_text,omitempty"`
	IsL3VPN         bool           `json:"is_l"`
	IsPrepolicy     bool           `json:"is_prepolicy"`
	IsIPv4          bool           `json:"is_ipv4"`
	TableName       string         `json:"table_name,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool `json:"is_adj_rib_out"`
	IsLocRIB         bool `json:"is_loc_rib"`
	IsLocRIBFiltered bool `json:"is_loc_rib_filtered"`
}

// UnicastPrefix defines a message format sent as a result of BMP Route Monitor message
// which carries BGP Update with original NLRI information.
type UnicastPrefix struct {
	Key              string              `json:"_key,omitempty"`
	ID               string              `json:"_id,omitempty"`
	Rev              string              `json:"_rev,omitempty"`
	Action           string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence         int                 `json:"sequence,omitempty"`
	Hash             string              `json:"hash,omitempty"`
	RouterHash       string              `json:"router_hash,omitempty"`
	RouterIP         string              `json:"router_ip,omitempty"`
	BaseAttributes   *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash         string              `json:"peer_hash,omitempty"`
	RemoteBGPID      string              `json:"remote_bgp_id,omitempty"`
	PeerIP           string              `json:"peer_ip,omitempty"`
	PeerType         uint8               `json:"peer_type"`
	PeerASN          uint32              `json:"peer_asn,omitempty"`
	LocalASN         uint32              `json:"local_asn,omitempty"`
	Timestamp        string              `json:"timestamp,omitempty"`
	Prefix           string              `json:"prefix,omitempty"`
	PrefixLen        int32               `json:"prefix_len,omitempty"`
	IsIPv4           bool                `json:"is_ipv4"`
	OriginAS         uint32              `json:"origin_as,omitempty"`
	Nexthop          string              `json:"nexthop,omitempty"`
	IsNexthopIPv4    bool                `json:"is_nexthop_ipv4"`
	PathID           uint32              `json:"path_id,omitempty"`
	Labels           []uint32            `json:"labels,omitempty"`
	Color            *uint32             `json:"color,omitempty"`             // RFC 9723 BGP Colored Prefix Routing (CPR) for SRv6
	OriginValidation *string             `json:"origin_validation,omitempty"` // RFC 8097 RPKI Origin Validation State
	// Will be removed from the root of the message on September 16, 2027 in favor of PrefixSID within BGP Base Attributes.
	PrefixSID *prefixsid.PSid `json:"prefix_sid,omitempty"`
	IsEOR     bool            `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool         `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool         `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool         `json:"is_adj_rib_out"`
	IsLocRIB         bool         `json:"is_loc_rib"`
	IsLocRIBFiltered bool         `json:"is_loc_rib_filtered"`
	TableName        string       `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	AFI              uint16       `json:"afi,omitempty"`
	SAFI             uint8        `json:"safi,omitempty"`
	LocalRouteRole   *bgp.BGPRole `json:"local_route_role,omitempty"`
	PeerRouteRole    *bgp.BGPRole `json:"peer_route_role,omitempty"`
}

func (u *UnicastPrefix) Equal(ou *UnicastPrefix) (bool, []string) {
	if u == nil {
		return ou == nil, nil
	}
	if ou == nil {
		return false, nil
	}
	equal := true
	diffs := make([]string, 0)
	if u.RouterIP != ou.RouterIP {
		equal = false
		diffs = append(diffs, "router_ip mismatch: "+u.RouterIP+" and "+ou.RouterIP)
	}
	if u.BaseAttributes != nil {
		if ou.BaseAttributes == nil {
			equal = false
			diffs = append(diffs, "bgp base attributes mismatch expected BGP BaseAttribute object is not nil, but received object is nil")
		} else {
			if eq, df := u.BaseAttributes.Equal(ou.BaseAttributes); !eq {
				equal = false
				diffs = append(diffs, df...)
			}
		}
	} else {
		if ou.BaseAttributes != nil {
			equal = false
			diffs = append(diffs, "bgp base attributes mismatch expected BGP BaseAttribute object is nil, but received object is not nil")
		}
	}
	if u.PeerIP != ou.PeerIP {
		equal = false
		diffs = append(diffs, "peer_ip mismatch: "+u.PeerIP+" and "+ou.PeerIP)
	}
	if u.PeerType != ou.PeerType {
		equal = false
		diffs = append(diffs, "peer_type mismatch: "+strconv.Itoa(int(u.PeerType))+" and "+strconv.Itoa(int(ou.PeerType)))
	}
	if u.PeerASN != ou.PeerASN {
		equal = false
		diffs = append(diffs, "peer_asn mismatch: "+strconv.Itoa(int(u.PeerASN))+" and "+strconv.Itoa(int(ou.PeerASN)))
	}
	if u.LocalASN != ou.LocalASN {
		equal = false
		diffs = append(diffs, "local_asn mismatch: "+strconv.Itoa(int(u.LocalASN))+" and "+strconv.Itoa(int(ou.LocalASN)))
	}
	if u.Prefix != ou.Prefix {
		equal = false
		diffs = append(diffs, "prefix mismatch: "+u.Prefix+" and "+ou.Prefix)
	}
	if u.PrefixLen != ou.PrefixLen {
		equal = false
		diffs = append(diffs, "prefix len mismatch: "+strconv.Itoa(int(u.PrefixLen))+" and "+strconv.Itoa(int(ou.PrefixLen)))
	}
	if u.IsIPv4 != ou.IsIPv4 {
		equal = false
		diffs = append(diffs, "is_ipv4 mismatch: "+strconv.FormatBool(u.IsIPv4)+" and "+strconv.FormatBool(ou.IsIPv4))
	}
	if u.OriginAS != ou.OriginAS {
		equal = false
		diffs = append(diffs, "origin_as mismatch: "+strconv.Itoa(int(u.OriginAS))+" and "+strconv.Itoa(int(ou.OriginAS)))
	}
	if u.Nexthop != ou.Nexthop {
		equal = false
		diffs = append(diffs, "nexthop mismatch: "+u.Nexthop+" and "+ou.Nexthop)
	}
	if u.IsNexthopIPv4 != ou.IsNexthopIPv4 {
		equal = false
		diffs = append(diffs, "is_nexthop_ipv4 mismatch: "+strconv.FormatBool(u.IsNexthopIPv4)+" and "+strconv.FormatBool(ou.IsNexthopIPv4))
	}
	if u.PathID != ou.PathID {
		equal = false
		diffs = append(diffs, "path_id mismatch: "+strconv.FormatUint(uint64(u.PathID), 10)+" and "+strconv.FormatUint(uint64(ou.PathID), 10))
	}
	if !reflect.DeepEqual(sort.SortMergeComparableSlice(u.Labels), sort.SortMergeComparableSlice(ou.Labels)) {
		equal = false
		diffs = append(diffs, "labels mismatch")
	}
	// Check if Color fields differ: either one is nil and the other isn't, or both are set but different
	if (u.Color == nil) != (ou.Color == nil) {
		equal = false
		diffs = append(diffs, "color mismatch")
	} else if u.Color != nil && *u.Color != *ou.Color {
		equal = false
		diffs = append(diffs, "color mismatch")
	}
	if (u.OriginValidation == nil) != (ou.OriginValidation == nil) ||
		(u.OriginValidation != nil && *u.OriginValidation != *ou.OriginValidation) {
		equal = false
		diffs = append(diffs, "origin_validation mismatch")
	}
	if u.PrefixSID != nil || ou.PrefixSID != nil {
		if eq, df := u.PrefixSID.Equal(ou.PrefixSID); !eq {
			equal = false
			diffs = append(diffs, df...)
		}
	}
	if u.IsAdjRIBInPost != ou.IsAdjRIBInPost {
		equal = false
		diffs = append(diffs, "is_adj_rib_in_post_policy mismatch: "+strconv.FormatBool(u.IsAdjRIBInPost)+" and "+strconv.FormatBool(ou.IsAdjRIBInPost))
	}
	if u.IsAdjRIBOutPost != ou.IsAdjRIBOutPost {
		equal = false
		diffs = append(diffs, "is_adj_rib_out_post_policy mismatch: "+strconv.FormatBool(u.IsAdjRIBOutPost)+" and "+strconv.FormatBool(ou.IsAdjRIBOutPost))
	}
	if u.IsAdjRIBOut != ou.IsAdjRIBOut {
		equal = false
		diffs = append(diffs, "is_adj_rib_out mismatch: "+strconv.FormatBool(u.IsAdjRIBOut)+" and "+strconv.FormatBool(ou.IsAdjRIBOut))
	}
	if u.IsLocRIB != ou.IsLocRIB {
		equal = false
		diffs = append(diffs, "is_loc_rib mismatch: "+strconv.FormatBool(u.IsLocRIB)+" and "+strconv.FormatBool(ou.IsLocRIB))
	}
	if u.IsLocRIBFiltered != ou.IsLocRIBFiltered {
		equal = false
		diffs = append(diffs, "is_loc_rib_filtered mismatch: "+strconv.FormatBool(u.IsLocRIBFiltered)+" and "+strconv.FormatBool(ou.IsLocRIBFiltered))
	}
	if u.TableName != ou.TableName {
		equal = false
		diffs = append(diffs, "table_name mismatch: "+u.TableName+" and "+ou.TableName)
	}
	if (u.LocalRouteRole == nil) != (ou.LocalRouteRole == nil) {
		equal = false
		diffs = append(diffs, "local_route_role mismatch")
	} else if u.LocalRouteRole != nil && ou.LocalRouteRole != nil && !u.LocalRouteRole.IsEqual(*ou.LocalRouteRole) {
		equal = false
		diffs = append(diffs, "local_route_role mismatch")
	}
	if (u.PeerRouteRole == nil) != (ou.PeerRouteRole == nil) {
		equal = false
		diffs = append(diffs, "peer_route_role mismatch")
	} else if u.PeerRouteRole != nil && ou.PeerRouteRole != nil && !u.PeerRouteRole.IsEqual(*ou.PeerRouteRole) {
		equal = false
		diffs = append(diffs, "peer_route_role mismatch")
	}

	return equal, diffs
}

// UnknownBGPLSTLV holds a BGP-LS path attribute TLV without a dedicated event mapping.
type UnknownBGPLSTLV struct {
	Type     uint16 `json:"type"`
	ValueHex string `json:"value_hex"`
}

// LSNode defines a structure of LS Node message
type LSNode struct {
	Key                 string                          `json:"_key,omitempty"`
	ID                  string                          `json:"_id,omitempty"`
	Rev                 string                          `json:"_rev,omitempty"`
	Action              string                          `json:"action,omitempty"` // Action can be "add" or "del"
	PathID              uint32                          `json:"path_id,omitempty"`
	Sequence            int                             `json:"sequence,omitempty"`
	Hash                string                          `json:"hash,omitempty"`
	RouterHash          string                          `json:"router_hash,omitempty"`
	DomainID            int64                           `json:"domain_id"`
	RouterIP            string                          `json:"router_ip,omitempty"`
	PeerHash            string                          `json:"peer_hash,omitempty"`
	PeerIP              string                          `json:"peer_ip,omitempty"`
	PeerType            uint8                           `json:"peer_type"`
	PeerASN             uint32                          `json:"peer_asn,omitempty"`
	LocalASN            uint32                          `json:"local_asn,omitempty"`
	Timestamp           string                          `json:"timestamp,omitempty"`
	IGPRouterID         string                          `json:"igp_router_id,omitempty"`
	RouterID            string                          `json:"router_id,omitempty"`
	LocalIPv4RouterID   string                          `json:"local_ipv4_router_id,omitempty"`
	LocalIPv6RouterID   string                          `json:"local_ipv6_router_id,omitempty"`
	ASN                 uint32                          `json:"asn,omitempty"`
	LSID                uint32                          `json:"ls_id,omitempty"`
	MTID                []*base.MultiTopologyIdentifier `json:"mt_id_tlv,omitempty"`
	AreaID              string                          `json:"area_id"`
	ISISAreaIDs         []string                        `json:"isis_area_ids,omitempty"` // RFC 9552 §5.3.1.2 TLV 1027, hex-encoded area addresses
	Protocol            string                          `json:"protocol,omitempty"`
	ProtocolID          base.ProtoID                    `json:"protocol_id,omitempty"`
	NodeFlags           *bgpls.NodeAttrFlags            `json:"node_flags,omitempty"`
	Name                string                          `json:"name,omitempty"`
	SRCapabilities      *sr.Capability                  `json:"ls_sr_capabilities,omitempty"`
	SRAlgorithm         []int                           `json:"sr_algorithm,omitempty"`
	SRLocalBlock        *sr.LocalBlock                  `json:"sr_local_block,omitempty"`
	SRMSPreference      *uint8                          `json:"srms_preference,omitempty"`
	SRv6CapabilitiesTLV *srv6.CapabilityTLV             `json:"srv6_capabilities_tlv,omitempty"`
	NodeMSD             []*base.MSDTV                   `json:"node_msd,omitempty"`
	SBFDDiscriminators  []uint32                        `json:"sbfd_discriminators,omitempty"`
	FlexAlgoDefinition  []*bgpls.FlexAlgoDefinition     `json:"flex_algo_definition,omitempty"`
	OpaqueNodeAttribute []string                        `json:"opaque_node_attribute,omitempty"` // RFC 9552 §5.3.1.5 TLV 1025, hex-encoded raw values
	UnknownBGPLSTLVs    []UnknownBGPLSTLV               `json:"unknown_bgp_ls_tlvs,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// LSLink defines a structure of LS link message
type LSLink struct {
	Key                   string                        `json:"_key,omitempty"`
	ID                    string                        `json:"_id,omitempty"`
	Rev                   string                        `json:"_rev,omitempty"`
	Action                string                        `json:"action,omitempty"`
	Sequence              int                           `json:"sequence,omitempty"`
	Hash                  string                        `json:"hash,omitempty"`
	RouterHash            string                        `json:"router_hash,omitempty"`
	RouterIP              string                        `json:"router_ip,omitempty"`
	DomainID              int64                         `json:"domain_id"`
	PeerHash              string                        `json:"peer_hash,omitempty"`
	PeerIP                string                        `json:"peer_ip,omitempty"`
	PeerType              uint8                         `json:"peer_type"`
	PeerASN               uint32                        `json:"peer_asn,omitempty"`
	LocalASN              uint32                        `json:"local_asn,omitempty"`
	Timestamp             string                        `json:"timestamp,omitempty"`
	IGPRouterID           string                        `json:"igp_router_id,omitempty"`
	RouterID              string                        `json:"router_id,omitempty"`
	LocalIPv4RouterID     string                        `json:"local_ipv4_router_id,omitempty"`
	LocalIPv6RouterID     string                        `json:"local_ipv6_router_id,omitempty"`
	LSID                  uint32                        `json:"ls_id,omitempty"`
	Protocol              string                        `json:"protocol,omitempty"`
	ProtocolID            base.ProtoID                  `json:"protocol_id,omitempty"`
	AreaID                string                        `json:"area_id"`
	Nexthop               string                        `json:"nexthop,omitempty"`
	MTID                  *base.MultiTopologyIdentifier `json:"mt_id_tlv,omitempty"`
	LocalLinkID           uint32                        `json:"local_link_id,omitempty"`
	RemoteLinkID          uint32                        `json:"remote_link_id,omitempty"`
	LocalLinkIP           string                        `json:"local_link_ip,omitempty"`
	RemoteLinkIP          string                        `json:"remote_link_ip,omitempty"`
	LocalLinkIPv4         string                        `json:"local_link_ipv4,omitempty"`  // Retains the local IPv4 link endpoint
	LocalLinkIPv6         string                        `json:"local_link_ipv6,omitempty"`  // Retains the local IPv6 link endpoint
	RemoteLinkIPv4        string                        `json:"remote_link_ipv4,omitempty"` // Retains the remote IPv4 link endpoint
	RemoteLinkIPv6        string                        `json:"remote_link_ipv6,omitempty"` // Retains the remote IPv6 link endpoint
	PathID                uint32                        `json:"path_id,omitempty"`          // Preserves RFC 7911 identity for parallel BGP-LS paths
	IGPMetric             uint32                        `json:"igp_metric,omitempty"`
	AdminGroup            uint32                        `json:"admin_group,omitempty"`
	MaxLinkBW             uint32                        `json:"max_link_bw,omitempty"`
	MaxResvBW             uint32                        `json:"max_resv_bw,omitempty"`
	UnResvBW              []uint32                      `json:"unresv_bw,omitempty"`
	MaxLinkBWKbps         uint64                        `json:"max_link_bw_kbps,omitempty"`
	MaxResvBWKbps         uint64                        `json:"max_resv_bw_kbps,omitempty"`
	UnResvBWKbps          []uint64                      `json:"unresv_bw_kbps,omitempty"`
	TEDefaultMetric       uint32                        `json:"te_default_metric,omitempty"`
	LinkProtection        uint16                        `json:"link_protection,omitempty"`
	MPLSProtoMask         uint8                         `json:"mpls_proto_mask,omitempty"`
	SRLG                  []uint32                      `json:"srlg,omitempty"`
	LinkName              string                        `json:"link_name,omitempty"`
	RemoteNodeHash        string                        `json:"remote_node_hash,omitempty"`
	LocalNodeHash         string                        `json:"local_node_hash,omitempty"`
	RemoteIGPRouterID     string                        `json:"remote_igp_router_id,omitempty"`
	RemoteRouterID        string                        `json:"remote_router_id,omitempty"`
	RemoteIPv4RouterID    string                        `json:"remote_ipv4_router_id,omitempty"`
	RemoteIPv6RouterID    string                        `json:"remote_ipv6_router_id,omitempty"`
	LocalNodeASN          uint32                        `json:"local_node_asn,omitempty"`
	RemoteNodeASN         uint32                        `json:"remote_node_asn,omitempty"`
	RemoteASN             uint32                        `json:"remote_asn,omitempty"`                      // Neighboring AS from Inter-AS Link Descriptor TLV 270
	IsInterAS             bool                          `json:"is_inter_as,omitempty"`                     // Marks a draft-44 Inter-AS half-link
	InterASDomainKey      *base.InterASDomainKey        `json:"inter_as_domain_key,omitempty"`             // Uses the draft-44 (ASN, BGP-LS Instance-ID) tuple
	InterASDescriptors    []base.TLV                    `json:"inter_as_link_descriptors,omitempty"`       // Preserves duplicate descriptors in canonical order
	InterASLocalNodeTLVs  []base.TLV                    `json:"inter_as_local_node_descriptors,omitempty"` // Preserves opaque local-node sub-TLVs in canonical order
	LocalASBRIPv4         string                        `json:"local_asbr_ipv4,omitempty"`                 // Local ASBR IPv4 Router-ID
	LocalASBRIPv6         string                        `json:"local_asbr_ipv6,omitempty"`                 // Local ASBR IPv6 Router-ID
	RemoteASBRIPv4        string                        `json:"remote_asbr_ipv4,omitempty"`                // Neighboring ASBR IPv4 Router-ID
	RemoteASBRIPv6        string                        `json:"remote_asbr_ipv6,omitempty"`                // Neighboring ASBR IPv6 Router-ID
	BGPRouterID           string                        `json:"bgp_router_id,omitempty"`                   // Local Node Descriptor's TLV 516
	BGPRemoteRouterID     string                        `json:"bgp_remote_router_id,omitempty"`            // Remote Node Descriptor's TLV 516
	MemberAS              uint32                        `json:"member_as,omitempty"`                       // Node Descriptor's TLV 517
	PeerNodeSID           *sr.PeerSID                   `json:"peer_node_sid,omitempty"`
	PeerAdjSID            *sr.PeerSID                   `json:"peer_adj_sid,omitempty"`
	PeerSetSID            *sr.PeerSID                   `json:"peer_set_sid,omitempty"`
	SRv6BGPPeerNodeSID    *srv6.BGPPeerNodeSID          `json:"srv6_bgp_peer_node_sid,omitempty"`
	SRv6ENDXSID           []*srv6.EndXSIDTLV            `json:"srv6_endx_sid,omitempty"`
	LSAdjacencySID        []*sr.AdjacencySIDTLV         `json:"ls_adjacency_sid,omitempty"`
	SRv6LANEndXSID        []*srv6.LANEndXSIDTLV         `json:"srv6_lan_endx_sid,omitempty"`
	LSLANAdjacencySID     []*sr.LANAdjacencySIDTLV      `json:"ls_lan_adjacency_sid,omitempty"`
	LinkMSD               []*base.MSDTV                 `json:"link_msd,omitempty"`
	AppSpecLinkAttr       []*bgpls.AppSpecLinkAttr      `json:"app_spec_link_attr,omitempty"`
	UnidirLinkDelay       uint32                        `json:"unidir_link_delay,omitempty"`
	UnidirLinkDelayMinMax []uint32                      `json:"unidir_link_delay_min_max,omitempty"`
	UnidirDelayVariation  uint32                        `json:"unidir_delay_variation,omitempty"`
	UnidirPacketLoss      uint32                        `json:"unidir_packet_loss,omitempty"`
	UnidirResidualBW      uint32                        `json:"unidir_residual_bw,omitempty"`
	UnidirAvailableBW     uint32                        `json:"unidir_available_bw,omitempty"`
	UnidirBWUtilization   uint32                        `json:"unidir_bw_utilization,omitempty"`
	// A nil bandwidth means there was no valid TLV. A pointer to zero preserves a reported zero.
	UnidirResidualBWKbps    *uint64           `json:"unidir_residual_bw_kbps,omitempty"`
	UnidirAvailableBWKbps   *uint64           `json:"unidir_available_bw_kbps,omitempty"`
	UnidirBWUtilizationKbps *uint64           `json:"unidir_bw_utilization_kbps,omitempty"`
	OpaqueLinkAttribute     []string          `json:"opaque_link_attribute,omitempty"` // RFC 9552 §5.3.2.6 TLV 1097, hex-encoded raw values
	UnknownBGPLSTLVs        []UnknownBGPLSTLV `json:"unknown_bgp_ls_tlvs,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// MulticastPrefix defines a message format sent as a result of BMP Route Monitor message
// which carries BGP Update with multicast NLRI information.
type MulticastPrefix struct {
	Key            string              `json:"_key,omitempty"`
	ID             string              `json:"_id,omitempty"`
	Rev            string              `json:"_rev,omitempty"`
	Action         string              `json:"action,omitempty"`
	Sequence       int                 `json:"sequence,omitempty"`
	Hash           string              `json:"hash,omitempty"`
	RouterHash     string              `json:"router_hash,omitempty"`
	RouterIP       string              `json:"router_ip,omitempty"`
	BaseAttributes *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash       string              `json:"peer_hash,omitempty"`
	PeerIP         string              `json:"peer_ip,omitempty"`
	PeerType       uint8               `json:"peer_type"`
	PeerASN        uint32              `json:"peer_asn,omitempty"`
	LocalASN       uint32              `json:"local_asn,omitempty"`
	Timestamp      string              `json:"timestamp,omitempty"`
	Prefix         string              `json:"prefix,omitempty"`
	PrefixLen      int32               `json:"prefix_len,omitempty"`
	IsIPv4         bool                `json:"is_ipv4"`
	OriginAS       uint32              `json:"origin_as,omitempty"`
	Nexthop        string              `json:"nexthop,omitempty"`
	IsNexthopIPv4  bool                `json:"is_nexthop_ipv4"`
	PathID         uint32              `json:"path_id,omitempty"`
	IsEOR          bool                `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// MCASTVPNPrefix defines the structure of MCAST-VPN message (AFI 1/2, SAFI 5)
// Supports all 7 route types as defined in RFC 6514
type MCASTVPNPrefix struct {
	Key             string              `json:"_key,omitempty"`
	ID              string              `json:"_id,omitempty"`
	Rev             string              `json:"_rev,omitempty"`
	Action          string              `json:"action,omitempty"`
	Sequence        int                 `json:"sequence,omitempty"`
	Hash            string              `json:"hash,omitempty"`
	RouterHash      string              `json:"router_hash,omitempty"`
	RouterIP        string              `json:"router_ip,omitempty"`
	BaseAttributes  *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash        string              `json:"peer_hash,omitempty"`
	PeerIP          string              `json:"peer_ip,omitempty"`
	PeerType        uint8               `json:"peer_type"`
	PeerASN         uint32              `json:"peer_asn,omitempty"`
	LocalASN        uint32              `json:"local_asn,omitempty"`
	Timestamp       string              `json:"timestamp,omitempty"`
	RouteType       uint8               `json:"route_type"`
	RD              string              `json:"rd,omitempty"`
	OriginatorIP    string              `json:"originator_ip,omitempty"`
	MulticastSource string              `json:"multicast_source,omitempty"`
	MulticastGroup  string              `json:"multicast_group,omitempty"`
	SourceAS        uint32              `json:"source_as,omitempty"`
	RouteKey        string              `json:"route_key,omitempty"`
	Nexthop         string              `json:"nexthop,omitempty"`
	IsIPv4          bool                `json:"is_ipv4"`
	IsNexthopIPv4   bool                `json:"is_nexthop_ipv4"`
	IsEOR           bool                `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// MVPNPrefix defines structure for Multicast VPN (SAFI 129)
// Reuses MCASTVPNPrefix structure (same RFC 6514 format)
type MVPNPrefix = MCASTVPNPrefix

// RTCPrefix defines the structure of Route Target Constraint message (AFI 1/2, SAFI 132)
type RTCPrefix struct {
	Key               string              `json:"_key,omitempty"`
	ID                string              `json:"_id,omitempty"`
	Rev               string              `json:"_rev,omitempty"`
	Action            string              `json:"action,omitempty"`
	Sequence          int                 `json:"sequence,omitempty"`
	Hash              string              `json:"hash,omitempty"`
	RouterHash        string              `json:"router_hash,omitempty"`
	RouterIP          string              `json:"router_ip,omitempty"`
	BaseAttributes    *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash          string              `json:"peer_hash,omitempty"`
	PeerIP            string              `json:"peer_ip,omitempty"`
	PeerType          uint8               `json:"peer_type"`
	PeerASN           uint32              `json:"peer_asn,omitempty"`
	LocalASN          uint32              `json:"local_asn,omitempty"`
	Timestamp         string              `json:"timestamp,omitempty"`
	Length            uint8               `json:"length,omitempty"` // Total prefix bits, including the 32-bit Origin AS (RFC 4684 §4).
	OriginAS          uint32              `json:"origin_as,omitempty"`
	RouteTarget       string              `json:"route_target,omitempty"`
	RouteTargetPrefix string              `json:"route_target_prefix,omitempty"` // Canonical hex RT bytes; RT prefix bits are Length - 32.
	IsIPv4            bool                `json:"is_ipv4"`
	IsEOR             bool                `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// MUPPrefix defines the structure of BGP-MUP message (AFI 1/2, SAFI 85)
// as defined in draft-ietf-bess-mup-safi-01.
// Which of the route type specific fields are set depends on RouteType.
type MUPPrefix struct {
	Key             string              `json:"_key,omitempty"`
	ID              string              `json:"_id,omitempty"`
	Rev             string              `json:"_rev,omitempty"`
	Action          string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence        int                 `json:"sequence,omitempty"`
	Hash            string              `json:"hash,omitempty"`
	RouterHash      string              `json:"router_hash,omitempty"`
	RouterIP        string              `json:"router_ip,omitempty"`
	BaseAttributes  *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash        string              `json:"peer_hash,omitempty"`
	RemoteBGPID     string              `json:"remote_bgp_id,omitempty"`
	PeerIP          string              `json:"peer_ip,omitempty"`
	PeerType        uint8               `json:"peer_type"`
	PeerASN         uint32              `json:"peer_asn,omitempty"`
	LocalASN        uint32              `json:"local_asn,omitempty"`
	Timestamp       string              `json:"timestamp,omitempty"`
	IsIPv4          bool                `json:"is_ipv4"`
	OriginAS        uint32              `json:"origin_as,omitempty"`
	Nexthop         string              `json:"nexthop,omitempty"`
	IsNexthopIPv4   bool                `json:"is_nexthop_ipv4"`
	VPNRD           string              `json:"vpn_rd,omitempty"`
	VPNRDType       uint16              `json:"vpn_rd_type"`
	PathID          uint32              `json:"path_id,omitempty"`
	ArchType        uint8               `json:"arch_type"`
	RouteType       uint16              `json:"route_type"`
	Prefix          string              `json:"prefix,omitempty"`
	PrefixLen       uint8               `json:"prefix_len"`
	Address         string              `json:"address,omitempty"`
	EndpointAddress string              `json:"endpoint_address,omitempty"`
	EndpointLen     uint8               `json:"endpoint_len,omitempty"`
	SourceAddress   string              `json:"source_address,omitempty"`
	// TEID and QFI are pointers so that a route type without the field, and
	// a Type 2 ST route whose Endpoint Length carries no TEID, publish no
	// value at all instead of a 0. QFI 0 is a real value and must survive.
	TEID *uint32    `json:"teid,omitempty"`
	QFI  *uint8     `json:"qfi,omitempty"`
	TLVs []*mup.TLV `json:"tlvs,omitempty"`
	// Will be removed from the root of the message on September 16, 2027 in favor of PrefixSID within BGP Base Attributes.
	PrefixSID *prefixsid.PSid `json:"prefix_sid,omitempty"`
	IsEOR     bool            `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	AFI              uint16 `json:"afi,omitempty"`
	SAFI             uint8  `json:"safi,omitempty"`
}

// L3VPNPrefix defines the structure of Layer 3 VPN message
type L3VPNPrefix struct {
	Key              string              `json:"_key,omitempty"`
	ID               string              `json:"_id,omitempty"`
	Rev              string              `json:"_rev,omitempty"`
	Action           string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence         int                 `json:"sequence,omitempty"`
	Hash             string              `json:"hash,omitempty"`
	RouterHash       string              `json:"router_hash,omitempty"`
	RouterIP         string              `json:"router_ip,omitempty"`
	BaseAttributes   *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash         string              `json:"peer_hash,omitempty"`
	RemoteBGPID      string              `json:"remote_bgp_id,omitempty"`
	PeerIP           string              `json:"peer_ip,omitempty"`
	PeerType         uint8               `json:"peer_type"`
	PeerASN          uint32              `json:"peer_asn,omitempty"`
	LocalASN         uint32              `json:"local_asn,omitempty"`
	Timestamp        string              `json:"timestamp,omitempty"`
	Prefix           string              `json:"prefix,omitempty"`
	PrefixLen        int32               `json:"prefix_len,omitempty"`
	IsIPv4           bool                `json:"is_ipv4"`
	OriginAS         uint32              `json:"origin_as,omitempty"`
	Nexthop          string              `json:"nexthop,omitempty"`
	ClusterList      string              `json:"cluster_list,omitempty"`
	IsNexthopIPv4    bool                `json:"is_nexthop_ipv4"`
	PathID           uint32              `json:"path_id,omitempty"`
	Labels           []uint32            `json:"labels,omitempty"`
	OriginValidation *string             `json:"origin_validation,omitempty"` // RFC 8097 RPKI Origin Validation State
	VPNRD            string              `json:"vpn_rd,omitempty"`
	VPNRDType        uint16              `json:"vpn_rd_type"`
	// Will be removed from the root of the message on September 16, 2027 in favor of PrefixSID within BGP Base Attributes.
	PrefixSID *prefixsid.PSid `json:"prefix_sid,omitempty"`
	IsEOR     bool            `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool         `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool         `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool         `json:"is_adj_rib_out"`
	IsLocRIB         bool         `json:"is_loc_rib"`
	IsLocRIBFiltered bool         `json:"is_loc_rib_filtered"`
	TableName        string       `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	AFI              uint16       `json:"afi,omitempty"`
	SAFI             uint8        `json:"safi,omitempty"`
	LocalRouteRole   *bgp.BGPRole `json:"local_route_role,omitempty"`
	PeerRouteRole    *bgp.BGPRole `json:"peer_route_role,omitempty"`
}

// LSPrefix defines a structure of LS Prefix message
type LSPrefix struct {
	Key                   string                        `json:"_key,omitempty"`
	ID                    string                        `json:"_id,omitempty"`
	Rev                   string                        `json:"_rev,omitempty"`
	Action                string                        `json:"action,omitempty"`
	PathID                uint32                        `json:"path_id,omitempty"`
	Sequence              int                           `json:"sequence,omitempty"`
	Hash                  string                        `json:"hash,omitempty"`
	RouterHash            string                        `json:"router_hash,omitempty"`
	RouterIP              string                        `json:"router_ip,omitempty"`
	DomainID              int64                         `json:"domain_id"`
	PeerHash              string                        `json:"peer_hash,omitempty"`
	PeerIP                string                        `json:"peer_ip,omitempty"`
	PeerType              uint8                         `json:"peer_type"`
	PeerASN               uint32                        `json:"peer_asn,omitempty"`
	LocalASN              uint32                        `json:"local_asn,omitempty"`
	Timestamp             string                        `json:"timestamp,omitempty"`
	IGPRouterID           string                        `json:"igp_router_id,omitempty"`
	RouterID              string                        `json:"router_id,omitempty"`
	LSID                  uint32                        `json:"ls_id,omitempty"`
	ProtocolID            base.ProtoID                  `json:"protocol_id,omitempty"`
	Protocol              string                        `json:"protocol,omitempty"`
	AreaID                string                        `json:"area_id"`
	Nexthop               string                        `json:"nexthop,omitempty"`
	LocalNodeHash         string                        `json:"local_node_hash,omitempty"`
	MTID                  *base.MultiTopologyIdentifier `json:"mt_id_tlv,omitempty"`
	OSPFRouteType         uint8                         `json:"ospf_route_type,omitempty"`
	IGPFlags              *bgpls.IGPFlags               `json:"igp_flags,omitempty"`
	IGPRouteTag           []uint32                      `json:"route_tag,omitempty"`
	IGPExtRouteTag        []uint64                      `json:"ext_route_tag,omitempty"`
	OSPFFwdAddr           string                        `json:"ospf_fwd_addr,omitempty"`
	Prefix                string                        `json:"prefix,omitempty"`
	PrefixLen             int32                         `json:"prefix_len,omitempty"`
	PrefixMetric          uint32                        `json:"prefix_metric,omitempty"`
	PrefixAttrTLVs        *bgpls.PrefixAttrTLVs         `json:"prefix_attr_tlvs,omitempty"`
	FlexAlgoPrefixMetric  []*bgpls.FlexAlgoPrefixMetric `json:"flex_algo_prefix_metric,omitempty"`
	SRv6Locator           *srv6.LocatorTLV              `json:"srv6_locator,omitempty"`
	OpaquePrefixAttribute []string                      `json:"opaque_prefix_attribute,omitempty"` // RFC 9552 §5.3.3.6 TLV 1157, hex-encoded raw values
	UnknownBGPLSTLVs      []UnknownBGPLSTLV             `json:"unknown_bgp_ls_tlvs,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// LSSRv6SID defines a structure of LS SRv6 SID message
type LSSRv6SID struct {
	Key                  string                        `json:"_key,omitempty"`
	ID                   string                        `json:"_id,omitempty"`
	Rev                  string                        `json:"_rev,omitempty"`
	Action               string                        `json:"action,omitempty"`
	PathID               uint32                        `json:"path_id,omitempty"`
	Sequence             int                           `json:"sequence,omitempty"`
	Hash                 string                        `json:"hash,omitempty"`
	RouterHash           string                        `json:"router_hash,omitempty"`
	RouterIP             string                        `json:"router_ip,omitempty"`
	DomainID             int64                         `json:"domain_id"`
	PeerHash             string                        `json:"peer_hash,omitempty"`
	PeerIP               string                        `json:"peer_ip,omitempty"`
	PeerType             uint8                         `json:"peer_type"`
	PeerASN              uint32                        `json:"peer_asn,omitempty"`
	LocalASN             uint32                        `json:"local_asn,omitempty"`
	Timestamp            string                        `json:"timestamp,omitempty"`
	IGPRouterID          string                        `json:"igp_router_id,omitempty"`
	LocalNodeASN         uint32                        `json:"local_node_asn,omitempty"`
	RouterID             string                        `json:"router_id,omitempty"`
	LSID                 uint32                        `json:"ls_id,omitempty"`
	AreaID               string                        `json:"area_id,omitempty"`
	ProtocolID           base.ProtoID                  `json:"protocol_id,omitempty"`
	Protocol             string                        `json:"protocol,omitempty"`
	Nexthop              string                        `json:"nexthop,omitempty"`
	LocalNodeHash        string                        `json:"local_node_hash,omitempty"`
	MTID                 *base.MultiTopologyIdentifier `json:"mt_id_tlv,omitempty"`
	IGPFlags             uint8                         `json:"igp_flags"`
	IGPRouteTag          uint8                         `json:"route_tag,omitempty"`
	IGPExtRouteTag       uint8                         `json:"ext_route_tag,omitempty"`
	OSPFFwdAddr          string                        `json:"ospf_fwd_addr,omitempty"`
	IGPMetric            uint32                        `json:"igp_metric,omitempty"`
	Prefix               string                        `json:"prefix,omitempty"`
	PrefixLen            int32                         `json:"prefix_len,omitempty"`
	SRv6SID              string                        `json:"srv6_sid,omitempty"`
	SRv6EndpointBehavior *srv6.EndpointBehavior        `json:"srv6_endpoint_behavior,omitempty"`
	SRv6BGPPeerNodeSID   *srv6.BGPPeerNodeSID          `json:"srv6_bgp_peer_node_sid,omitempty"`
	SRv6SIDStructure     *srv6.SIDStructure            `json:"srv6_sid_structure,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// LSSrPolicyCandidatePath defines a structure of LS SR Policy Candidate Path message (BGP-LS NLRI rype 5)
// https://www.rfc-editor.org/info/rfc9857
type LSSrPolicyCandidatePath struct {
	Key               string                      `json:"_key,omitempty"`
	ID                string                      `json:"_id,omitempty"`
	Rev               string                      `json:"_rev,omitempty"`
	Action            string                      `json:"action,omitempty"`
	PathID            uint32                      `json:"path_id,omitempty"`
	Sequence          int                         `json:"sequence,omitempty"`
	Hash              string                      `json:"hash,omitempty"`
	RouterHash        string                      `json:"router_hash,omitempty"`
	RouterIP          string                      `json:"router_ip,omitempty"`
	DomainID          int64                       `json:"domain_id"`
	SAFI              uint8                       `json:"safi,omitempty"`
	PeerHash          string                      `json:"peer_hash,omitempty"`
	PeerIP            string                      `json:"peer_ip,omitempty"`
	PeerType          uint8                       `json:"peer_type"`
	PeerASN           uint32                      `json:"peer_asn,omitempty"`
	LocalASN          uint32                      `json:"local_asn,omitempty"`
	Timestamp         string                      `json:"timestamp,omitempty"`
	IGPRouterID       string                      `json:"igp_router_id,omitempty"`
	LocalNodeASN      uint32                      `json:"local_node_asn,omitempty"`
	LocalIPv4RouterID string                      `json:"local_ipv4_router_id,omitempty"`
	LocalIPv6RouterID string                      `json:"local_ipv6_router_id,omitempty"`
	LSID              uint32                      `json:"ls_id,omitempty"`
	AreaID            string                      `json:"area_id,omitempty"`
	ProtocolID        base.ProtoID                `json:"protocol_id,omitempty"`
	Protocol          string                      `json:"protocol,omitempty"`
	Nexthop           string                      `json:"nexthop,omitempty"`
	LocalNodeHash     string                      `json:"local_node_hash,omitempty"`
	IGPFlags          uint8                       `json:"igp_flags"`
	IGPRouteTag       uint8                       `json:"route_tag,omitempty"`
	IGPExtRouteTag    uint8                       `json:"ext_route_tag,omitempty"`
	OSPFFwdAddr       string                      `json:"ospf_fwd_addr,omitempty"`
	IGPMetric         uint32                      `json:"igp_metric,omitempty"`
	Prefix            string                      `json:"prefix,omitempty"`
	PrefixLen         int32                       `json:"prefix_len,omitempty"`
	Descriptor        *srpolicycp.SRPCPDescriptor `json:"descriptor,omitempty"`
	PolicyState       *bgpls.SRPolicyState        `json:"policy_state,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// LSOpaque defines the structure of a BGP-LS NLRI whose type gobmp does not
// decode. Per RFC 9552 §5.2, "An implementation MUST handle unknown
// Link-State NLRI types as opaque objects and MUST preserve and propagate
// them", so the NLRI is published with its raw value instead of dropped.
type LSOpaque struct {
	Action     string `json:"action,omitempty"`
	PathID     uint32 `json:"path_id,omitempty"`
	RouterHash string `json:"router_hash,omitempty"`
	RouterIP   string `json:"router_ip,omitempty"`
	PeerHash   string `json:"peer_hash,omitempty"`
	PeerIP     string `json:"peer_ip,omitempty"`
	PeerType   uint8  `json:"peer_type"`
	PeerASN    uint32 `json:"peer_asn,omitempty"`
	LocalASN   uint32 `json:"local_asn,omitempty"`
	Timestamp  string `json:"timestamp,omitempty"`
	Nexthop    string `json:"nexthop,omitempty"`
	// SAFI is the BGP-LS SAFI the NLRI was carried under (71, 72 or 80).
	SAFI     uint8  `json:"safi"`
	NLRIType uint16 `json:"nlri_type"`
	// NLRI is the hex-encoded NLRI value, excluding the 4-byte Type/Length header.
	NLRI string `json:"nlri"`
	// RDRaw is the eight wire bytes of the SAFI 72 RD in lowercase hex (RFC 9552 §5.2).
	RDRaw string `json:"route_distinguisher_raw,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	// RD is the BGP-LS-VPN Route Distinguisher (RFC 9552 §5.2); set only
	// for NLRI carried under AFI 16388 / SAFI 72, otherwise omitted.
	RD string `json:"route_distinguisher,omitempty"`
}

// EVPNPrefix defines the structure of EVPN message
type EVPNPrefix struct {
	Key            string              `json:"_key,omitempty"`
	ID             string              `json:"_id,omitempty"`
	Rev            string              `json:"_rev,omitempty"`
	Action         string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence       int                 `json:"sequence,omitempty"`
	Hash           string              `json:"hash,omitempty"`
	RouterHash     string              `json:"router_hash,omitempty"`
	RouterIP       string              `json:"router_ip,omitempty"`
	BaseAttributes *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash       string              `json:"peer_hash,omitempty"`
	RemoteBGPID    string              `json:"remote_bgp_id,omitempty"`
	PeerIP         string              `json:"peer_ip,omitempty"`
	PeerType       uint8               `json:"peer_type"`
	PeerASN        uint32              `json:"peer_asn,omitempty"`
	LocalASN       uint32              `json:"local_asn,omitempty"`
	Timestamp      string              `json:"timestamp,omitempty"`
	IsIPv4         bool                `json:"is_ipv4"`
	OriginAS       uint32              `json:"origin_as,omitempty"`
	Nexthop        string              `json:"nexthop,omitempty"`
	ClusterList    string              `json:"cluster_list,omitempty"`
	IsNexthopIPv4  bool                `json:"is_nexthop_ipv4"`
	PathID         int32               `json:"path_id,omitempty"`
	Labels         []uint32            `json:"labels,omitempty"`
	RawLabels      []uint32            `json:"rawlabels,omitempty"`
	VPNRD          string              `json:"vpn_rd,omitempty"`
	VPNRDType      uint16              `json:"vpn_rd_type"`
	ESI            string              `json:"eth_segment_id,omitempty"`
	EthTag         []byte              `json:"eth_tag,omitempty"`
	IPAddress      string              `json:"ip_address,omitempty"`
	IPLength       uint8               `json:"ip_len,omitempty"`
	GWAddress      string              `json:"gw_address,omitempty"`
	MAC            string              `json:"mac,omitempty"`
	MACLength      uint8               `json:"mac_len,omitempty"`
	RouteType      uint8               `json:"route_type,omitempty"`
	PMSITunnel     *pmsi.PMSITunnel    `json:"pmsi_tunnel,omitempty"` // RFC 6514 PMSI Tunnel for Type 3 routes
	IsEOR          bool                `json:"is_eor,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
	AFI              uint16 `json:"afi,omitempty"`
	SAFI             uint8  `json:"safi,omitempty"`
}

// VPLSPrefix defines the structure of VPLS message (AFI 25, SAFI 65)
// Supports both RFC 4761 (VPLS-BGP) and RFC 6074 (BGP-AD) formats
type VPLSPrefix struct {
	Key            string              `json:"_key,omitempty"`
	ID             string              `json:"_id,omitempty"`
	Rev            string              `json:"_rev,omitempty"`
	Action         string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence       int                 `json:"sequence,omitempty"`
	Hash           string              `json:"hash,omitempty"`
	RouterHash     string              `json:"router_hash,omitempty"`
	RouterIP       string              `json:"router_ip,omitempty"`
	BaseAttributes *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerHash       string              `json:"peer_hash,omitempty"`
	RemoteBGPID    string              `json:"remote_bgp_id,omitempty"`
	PeerIP         string              `json:"peer_ip,omitempty"`
	PeerType       uint8               `json:"peer_type"`
	PeerASN        uint32              `json:"peer_asn,omitempty"`
	LocalASN       uint32              `json:"local_asn,omitempty"`
	Timestamp      string              `json:"timestamp,omitempty"`
	IsIPv4         bool                `json:"is_ipv4"`
	OriginAS       uint32              `json:"origin_as,omitempty"`
	Nexthop        string              `json:"nexthop,omitempty"`
	IsNexthopIPv4  bool                `json:"is_nexthop_ipv4"`

	// VPLS Common Fields
	VPNRD   string `json:"vpn_rd,omitempty"`
	RFCType string `json:"rfc_type,omitempty"` // "RFC4761" or "RFC6074"

	// RFC 4761 VPLS-BGP Fields (17-byte NLRI)
	VEID          *uint16 `json:"ve_id,omitempty"`
	VEBlockOffset *uint16 `json:"ve_block_offset,omitempty"`
	VEBlockSize   *uint16 `json:"ve_block_size,omitempty"`
	LabelBase     *uint32 `json:"label_base,omitempty"`
	LabelBlockEnd *uint32 `json:"label_block_end,omitempty"` // Calculated: LabelBase + VEBlockSize - 1

	// RFC 6074 BGP-AD Fields (12-byte NLRI)
	PEAddress *string `json:"pe_address,omitempty"` // IPv4 address of advertising PE

	// Layer2 Info Extended Community (Type 0x800A)
	EncapType    *string `json:"encap_type,omitempty"`
	ControlWord  *bool   `json:"control_word,omitempty"`
	SequencedDel *bool   `json:"sequenced_delivery,omitempty"`
	MTU          *uint16 `json:"mtu,omitempty"`

	// Route Target Extended Community (Type 0x0002, 0x0102, 0x0202)
	RouteTargets []string `json:"route_targets,omitempty"` // Array of RT strings (e.g., "RT:65000:100")

	// Values assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// SRPolicy defines the structure of SR Policy message
type SRPolicy struct {
	Key            string                  `json:"_key,omitempty"`
	ID             string                  `json:"_id,omitempty"`
	Rev            string                  `json:"_rev,omitempty"`
	Action         string                  `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence       int                     `json:"sequence,omitempty"`
	Hash           string                  `json:"hash,omitempty"`
	RouterHash     string                  `json:"router_hash,omitempty"`
	RouterIP       string                  `json:"router_ip,omitempty"`
	BaseAttributes *bgp.BaseAttributes     `json:"base_attrs,omitempty"`
	PeerHash       string                  `json:"peer_hash,omitempty"`
	PeerIP         string                  `json:"peer_ip,omitempty"`
	PeerType       uint8                   `json:"peer_type"`
	PeerASN        uint32                  `json:"peer_asn,omitempty"`
	LocalASN       uint32                  `json:"local_asn,omitempty"`
	Timestamp      string                  `json:"timestamp,omitempty"`
	IsIPv4         bool                    `json:"is_ipv4"`
	OriginAS       uint32                  `json:"origin_as,omitempty"`
	Nexthop        string                  `json:"nexthop,omitempty"`
	ClusterList    string                  `json:"cluster_list,omitempty"`
	IsNexthopIPv4  bool                    `json:"is_nexthop_ipv4"`
	PathID         int32                   `json:"path_id,omitempty"`
	Labels         []uint32                `json:"labels,omitempty"`
	Distinguisher  uint32                  `json:"distinguisher,omitempty"`
	Color          uint32                  `json:"color,omitempty"`
	Endpoint       []byte                  `json:"endpoint,omitempty"`
	PolicyName     string                  `json:"policy_name,omitempty"`
	BSID           *srpolicy.BindingSID    `json:"binding_sid,omitempty"`
	Preference     *srpolicy.Preference    `json:"preference_subtlv,omitempty"`
	Priority       byte                    `json:"priority_subtlv,omitempty"`
	PolicyPathName string                  `json:"policy_path_name,omitempty"`
	ENLP           *srpolicy.ENLP          `json:"enlp_subtlv,omitempty"`
	SegmentList    []*srpolicy.SegmentList `json:"segment_list_subtlv,omitempty"`
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// Flowspec defines the structure of SR Policy message
type Flowspec struct {
	Key            string              `json:"_key,omitempty"`
	ID             string              `json:"_id,omitempty"`
	Rev            string              `json:"_rev,omitempty"`
	Action         string              `json:"action,omitempty"` // Action can be "add" or "del"
	Sequence       int                 `json:"sequence,omitempty"`
	RouterHash     string              `json:"router_hash,omitempty"`
	RouterIP       string              `json:"router_ip,omitempty"`
	BaseAttributes *bgp.BaseAttributes `json:"base_attrs,omitempty"`
	PeerIP         string              `json:"peer_ip,omitempty"`
	PeerType       uint8               `json:"peer_type"`
	PeerASN        uint32              `json:"peer_asn,omitempty"`
	LocalASN       uint32              `json:"local_asn,omitempty"`
	Timestamp      string              `json:"timestamp,omitempty"`
	IsIPv4         bool                `json:"is_ipv4"`
	OriginAS       uint32              `json:"origin_as,omitempty"`
	Nexthop        string              `json:"nexthop,omitempty"`
	IsNexthopIPv4  bool                `json:"is_nexthop_ipv4"`
	PathID         int32               `json:"path_id,omitempty"`
	SpecHash       string              `json:"spec_hash,omitempty"`
	Spec           []flowspec.Spec     `json:"spec,omitempty"`
	RD             string              `json:"rd,omitempty"` // VPN FlowSpec Route Distinguisher (SAFI=134, RFC 8955 §6)
	// Values are assigned based on PerPeerHeader flags
	IsAdjRIBInPost   bool   `json:"is_adj_rib_in_post_policy"`
	IsAdjRIBOutPost  bool   `json:"is_adj_rib_out_post_policy"`
	IsAdjRIBOut      bool   `json:"is_adj_rib_out"`
	IsLocRIB         bool   `json:"is_loc_rib"`
	IsLocRIBFiltered bool   `json:"is_loc_rib_filtered"`
	TableName        string `json:"table_name,omitempty"` // RFC 9069 Table Name for LocRIB
}

// AFISAFIStat represents statistics per Address Family (RFC 7854, RFC 8671)
type AFISAFIStat struct {
	AFI   uint16 `json:"afi"`   // Address Family Identifier
	SAFI  uint8  `json:"safi"`  // Subsequent Address Family Identifier
	Count uint64 `json:"count"` // Route count
}

// Stats defines a message format sent to as a result of BMP Stats Message
type Stats struct {
	Key                        string `json:"_key,omitempty"`
	ID                         string `json:"_id,omitempty"`
	Rev                        string `json:"_rev,omitempty"`
	Sequence                   int    `json:"sequence,omitempty"`
	RouterHash                 string `json:"router_hash,omitempty"`
	RouterIP                   string `json:"router_ip,omitempty"`
	PeerType                   uint8  `json:"peer_type"`
	RemoteBGPID                string `json:"remote_bgp_id,omitempty"`
	RemoteASN                  uint32 `json:"remote_asn,omitempty"`
	LocalASN                   uint32 `json:"local_asn,omitempty"`
	RemoteIP                   string `json:"remote_ip,omitempty"`
	PeerRD                     string `json:"peer_rd,omitempty"`
	Timestamp                  string `json:"timestamp,omitempty"`
	DuplicatePrefixs           uint32 `json:"duplicate_prefix,omitempty"`
	DuplicateWithDraws         uint32 `json:"duplicate_withdraws,omitempty"`
	InvalidatedDueCluster      uint32 `json:"invalidated_due_cluster,omitempty"`
	InvalidatedDueAspath       uint32 `json:"invalidated_due_aspath,omitempty"`
	InvalidatedDueOriginatorId uint32 `json:"invalidated_due_originator_id,omitempty"`
	InvalidatedAsConfed        uint32 `json:"invalidated_due_asconfed,omitempty"`
	AdjRIBsIn                  uint64 `json:"ads_rib_in,omitempty"`
	LocalRib                   uint64 `json:"local_rib,omitempty"`
	UpdatesAsWithdraw          uint32 `json:"updates_as_withdraw,omitempty"`
	PrefixesAsWithdraw         uint32 `json:"prefixes_as_withdraw,omitempty"`
	PrefixesRejectedInbound    uint32 `json:"prefixes_rejected_inbound,omitempty"`
	// Type 9: Per-AFI/SAFI Adj-RIB-In (RFC 7854)
	PerAFIAdjRIBsIn []AFISAFIStat `json:"per_afi_adj_ribs_in,omitempty"`
	// Type 10: Per-AFI/SAFI Loc-RIB (RFC 7854)
	PerAFILocRIB []AFISAFIStat `json:"per_afi_loc_rib,omitempty"`
	// Type 13: Duplicate Updates (RFC 7854)
	DuplicateUpdates    uint32 `json:"duplicate_updates,omitempty"`
	PrePolicyAdjRIBOut  uint64 `json:"pre_policy_adj_rib_out,omitempty"`
	PostPolicyAdjRIBOut uint64 `json:"post_policy_adj_rib_out,omitempty"`
	// Type 16: Per-AFI/SAFI Pre-policy Adj-RIB-Out (RFC 8671)
	PerAFIPrePolicyAdjRIBOut []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_out,omitempty"`
	// Type 17: Per-AFI/SAFI Post-policy Adj-RIB-Out (RFC 8671)
	PerAFIPostPolicyAdjRIBOut []AFISAFIStat `json:"per_afi_post_policy_adj_rib_out,omitempty"`
	// Type 18: Routes in the pre-policy Adj-RIB-In (RFC 9972)
	PrePolicyAdjRIBIn uint64 `json:"pre_policy_adj_rib_in,omitempty"`
	// Type 19: Routes in the per-AFI/SAFI pre-policy Adj-RIB-In (RFC 9972)
	PerAFIPrePolicyAdjRIBIn []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_in,omitempty"`
	// Type 20: Routes in the post-policy Adj-RIB-In (RFC 9972)
	PostPolicyAdjRIBIn uint64 `json:"post_policy_adj_rib_in,omitempty"`
	// Type 21: Routes in the per-AFI/SAFI post-policy Adj-RIB-In (RFC 9972)
	PerAFIPostPolicyAdjRIBIn []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in,omitempty"`
	// Type 22: Routes in the per-AFI/SAFI pre-policy Adj-RIB-In rejected by an inbound policy (RFC 9972)
	PerAFIPrePolicyAdjRIBInRejected []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_in_rejected,omitempty"`
	// Type 23: Routes in the per-AFI/SAFI post-policy Adj-RIB-In accepted by an inbound policy (RFC 9972)
	PerAFIPostPolicyAdjRIBInAccepted []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in_accepted,omitempty"`
	// Type 26: Per-AFI/SAFI post-policy Adj-RIB-In or Loc-RIB routes suppressed by route-damping (RFC 9972)
	PerAFIRouteDampingSuppressed []AFISAFIStat `json:"per_afi_route_damping_suppressed,omitempty"`
	// Type 27: Per-AFI/SAFI post-policy Adj-RIB-In or Loc-RIB routes marked stale by GR (RFC 9972)
	PerAFIGRStale []AFISAFIStat `json:"per_afi_gr_stale,omitempty"`
	// Type 28: Per-AFI/SAFI post-policy Adj-RIB-In or Loc-RIB routes marked stale by LLGR (RFC 9972)
	PerAFILLGRStale []AFISAFIStat `json:"per_afi_llgr_stale,omitempty"`
	// Type 29: Post-policy Adj-RIB-In routes left before exceeding the received-route threshold (RFC 9972)
	PostPolicyAdjRIBInThresholdLeft uint64 `json:"post_policy_adj_rib_in_threshold_left,omitempty"`
	// Type 30: Per-AFI/SAFI post-policy Adj-RIB-In routes left before exceeding the received-route threshold (RFC 9972)
	PerAFIPostPolicyAdjRIBInThresholdLeft []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in_threshold_left,omitempty"`
	// Type 31: Post-policy Adj-RIB-In or Loc-RIB routes left before exceeding a license-customized route threshold (RFC 9972)
	LicenseThresholdLeft uint64 `json:"license_threshold_left,omitempty"`
	// Type 32: Per-AFI/SAFI post-policy Adj-RIB-In or Loc-RIB routes left before exceeding a license-customized route threshold (RFC 9972)
	PerAFILicenseThresholdLeft []AFISAFIStat `json:"per_afi_license_threshold_left,omitempty"`
	// Type 33: Pre-policy Adj-RIB-In routes rejected for exceeding the maximum AS_PATH length (RFC 9972)
	PrePolicyAdjRIBInASPathTooLong uint64 `json:"pre_policy_adj_rib_in_aspath_too_long,omitempty"`
	// Type 34: Per-AFI/SAFI pre-policy Adj-RIB-In routes rejected for exceeding the maximum AS_PATH length (RFC 9972)
	PerAFIPrePolicyAdjRIBInASPathTooLong []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_in_aspath_too_long,omitempty"`
	// Type 35: Per-AFI/SAFI post-policy Adj-RIB-In routes invalidated by RPKI ROA (RFC 9972)
	PerAFIPostPolicyAdjRIBInRPKIInvalid []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in_rpki_invalid,omitempty"`
	// Type 36: Per-AFI/SAFI post-policy Adj-RIB-In routes validated by RPKI ROA (RFC 9972)
	PerAFIPostPolicyAdjRIBInRPKIValid []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in_rpki_valid,omitempty"`
	// Type 37: Per-AFI/SAFI post-policy Adj-RIB-In routes with RPKI state NotFound (RFC 9972)
	PerAFIPostPolicyAdjRIBInRPKINotFound []AFISAFIStat `json:"per_afi_post_policy_adj_rib_in_rpki_not_found,omitempty"`
	// Type 38: Per-AFI/SAFI pre-policy Adj-RIB-Out routes rejected by an outbound policy (RFC 9972)
	PerAFIPrePolicyAdjRIBOutRejected []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_out_rejected,omitempty"`
	// Type 39: Pre-policy Adj-RIB-Out routes filtered for exceeding the maximum AS_PATH length (RFC 9972)
	PrePolicyAdjRIBOutASPathTooLong uint64 `json:"pre_policy_adj_rib_out_aspath_too_long,omitempty"`
	// Type 40: Per-AFI/SAFI pre-policy Adj-RIB-Out routes filtered for exceeding the maximum AS_PATH length (RFC 9972)
	PerAFIPrePolicyAdjRIBOutASPathTooLong []AFISAFIStat `json:"per_afi_pre_policy_adj_rib_out_aspath_too_long,omitempty"`
	// Type 41: Per-AFI/SAFI post-policy Adj-RIB-Out routes invalidated by RPKI ROA (RFC 9972)
	PerAFIPostPolicyAdjRIBOutRPKIInvalid []AFISAFIStat `json:"per_afi_post_policy_adj_rib_out_rpki_invalid,omitempty"`
	// Type 42: Per-AFI/SAFI post-policy Adj-RIB-Out routes validated by RPKI ROA (RFC 9972)
	PerAFIPostPolicyAdjRIBOutRPKIValid []AFISAFIStat `json:"per_afi_post_policy_adj_rib_out_rpki_valid,omitempty"`
	// Type 43: Per-AFI/SAFI post-policy Adj-RIB-Out routes with RPKI state NotFound (RFC 9972)
	PerAFIPostPolicyAdjRIBOutRPKINotFound []AFISAFIStat `json:"per_afi_post_policy_adj_rib_out_rpki_not_found,omitempty"`

	// present has bit N set when the report carried a scalar counter of stat type N,
	// so a counter reported as 0 is published and a counter not sent stays absent.
	present uint64
}
