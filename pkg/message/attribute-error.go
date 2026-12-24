package message

import (
	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

// prefixSIDAttributeType is the BGP Prefix-SID path attribute type (RFC 8669 §3).
const prefixSIDAttributeType = 40

// AttributeError reports a path attribute of a received UPDATE which gobmp
// could not decode. It is a diagnostic only: the route messages of the UPDATE
// are published unchanged and this message never changes route state. Treat-as-
// withdraw (RFC 7606 §2) is the action of the router that received the UPDATE
// (RFC 7854 §5). Peer fields and Timestamp come from the per-peer header, as in
// RouteMirrorError.
type AttributeError struct {
	RouterHash  string `json:"router_hash"`
	RouterIP    string `json:"router_ip"`
	PeerHash    string `json:"peer_hash"`
	PeerRD      string `json:"peer_rd"`
	PeerIP      string `json:"peer_ip"`
	RemoteBGPID string `json:"remote_bgp_id"`
	PeerASN     uint32 `json:"peer_asn"`
	PeerType    uint8  `json:"peer_type"`
	Timestamp   string `json:"timestamp"`
	// AttributeType is the path attribute type code, 40 for the BGP Prefix-SID.
	AttributeType uint8 `json:"attribute_type"`
	// Attribute is the attribute value exactly as received.
	Attribute []byte `json:"attribute"`
	// Error is the decoding error.
	Error string `json:"error"`
}

// produceAttributeError publishes one AttributeError when the first Prefix-SID
// attribute of update failed to decode. It runs once per UPDATE, not once per
// route.
func (p *producer) produceAttributeError(ph *bmp.PerPeerHeader, update *bgp.Update) {
	if update == nil {
		return
	}
	err := update.BaseAttributes.PrefixSIDError()
	if err == nil {
		return
	}
	// A non-nil value keeps an empty attribute published as "" instead of null.
	value := []byte{}
	for _, attr := range update.PathAttributes {
		// RFC 7606 §3(g): the first Prefix-SID attribute is the one decoded.
		if attr.AttributeType == prefixSIDAttributeType {
			value = append(value, attr.Attribute...)
			break
		}
	}
	m := AttributeError{
		RouterHash:    ph.Identity.RouterHash,
		RouterIP:      ph.Identity.RouterIP,
		PeerHash:      ph.GetPeerHash(),
		PeerRD:        ph.GetPeerDistinguisherString(),
		PeerIP:        ph.GetPeerAddrString(),
		RemoteBGPID:   ph.GetPeerBGPIDString(),
		PeerASN:       ph.PeerAS,
		PeerType:      uint8(ph.PeerType),
		Timestamp:     ph.GetPeerTimestamp(),
		AttributeType: prefixSIDAttributeType,
		Attribute:     value,
		Error:         err.Error(),
	}
	if err := p.marshalAndPublish(&m, bmp.AttributeErrorMsg, []byte(m.RouterHash)); err != nil {
		glog.Errorf("failed to publish attribute error message: %v", err)
	}
}
