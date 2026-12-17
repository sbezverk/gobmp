package message

import (
	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

// RouteMirrorError reports a Route Mirroring message whose Information TLV has
// code 0 "Errored PDU" (RFC 7854 Section 4.7). It is a diagnostic only and
// never changes route state. Peer fields and Timestamp come from the per-peer
// header. Timestamp is a hint, not a join key: it can be zero and Route
// Monitoring need not carry the same value.
type RouteMirrorError struct {
	RouterHash  string `json:"router_hash"`
	RouterIP    string `json:"router_ip"`
	PeerHash    string `json:"peer_hash"`
	PeerRD      string `json:"peer_rd"`
	PeerIP      string `json:"peer_ip"`
	RemoteBGPID string `json:"remote_bgp_id"`
	PeerASN     uint32 `json:"peer_asn"`
	PeerType    uint8  `json:"peer_type"`
	Timestamp   string `json:"timestamp"`
	// InfoCode is the Information TLV code, always 0 for this message.
	InfoCode uint16 `json:"info_code"`
	// BGPMessage is the value of the BGP Message TLV exactly as received.
	BGPMessage []byte `json:"bgp_message"`
	// Update is the decoded UPDATE; it is omitted when the message is not an
	// UPDATE or cannot be decoded.
	Update *bgp.Update `json:"update,omitempty"`
}

func (p *producer) produceRouteMirrorError(ph *bmp.PerPeerHeader, rm *bmp.RouteMirror) {
	// RFC 7854 Section 4.7: for code 0 "A BGP Message TLV MUST also occur in
	// the TLV list". Without it there are no bytes to report, so the message
	// is logged and dropped.
	bgpMessage, ok := rm.BGPMessage()
	if !ok {
		glog.Errorf("errored route mirror message from peer %s has no BGP Message TLV, dropping it", ph.GetPeerAddrString())
		return
	}
	// The error only says no UPDATE was decoded, which the diagnostic allows.
	update, _ := rm.GetBGPUpdate()
	m := RouteMirrorError{
		RouterHash:  ph.Identity.RouterHash,
		RouterIP:    ph.Identity.RouterIP,
		PeerHash:    ph.GetPeerHash(),
		PeerRD:      ph.GetPeerDistinguisherString(),
		PeerIP:      ph.GetPeerAddrString(),
		RemoteBGPID: ph.GetPeerBGPIDString(),
		PeerASN:     ph.PeerAS,
		PeerType:    uint8(ph.PeerType),
		Timestamp:   ph.GetPeerTimestamp(),
		InfoCode:    uint16(bmp.RouteMirrorInfoCodeErrored),
		BGPMessage:  bgpMessage,
		Update:      update,
	}
	if err := p.marshalAndPublish(&m, bmp.RouteMirrorErrorMsg, []byte(m.RouterHash)); err != nil {
		glog.Errorf("failed to publish route mirror error message: %v", err)
	}
}
