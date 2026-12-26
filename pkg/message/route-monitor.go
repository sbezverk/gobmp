package message

import (
	"encoding/json"
	"fmt"
	"net"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
)

const (
	// AddPrefix defines a const for Add Prefix operation
	AddPrefix = iota
	// DelPrefix defines a const for Delete Prefix operation
	DelPrefix
)

func (p *producer) produceRouteMessage(msg bmp.Message) {
	if msg.PeerHeader == nil {
		glog.Errorf("perPeerHeader is missing, cannot construct PeerStateChange message")
		return
	}
	var update *bgp.Update
	var err error
	switch t := msg.Payload.(type) {
	case *bmp.RouteMonitor:
		routeMonitorMsg := msg.Payload.(*bmp.RouteMonitor)
		if routeMonitorMsg == nil {
			glog.Errorf("route monitor message is nil")
			return
		}
		if routeMonitorMsg.Update == nil {
			glog.Errorf("route monitor had nil BGP update")
			return
		}
		update = routeMonitorMsg.Update
	case *bmp.RouteMirror:
		routeMirrorMsg := msg.Payload.(*bmp.RouteMirror)
		if routeMirrorMsg == nil {
			glog.Errorf("route mirror message is nil")
			return
		}
		update, err = routeMirrorMsg.GetBGPUpdate()
		if err != nil {
			glog.Errorf("failed to get BGP update from route mirror message with error: %+v", err)
			return
		}
	default:
		glog.Errorf("got invalid Payload type %+v in bmp.Message", t)
		return
	}
	if afi, safi, eor := endOfRIBFamily(update); eor {
		p.produceEndOfRIB(msg.PeerHeader, update, afi, safi)
		return
	}
	reachIndexes := make([]int, 0, 1)
	unreachIndexes := make([]int, 0, 1)
	for i, attr := range update.PathAttributes {
		switch attr.AttributeType {
		case bgp.MP_REACH_NLRI:
			reachIndexes = append(reachIndexes, i)
		case bgp.MP_UNREACH_NLRI:
			unreachIndexes = append(unreachIndexes, i)
		}
	}
	for _, index := range reachIndexes {
		p.processMPReach(update.PathAttributes[index].Attribute, msg.PeerHeader, update)
	}
	for _, index := range unreachIndexes {
		p.processMPUnreach(update.PathAttributes[index].Attribute, msg.PeerHeader, update)
	}
	if (len(reachIndexes) == 0 && len(unreachIndexes) == 0) || update.WithdrawnRoutesLength != 0 || len(update.NLRI) != 0 {
		p.processBGP4Update(msg.PeerHeader, update)
	}
}

func (p *producer) processMPReach(attribute []byte, ph *bmp.PerPeerHeader, update *bgp.Update) {
	nlri, err := bgp.UnmarshalMPReachNLRI(attribute, update.HasPrefixSID(), p.mpAddPathCapability(ph, attribute))
	if err != nil {
		glog.Errorf("failed to process MP_REACH_NLRI with error: %+v", err)
		return
	}
	if reach, ok := nlri.(*bgp.MPReachNLRI); ok && len(reach.NLRI) == 0 {
		return
	}
	reachableUpdate := copyUpdate(update)
	operation := AddPrefix
	if reach, ok := nlri.(*bgp.MPReachNLRI); ok {
		validateNHC(reachableUpdate, reach.AddressFamilyID, reach.SubAddressFamilyID, reach.NextHopAddress, ph)
		// RFC 7606 Section 2 treats advertised routes as withdrawn. An empty
		// MP_REACH advertises none and must not become an End-of-RIB marker.
		if len(reach.NLRI) != 0 {
			operation = attributeErrorOperation(reachableUpdate, reach.AddressFamilyID, reach.SubAddressFamilyID)
		}
	}
	p.processMPUpdate(nlri, operation, ph, reachableUpdate)
}

// attributeErrorOperation applies treat-as-withdraw error handling to
// announcements: RFC 10039 Section 4 for D-PATH and RFC 6514 Section 8 for a
// malformed PE Distinguisher Labels attribute with the Partial bit set, and
// RFC 7606 Section 7.16 for a malformed ATTR_SET. It is
// shared by the MP_REACH_NLRI and legacy IPv4 NLRI paths.
func attributeErrorOperation(update *bgp.Update, afi uint16, safi uint8) int {
	if update == nil || update.BaseAttributes == nil {
		return AddPrefix
	}
	attributes := update.BaseAttributes
	if attributes.PEDistinguisherLabelsMalformed || attributes.AttrSetMalformed {
		return DelPrefix
	}
	if attributes.DPath == nil && attributes.DPathAttr == nil && !attributes.DPathMalformed {
		return AddPrefix
	}
	// RFC 10039 Section 4 item 7 permits D-PATH only on AFI 1/2 SAFI 128
	// and AFI 25 SAFI 70; other enclosing families require treat-as-withdraw.
	allowedFamily := ((afi == 1 || afi == 2) && safi == 128) || (afi == 25 && safi == 70)
	if attributes.DPathMalformed || !allowedFamily {
		return DelPrefix
	}
	return AddPrefix
}

// isEndOfRIB reports whether update has the RFC 4724 Section 2 End-of-RIB
// shape: no withdrawn routes, no NLRI, and either no path attributes (IPv4
// unicast) or only an MP_UNREACH_NLRI carrying just AFI and SAFI.
func isEndOfRIB(update *bgp.Update) bool {
	if update.WithdrawnRoutesLength != 0 || len(update.NLRI) != 0 {
		return false
	}
	switch len(update.PathAttributes) {
	case 0:
		return true
	case 1:
		attr := update.PathAttributes[0]
		return attr.AttributeType == bgp.MP_UNREACH_NLRI && len(attr.Attribute) == 3
	}
	return false
}

func (p *producer) processMPUnreach(attribute []byte, ph *bmp.PerPeerHeader, update *bgp.Update) {
	// An empty MP_UNREACH withdraws nothing; it is End-of-RIB only when it is
	// the sole content of the UPDATE.
	if len(attribute) == 3 && !isEndOfRIB(update) {
		return
	}
	nlri, err := bgp.UnmarshalMPUnReachNLRI(attribute, p.mpAddPathCapability(ph, attribute), update.HasPrefixSID())
	if err != nil {
		glog.Errorf("failed to process MP_UNREACH_NLRI with error: %+v", err)
		return
	}
	// Empty MP_UNREACH in a larger UPDATE is not an EOR (RFC 4724 §2).
	if unreach, ok := nlri.(*bgp.MPUnReachNLRI); ok && len(unreach.WithdrawnRoutes) == 0 {
		return
	}
	p.processMPUpdate(nlri, DelPrefix, ph, withoutNHC(update))
}

func copyUpdate(update *bgp.Update) *bgp.Update {
	if update == nil {
		return nil
	}
	copied := *update
	if update.BaseAttributes != nil {
		attributes := *update.BaseAttributes
		attributes.NHCAttr = append([]byte(nil), update.BaseAttributes.NHCAttr...)
		if update.BaseAttributes.NHC != nil {
			nhc := *update.BaseAttributes.NHC
			nhc.NextHop = append([]byte(nil), update.BaseAttributes.NHC.NextHop...)
			nhc.Characteristics = make([]bgp.NHCCharacteristic, len(update.BaseAttributes.NHC.Characteristics))
			for i, characteristic := range update.BaseAttributes.NHC.Characteristics {
				nhc.Characteristics[i] = characteristic
				nhc.Characteristics[i].Value = append([]byte(nil), characteristic.Value...)
			}
			if update.BaseAttributes.NHC.BGPID != nil {
				bgpID := *update.BaseAttributes.NHC.BGPID
				nhc.BGPID = &bgpID
			}
			if update.BaseAttributes.NHC.NNHN != nil {
				nnhn := *update.BaseAttributes.NHC.NNHN
				nnhn.NextNextHopBGPIDs = append([]string(nil), nnhn.NextNextHopBGPIDs...)
				nhc.NNHN = &nnhn
			}
			attributes.NHC = &nhc
		}
		copied.BaseAttributes = &attributes
	}
	return &copied
}

func withoutNHC(update *bgp.Update) *bgp.Update {
	copied := copyUpdate(update)
	if copied == nil || copied.BaseAttributes == nil {
		return copied
	}
	copied.BaseAttributes.NHCAttr = nil
	copied.BaseAttributes.NHC = nil
	copied.BaseAttributes.NHCMalformed = false
	copied.BaseAttributes.NHCEmpty = false
	copied.BaseAttributes.NHCDiscarded = false
	copied.BaseAttributes.NHCUnverified = false
	return copied
}

func (p *producer) processBGP4Update(ph *bmp.PerPeerHeader, update *bgp.Update) {
	reachableUpdate := copyUpdate(update)
	var nextHop []byte
	if len(reachableUpdate.NLRI) != 0 && reachableUpdate.BaseAttributes != nil {
		nextHop = net.ParseIP(reachableUpdate.BaseAttributes.Nexthop).To4()
	}
	validateNHC(reachableUpdate, 1, 1, nextHop, ph)
	t := bmp.UnicastPrefixMsg
	if p.splitAF {
		t = bmp.UnicastPrefixV4Msg
	}
	msgs := make([]*UnicastPrefix, 0)
	if update.WithdrawnRoutesLength != 0 {
		msg, err := p.nlri(DelPrefix, ph, withoutNHC(update))
		if err != nil {
			glog.Errorf("failed to produce original NLRI Withdraw message with error: %+v", err)
			return
		}
		msgs = append(msgs, msg...)
	}
	// Without announcements, p.nlri publishes End-of-RIB; emit it only for an
	// UPDATE with the RFC 4724 Section 2 shape.
	if len(reachableUpdate.NLRI) != 0 || isEndOfRIB(update) {
		operation := AddPrefix
		if len(reachableUpdate.NLRI) != 0 {
			operation = attributeErrorOperation(reachableUpdate, 1, 1)
			if operation == DelPrefix {
				// Preserve explicit withdrawals while applying treat-as-withdraw
				// (RFC 10039 Section 4, RFC 6514 Section 8) to the legacy IPv4
				// announcements separately.
				reachableUpdate.WithdrawnRoutes = reachableUpdate.NLRI
			}
		}
		msg, err := p.nlri(operation, ph, reachableUpdate)
		if err != nil {
			glog.Errorf("failed to produce original NLRI message with error: %+v", err)
			return
		}
		msgs = append(msgs, msg...)
	}
	for _, m := range msgs {
		if err := p.marshalAndPublish(&m, t, []byte(m.RouterHash)); err != nil {
			glog.Errorf("failed to process Unicast Prefix message with error: %+v", err)
			return
		}
	}
}

func validateNHC(update *bgp.Update, afi uint16, safi uint8, nextHop []byte, ph *bmp.PerPeerHeader) {
	if update == nil || update.BaseAttributes == nil || update.BaseAttributes.NHC == nil {
		return
	}
	var peerBGPID net.IP
	var peerAS uint32
	authoritativePeer := false
	if ph != nil {
		if inbound, err := ph.IsAdjRIBIn(); err == nil && inbound {
			peerBGPID = net.IP(ph.PeerBGPID)
			peerAS = ph.PeerAS
			authoritativePeer = true
		}
	}
	nhc := update.BaseAttributes.NHC
	if nhc.SemanticallyMatchesNextHop(afi, safi, nextHop, peerBGPID, peerAS) {
		validateELCv3(update, afi, safi)
		return
	}
	if !authoritativePeer && nhc.BGPID != nil && nhc.SemanticallyMatchesNextHop(afi, safi, nextHop, net.ParseIP(nhc.BGPID.Identifier), nhc.BGPID.AS) {
		update.BaseAttributes.NHCUnverified = true
		validateELCv3(update, afi, safi)
		return
	}
	update.BaseAttributes.NHC = nil
	update.BaseAttributes.NHCDiscarded = true
	glog.Warningf("discarded NHC attribute whose embedded next hop did not semantically match AFI %d SAFI %d route next hop", afi, safi)
}

// validateELCv3 discards an ELCv3 characteristic received with an unlabeled
// route (draft-ietf-idr-elc Section 2.3).
func validateELCv3(update *bgp.Update, afi uint16, safi uint8) {
	nhc := update.BaseAttributes.NHC
	if !nhc.ELCv3 || hasEmbeddedLabels(afi, safi) {
		return
	}
	glog.Warningf("discarded ELCv3 characteristic received with unlabeled AFI %d SAFI %d route", afi, safi)
	if !nhc.DiscardELCv3() {
		update.BaseAttributes.NHC = nil
		update.BaseAttributes.NHCEmpty = true
		update.BaseAttributes.NHCUnverified = false
	}
}

// hasEmbeddedLabels reports whether afi/safi is a labeled address family, one
// whose NLRI has embedded labels (RFC 9012 Section 3.5).
func hasEmbeddedLabels(afi uint16, safi uint8) bool {
	switch afi {
	case 1, 2:
		return safi == 4 || safi == 128
	case 25:
		return safi == 70
	}
	return false
}

func (p *producer) marshalAndPublish(msg interface{}, msgType int, hash []byte) error {
	ensureMessageHash(msg)
	j, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal a message of type %d with error: %w", msgType, err)
	}
	if err := p.publisher.PublishMessage(msgType, hash, j); err != nil {
		return fmt.Errorf("failed to publish a message of type %d with error: %w", msgType, err)
	}
	return nil
}
