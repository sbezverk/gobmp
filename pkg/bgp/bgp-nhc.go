package bgp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

var errNHCNoUsableCharacteristics = errors.New("NHC contains no usable characteristic TLVs")

const (
	// NHCAttributeType identifies the Next Hop Dependent Characteristics path attribute.
	NHCAttributeType uint8 = 39
	// NHCCharacteristicELCv3 identifies the ELCv3 characteristic.
	NHCCharacteristicELCv3 uint16 = 1
	// NHCCharacteristicNNHN identifies the NNHN characteristic.
	NHCCharacteristicNNHN uint16 = 2
	// NHCCharacteristicBGPID identifies the BGP Identifier characteristic.
	NHCCharacteristicBGPID uint16 = 3
	// NHCCharacteristicIFIT identifies the IFIT characteristic.
	NHCCharacteristicIFIT uint16 = 4
	// NHCCharacteristicAMetric identifies the AMetric characteristic.
	NHCCharacteristicAMetric uint16 = 5
)

// NHC represents a decoded Next Hop Dependent Characteristics path attribute.
type NHC struct {
	AFI             uint16              `json:"afi"`
	SAFI            uint8               `json:"safi"`
	NextHop         []byte              `json:"next_hop"`
	Characteristics []NHCCharacteristic `json:"characteristics"`
	// ELCv3 reports a usable Entropy Label Characteristic (draft-ietf-idr-elc).
	ELCv3 bool `json:"elcv3,omitempty"`
	// NNHN contains the decoded Next-Next Hop Nodes characteristic.
	NNHN                     *NHCNNHN  `json:"nnhn,omitempty"`
	BGPID                    *NHCBGPID `json:"bgp_id,omitempty"`
	DiscardedCharacteristics uint16    `json:"discarded_characteristics,omitempty"`
}

// NHCCharacteristic represents one characteristic TLV within an NHC attribute.
type NHCCharacteristic struct {
	Code   uint16 `json:"code"`
	Length uint16 `json:"length"`
	Value  []byte `json:"value,omitempty"`
}

// NHCBGPID contains the sender identity carried by a BGPID characteristic.
type NHCBGPID struct {
	Identifier string `json:"identifier"`
	AS         uint32 `json:"as"`
}

// NHCNNHN contains the BGP Identifiers carried by a Next-Next Hop Nodes
// characteristic (draft-ietf-idr-next-next-hop-nodes).
type NHCNNHN struct {
	NextHopBGPID      string   `json:"next_hop_bgp_id"`
	NextNextHopBGPIDs []string `json:"next_next_hop_bgp_ids"`
}

// unmarshalNHCNNHN decodes an NNHN characteristic value. It returns nil when
// the length is less than 8 or is not a multiple of 4. The order of the
// Next-next-hop BGP IDs is kept and only the first of any duplicates is used
// (draft-ietf-idr-next-next-hop-nodes Section 2.4).
func unmarshalNHCNNHN(b []byte) *NHCNNHN {
	if len(b) < 8 || len(b)%4 != 0 {
		return nil
	}
	nnhn := &NHCNNHN{NextHopBGPID: net.IP(b[:4]).String()}
	seen := make(map[uint32]struct{}, len(b)/4-1)
	for p := 4; p < len(b); p += 4 {
		id := binary.BigEndian.Uint32(b[p : p+4])
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		nnhn.NextNextHopBGPIDs = append(nnhn.NextNextHopBGPIDs, net.IP(b[p:p+4]).String())
	}
	return nnhn
}

// UnmarshalNHC decodes an NHC path attribute value.
func UnmarshalNHC(b []byte) (*NHC, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("NHC too short: need 4 bytes for header, have %d", len(b))
	}
	nextHopLength := int(b[3])
	if len(b) < 4+nextHopLength {
		return nil, fmt.Errorf("NHC next hop truncated: need %d bytes, have %d", nextHopLength, len(b)-4)
	}
	nhc := &NHC{
		AFI:     binary.BigEndian.Uint16(b[:2]),
		SAFI:    b[2],
		NextHop: append([]byte(nil), b[4:4+nextHopLength]...),
	}
	elcSeen, nnhnSeen, bgpIDSeen := false, false, false
	for p := 4 + nextHopLength; p < len(b); {
		if len(b)-p < 4 {
			return nil, fmt.Errorf("NHC characteristic header truncated at offset %d: need 4 bytes, have %d", p, len(b)-p)
		}
		code := binary.BigEndian.Uint16(b[p : p+2])
		length := binary.BigEndian.Uint16(b[p+2 : p+4])
		p += 4
		if int(length) > len(b)-p {
			return nil, fmt.Errorf("NHC characteristic %d truncated at offset %d: need %d bytes, have %d", code, p, length, len(b)-p)
		}
		value := b[p : p+int(length)]
		p += int(length)
		switch code {
		case NHCCharacteristicELCv3:
			// draft-ietf-idr-elc Section 2.4: disregard a non-zero length and
			// every instance after the first.
			if elcSeen {
				nhc.DiscardedCharacteristics++
				continue
			}
			elcSeen = true
			if len(value) != 0 {
				nhc.DiscardedCharacteristics++
				continue
			}
			nhc.ELCv3 = true
		case NHCCharacteristicNNHN:
			// draft-ietf-idr-next-next-hop-nodes Section 2.4: discard a
			// malformed NNHN and every instance after the first.
			if nnhnSeen {
				nhc.DiscardedCharacteristics++
				continue
			}
			nnhnSeen = true
			nnhn := unmarshalNHCNNHN(value)
			if nnhn == nil {
				nhc.DiscardedCharacteristics++
				continue
			}
			nhc.NNHN = nnhn
		case NHCCharacteristicBGPID:
			if bgpIDSeen {
				nhc.DiscardedCharacteristics++
				continue
			}
			bgpIDSeen = true
			if len(value) != 8 {
				nhc.DiscardedCharacteristics++
				continue
			}
			if binary.BigEndian.Uint32(value[:4]) == 0 {
				nhc.DiscardedCharacteristics++
				continue
			}
			nhc.BGPID = &NHCBGPID{
				Identifier: net.IP(value[:4]).String(),
				AS:         binary.BigEndian.Uint32(value[4:8]),
			}
		}
		nhc.Characteristics = append(nhc.Characteristics, NHCCharacteristic{
			Code:   code,
			Length: length,
			Value:  append([]byte(nil), value...),
		})
	}
	if len(nhc.Characteristics) == 0 {
		return nil, errNHCNoUsableCharacteristics
	}
	return nhc, nil
}

// DiscardELCv3 removes the ELCv3 characteristic, for use when it was received
// with an unlabeled route (draft-ietf-idr-elc Section 2.3). It reports whether
// any characteristic remains.
func (n *NHC) DiscardELCv3() bool {
	if n.ELCv3 {
		n.ELCv3 = false
		kept := make([]NHCCharacteristic, 0, len(n.Characteristics))
		for _, characteristic := range n.Characteristics {
			if characteristic.Code == NHCCharacteristicELCv3 {
				n.DiscardedCharacteristics++
				continue
			}
			kept = append(kept, characteristic)
		}
		n.Characteristics = kept
	}
	return len(n.Characteristics) != 0
}

// SemanticallyMatchesNextHop reports whether the NHC and route next hops match.
func (n *NHC) SemanticallyMatchesNextHop(afi uint16, safi uint8, nextHop []byte, peerBGPID net.IP, peerAS uint32) bool {
	matches, requiresBGPID := n.nextHopAddressMatches(afi, safi, nextHop)
	if !matches {
		return false
	}
	if !requiresBGPID {
		return true
	}
	return n.BGPID != nil && peerBGPID.To4() != nil && n.BGPID.Identifier == peerBGPID.To4().String() && n.BGPID.AS == peerAS
}

func (n *NHC) nextHopAddressMatches(afi uint16, safi uint8, nextHop []byte) (bool, bool) {
	if n == nil || n.AFI != afi || n.SAFI != safi {
		return false, false
	}
	nhcComparable, nhcLinkLocal := comparableNHCNextHop(n.NextHop)
	routeComparable, routeLinkLocal := comparableNHCNextHop(nextHop)
	if nhcComparable == nil || routeComparable == nil || !bytes.Equal(nhcComparable, routeComparable) {
		return false, false
	}
	return true, nhcLinkLocal || routeLinkLocal
}

func comparableNHCNextHop(nextHop []byte) ([]byte, bool) {
	switch len(nextHop) {
	case net.IPv6len:
		ip := net.IP(nextHop)
		return nextHop, ip.IsLinkLocalUnicast()
	case 2 * net.IPv6len:
		ip := net.IP(nextHop[:net.IPv6len])
		return nextHop[:net.IPv6len], ip.IsLinkLocalUnicast()
	case 8 + net.IPv6len:
		ip := net.IP(nextHop[8:])
		return nextHop, ip.IsLinkLocalUnicast()
	case 2 * (8 + net.IPv6len):
		ip := net.IP(nextHop[8 : 8+net.IPv6len])
		return nextHop[:8+net.IPv6len], ip.IsLinkLocalUnicast()
	default:
		if len(nextHop) == 0 {
			return nil, false
		}
		return nextHop, false
	}
}
