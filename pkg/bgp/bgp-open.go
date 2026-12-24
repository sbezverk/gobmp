package bgp

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/golang/glog"
	"github.com/sbezverk/tools"
)

const (
	// BGPMinOpenMessageLength defines a minimum length of BGP Open Message
	BGPMinOpenMessageLength = 29
	BGPMessageMarkerLength  = 16
)

// OpenMessage defines BGP Open Message structure
type OpenMessage struct {
	Length             uint16
	Type               byte
	Version            byte
	MyAS               uint16
	HoldTime           uint16
	BGPID              []byte
	OptParamLen        byte
	OptionalParameters []InformationalTLV
	Capabilities       Capability
}

// GetCapabilities returns a slice of Capabilities attributes found in Informational TLV slice
func (o *OpenMessage) GetCapabilities() Capability {
	return o.Capabilities
}

// Is4BytesASCapable returns true or false if Open message originated by 4 bytes AS capable speaker
// in case of true, it also returns 4 bytes Autonomous System Number.
func (o *OpenMessage) Is4BytesASCapable() (uint32, bool) {
	if o == nil {
		return 0, false
	}
	v := o.Capabilities[65]
	if len(v) == 0 || v[0] == nil || len(v[0].Value) < 4 {
		return 0, false
	}

	return binary.BigEndian.Uint32(v[0].Value), true
}

// AddPathCapability returns a map of NLRI types and bool indicating if a particular NLRI type
// supports Add Path capability
func (o *OpenMessage) AddPathCapability() map[int]bool {
	m := make(map[int]bool)
	v, ok := o.Capabilities[69]
	if !ok {
		return m
	}
	if len(v) == 0 {
		glog.Errorf("empty AddPath capability")
		return m
	}
	for _, tlv := range v {
		if glog.V(6) {
			glog.Infof("AddPath Capability Raw: %s", tools.MessageHex(tlv.Value))
		}
		if len(tlv.Value)%4 != 0 {
			glog.Errorf("invalid length of AddPath capability %d", len(tlv.Value))
			continue
		}
		for p := 0; p < len(tlv.Value); p += 4 {
			afi := binary.BigEndian.Uint16(tlv.Value[p : p+2])
			safi := tlv.Value[p+2]
			flag := tlv.Value[p+3] == 3
			m[NLRIMessageType(afi, safi)] = flag
			if glog.V(6) {
				glog.Infof("AddPath Capability for AFI/SAFI: %d/%d is %t", afi, safi, flag)
			}
		}
	}

	return m
}

// IsMultiLabelCapable returns true or false if Open message originated by a bgp speaker
// supporting Multiple Label Capability
func (o *OpenMessage) IsMultiLabelCapable() bool {
	if _, ok := o.Capabilities[8]; ok {
		return true
	}

	return false
}

// BGPRoleCapability returns the BGP Role value and true if the Open message
// contains exactly one BGP Role capability (code 9, RFC 9234). If the
// capability is absent or duplicated, it returns 0 and false. Malformed Role
// capabilities are rejected during capability parsing and cause
// UnmarshalBGPOpenMessage to fail.
func (o *OpenMessage) BGPRoleCapability() (BGPRole, bool) {
	v, ok := o.Capabilities[9]
	if !ok || len(v) != 1 {
		return 0, false
	}
	if len(v[0].Value) != 1 {
		return 0, false
	}

	return BGPRole(v[0].Value[0]), true
}

// LocalASN returns the local autonomous system number from the Open message.
// If the Open message indicates 4-byte AS capability, it returns the 4-byte ASN.
// Otherwise, it returns the 2-byte MyAS field as a uint32.
func (o *OpenMessage) LocalASN() uint32 {
	if o == nil {
		return 0
	}
	localASN, cap65 := o.Is4BytesASCapable()
	if cap65 {
		return localASN
	}
	return uint32(o.MyAS)
}

// UnmarshalBGPOpenMessage validate information passed in byte slice and returns BGPOpenMessage object
func UnmarshalBGPOpenMessage(b []byte) (*OpenMessage, error) {
	if glog.V(6) {
		glog.Infof("BGPOpenMessage Raw: %s", tools.MessageHex(b))
	}
	if len(b) < BGPMinOpenMessageLength-BGPMessageMarkerLength {
		return nil, fmt.Errorf("BGP Open Message length %d is invalid", len(b))
	}
	var err error
	p := 0
	m := OpenMessage{
		BGPID: make([]byte, 4),
	}
	m.Length = binary.BigEndian.Uint16(b[p : p+2])
	p += 2
	if b[p] != 1 {
		return nil, fmt.Errorf("invalid message type %d for BGP Open Message", b[p])
	}
	m.Type = b[p]
	p++
	if b[p] != 4 {
		return nil, fmt.Errorf("invalid message version %d for BGP Open Message", b[p])
	}
	m.Version = b[p]
	p++
	m.MyAS = binary.BigEndian.Uint16(b[p : p+2])
	p += 2
	m.HoldTime = binary.BigEndian.Uint16(b[p : p+2])
	switch {
	case m.HoldTime == 0:
		fallthrough
	case m.HoldTime >= 3:
	default:
		return nil, fmt.Errorf("invalid Hold Time %d for BGP Open Message", m.HoldTime)
	}

	p += 2
	copy(m.BGPID, b[p:p+4])
	// According to RFC 6286 BGP ID of 0.0.0.0 is invalid for BGP Open Message
	if bytes.Equal(m.BGPID, []byte{0, 0, 0, 0}) {
		return nil, fmt.Errorf("invalid BGP ID %v for BGP Open Message", m.BGPID)
	}
	p += 4
	m.OptParamLen = b[p]
	p++
	if m.OptParamLen != 0 {
		optStart := p
		optEnd := p + int(m.OptParamLen)
		extendedParamLen := false
		// RFC 9072: if OptParamLen == 255 and the next byte is also 255 (Non-Ext OP Type),
		// the Optional Parameters use the extended encoding with a 2-byte total length field
		// and 2-byte individual parameter length fields.
		if m.OptParamLen == 255 && p < len(b) && b[p] == 255 {
			if p+3 > len(b) {
				return nil, fmt.Errorf("BGP Open Message too short for RFC 9072 extended Optional Parameters header: need 3 bytes, have %d", len(b)-p)
			}
			extLen := int(binary.BigEndian.Uint16(b[p+1 : p+3]))
			optStart = p + 3 // skip Non-Ext OP Type (1 byte) + Extended Opt. Parm. Length (2 bytes)
			optEnd = optStart + extLen
			extendedParamLen = true
			if optEnd > len(b) {
				return nil, fmt.Errorf("BGP Open Message RFC 9072 extended Optional Parameters: need %d bytes, have %d", extLen, len(b)-optStart)
			}
		}
		if !extendedParamLen && optEnd > len(b) {
			return nil, fmt.Errorf("BGP Open Message Optional Parameters: need %d bytes, have %d", m.OptParamLen, len(b)-p)
		}
		if m.OptionalParameters, m.Capabilities, err = unmarshalTLVs(b[optStart:optEnd], extendedParamLen); err != nil {
			return nil, err
		}
	}

	return &m, nil
}
