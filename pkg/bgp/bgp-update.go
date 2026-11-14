package bgp

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgpls"
	"github.com/sbezverk/gobmp/pkg/prefixsid"
	"github.com/sbezverk/tools"
)

const (
	MP_REACH_NLRI   = 14
	MP_UNREACH_NLRI = 15
	BGP4_NLRI       = 0
)

// Update defines a structure of BGP Update message
type Update struct {
	WithdrawnRoutesLength    uint16
	WithdrawnRoutes          []byte
	TotalPathAttributeLength uint16
	PathAttributes           []PathAttribute
	NLRI                     []byte
	BaseAttributes           *BaseAttributes
	// TreatAsWithdraw marks an UPDATE the router reported as errored (RFC 7854
	// Section 4.7 code 0): its announcements are handled as withdrawn (RFC 7606
	// Section 2). It is set by the consumer, never decoded from the wire.
	TreatAsWithdraw bool
}

// GetAllAttributeID returns a slice of uint8 with all attribute type codes found in BGP Update
func (up *Update) GetAllAttributeID() []uint8 {
	attrs := make([]uint8, 0, len(up.PathAttributes))
	for _, attr := range up.PathAttributes {
		attrs = append(attrs, attr.AttributeType)
	}

	return attrs
}

// GetBaseAttrHash calculates 16 bytes MD5 Hash of all available base attributes.
func (up *Update) GetBaseAttrHash() string {
	h := md5.New()
	for _, attr := range up.PathAttributes {
		h.Write(attr.Attribute)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GetBGPLSAttribute returns the parsed BGP-LS Attribute (BGP path attribute
// type 29 per RFC 9552 §5.3), or NewAttributeNotFoundError when the update
// carries no such attribute. The attribute payload is a stream of BGP-LS TLVs;
// see RFC 9552 §9 Table 18 for the codepoint registry.
func (up *Update) GetBGPLSAttribute() (*bgpls.NLRI, error) {
	for _, attr := range up.PathAttributes {
		if attr.AttributeType == 29 {
			if up.BaseAttributes != nil && up.BaseAttributes.bgplsParsed != nil {
				return up.BaseAttributes.bgplsParsed, nil
			}
			if up.BaseAttributes != nil && up.BaseAttributes.bgplsErr != nil {
				return nil, up.BaseAttributes.bgplsErr
			}
			ls, err := bgpls.UnmarshalBGPLSNLRI(attr.Attribute)
			if err != nil {
				// RFC 9552 §8.2.2 Attribute Discard: producers publish the NLRI
				// without attribute fields, except BGP-LS-SPF, which RFC 9815
				// §7.1 treats as withdraw.
				glog.Errorf("discarding BGP-LS Attribute: %v", err)
				if up.BaseAttributes != nil {
					up.BaseAttributes.bgplsErr = err
				}
				return nil, err
			}
			if up.BaseAttributes != nil {
				up.BaseAttributes.bgplsParsed = ls
			}
			return ls, nil
		}
	}
	return nil, NewAttributeNotFoundError(29, "BGP-LS")
}

// Deprecated: use GetBGPLSAttribute. Kept for API compatibility.
func (up *Update) GetNLRI29() (*bgpls.NLRI, error) { return up.GetBGPLSAttribute() }

// GetAttrPrefixSID check for presence of BGP Attribute Prefix SID (40) and instantiates it
func (up *Update) GetAttrPrefixSID() (*prefixsid.PSid, error) {
	for _, attr := range up.PathAttributes {
		if attr.AttributeType == 40 {
			psid, err := prefixsid.UnmarshalBGPAttrPrefixSID(attr.Attribute)
			if err != nil {
				return nil, err
			}
			return psid, nil
		}
	}
	return nil, NewAttributeNotFoundError(40, "Prefix SID")
}

// HasPrefixSID check for presence of BGP Attribute Prefix SID (40) and returns true is found
func (up *Update) HasPrefixSID() bool {
	for _, attr := range up.PathAttributes {
		if attr.AttributeType == 40 {
			return true
		}
	}

	return false
}

func (up *Update) GetNLRIType() (uint8, int) {
	if len(up.PathAttributes) == 0 {
		// Fall back to default NLRI
		return BGP4_NLRI, 0
	}
	for i, p := range up.PathAttributes {
		switch p.AttributeType {
		case MP_REACH_NLRI:
			return MP_REACH_NLRI, i
		case MP_UNREACH_NLRI:
			return MP_UNREACH_NLRI, i
		}
	}

	return BGP4_NLRI, 0
}

// UnmarshalBGPUpdate builds a BGP Update object from the byte slice provided.
// AS_PATH width (2-byte vs 4-byte) is inferred by heuristic; use
// UnmarshalBGPUpdateWithAS4Hint when the caller has an authoritative indicator.
func UnmarshalBGPUpdate(b []byte) (*Update, error) {
	return unmarshalBGPUpdate(b, nil)
}

// UnmarshalBGPUpdateWithAS4Hint is UnmarshalBGPUpdate with an authoritative
// 4-byte-ASN indicator (typically PeerHeader.Is4ByteASN() per RFC 7854 §4.2,
// i.e. !A): true = 4-byte, false = 2-byte. Do not pass the raw A bit.
func UnmarshalBGPUpdateWithAS4Hint(b []byte, as4 bool) (*Update, error) {
	return unmarshalBGPUpdate(b, &as4)
}

func unmarshalBGPUpdate(b []byte, as4hint *bool) (*Update, error) {
	if glog.V(6) {
		glog.Infof("BGPUpdate Raw: %s", tools.MessageHex(b))
	}
	p := 0
	u := Update{}
	if p+2 > len(b) {
		return nil, fmt.Errorf("not enough bytes to unmarshal Withdrawn Routes Length: need 2 bytes, have %d", len(b)-p)
	}
	u.WithdrawnRoutesLength = binary.BigEndian.Uint16(b[p : p+2])
	p += 2
	if p+int(u.WithdrawnRoutesLength) > len(b) {
		return nil, fmt.Errorf("not enough bytes to unmarshal Withdrawn Routes: need %d bytes, have %d", u.WithdrawnRoutesLength, len(b)-p)
	}
	u.WithdrawnRoutes = make([]byte, u.WithdrawnRoutesLength)
	copy(u.WithdrawnRoutes, b[p:p+int(u.WithdrawnRoutesLength)])
	p += int(u.WithdrawnRoutesLength)
	if p+2 > len(b) {
		return nil, fmt.Errorf("not enough bytes to unmarshal Total Path Attribute Length: need 2 bytes, have %d", len(b)-p)
	}
	u.TotalPathAttributeLength = binary.BigEndian.Uint16(b[p : p+2])
	p += 2
	if p+int(u.TotalPathAttributeLength) > len(b) {
		return nil, fmt.Errorf("not enough bytes to unmarshal Path Attributes: need %d bytes, have %d", u.TotalPathAttributeLength, len(b)-p)
	}
	// Single pass: parse path attributes and populate base attributes simultaneously
	attrs, baseAttrs, err := unmarshalBGPPathAttributes(b[p:p+int(u.TotalPathAttributeLength)], as4hint)
	if err != nil {
		return nil, err
	}
	u.PathAttributes = attrs
	u.BaseAttributes = baseAttrs
	p += int(u.TotalPathAttributeLength)
	u.NLRI = make([]byte, len(b)-p)
	copy(u.NLRI, b[p:])

	return &u, nil
}
