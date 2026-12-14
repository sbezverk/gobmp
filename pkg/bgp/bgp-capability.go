package bgp

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/golang/glog"
	"github.com/sbezverk/tools"
)

// BGPCapabilities lists registered and active BGP Capabilities as defined in
// https://www.iana.org/assignments/capability-codes/capability-codes.xhtml
var BGPCapabilities = map[uint8]string{
	1:   "Multiprotocol Extensions for BGP-4",
	2:   "Route Refresh Capability for BGP-4",
	3:   "Outbound Route Filtering Capability",
	4:   "Multiple routes to a destination capability (deprecated)",
	5:   "Extended Next Hop Encoding",
	6:   "BGP Extended Message",
	7:   "BGPsec Capability",
	8:   "Multiple Labels Capability",
	9:   "BGP Role (TEMPORARY)",
	64:  "Graceful Restart Capability",
	65:  "Support for 4-octet AS number capability",
	67:  "Support for Dynamic Capability (capability specific)",
	68:  "Multisession BGP Capability",
	69:  "ADD-PATH Capability",
	70:  "Enhanced Route Refresh Capability",
	71:  "Long-Lived Graceful Restart (LLGR) Capability",
	72:  "Routing Policy Distribution",
	73:  "FQDN Capability",
	128: "Prestandard Route Refresh (deprecated)",
	129: "Prestandard Outbound Route Filtering (deprecated)",
	130: "Prestandard Outbound Route Filtering (deprecated)",
	131: "Prestandard Multisession (deprecated)",
	184: "Prestandard FQDN (deprecated)",
	185: "Prestandard OPERATIONAL message (deprecated)",
}

type CapabilityData struct {
	Value       []byte `json:"capability_value,omitempty"`
	Description string `json:"capability_descr,omitempty"`
}

// Capability Defines a structure for BGP Capability TLV which is sent as a part
// Informational TLVs in Open Message
// Known capability codes: https://www.iana.org/assignments/capability-codes/capability-codes.xhtml
// Capability structure: https://tools.ietf.org/html/rfc5492#section-4
type Capability map[uint8][]*CapabilityData

// BGPRole defines BGP Role values as specified in RFC 9234 Section 4.
type BGPRole uint8

const (
	BGPRoleProvider BGPRole = 0
	BGPRoleRS       BGPRole = 1
	BGPRoleRSClient BGPRole = 2
	BGPRoleCustomer BGPRole = 3
	BGPRolePeer     BGPRole = 4
)

// String returns the RFC 9234 §4.1 name of the role.
func (r BGPRole) String() string {
	switch r {
	case BGPRoleProvider:
		return "Provider"
	case BGPRoleRS:
		return "RS"
	case BGPRoleRSClient:
		return "RS-Client"
	case BGPRoleCustomer:
		return "Customer"
	case BGPRolePeer:
		return "Peer"
	default:
		return "Unknown(" + strconv.Itoa(int(r)) + ")"
	}
}

// IsEqual reports whether both roles have the same value.
func (r BGPRole) IsEqual(other BGPRole) bool {
	return r == other
}

// Validate returns an error if the role is not one of the values assigned in
// RFC 9234 §4.1 (Provider, RS, RS-Client, Customer, Peer).
func (r BGPRole) Validate() error {
	switch r {
	case BGPRoleProvider, BGPRoleRS, BGPRoleRSClient, BGPRoleCustomer, BGPRolePeer:
		return nil
	default:
		return fmt.Errorf("invalid BGP Role: %d", r)
	}
}

// IsCompatible reports whether r, the local role, is a valid pairing with other,
// the remote role, per the RFC 9234 §4.2 table: Provider/Customer,
// RS/RS-Client and Peer/Peer.
func (r BGPRole) IsCompatible(other BGPRole) bool {
	switch r {
	case BGPRoleProvider:
		return other == BGPRoleCustomer
	case BGPRoleRS:
		return other == BGPRoleRSClient
	case BGPRoleRSClient:
		return other == BGPRoleRS
	case BGPRoleCustomer:
		return other == BGPRoleProvider
	case BGPRolePeer:
		return other == BGPRolePeer
	default:
		return false
	}
}

func getAFISAFIString(afi uint16, safi uint8) string {
	var afiStr, safiStr string
	switch afi {
	case 1:
		afiStr = "IPv4"
	case 2:
		afiStr = "IPv6"
	case 16388:
		afiStr = "BGP-LS"
	}
	switch safi {
	case 1:
		safiStr = "Unicast"
	case 2:
		safiStr = "Multicast"
	case 4:
		safiStr = "MPLS Labels"
	case 70:
		safiStr = "BGP EVPN"
	case 71:
		safiStr = "BGP-LS"
	case 72:
		safiStr = "BGP-LS-VPN"
	case 128:
		safiStr = "MPLS-labeled VPN"
	}

	return " : afi=" + strconv.Itoa(int(afi)) + " safi=" + strconv.Itoa(int(safi)) + " " + safiStr + " " + afiStr
}

// UnmarshalBGPCapability builds BGP Capability Information TLV object
func UnmarshalBGPCapability(b []byte) (Capability, error) {
	if glog.V(6) {
		glog.Infof("UnmarshalBGPCapability Raw: %s", tools.MessageHex(b))
	}
	caps := make(Capability)
	if len(b) == 0 {
		return caps, nil
	}
	var seenRole *uint8
	for p := 0; p < len(b); {
		code := b[p]
		if p+2 > len(b) {
			return nil, fmt.Errorf("truncated capability header at offset %d: need 2 bytes, have %d", p, len(b)-p)
		}
		capStart := p
		p++
		length := b[p]
		p++
		if p+int(length) > len(b) {
			return nil, fmt.Errorf("truncated capability value at offset %d: need %d bytes, have %d", p, length, len(b)-p)
		}
		// RFC 6793 §3: the four-octet AS capability value is exactly four bytes.
		if code == 65 && length != 4 {
			return nil, fmt.Errorf("invalid AS4 capability (code 65) length at offset %d: need 4 bytes, have %d", capStart, length)
		}
		capData := &CapabilityData{}
		capData.Value = make([]byte, length)
		copy(capData.Value, b[p:p+int(length)])
		d, ok := BGPCapabilities[code]
		capData.Description = d
		if !ok {
			capData.Description = "Unknown capability " + strconv.Itoa(int(code))
		}
		if code == 1 {
			// According RFC https://tools.ietf.org/html/rfc2858#section-7 Length will always be 4 bytes.
			if length != 4 {
				return nil, fmt.Errorf("invalid capability length %d for Multiprotocol Extensions, expected 4", length)
			}
			afi := binary.BigEndian.Uint16(capData.Value[:2])
			safi := capData.Value[3]
			capData.Description += getAFISAFIString(afi, safi)
		}
		if code == 9 {
			// RFC 9234: BGP Role capability carries a single-octet Role value.
			if length != 1 {
				return nil, fmt.Errorf("invalid BGP Role capability (code 9) length %d at offset %d, expected 1", length, capStart)
			}
			// RFC 9234 §4.2: duplicate Role capabilities are tolerated only when they carry the same value.
			if seenRole != nil {
				if *seenRole != capData.Value[0] {
					return nil, fmt.Errorf("duplicate BGP Role capability (code 9) at offset %d with different values", capStart)
				}
				p += int(length)
				continue
			}
			// RFC 9234 §4.1: validate the BGP Role value.
			if err := BGPRole(capData.Value[0]).Validate(); err != nil {
				return nil, fmt.Errorf("invalid BGP Role capability (code 9) at offset %d: %w", capStart, err)
			}
			seenRole = &capData.Value[0]
			capData.Description += " : " + BGPRole(capData.Value[0]).String()
			caps[code] = append(caps[code], capData)
			p += int(length)
			continue
		}
		c, ok := caps[code]
		if !ok {
			c = make([]*CapabilityData, 0)
		}
		c = append(c, capData)
		caps[code] = c
		p += int(length)
	}

	return caps, nil
}
