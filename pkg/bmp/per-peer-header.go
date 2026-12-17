package bmp

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/base"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/tools"
)

var (
	ErrInvFlagRequestForPeerType = errors.New("unsupported request for the peer type")
)

type PeerType uint8

const (
	PeerType0 PeerType = iota
	PeerType1
	PeerType2
	PeerType3
	// PeerTypeUnknown represents unrecognized peer types; callers SHOULD ignore or drop
	// messages using this type in accordance with RFC 7854 recommendations.
	PeerTypeUnknown = 0xff
)

// ErrUnknownPeerType is returned by UnmarshalPerPeerHeader when the peer type
// byte is not one of the four values defined in RFC 7854 / RFC 9069. The
// caller SHOULD skip the current message and continue processing subsequent
// messages, consistent with RFC 7854 §11 extensibility guidance.
var ErrUnknownPeerType = errors.New("unknown BMP peer type")

// PerPeerHeader defines BMP Per-Peer Header per rfc7854
type PerPeerHeader struct {
	PeerType PeerType
	// 	0 1 2 3 4 5 6 7
	// 	+-+-+-+-+-+-+-+-+
	// 	|F| | | | | | | |
	// 	+-+-+-+-+-+-+-+-+
	// *  The F flag indicates that the Loc-RIB is filtered.  This MUST be
	// set when a filter is applied to Loc-RIB routes sent to the BMP
	// collector.
	flagF             bool
	flagV             bool
	flagL             bool
	flagA             bool
	flagO             bool
	PeerDistinguisher []byte // *PeerDistinguisher
	PeerAddress       []byte
	PeerAS            uint32
	PeerBGPID         []byte
	PeerTimestamp     []byte
	// Identity is attached by the message producer and is not part of the BMP
	// Per-Peer Header wire format.
	Identity PeerIdentity
}

// Len returns the length of PerPeerHeader structure
func (p *PerPeerHeader) Len() int {
	return 1 + 1 + len(p.PeerDistinguisher) + len(p.PeerAddress) + 4 + len(p.PeerBGPID) + len(p.PeerTimestamp)
}

func peerType(b byte) (PeerType, error) {
	// Extracting Peer type
	// *  Peer Type = 0: Global Instance Peer
	// *  Peer Type = 1: RD Instance Peer
	// *  Peer Type = 2: Local Instance Peer
	// *  Peer Type = 3: Local RIB Peer, RFC9069
	switch PeerType(b) {
	case PeerType0:
		return PeerType0, nil
	case PeerType1:
		return PeerType1, nil
	case PeerType2:
		return PeerType2, nil
	case PeerType3:
		return PeerType3, nil
	default:
		// RFC 7854 §11: implementations MUST ignore messages with unrecognized
		// peer types and continue processing subsequent messages. Return a
		// sentinel so callers can skip this message without aborting the stream.
		glog.V(2).Infof("unknown BMP peer type %d — skipping message", b)
		return PeerTypeUnknown, ErrUnknownPeerType
	}
}

func (p *PerPeerHeader) GetPeerTimestamp() string {
	t := time.Date(1970, time.January, 1, 0, 0, 0, 0, time.UTC)
	ts := time.Second * time.Duration(binary.BigEndian.Uint32(p.PeerTimestamp[0:4]))
	// RFC 7854 Section 4.2: Second 4 bytes are microseconds, not nanoseconds
	tms := time.Microsecond * time.Duration(binary.BigEndian.Uint32(p.PeerTimestamp[4:8]))
	t = t.Add(ts)
	t = t.Add(tms)
	return t.Format(time.RFC3339Nano)
}

// GetPeerHash calculates Peer Hash and returns as a hex string
func (p *PerPeerHeader) GetPeerHash() string {
	h := md5.New()
	h.Write(p.PeerDistinguisher)
	h.Write(p.PeerAddress)
	var asBuf [20]byte
	h.Write(strconv.AppendUint(asBuf[:0], uint64(p.PeerAS), 10))
	h.Write(p.PeerBGPID)
	var digest [md5.Size]byte
	return hex.EncodeToString(h.Sum(digest[:0]))
}

// GetPeerBGPIDString returns a string representation of Peer BGP ID
func (p *PerPeerHeader) GetPeerBGPIDString() string {
	ip := net.IP(p.PeerBGPID)
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// GetPeerAddrString returns a string representation of Peer address
func (p *PerPeerHeader) GetPeerAddrString() string {
	if len(p.PeerAddress) < 16 {
		return ""
	}
	if p.PeerType != PeerType3 && p.flagV {
		// IPv6 specific conversions
		return net.IP(p.PeerAddress).To16().String()
	}
	// IPv4 specific conversions
	return net.IP(p.PeerAddress[12:]).String()
}

// IsAdjRIBIn returns true if route is from Adj-RIB-In (O flag not set)
// Per RFC 8671: O=0 indicates Adj-RIB-In (routes received from peer)
func (p *PerPeerHeader) IsAdjRIBIn() (bool, error) {
	if p.PeerType != PeerType3 {
		return !p.flagO, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsAdjRIBOut returns true if route is from Adj-RIB-Out (O flag set)
// Per RFC 8671: O=1 indicates Adj-RIB-Out (routes being advertised to peer)
func (p *PerPeerHeader) IsAdjRIBOut() (bool, error) {
	if p.PeerType != PeerType3 {
		return p.flagO, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsPrePolicy returns true if L flag is not set (pre-policy)
// Per RFC 7854/8671: L=0 indicates pre-policy (before policy application)
func (p *PerPeerHeader) IsPrePolicy() (bool, error) {
	if p.PeerType != PeerType3 {
		return !p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsPostPolicy returns true if L flag is set (post-policy)
// Per RFC 7854/8671: L=1 indicates post-policy (after policy application)
func (p *PerPeerHeader) IsPostPolicy() (bool, error) {
	if p.PeerType != PeerType3 {
		return p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// WithoutPolicyFlag returns a copy of the header with the L flag cleared. The
// L flag has no significance for Route Mirroring messages (RFC 7854 Section
// 4.2), so a mirrored message carries no post-policy label.
func (p *PerPeerHeader) WithoutPolicyFlag() *PerPeerHeader {
	c := *p
	c.flagL = false
	return &c
}

// Is4ByteASN returns true if AS_PATH uses 4-byte ASNs, false for 2-byte ASNs.
// Per RFC 7854 §4.2: A flag set to 1 indicates legacy 2-byte AS_PATH format;
// A flag set to 0 indicates 4-byte AS_PATH format (RFC 6793). Returns
// ErrInvFlagRequestForPeerType for PeerType3 where the flag is not defined.
func (p *PerPeerHeader) Is4ByteASN() (bool, error) {
	if p.PeerType != PeerType3 {
		return !p.flagA, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsAdjRIBInPre returns true if route is from Adj-RIB-In Pre-Policy (O=0, L=0)
// Per RFC 7854/8671: Routes received from peer before inbound policy
func (p *PerPeerHeader) IsAdjRIBInPre() (bool, error) {
	if p.PeerType != PeerType3 {
		return !p.flagO && !p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsAdjRIBInPost returns true if route is from Adj-RIB-In Post-Policy (O=0, L=1)
// Per RFC 7854/8671: Routes received from peer after inbound policy
func (p *PerPeerHeader) IsAdjRIBInPost() (bool, error) {
	if p.PeerType != PeerType3 {
		return !p.flagO && p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsAdjRIBOutPre returns true if route is from Adj-RIB-Out Pre-Policy (O=1, L=0)
// Per RFC 8671: Routes advertised to peer before outbound policy
func (p *PerPeerHeader) IsAdjRIBOutPre() (bool, error) {
	if p.PeerType != PeerType3 {
		return p.flagO && !p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsAdjRIBOutPost returns true if route is from Adj-RIB-Out Post-Policy (O=1, L=1)
// Per RFC 8671: Routes advertised to peer after outbound policy
func (p *PerPeerHeader) IsAdjRIBOutPost() (bool, error) {
	if p.PeerType != PeerType3 {
		return p.flagO && p.flagL, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsLocRIBFiltered returns true if PeerType is 3 and F flag is set, otherwise it returns error
func (p *PerPeerHeader) IsLocRIBFiltered() (bool, error) {
	if p.PeerType == PeerType3 {
		return p.flagF, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsLocRIB returns true if PeerType is 3 (Loc-RIB), regardless of F flag
// Per RFC 9069: All routes from PeerType 3 are Loc-RIB routes (filtered or not)
func (p *PerPeerHeader) IsLocRIB() (bool, error) {
	if p.PeerType == PeerType3 {
		return true, nil
	}

	return false, ErrInvFlagRequestForPeerType
}

// IsRemotePeerIPv6 returns true if Remote Peer is IPv6 for PeerType is 0,1 or 2, for Peer Type 3 always returns false.
// Per RFC 7854: V flag (bit 7) indicates IPv4 (0) or IPv6 (1) peer address
func (p *PerPeerHeader) IsRemotePeerIPv6() bool {
	if p.PeerType != PeerType3 {
		return p.flagV
	}

	return false
}

// GetPeerDistinguisherString returns string representation of Peer's distinguisher
// depending on the peer's type.
func (p *PerPeerHeader) GetPeerDistinguisherString() string {
	pd := "0:0"
	switch p.PeerType {
	case PeerType0:
		break
	case PeerType1:
		fallthrough
	case PeerType3:
		if rd, err := base.MakeRD(p.PeerDistinguisher); err != nil {
			break
		} else {
			return rd.String()
		}
	case PeerType2:
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(p.PeerDistinguisher)), 10)
	}

	return pd
}

// GetTableKey identifies a Loc-RIB by BGP-ID and all eight distinguisher bytes
// (RFC 9069 Section 6.1.1). Other peer types retain the legacy key format.
func (p *PerPeerHeader) GetTableKey() string {
	if p.PeerType == PeerType3 {
		return p.GetPeerBGPIDString() + ":" + hex.EncodeToString(p.PeerDistinguisher)
	}
	return p.GetPeerBGPIDString() + p.GetPeerDistinguisherString()
}

// PeerIdentity returns the cache key for a peer identity. Peer Types 0/1/2 use
// the peer address, ASN, BGP ID, and distinguisher. Peer Type 3 represents a
// Loc-RIB and intentionally omits peer address and ASN. Distinguisher bytes
// are used directly: formatted RDs can hide different types or opaque values.
func (p *PerPeerHeader) PeerIdentity() string {
	if p.PeerType > PeerType3 {
		return ""
	}
	var buf [96]byte // fits typical keys; append grows it otherwise
	b := strconv.AppendUint(buf[:0], uint64(p.PeerType), 10)
	b = append(b, '-')
	b = hex.AppendEncode(b, p.PeerDistinguisher)
	b = append(b, '-')
	if p.PeerType != PeerType3 {
		b = append(b, p.GetPeerAddrString()...)
		b = append(b, '-')
		b = strconv.AppendUint(b, uint64(p.PeerAS), 10)
		b = append(b, '-')
	}
	return string(append(b, p.GetPeerBGPIDString()...))
}

// PeerIdentity holds information about the peer's identity extracted from the BMP PeerUP message.
type PeerIdentity struct {
	SpeakerIP      string
	SpeakerHash    string
	RouterIP       string
	RouterHash     string
	PeerIP         string
	PeerHash       string
	IsLocRIB       bool
	LocalRouteRole *bgp.BGPRole
	PeerRouteRole  *bgp.BGPRole
	// Local autonomous system number of a bmp speaker, it is extracted from
	// Peer Up BGP Open SENT message.
	LocalASN uint32
}

func (p PeerIdentity) String() string {
	rolesStr := ""
	if p.LocalRouteRole != nil {
		rolesStr += "LocalRouteRole: " + p.LocalRouteRole.String() + ", "
	}
	if p.PeerRouteRole != nil {
		rolesStr += "PeerRouteRole: " + p.PeerRouteRole.String() + ", "
	}
	return "SpeakerIP: " + p.SpeakerIP + ", SpeakerHash: " + p.SpeakerHash +
		", RouterIP: " + p.RouterIP + ", RouterHash: " + p.RouterHash +
		", PeerIP: " + p.PeerIP + ", PeerHash: " + p.PeerHash +
		", IsLocRIB: " + strconv.FormatBool(p.IsLocRIB) + ", LocalASN: " + strconv.FormatUint(uint64(p.LocalASN), 10) + func() string {
		if rolesStr != "" {
			return ", " + rolesStr
		}
		return rolesStr
	}()
}

func equalRoles(a, b *bgp.BGPRole) bool {
	if a == nil && b == nil {
		return true
	}
	if a != nil && b != nil {
		return *a == *b
	}
	return false
}

func (p PeerIdentity) IsEqual(other PeerIdentity) bool {
	lroles := equalRoles(p.LocalRouteRole, other.LocalRouteRole)
	proles := equalRoles(p.PeerRouteRole, other.PeerRouteRole)

	return p.SpeakerIP == other.SpeakerIP &&
		p.SpeakerHash == other.SpeakerHash &&
		p.RouterIP == other.RouterIP &&
		p.RouterHash == other.RouterHash &&
		p.PeerIP == other.PeerIP &&
		p.PeerHash == other.PeerHash &&
		p.IsLocRIB == other.IsLocRIB &&
		p.LocalASN == other.LocalASN &&
		lroles &&
		proles
}

func isZeroOrEmptyIP(s string) bool {
	if s == "" {
		return true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return true
	}
	return ip.IsUnspecified()
}

func md5Hex(s string) string {
	h := md5.New()
	h.Write([]byte(s))
	var digest [md5.Size]byte
	return hex.EncodeToString(h.Sum(digest[:0]))
}

func identityHash(s string) string {
	if isZeroOrEmptyIP(s) {
		return ""
	}
	return md5Hex(s)
}

func localAddressFromPeerUp(peerUp *PeerUpMessage) string {
	if peerUp == nil || len(peerUp.LocalAddress) < 16 {
		return ""
	}
	return peerUp.GetLocalAddressString()
}

func identityAddress(localIP, speakerIP string) string {
	if !isZeroOrEmptyIP(localIP) {
		return localIP
	}
	if !isZeroOrEmptyIP(speakerIP) {
		return speakerIP
	}
	return localIP
}

func IdentityFromPeerUp(msg Message) PeerIdentity {
	id := IdentityFromPeerHeader(msg)
	ph := msg.PeerHeader
	peerUp, ok := msg.Payload.(*PeerUpMessage)
	if ph == nil || !ok || peerUp == nil {
		return id
	}
	localIP := localAddressFromPeerUp(peerUp)
	routerIP := identityAddress(localIP, msg.SpeakerIP)

	// Check if Peer Up message carries Route Roles Capability in both BGP Open Sent and Received
	// If both BGP Open messages contain Route Roles Capability, extract and assign them to the peer identity
	if peerUp.SentOpen != nil && peerUp.ReceivedOpen != nil {
		if sentRole, ok := peerUp.SentOpen.BGPRoleCapability(); ok {
			if receivedRole, ok := peerUp.ReceivedOpen.BGPRoleCapability(); ok {
				if sentRole.IsCompatible(receivedRole) {
					id.LocalRouteRole = &sentRole
					id.PeerRouteRole = &receivedRole
				}
			}
		}
	}
	if peerUp.SentOpen != nil {
		id.LocalASN = peerUp.SentOpen.LocalASN()
	}
	if ph.PeerType == PeerType3 {
		id.SpeakerIP = msg.SpeakerIP
		id.SpeakerHash = identityHash(msg.SpeakerIP)
		id.RouterIP = routerIP
		id.RouterHash = identityHash(routerIP)
		id.PeerIP = ""
		id.IsLocRIB = true
		return id
	}
	id.SpeakerIP = msg.SpeakerIP
	id.SpeakerHash = identityHash(msg.SpeakerIP)
	id.RouterIP = routerIP
	id.RouterHash = identityHash(routerIP)
	id.PeerIP = ph.GetPeerAddrString()
	id.IsLocRIB = false
	return id
}

func IdentityFromPeerHeader(msg Message) PeerIdentity {
	ph := msg.PeerHeader

	peer := PeerIdentity{
		SpeakerIP:   msg.SpeakerIP,
		SpeakerHash: identityHash(msg.SpeakerIP),
		RouterIP:    msg.SpeakerIP,
		RouterHash:  identityHash(msg.SpeakerIP),
	}

	if ph == nil {
		return peer
	}

	peer.PeerHash = ph.GetPeerHash()
	peer.IsLocRIB = ph.PeerType == PeerType3
	if ph.PeerType != PeerType3 {
		peer.PeerIP = ph.GetPeerAddrString()
	}

	return peer
}

// UnmarshalPerPeerHeader processes Per-Peer header
func UnmarshalPerPeerHeader(b []byte) (*PerPeerHeader, error) {
	if glog.V(6) {
		glog.Infof("BMP Per Peer Header Raw: %s", tools.MessageHex(b))
	}
	if len(b) < PerPeerHeaderLength {
		return nil, fmt.Errorf("not enough bytes to decode BMP per-peer header, need %d bytes, have %d", PerPeerHeaderLength, len(b))
	}
	pph := &PerPeerHeader{
		PeerDistinguisher: make([]byte, 8), // newPeerDistinguisher(),
		PeerAddress:       make([]byte, 16),
		PeerBGPID:         make([]byte, 4),
		PeerTimestamp:     make([]byte, 8),
	}
	p := 0
	var err error
	if pph.PeerType, err = peerType(b[p]); err != nil {
		return nil, err
	}
	p++
	if pph.PeerType == PeerType3 {
		// Flag F is applicable only to Peer type 3
		pph.flagF = b[p]&0x80 == 0x80
	} else {
		// Flags V,L,A and O applicable ONLY to Peer Type 0, 1 and 2
		pph.flagV = b[p]&0x80 == 0x80
		pph.flagL = b[p]&0x40 == 0x40
		pph.flagA = b[p]&0x20 == 0x20
		pph.flagO = b[p]&0x10 == 0x10
	}
	p++
	// RD 8 bytes
	copy(pph.PeerDistinguisher, b[p:p+8])
	p += 8
	// Peer Address 16 bytes but for IPv4 case only last 4 bytes needed
	copy(pph.PeerAddress, b[p:p+16])
	p += 16
	pph.PeerAS = binary.BigEndian.Uint32(b[p : p+4])
	p += 4
	copy(pph.PeerBGPID, b[p:p+4])
	p += 4
	// Store Peer's timestamp (8 bytes) as a slice
	copy(pph.PeerTimestamp, b[p:p+8])

	return pph, nil
}
