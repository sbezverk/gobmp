package bgp

import (
	"encoding/json"
	"strings"
	"testing"
)

// The error of the first Prefix-SID attribute is kept for the diagnostic, and
// only the first attribute counts (RFC 7606 §3(g)).
func TestBaseAttributesPrefixSIDError(t *testing.T) {
	prefixSID := func(value ...byte) []byte { return buildAttr(0xC0, 40, value) }
	var (
		labelIndex      = prefixSID(0x01, 0x00, 0x07, 0, 0, 0, 0, 0, 0, 0xa4)
		shortLabelIndex = prefixSID(0x01, 0x00, 0x06, 0, 0, 0, 0, 0, 0)
		badL3           = prefixSID(0x05, 0x00, 0x00)
		badL2           = prefixSID(0x06, 0x00, 0x00)
		overrun         = prefixSID(0x09, 0x00, 0x04)
	)
	tests := []struct {
		name      string
		attrs     [][]byte
		wantError bool
		wantSID   bool // prefix_sid and bgp_prefix_sid are published
	}{
		// The legacy decoder accepts a Label-Index longer than seven octets.
		{name: "a Label-Index of length eight is reported", attrs: [][]byte{prefixSID(0x01, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0xa4)}, wantError: true},
		{name: "a malformed L3 Service TLV is reported", attrs: [][]byte{badL3}, wantError: true},
		{name: "a malformed L2 Service TLV is reported", attrs: [][]byte{badL2}, wantError: true},
		{name: "a Label-Index of the wrong length is reported", attrs: [][]byte{shortLabelIndex}, wantError: true},
		{name: "an unparseable attribute is reported", attrs: [][]byte{overrun}, wantError: true},
		{name: "a valid attribute is not reported", attrs: [][]byte{labelIndex}, wantSID: true},
		{name: "no attribute is not reported"},
		{name: "a later malformed attribute is ignored", attrs: [][]byte{labelIndex, badL3}, wantSID: true},
		{name: "a later valid attribute does not hide the first error", attrs: [][]byte{badL3, labelIndex}, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var raw []byte
			for _, attr := range tt.attrs {
				raw = append(raw, attr...)
			}
			got, err := UnmarshalBGPBaseAttributes(raw)
			if err != nil {
				t.Fatalf("UnmarshalBGPBaseAttributes(%x) error = %v, want nil", raw, err)
			}
			if gotError := got.PrefixSIDError() != nil; gotError != tt.wantError {
				t.Errorf("UnmarshalBGPBaseAttributes(%x) PrefixSIDError() = %v, want error: %t", raw, got.PrefixSIDError(), tt.wantError)
			}
			if (got.PrefixSID != nil) != tt.wantSID {
				t.Errorf("UnmarshalBGPBaseAttributes(%x) prefix_sid = %+v, want published: %t", raw, got.PrefixSID, tt.wantSID)
			}
			if (got.BGPPrefixSID != nil) != tt.wantSID {
				t.Errorf("UnmarshalBGPBaseAttributes(%x) bgp_prefix_sid = %+v, want published: %t", raw, got.BGPPrefixSID, tt.wantSID)
			}
		})
	}
}

func TestPrefixSIDErrorOfNilBaseAttributesIsNil(t *testing.T) {
	var ba *BaseAttributes
	if err := ba.PrefixSIDError(); err != nil {
		t.Errorf("(*BaseAttributes)(nil).PrefixSIDError() = %v, want nil", err)
	}
}

// The error is a diagnostic: it is neither published nor compared.
func TestPrefixSIDErrorIsNotPublishedOrCompared(t *testing.T) {
	raw := buildAttr(0xC0, 40, []byte{0x05, 0x00, 0x00})
	failed, err := UnmarshalBGPBaseAttributes(raw)
	if err != nil {
		t.Fatalf("UnmarshalBGPBaseAttributes(%x) error = %v, want nil", raw, err)
	}
	if failed.PrefixSIDError() == nil {
		t.Fatalf("UnmarshalBGPBaseAttributes(%x) PrefixSIDError() = nil, want an error", raw)
	}
	b, err := json.Marshal(failed)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v, want nil", err)
	}
	if strings.Contains(strings.ToLower(string(b)), "error") {
		t.Errorf("json.Marshal() = %s, want no error member", b)
	}
	if equal, diffs := failed.Equal(&BaseAttributes{}); !equal {
		t.Errorf("Equal() = false, %q, want true: the error is not compared", diffs)
	}
}

// A bad Label-Index length is reported with the rest of the attribute, so that
// the caller can apply the rule of the route's address family (RFC 8669 §3.1).
func TestGetAttrPrefixSIDReturnsTheRestWithTheError(t *testing.T) {
	update := &Update{PathAttributes: []PathAttribute{
		// The short Label-Index is followed by an Originator SRGB TLV.
		{AttributeType: 40, Attribute: []byte{0x01, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0x03, 0x00, 0x08, 0, 0, 0, 0, 0x64, 0, 0x03, 0xe8}},
	}}
	got, err := update.GetAttrPrefixSID()
	if err == nil || got == nil || got.LabelIndex != nil {
		t.Errorf("GetAttrPrefixSID() = %+v, %v, want a result without a Label-Index and an error", got, err)
	}
}
