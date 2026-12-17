package prefixsid

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-test/deep"
	"github.com/sbezverk/gobmp/pkg/srv6"
)

// srgbTLV returns an Originator SRGB TLV (type 3) whose Length is length and
// whose value is Flags 0x0001 followed by filler octets: 0x00 0x00 0x64 0x00
// 0x03 0xe8 repeated, cut to the value size.
func srgbTLV(length int) []byte {
	entry := []byte{0x00, 0x00, 0x64, 0x00, 0x03, 0xe8}
	value := make([]byte, 0, length)
	if length >= 2 {
		value = append(value, 0x00, 0x01)
	}
	for len(value) < length {
		value = append(value, entry[(len(value)-2)%len(entry)])
	}
	return append([]byte{0x03, byte(length >> 8), byte(length)}, value...)
}

func labelIndexTLV(index byte) []byte {
	return []byte{0x01, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, index}
}

func TestUnmarshalBGPAttrPrefixSIDChecksOriginatorSRGBLength(t *testing.T) {
	l3 := &srv6.L3Service{SubTLVs: map[uint8][]srv6.SvcSubTLV{
		1: {&srv6.InformationSubTLV{SID: "2001:db8::1", EndpointBehavior: 19}},
	}}
	entry := SRGB{First: 100, Number: 1000}
	others := &PSid{LabelIndex: &LabelIndexTLV{Type: 1, Length: 7, LabelIndex: 164}, SRv6L3Service: l3}
	tests := []struct {
		name      string
		length    int
		wantSRGB  []SRGB
		wantError bool
	}{
		{name: "an SRGB of length 0 is invalid", length: 0, wantError: true},
		{name: "an SRGB of length 2 holds no entry and is invalid", length: 2, wantError: true},
		{name: "an SRGB of length 7 is invalid", length: 7, wantError: true},
		{name: "an SRGB of length 9 is invalid", length: 9, wantError: true},
		{name: "an SRGB of length 8 holds one entry", length: 8, wantSRGB: []SRGB{entry}},
		{name: "an SRGB of length 14 holds two entries", length: 14, wantSRGB: []SRGB{entry, entry}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := slices.Concat(labelIndexTLV(0xa4), srgbTLV(tc.length), firstL3ServiceTLV)
			want := &PSid{LabelIndex: others.LabelIndex, SRv6L3Service: others.SRv6L3Service}
			if !tc.wantError {
				want.OriginatorSRGB = &OriginatorSRGBTLV{Type: 3, Length: uint16(tc.length), Flags: 1, SRGB: tc.wantSRGB}
			}

			got, err := UnmarshalBGPAttrPrefixSID(input)

			if isLength := errors.Is(err, ErrTLVLength); isLength != tc.wantError || (err != nil) != tc.wantError {
				t.Fatalf("UnmarshalBGPAttrPrefixSID(%x) error = %v, want ErrTLVLength: %t", input, err, tc.wantError)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("UnmarshalBGPAttrPrefixSID(%x) differs from want: %v", input, deep.Equal(got, want))
			}
		})
	}
}

func TestUnmarshalBGPAttrPrefixSIDNamesL2ServiceErrorsAsL2(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "a truncated Sub-TLV header", input: []byte{0x06, 0x00, 0x02, 0x00, 0x01}},
		{name: "a Sub-TLV value running past the TLV", input: []byte{0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x09}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := UnmarshalBGPAttrPrefixSID(tc.input)

			if err == nil || !errors.Is(err, ErrSRv6ServiceMalformed) {
				t.Fatalf("UnmarshalBGPAttrPrefixSID(%x) error = %v, want ErrSRv6ServiceMalformed", tc.input, err)
			}
			if !strings.Contains(err.Error(), "L2 service") || strings.Contains(err.Error(), "L3") {
				t.Errorf("UnmarshalBGPAttrPrefixSID(%x) error = %q, want it to name L2 and not L3", tc.input, err)
			}
		})
	}
}

func TestUnmarshalBGPAttrPrefixSIDRejectsEmptyLabelIndex(t *testing.T) {
	input := slices.Concat([]byte{0x01, 0x00, 0x00}, firstL3ServiceTLV)

	got, err := UnmarshalBGPAttrPrefixSID(input)

	if !errors.Is(err, ErrTLVLength) {
		t.Fatalf("UnmarshalBGPAttrPrefixSID(%x) error = %v, want ErrTLVLength", input, err)
	}
	if got == nil || got.LabelIndex != nil || got.SRv6L3Service == nil {
		t.Errorf("UnmarshalBGPAttrPrefixSID(%x) = %+v, want only the SRv6 L3 Service", input, got)
	}
}

// RFC 8669 §6: all but the first occurrence of a recognized TLV are discarded.
func TestUnmarshalBGPAttrPrefixSIDKeepsFirstOccurrence(t *testing.T) {
	var (
		badLabelIndex = []byte{0x01, 0x00, 0x06, 0, 0, 0, 0, 0, 0}
		srgb8         = srgbTLV(8)
		srgb14        = srgbTLV(14)
	)
	tests := []struct {
		name      string
		input     []byte
		wantLabel uint32 // zero: no Label-Index
		wantSRGBs int    // zero: no Originator SRGB
		wantError bool
	}{
		{name: "the first of two Label-Index TLVs is kept",
			input: slices.Concat(labelIndexTLV(1), labelIndexTLV(2)), wantLabel: 1},
		{name: "the first of two Originator SRGB TLVs is kept",
			input: slices.Concat(srgb8, srgb14), wantSRGBs: 1},
		{name: "a Label-Index of a bad length blocks a later valid one",
			input: slices.Concat(badLabelIndex, labelIndexTLV(2)), wantError: true},
		{name: "an Originator SRGB of a bad length blocks a later valid one",
			input: slices.Concat(srgbTLV(9), srgb8), wantError: true},
		{name: "a later Label-Index of a bad length is ignored without an error",
			input: slices.Concat(labelIndexTLV(1), badLabelIndex), wantLabel: 1},
		{name: "a later Originator SRGB of a bad length is ignored without an error",
			input: slices.Concat(srgb8, srgbTLV(9)), wantSRGBs: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := UnmarshalBGPAttrPrefixSID(tc.input)

			if errors.Is(err, ErrTLVLength) != tc.wantError || (err != nil) != tc.wantError {
				t.Fatalf("UnmarshalBGPAttrPrefixSID(%x) error = %v, want ErrTLVLength: %t", tc.input, err, tc.wantError)
			}
			if got == nil {
				if !tc.wantError {
					t.Fatalf("UnmarshalBGPAttrPrefixSID(%x) = nil, want a result", tc.input)
				}
				return
			}
			if (got.LabelIndex != nil) != (tc.wantLabel != 0) ||
				(got.LabelIndex != nil && got.LabelIndex.LabelIndex != tc.wantLabel) {
				t.Errorf("LabelIndex = %+v, want index %d", got.LabelIndex, tc.wantLabel)
			}
			if (got.OriginatorSRGB != nil) != (tc.wantSRGBs != 0) ||
				(got.OriginatorSRGB != nil && len(got.OriginatorSRGB.SRGB) != tc.wantSRGBs) {
				t.Errorf("OriginatorSRGB = %+v, want %d entries", got.OriginatorSRGB, tc.wantSRGBs)
			}
		})
	}
}
