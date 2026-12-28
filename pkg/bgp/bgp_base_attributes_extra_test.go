package bgp

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/sbezverk/gobmp/pkg/tunnel"
)

// TestUnmarshalBGPBaseAttributes_AllAttrTypes exercises the zero-coverage private
// unmarshal helpers (LocalPref, OriginatorID, ClusterList, ExtCommunity, AS4Path,
// AS4Aggregator) by supplying a raw path-attribute byte stream that contains each
// attribute type.
func TestUnmarshalBGPBaseAttributes_AllAttrTypes(t *testing.T) {
	// Format per RFC 4271 §4.3: [Flags 1B][Type 1B][Length 1B][Value ...]
	// Flags: 0x40 = well-known transitive; 0x80 = optional non-transitive;
	//        0xC0 = optional transitive.
	raw := []byte{
		// Type 1 – Origin (IGP = 0x00)
		0x40, 0x01, 0x01, 0x00,

		// Type 2 – ASPath: AS_SEQ of 1 AS (2-byte) = AS=1
		0x40, 0x02, 0x04, 0x02, 0x01, 0x00, 0x01,

		// Type 3 – NextHop = 10.0.0.1
		0x40, 0x03, 0x04, 0x0A, 0x00, 0x00, 0x01,

		// Type 4 – MED = 10
		0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x0A,

		// Type 5 – LocalPref = 100   ← exercises unmarshalAttrLocalPref
		0x40, 0x05, 0x04, 0x00, 0x00, 0x00, 0x64,

		// Type 6 – AtomicAggregate (no value)
		0x40, 0x06, 0x00,

		// Type 9 – OriginatorID = 192.168.1.1   ← exercises unmarshalAttrOriginatorID
		0x80, 0x09, 0x04, 0xC0, 0xA8, 0x01, 0x01,

		// Type 10 – ClusterList: one cluster ID = 10.0.0.1   ← exercises unmarshalAttrClusterList
		0x80, 0x0A, 0x04, 0x0A, 0x00, 0x00, 0x01,

		// Type 16 – ExtCommunity: one 8-byte RT (type0/sub2/AS=1/admin=100)
		//   ← exercises unmarshalAttrExtCommunity
		0xC0, 0x10, 0x08, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64,

		// Type 17 – AS4Path: AS_SEQ of 1 AS4 = 65537   ← exercises unmarshalAttrAS4Path
		0xC0, 0x11, 0x06, 0x02, 0x01, 0x00, 0x01, 0x00, 0x01,

		// Type 18 – AS4Aggregator: AS4=1, IP=10.0.0.1   ← exercises unmarshalAttrAS4Aggregator
		0xC0, 0x12, 0x08, 0x00, 0x00, 0x00, 0x01, 0x0A, 0x00, 0x00, 0x01,
	}

	got, err := UnmarshalBGPBaseAttributes(raw)
	if err != nil {
		t.Fatalf("UnmarshalBGPBaseAttributes() unexpected error: %v", err)
	}
	if got == nil {
		t.Fatal("got nil BaseAttributes")
	}

	if got.LocalPref == nil || *got.LocalPref != 100 {
		t.Errorf("LocalPref = %s, want 100", optionalUint32String(got.LocalPref))
	}
	if got.OriginatorID != "192.168.1.1" {
		t.Errorf("OriginatorID = %q, want %q", got.OriginatorID, "192.168.1.1")
	}
	if got.ClusterList == "" {
		t.Error("ClusterList should not be empty after parsing type 10")
	}
	if len(got.ExtCommunityList) == 0 {
		t.Error("ExtCommunityList should not be empty after parsing type 16")
	}
	if len(got.AS4Path) != 1 || got.AS4Path[0] != 65537 {
		t.Errorf("AS4Path = %v, want [65537]", got.AS4Path)
	}
	if len(got.AS4Aggregator) != 8 {
		t.Errorf("AS4Aggregator len = %d, want 8", len(got.AS4Aggregator))
	}
	if !got.IsAtomicAgg {
		t.Error("IsAtomicAgg should be true after parsing type 6")
	}
}

// TestBaseAttributes_Equal exercises the Equal method (currently 0% coverage).
func TestBaseAttributes_Equal(t *testing.T) {
	base := &BaseAttributes{
		Origin:        "igp",
		Nexthop:       "10.0.0.1",
		LocalPref:     new(uint32(100)),
		OriginatorID:  "192.168.1.1",
		ClusterList:   "10.0.0.1",
		IsAtomicAgg:   true,
		CommunityList: []string{"1:1"},
	}

	t.Run("equal to itself", func(t *testing.T) {
		equal, diffs := base.Equal(base)
		if !equal {
			t.Errorf("Equal(self) = false, diffs: %v", diffs)
		}
	})

	t.Run("different origin", func(t *testing.T) {
		other := *base
		other.Origin = "egp"
		equal, diffs := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different Origin, want false")
		}
		if len(diffs) == 0 {
			t.Error("Expected diffs to be non-empty")
		}
	})

	t.Run("different nexthop", func(t *testing.T) {
		other := *base
		other.Nexthop = "10.0.0.2"
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different Nexthop, want false")
		}
	})

	t.Run("different LocalPref", func(t *testing.T) {
		other := *base
		other.LocalPref = new(uint32(200))
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different LocalPref, want false")
		}
	})

	t.Run("different OriginatorID", func(t *testing.T) {
		other := *base
		other.OriginatorID = "10.0.0.9"
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different OriginatorID, want false")
		}
	})

	t.Run("different ClusterList", func(t *testing.T) {
		other := *base
		other.ClusterList = "10.0.0.9"
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different ClusterList, want false")
		}
	})

	t.Run("different IsAtomicAgg", func(t *testing.T) {
		other := *base
		other.IsAtomicAgg = false
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different IsAtomicAgg, want false")
		}
	})

	t.Run("different CommunityList", func(t *testing.T) {
		other := *base
		other.CommunityList = []string{"2:2"}
		equal, _ := base.Equal(&other)
		if equal {
			t.Error("Equal() = true for different CommunityList, want false")
		}
	})

	t.Run("different TunnelEncap", func(t *testing.T) {
		// Two updates that differ only in attribute 23 must not compare equal,
		// otherwise validators silently miss real Tunnel Encapsulation changes.
		a := *base
		b := *base
		a.TunnelEncap = &tunnel.TunnelEncapsulation{
			Tunnels: []tunnel.Tunnel{{Type: uint16(tunnel.TypeSRPolicy)}},
		}
		b.TunnelEncap = nil
		equal, diffs := a.Equal(&b)
		if equal {
			t.Error("Equal() = true for different TunnelEncap, want false")
		}
		found := false
		for _, d := range diffs {
			if d == "tunnel_encap mismatch" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected tunnel_encap mismatch in diffs, got %v", diffs)
		}
	})

	t.Run("different TunnelEncapAttr", func(t *testing.T) {
		a := *base
		a.TunnelEncapAttr = []byte{0x00, 0x0d, 0x00, 0x06, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64}
		b := *base
		b.TunnelEncapAttr = []byte{0x00, 0x0d, 0x00, 0x06, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x00, 0x00, 0xc8}
		equal, diffs := a.Equal(&b)
		if equal {
			t.Error("Equal() = true for different TunnelEncapAttr, want false")
		}
		found := false
		for _, d := range diffs {
			if d == "tunnel_encap_attr mismatch" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected 'tunnel_encap_attr mismatch' in diffs, got %v", diffs)
		}
	})

	t.Run("different TunnelEncapMalformed", func(t *testing.T) {
		a := *base
		b := *base
		a.TunnelEncapMalformed = true
		equal, _ := a.Equal(&b)
		if equal {
			t.Error("Equal() = true for different TunnelEncapMalformed, want false")
		}
	})
}

// TestUnmarshalBGPBaseAttributes_PathAttrErrors exercises error paths inside
// UnmarshalBGPPathAttributes (truncated headers/lengths).
func TestUnmarshalBGPBaseAttributes_PathAttrErrors(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{
			name:  "single flag byte only (truncated header)",
			input: []byte{0x40},
		},
		{
			name: "extended-length flag but only 1 length byte",
			// Flags 0x50 = well-known transitive + extended-length, Type 1
			input: []byte{0x50, 0x01, 0xAA},
		},
		{
			name: "value shorter than declared length",
			// Flags 0x40, Type 1, length=4 but only 2 bytes follow
			input: []byte{0x40, 0x01, 0x04, 0x00, 0x00},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := UnmarshalBGPBaseAttributes(tt.input)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

// TestUnmarshalAttrASPath exercises all four RFC 4271 / RFC 5065 segment types,
// multi-segment paths, AS2 vs AS4 detection, and error cases.
func TestUnmarshalAttrASPath(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		wantAS  []uint32
		wantErr string // substring; empty means success expected
	}{
		// ---------------------------------------------------------------
		// Happy path – empty
		// ---------------------------------------------------------------
		{
			name:   "empty buffer",
			input:  []byte{},
			wantAS: []uint32{},
		},
		// ---------------------------------------------------------------
		// AS_SEQUENCE (0x02) — 2-byte ASNs
		// ---------------------------------------------------------------
		{
			name:   "AS_SEQUENCE (0x02) single AS2",
			input:  []byte{0x02, 0x01, 0x00, 0x01},
			wantAS: []uint32{1},
		},
		{
			name:   "AS_SEQUENCE (0x02) two AS2",
			input:  []byte{0x02, 0x02, 0x00, 0x0A, 0x00, 0x0B},
			wantAS: []uint32{10, 11},
		},
		// ---------------------------------------------------------------
		// AS_SEQUENCE (0x02) — 4-byte ASNs
		// ---------------------------------------------------------------
		{
			name:   "AS_SEQUENCE (0x02) single AS4",
			input:  []byte{0x02, 0x01, 0x00, 0x00, 0x00, 0x01},
			wantAS: []uint32{1},
		},
		// ---------------------------------------------------------------
		// AS_SET (0x01) — 2-byte ASNs
		// ---------------------------------------------------------------
		{
			name:   "AS_SET (0x01) two AS2",
			input:  []byte{0x01, 0x02, 0x00, 0x01, 0x00, 0x02},
			wantAS: []uint32{1, 2},
		},
		// ---------------------------------------------------------------
		// AS_CONFED_SEQUENCE (0x03) — 2-byte ASNs (RFC 5065)
		// ---------------------------------------------------------------
		{
			name:   "AS_CONFED_SEQUENCE (0x03) single AS2",
			input:  []byte{0x03, 0x01, 0x00, 0x05},
			wantAS: []uint32{5},
		},
		{
			name:   "AS_CONFED_SEQUENCE (0x03) two AS2",
			input:  []byte{0x03, 0x02, 0x00, 0x05, 0x00, 0x06},
			wantAS: []uint32{5, 6},
		},
		// ---------------------------------------------------------------
		// AS_CONFED_SEQUENCE (0x03) — 4-byte ASNs
		// ---------------------------------------------------------------
		{
			name:   "AS_CONFED_SEQUENCE (0x03) single AS4",
			input:  []byte{0x03, 0x01, 0x00, 0x00, 0x00, 0x05},
			wantAS: []uint32{5},
		},
		// ---------------------------------------------------------------
		// AS_CONFED_SET (0x04) — 2-byte ASNs (RFC 5065)
		// ---------------------------------------------------------------
		{
			name:   "AS_CONFED_SET (0x04) two AS2",
			input:  []byte{0x04, 0x02, 0x00, 0x03, 0x00, 0x04},
			wantAS: []uint32{3, 4},
		},
		// ---------------------------------------------------------------
		// AS_CONFED_SET (0x04) — 4-byte ASNs
		// ---------------------------------------------------------------
		{
			name:   "AS_CONFED_SET (0x04) two AS4",
			input:  []byte{0x04, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04},
			wantAS: []uint32{3, 4},
		},
		// ---------------------------------------------------------------
		// Multi-segment — 2-byte: AS_SEQUENCE + AS_CONFED_SEQUENCE
		// ---------------------------------------------------------------
		{
			name: "multi-segment AS_SEQUENCE + AS_CONFED_SEQUENCE AS2",
			input: []byte{
				0x02, 0x01, 0x00, 0x0A, // AS_SEQUENCE [10]
				0x03, 0x01, 0x00, 0x0B, // AS_CONFED_SEQUENCE [11]
			},
			wantAS: []uint32{10, 11},
		},
		// ---------------------------------------------------------------
		// Multi-segment — 4-byte: AS_SEQUENCE + AS_CONFED_SET
		// ---------------------------------------------------------------
		{
			name: "multi-segment AS_SEQUENCE + AS_CONFED_SET AS4",
			input: []byte{
				0x02, 0x01, 0x00, 0x00, 0x00, 0x0A, // AS_SEQUENCE [10]
				0x04, 0x01, 0x00, 0x00, 0x00, 0x0B, // AS_CONFED_SET [11]
			},
			wantAS: []uint32{10, 11},
		},
		// ---------------------------------------------------------------
		// Error cases
		// ---------------------------------------------------------------
		{
			// Single type byte only — not even length byte present
			name:    "truncated – only type byte",
			input:   []byte{0x02},
			wantErr: "invalid AS_PATH",
		},
		{
			// Segment claims 3 AS2s but only 2 bytes remain
			name:    "truncated – declared count exceeds remaining bytes",
			input:   []byte{0x02, 0x03, 0x00, 0x01, 0x00, 0x02},
			wantErr: "invalid AS_PATH",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			segments, err := unmarshalASPathSegments(tt.input, nil)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := buildASPathFromSegments(segments)
			if len(got) != len(tt.wantAS) {
				t.Fatalf("got %v (len %d), want %v (len %d)", got, len(got), tt.wantAS, len(tt.wantAS))
			}
			for i, as := range tt.wantAS {
				if got[i] != as {
					t.Errorf("AS[%d] = %d, want %d", i, got[i], as)
				}
			}
		})
	}
}

func TestUnmarshalBGPBaseAttributesASPathSegments(t *testing.T) {
	raw := []byte{
		// ORIGIN: IGP.
		0x40, 0x01, 0x01, 0x00,
		// AS_PATH with four 4-byte ASN segments.
		0x40, 0x02, 0x24,
		0x02, 0x02, 0x00, 0x00, 0xFD, 0xE9, 0x00, 0x00, 0xFD, 0xEA, // AS_SEQUENCE [65001, 65002]
		0x01, 0x02, 0x00, 0x00, 0xFD, 0xEB, 0x00, 0x00, 0xFD, 0xEC, // AS_SET [65003, 65004]
		0x03, 0x01, 0x00, 0x00, 0xFD, 0xED, // AS_CONFED_SEQUENCE [65005]
		0x04, 0x02, 0x00, 0x00, 0xFD, 0xEE, 0x00, 0x00, 0xFD, 0xEF, // AS_CONFED_SET [65006, 65007]
	}

	got, err := UnmarshalBGPBaseAttributesWithAS4Hint(raw, true)
	if err != nil {
		t.Fatalf("UnmarshalBGPBaseAttributesWithAS4Hint() unexpected error: %v", err)
	}

	wantSegments := []ASPathSegment{
		{Type: 2, ASNs: []uint32{65001, 65002}},
		{Type: 1, ASNs: []uint32{65003, 65004}},
		{Type: 3, ASNs: []uint32{65005}},
		{Type: 4, ASNs: []uint32{65006, 65007}},
	}
	if !reflect.DeepEqual(got.ASPathSegments, wantSegments) {
		t.Fatalf("ASPathSegments = %+v, want %+v", got.ASPathSegments, wantSegments)
	}

	wantPath := []uint32{65001, 65002, 65003, 65004, 65005, 65006, 65007}
	if !reflect.DeepEqual(got.ASPath, wantPath) {
		t.Fatalf("ASPath = %v, want %v", got.ASPath, wantPath)
	}
	if got.ASPathCount != int32(len(wantPath)) {
		t.Fatalf("ASPathCount = %d, want %d", got.ASPathCount, len(wantPath))
	}

	out, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal() unexpected error: %v", err)
	}
	if !strings.Contains(string(out), `"as_path_segments"`) {
		t.Fatalf("JSON output %s does not include as_path_segments", out)
	}
}

func TestBaseAttributesEqual_ASPathSegmentSemantics(t *testing.T) {
	t.Run("AS_SET and AS_CONFED_SET are unordered", func(t *testing.T) {
		a := &BaseAttributes{
			ASPathSegments: []ASPathSegment{
				{Type: 1, ASNs: []uint32{65001, 65002, 65003}},
				{Type: 4, ASNs: []uint32{65101, 65102}},
			},
		}
		b := &BaseAttributes{
			ASPathSegments: []ASPathSegment{
				{Type: 1, ASNs: []uint32{65003, 65001, 65002}},
				{Type: 4, ASNs: []uint32{65102, 65101}},
			},
		}
		equal, diffs := a.Equal(b)
		if !equal {
			t.Fatalf("expected equal for reordered set segments, diffs=%v", diffs)
		}
	})

	t.Run("AS_SEQUENCE and AS_CONFED_SEQUENCE remain ordered", func(t *testing.T) {
		a := &BaseAttributes{
			ASPathSegments: []ASPathSegment{
				{Type: 2, ASNs: []uint32{64512, 64513}},
				{Type: 3, ASNs: []uint32{64520, 64521}},
			},
		}
		b := &BaseAttributes{
			ASPathSegments: []ASPathSegment{
				{Type: 2, ASNs: []uint32{64513, 64512}},
				{Type: 3, ASNs: []uint32{64521, 64520}},
			},
		}
		equal, _ := a.Equal(b)
		if equal {
			t.Fatal("expected non-equal for reordered sequence segments")
		}
	})

	t.Run("AS_SET different members with same length are not equal", func(t *testing.T) {
		a := &BaseAttributes{ASPathSegments: []ASPathSegment{{Type: 1, ASNs: []uint32{65001, 65002}}}}
		b := &BaseAttributes{ASPathSegments: []ASPathSegment{{Type: 1, ASNs: []uint32{65001, 65099}}}}
		equal, _ := a.Equal(b)
		if equal {
			t.Fatal("expected non-equal for different AS_SET members")
		}
	})
}

func TestUnmarshalASPathSegments_MalformedInputs(t *testing.T) {
	t.Run("invalid segment type with explicit AS4 hint", func(t *testing.T) {
		hint := true
		_, err := unmarshalASPathSegments([]byte{0x05, 0x00}, &hint)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "invalid segment type") {
			t.Fatalf("expected invalid segment type error, got %v", err)
		}
	})

	t.Run("truncated missing segment length with explicit AS2 hint", func(t *testing.T) {
		hint := false
		_, err := unmarshalASPathSegments([]byte{0x02}, &hint)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "cannot read segment length") {
			t.Fatalf("expected segment length truncation error, got %v", err)
		}
	})

	t.Run("truncated segment body with explicit AS4 hint", func(t *testing.T) {
		hint := true
		_, err := unmarshalASPathSegments([]byte{0x02, 0x02, 0x00, 0x00, 0x00, 0x01}, &hint)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "claims 2 ASes (8 bytes) but only 4 bytes remain") {
			t.Fatalf("expected segment body truncation error, got %v", err)
		}
	})

	t.Run("zero-length AS_SET segment parses without panic", func(t *testing.T) {
		hint := false
		segments, err := unmarshalASPathSegments([]byte{0x01, 0x00}, &hint)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []ASPathSegment{{Type: 1, ASNs: []uint32{}}}
		if !reflect.DeepEqual(segments, want) {
			t.Fatalf("segments=%+v, want=%+v", segments, want)
		}
	})
}

func TestUnmarshalASPathSegments_MultiSegmentMalformed(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		hint    bool
		wantErr string
	}{
		{
			name: "invalid segment type after one valid AS2 segment",
			// Segment #1: AS_SEQUENCE, one AS2 value (0x0001)
			// Segment #2: invalid type 0x05
			input:   []byte{0x02, 0x01, 0x00, 0x01, 0x05, 0x00},
			hint:    false,
			wantErr: "invalid segment type 0x05 at offset 4",
		},
		{
			name: "second segment truncated after one valid AS2 segment",
			// Segment #1: AS_SEQUENCE, one AS2 value (0x0001)
			// Segment #2: AS_SET claims two AS2 values, but only one follows
			input:   []byte{0x02, 0x01, 0x00, 0x01, 0x01, 0x02, 0x00, 0x02},
			hint:    false,
			wantErr: "claims 2 ASes (4 bytes) but only 2 bytes remain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := unmarshalASPathSegments(tt.input, &tt.hint)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestBaseAttributes_TunnelEncapAttr_JSON locks the JSON output contract for
// the Tunnel Encapsulation Attribute (path attribute 23). The field is []byte
// so encoding/json renders it as a base64 string; assert both that the field
// appears under the expected name AND that the value round-trips, otherwise a
// rename or accidental encoding change could pass silently.
func TestBaseAttributes_TunnelEncapAttr_JSON(t *testing.T) {
	raw := []byte{0x00, 0x01, 0x02, 0x03, 0xDE, 0xAD, 0xBE, 0xEF}
	ba := BaseAttributes{TunnelEncapAttr: raw}
	out, err := json.Marshal(&ba)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	wantField := `"tunnel_encap_attr":"` + base64.StdEncoding.EncodeToString(raw) + `"`
	if !strings.Contains(string(out), wantField) {
		t.Errorf("expected JSON to contain %s, got %s", wantField, out)
	}

	// Round-trip: decoded value must equal the input.
	var back BaseAttributes
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if string(back.TunnelEncapAttr) != string(raw) {
		t.Errorf("round-trip mismatch: got %x, want %x", back.TunnelEncapAttr, raw)
	}

	// Absent field must omit due to omitempty.
	empty := BaseAttributes{}
	out, err = json.Marshal(&empty)
	if err != nil {
		t.Fatalf("json.Marshal(empty): %v", err)
	}
	if strings.Contains(string(out), "tunnel_encap_attr") {
		t.Errorf("absent TunnelEncapAttr must be omitted, got %s", out)
	}
}

func TestMEDAndLocalPrefJSON(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{
			name: "both 0",
			raw:  []byte{0x40, 1, 1, 0, 0x80, 4, 4, 0, 0, 0, 0, 0x40, 5, 4, 0, 0, 0, 0},
			want: `{"base_attr_hash":"3f2829b2ffe8434d67f98a2a98968652","origin":"igp","med":0,"local_pref":0,"is_atomic_agg":false}`,
		},
		{
			name: "neither",
			raw:  []byte{0x40, 1, 1, 0},
			want: `{"base_attr_hash":"93b885adfe0da089cdf634904fd59f71","origin":"igp","is_atomic_agg":false}`,
		},
		{
			name: "MED 20 and LOCAL_PREF 100",
			raw:  []byte{0x40, 1, 1, 0, 0x80, 4, 4, 0, 0, 0, 20, 0x40, 5, 4, 0, 0, 0, 100},
			want: `{"base_attr_hash":"f97667725a02dc51d4f67145b95034d1","origin":"igp","med":20,"local_pref":100,"is_atomic_agg":false}`,
		},
		{
			name: "both 3 bytes long",
			raw:  []byte{0x40, 1, 1, 0, 0x80, 4, 3, 0, 0, 20, 0x40, 5, 3, 0, 0, 100},
			want: `{"base_attr_hash":"5736bc3df02af81af4b3f6c1ad2cbc11","origin":"igp","is_atomic_agg":false}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, err := UnmarshalBGPBaseAttributes(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(attrs)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("JSON = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestBaseAttributes_EqualMEDAndLocalPref(t *testing.T) {
	tests := []struct {
		name          string
		first, second []byte
		wantDiffs     []string
	}{
		{"MED absent and 0", nil, []byte{0x80, 4, 4, 0, 0, 0, 0}, []string{"med mismatch: absent and 0"}},
		{"MED 0 and 0", []byte{0x80, 4, 4, 0, 0, 0, 0}, []byte{0x80, 4, 4, 0, 0, 0, 0}, []string{}},
		{"MED 0 and 5", []byte{0x80, 4, 4, 0, 0, 0, 0}, []byte{0x80, 4, 4, 0, 0, 0, 5}, []string{"med mismatch: 0 and 5"}},
		{"LOCAL_PREF absent and 0", nil, []byte{0x40, 5, 4, 0, 0, 0, 0}, []string{"local_pref mismatch: absent and 0"}},
		{"LOCAL_PREF 0 and 0", []byte{0x40, 5, 4, 0, 0, 0, 0}, []byte{0x40, 5, 4, 0, 0, 0, 0}, []string{}},
		{"LOCAL_PREF 0 and 5", []byte{0x40, 5, 4, 0, 0, 0, 0}, []byte{0x40, 5, 4, 0, 0, 0, 5}, []string{"local_pref mismatch: 0 and 5"}},
	}
	origin := []byte{0x40, 1, 1, 0}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first, err := UnmarshalBGPBaseAttributes(append(origin[:4:4], tt.first...))
			if err != nil {
				t.Fatal(err)
			}
			second, err := UnmarshalBGPBaseAttributes(append(origin[:4:4], tt.second...))
			if err != nil {
				t.Fatal(err)
			}
			equal, diffs := first.Equal(second)
			if equal != (len(tt.wantDiffs) == 0) || !reflect.DeepEqual(diffs, tt.wantDiffs) {
				t.Errorf("Equal() = %t, %q, want diffs %q", equal, diffs, tt.wantDiffs)
			}
		})
	}
}
