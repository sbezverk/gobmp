package message

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bmp"
)

// publishedStatsKeys feeds wire TLVs through the real decoder and the producer
// and returns the published JSON members.
func publishedStatsKeys(t *testing.T, tlvs ...[]byte) map[string]json.RawMessage {
	t.Helper()
	rec := &recordingPublisher{}
	p := &producer{publisher: rec}
	p.produceStatsMessage(bmp.Message{PeerHeader: statsTestPeerHeader(), Payload: buildStatsReport(t, tlvs...)})
	if len(rec.msgs) != 1 {
		t.Fatalf("published %d messages, want 1", len(rec.msgs))
	}
	var kv map[string]json.RawMessage
	if err := json.Unmarshal(rec.msgs[0].payload, &kv); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	return kv
}

func uint32Wire(typ uint16, v uint32) []byte {
	return wireTLV(typ, []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func uint64Wire(typ uint16, v uint64) []byte {
	return wireTLV(typ, uint64Bytes(v))
}

// scalarWire builds the TLV for scalar stat type typ (4 bytes for types 0-6,
// 11-13; 8 bytes for the rest).
func scalarWire(typ uint16, v uint64) []byte {
	if typ <= 6 || (typ >= 11 && typ <= 13) {
		return uint32Wire(typ, uint32(v))
	}
	return uint64Wire(typ, v)
}

// wantScalarKeys is the expected stat type to JSON key mapping, written out by
// hand (keys from the json tags in types.go) so a wrong statsScalarKeys entry fails.
var wantScalarKeys = []struct {
	typ uint16
	key string
}{
	{0, "prefixes_rejected_inbound"}, {1, "duplicate_prefix"}, {2, "duplicate_withdraws"},
	{3, "invalidated_due_cluster"}, {4, "invalidated_due_aspath"},
	{5, "invalidated_due_originator_id"}, {6, "invalidated_due_asconfed"},
	{7, "ads_rib_in"}, {8, "local_rib"}, {11, "updates_as_withdraw"},
	{12, "prefixes_as_withdraw"}, {13, "duplicate_updates"},
	{14, "pre_policy_adj_rib_out"}, {15, "post_policy_adj_rib_out"},
	{18, "pre_policy_adj_rib_in"}, {20, "post_policy_adj_rib_in"},
	{29, "post_policy_adj_rib_in_threshold_left"}, {31, "license_threshold_left"},
	{33, "pre_policy_adj_rib_in_aspath_too_long"}, {39, "pre_policy_adj_rib_out_aspath_too_long"},
}

func TestStatsZeroCounterIsPublished(t *testing.T) {
	// RFC 9972 Section 5: some stats are sent only when a feature is enabled,
	// so a counter sent as 0 must stay distinguishable from one not sent.
	var allZeroTLVs [][]byte
	allZero := map[string]string{}
	for _, w := range wantScalarKeys {
		allZeroTLVs = append(allZeroTLVs, scalarWire(w.typ, 0))
		allZero[w.key] = "0"
	}
	tests := []struct {
		name string
		tlvs [][]byte
		want map[string]string // scalar counter key to published value; keys not listed must be absent
	}{
		{
			name: "every scalar counter sent as zero is published as zero",
			tlvs: allZeroTLVs,
			want: allZero,
		},
		{
			name: "zero and non-zero counters in one report are both published",
			tlvs: [][]byte{scalarWire(7, 5), scalarWire(8, 0), scalarWire(0, 0), scalarWire(13, 9), scalarWire(18, 0)},
			want: map[string]string{
				"ads_rib_in": "5", "local_rib": "0", "prefixes_rejected_inbound": "0",
				"duplicate_updates": "9", "pre_policy_adj_rib_in": "0",
			},
		},
		{
			name: "counters not sent stay absent",
			tlvs: [][]byte{scalarWire(7, 5)},
			want: map[string]string{"ads_rib_in": "5"},
		},
		{
			name: "counter with a rejected length stays absent",
			tlvs: [][]byte{wireTLV(18, make([]byte, 7)), scalarWire(7, 0)},
			want: map[string]string{"ads_rib_in": "0"},
		},
		{
			name: "eight byte counter sent with four bytes stays absent",
			tlvs: [][]byte{wireTLV(8, make([]byte, 4)), scalarWire(7, 0)},
			want: map[string]string{"ads_rib_in": "0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kv := publishedStatsKeys(t, tt.tlvs...)
			for _, w := range wantScalarKeys {
				got, ok := kv[w.key]
				want, wantOK := tt.want[w.key]
				if ok != wantOK || (ok && string(got) != want) {
					t.Errorf("%s = %s (present %v), want %s (present %v)", w.key, got, ok, want, wantOK)
				}
			}
		})
	}
}

func TestStatsScalarKeysMatchStatsCounterTags(t *testing.T) {
	// remote_asn is the one omitempty integer on Stats that is not a stat counter.
	tagged := map[string]bool{}
	st := reflect.TypeOf(Stats{})
	for i := range st.NumField() {
		f := st.Field(i)
		tag, ok := strings.CutSuffix(f.Tag.Get("json"), ",omitempty")
		if !ok || tag == "remote_asn" || (f.Type.Kind() != reflect.Uint32 && f.Type.Kind() != reflect.Uint64) {
			continue
		}
		tagged[tag] = true
	}
	inTable := map[string]bool{}
	for _, sk := range statsScalarKeys {
		inTable[sk.key] = true
	}
	if !reflect.DeepEqual(inTable, tagged) {
		t.Errorf("statsScalarKeys keys = %v, want the Stats counter tags %v", inTable, tagged)
	}
	if len(statsScalarKeys) != len(wantScalarKeys) {
		t.Fatalf("statsScalarKeys has %d entries, want %d", len(statsScalarKeys), len(wantScalarKeys))
	}
	for i, w := range wantScalarKeys {
		if statsScalarKeys[i].typ != w.typ || statsScalarKeys[i].key != w.key {
			t.Errorf("statsScalarKeys[%d] = %v, want %v", i, statsScalarKeys[i], w)
		}
	}
}

func TestStatsMarshalWithoutZeroCountersMatchesPlainOutput(t *testing.T) {
	tests := []struct {
		name string
		s    Stats
	}{
		{"no counter was marked present", Stats{PeerType: 1, AdjRIBsIn: 5, LocalRib: 3}},
		{"every present counter is non-zero", Stats{PeerType: 1, AdjRIBsIn: 5, LocalRib: 3, present: 1<<7 | 1<<8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tt.s)
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			want, err := json.Marshal(statsAlias(tt.s))
			if err != nil {
				t.Fatalf("json.Marshal() error = %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("got %s, want %s", got, want)
			}
		})
	}
}

func TestStatsMarshalIsDeterministic(t *testing.T) {
	var tlvs [][]byte
	for _, w := range wantScalarKeys {
		tlvs = append(tlvs, scalarWire(w.typ, 0))
	}
	rec := &recordingPublisher{}
	p := &producer{publisher: rec}
	p.produceStatsMessage(bmp.Message{PeerHeader: statsTestPeerHeader(), Payload: buildStatsReport(t, tlvs...)})
	if len(rec.msgs) != 1 {
		t.Fatalf("published %d messages, want 1", len(rec.msgs))
	}
	first := rec.msgs[0].payload
	var s Stats
	if err := json.Unmarshal(first, &s); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	for range 20 {
		again, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal() error = %v", err)
		}
		if !bytes.Equal(again, first) {
			t.Fatalf("got %s, want %s", again, first)
		}
	}
	prev := -1
	for _, w := range wantScalarKeys {
		i := strings.Index(string(first), `"`+w.key+`":0`)
		if i < prev {
			t.Errorf("%s appears before an earlier stat type in %s", w.key, first)
		}
		prev = i
	}
}

func TestStatsZeroPerAFICountIsPublished(t *testing.T) {
	kv := publishedStatsKeys(t, wireTLV(9, makeAFISAFIData(1, 1, 0)), wireTLV(19, makeAFISAFIData(2, 1, 0)))
	for _, key := range []string{"per_afi_adj_ribs_in", "per_afi_pre_policy_adj_rib_in"} {
		var got []AFISAFIStat
		if err := json.Unmarshal(kv[key], &got); err != nil || len(got) != 1 || got[0].Count != 0 {
			t.Errorf("%s = %s (err %v), want one entry with count 0", key, kv[key], err)
		}
	}
	if _, ok := kv["local_rib"]; ok {
		t.Error("local_rib present, want absent")
	}
}

func TestStatsJSONRoundTripKeepsZeroCounter(t *testing.T) {
	orig := Stats{AdjRIBsIn: 5, present: 1<<7 | 1<<8}
	b, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var back Stats
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	again, err := json.Marshal(back)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var kv map[string]json.RawMessage
	if err := json.Unmarshal(again, &kv); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if got := string(kv["local_rib"]); got != "0" {
		t.Errorf("local_rib after round trip = %q, want %q", got, "0")
	}
	if got := string(kv["ads_rib_in"]); got != "5" {
		t.Errorf("ads_rib_in after round trip = %q, want %q", got, "5")
	}
	if _, ok := kv["duplicate_prefix"]; ok {
		t.Error("duplicate_prefix present after round trip, want absent")
	}
}

func TestStatsUnmarshalJSONRejectsInvalid(t *testing.T) {
	for _, in := range []string{`[]`, `{"ads_rib_in":"x"}`} {
		t.Run(fmt.Sprintf("input_%s", in), func(t *testing.T) {
			var s Stats
			if err := json.Unmarshal([]byte(in), &s); err == nil {
				t.Errorf("json.Unmarshal(%s) error = nil, want error", in)
			}
			if s.present != 0 {
				t.Errorf("present = %#x after failed unmarshal, want 0", s.present)
			}
		})
	}
}

func TestStatsUnmarshalJSONTreatsNullAsNotPresent(t *testing.T) {
	var s Stats
	if err := json.Unmarshal([]byte(`{"peer_type":0,"local_rib":null,"ads_rib_in":0}`), &s); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if want := uint64(1 << 7); s.present != want {
		t.Errorf("present = %#x, want %#x", s.present, want)
	}
}
