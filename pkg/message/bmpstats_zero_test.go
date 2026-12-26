package message

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/sbezverk/gobmp/pkg/bmp"
)

// publishStatsPayload feeds wire TLVs through the real decoder and the producer
// and returns the published bytes.
func publishStatsPayload(t *testing.T, tlvs ...[]byte) []byte {
	t.Helper()
	rec := &recordingPublisher{}
	p := &producer{publisher: rec}
	p.produceStatsMessage(bmp.Message{PeerHeader: statsTestPeerHeader(), Payload: buildStatsReport(t, tlvs...)})
	if len(rec.msgs) != 1 {
		t.Fatalf("published %d messages, want 1", len(rec.msgs))
	}
	return rec.msgs[0].payload
}

// scalarWire builds the TLV for scalar stat type typ (4 bytes for types 0-6,
// 11-13; 8 bytes for the rest).
func scalarWire(typ uint16, v uint64) []byte {
	if typ <= 6 || (typ >= 11 && typ <= 13) {
		return wireTLV(typ, uint32Bytes(uint32(v)))
	}
	return wireTLV(typ, uint64Bytes(v))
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
			name: "counters not sent or sent with a wrong length stay absent",
			tlvs: [][]byte{wireTLV(18, make([]byte, 7)), scalarWire(7, 0)},
			want: map[string]string{"ads_rib_in": "0"},
		},
		{
			name: "a repeated counter that changes from zero publishes only the last value",
			tlvs: [][]byte{scalarWire(0, 0), scalarWire(0, 4), scalarWire(8, 0), scalarWire(8, 9), scalarWire(18, 0), scalarWire(18, 2)},
			want: map[string]string{"prefixes_rejected_inbound": "4", "local_rib": "9", "pre_policy_adj_rib_in": "2"},
		},
		{
			name: "a repeated counter that changes to zero publishes zero",
			tlvs: [][]byte{scalarWire(8, 9), scalarWire(8, 0)},
			want: map[string]string{"local_rib": "0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := publishStatsPayload(t, tt.tlvs...)
			var kv map[string]json.RawMessage
			if err := json.Unmarshal(payload, &kv); err != nil {
				t.Fatalf("json.Unmarshal(%s) error = %v", payload, err)
			}
			for _, w := range wantScalarKeys {
				got, ok := kv[w.key]
				want, wantOK := tt.want[w.key]
				if ok != wantOK || string(got) != want {
					t.Errorf("%s = %s (present %v), want %s (present %v)", w.key, got, ok, want, wantOK)
				}
				// Decoding into a map hides a repeated member.
				if n := bytes.Count(payload, []byte(`"`+w.key+`":`)); n > 1 {
					t.Errorf("%s appears %d times in %s, want at most 1", w.key, n, payload)
				}
			}
		})
	}
}

func TestStatsReportWithoutZeroCountersMatchesStatsOutput(t *testing.T) {
	payload := publishStatsPayload(t, scalarWire(0, 3), scalarWire(7, 5), scalarWire(18, 2), wireTLV(9, makeAFISAFIData(1, 1, 0)))
	var s Stats
	if err := json.Unmarshal(payload, &s); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v", payload, err)
	}

	want, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if !bytes.Equal(payload, want) {
		t.Errorf("published %s, want %s", payload, want)
	}
}

// The zero counters are appended after the last member of Stats, so an empty
// Stats must still marshal to an object with a member.
func TestStatsReportWithEmptyStatsIsValidJSON(t *testing.T) {
	b, err := json.Marshal(statsReport{zeros: 1 << 7})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var got map[string]int
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal(%s) error = %v", b, err)
	}
	if want := map[string]int{"peer_type": 0, "ads_rib_in": 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("statsReport = %v, want %v", got, want)
	}
}

func TestStatsScalarKeysCoverStatsCounters(t *testing.T) {
	// The ASNs are omitempty integers on Stats that are not stat counters.
	notCounters := map[string]bool{"remote_asn": true, "local_asn": true}
	tagged := map[string]bool{}
	st := reflect.TypeOf(Stats{})
	for i := range st.NumField() {
		f := st.Field(i)
		tag, ok := strings.CutSuffix(f.Tag.Get("json"), ",omitempty")
		if ok && !notCounters[tag] && (f.Type.Kind() == reflect.Uint32 || f.Type.Kind() == reflect.Uint64) {
			tagged[tag] = true
		}
	}

	inTable := map[string]bool{}
	for _, sk := range statsScalarKeys {
		inTable[sk.key] = true
		if sk.typ >= 64 {
			t.Errorf("statsScalarKeys type %d, want below 64 to fit zeroCounters", sk.typ)
		}
	}
	if !reflect.DeepEqual(inTable, tagged) {
		t.Errorf("statsScalarKeys keys = %v, want the Stats counter tags %v", inTable, tagged)
	}
}
