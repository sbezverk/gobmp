package flowspec

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// RFC 8955 Section 4.2.1.2: TCP flags (type 9) and fragment (type 12) use the
// bitmask operator, whose low bits are NOT (0x02) and MATCH (0x01), not the
// numeric GT/EQ bits.
func TestRFC8955_BitmaskOperator(t *testing.T) {
	tests := []struct {
		name            string
		in              []byte
		not, match, and bool
		wantVal         byte
	}{
		// TCP flags: match SYN exactly (EOL, match).
		{"tcp_syn_match", []byte{9, 0x81, 0x02}, false, true, false, 0x02},
		// Fragment: not IsF (EOL, not).
		{"frag_not_isf", []byte{12, 0x82, 0x02}, true, false, false, 0x02},
		// Fragment: not-match DF (EOL, not, match). RFC 8955 Section 4.2.1.1
		// requires the AND bit of the first operator to be unset.
		{"frag_not_match_df", []byte{12, 0x83, 0x01}, true, true, false, 0x01},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, n, err := makeGenericSpec(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if n != len(tt.in) {
				t.Errorf("consumed %d, want %d", n, len(tt.in))
			}
			op := spec.(*GenericSpec).OpVal[0].Op
			if op.NotBit != tt.not || op.MatchBit != tt.match || op.ANDBit != tt.and {
				t.Errorf("not=%v match=%v and=%v, want %v %v %v", op.NotBit, op.MatchBit, op.ANDBit, tt.not, tt.match, tt.and)
			}
			if op.LTBit || op.GTBit || op.EQBit {
				t.Errorf("numeric bits set on bitmask operator: %+v", op)
			}
			if v := spec.(*GenericSpec).OpVal[0].Val[0]; v != tt.wantVal {
				t.Errorf("value 0x%02x, want 0x%02x", v, tt.wantVal)
			}
		})
	}
}

// Numeric components keep LT/GT/EQ decoding.
func TestRFC8955_NumericOperatorUnchanged(t *testing.T) {
	spec, _, err := makeGenericSpec([]byte{3, 0x81, 6}) // proto =6
	if err != nil {
		t.Fatal(err)
	}
	op := spec.(*GenericSpec).OpVal[0].Op
	if !op.EQBit || op.NotBit || op.MatchBit {
		t.Errorf("proto =6 decoded as %+v", op)
	}
}

func TestOperator_JSONRoundTrip(t *testing.T) {
	for _, orig := range []Operator{
		{EOLBit: true, ANDBit: true, Length: 2, LTBit: true, EQBit: true},
		{EOLBit: true, Length: 1, NotBit: true, MatchBit: true},
	} {
		b, err := json.Marshal(&orig)
		if err != nil {
			t.Fatal(err)
		}
		var got Operator
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got != orig {
			t.Errorf("round trip %s: got %+v, want %+v", b, got, orig)
		}
	}
}

// An Operator marshalled by value bypasses MarshalJSON and is written with
// its Go field names; the reader still accepts that form.
func TestOperator_JSONReadsGoFieldNames(t *testing.T) {
	for _, orig := range []Operator{
		{EOLBit: true, ANDBit: true, Length: 2, LTBit: true, GTBit: true, EQBit: true},
		{Length: 1, NotBit: true, MatchBit: true},
	} {
		b, err := json.Marshal(orig)
		if err != nil {
			t.Fatal(err)
		}
		got := Operator{EQBit: true, Length: 7}
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got != orig {
			t.Errorf("%s: got %+v, want %+v", b, got, orig)
		}
	}
}

// TestGenericSpec_PublishesBitmaskAsGreaterThanEqual checks that TCP flags and
// fragment operators keep the published keys, greater_than for NOT and equal
// for Match, and that the JSON reads back to the same bits.
func TestGenericSpec_PublishesBitmaskAsGreaterThanEqual(t *testing.T) {
	op := &Operator{EOLBit: true, Length: 1, NotBit: true, MatchBit: true}
	for _, specType := range []uint8{9, 12} {
		g := &GenericSpec{SpecType: specType, OpVal: []*OpVal{{Op: op, Val: []byte{2}}, nil}}
		b, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`{"type":%d,"op_val_pairs":[{"operator":{"end_of_list_bit":true,"value_length":1,"greater_than":true,"equal":true},"value":"Ag=="},null]}`, specType)
		if string(b) != want {
			t.Errorf("type %d published %s, want %s", specType, b, want)
		}
		byValue, err := json.Marshal(*g)
		if err != nil {
			t.Fatal(err)
		}
		if string(byValue) != want {
			t.Errorf("type %d published by value %s, want %s", specType, byValue, want)
		}
		if !op.NotBit || !op.MatchBit || op.GTBit || op.EQBit {
			t.Fatalf("marshal changed the operator: %+v", *op)
		}
		var got GenericSpec
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if *got.OpVal[0].Op != *op {
			t.Errorf("type %d read back %+v, want %+v", specType, *got.OpVal[0].Op, *op)
		}
	}
	numeric := &GenericSpec{SpecType: 3, OpVal: []*OpVal{{Op: &Operator{Length: 1, GTBit: true}, Val: []byte{6}}}}
	if b, _ := json.Marshal(numeric); string(b) != `{"type":3,"op_val_pairs":[{"operator":{"value_length":1,"greater_than":true},"value":"Bg=="}]}` {
		t.Errorf("numeric operator published %s", b)
	}
}

// Readers map greater_than to the NOT bit and equal to the Match bit on types
// 9 and 12, and also accept the not and match keys.
func TestGenericSpec_ReadsHistoricalBitmaskKeys(t *testing.T) {
	tests := []struct {
		name string
		json string
		want Operator
	}{
		{"tcp_flags_equal", `{"type":9,"op_val_pairs":[{"operator":{"end_of_list_bit":true,"value_length":1,"equal":true},"value":"Ag=="}]}`,
			Operator{EOLBit: true, Length: 1, MatchBit: true}},
		{"fragment_greater_than_equal", `{"type":12,"op_val_pairs":[{"operator":{"and_bit":true,"greater_than":true,"equal":true},"value":"AQ=="}]}`,
			Operator{ANDBit: true, NotBit: true, MatchBit: true}},
		{"fragment_rfc_keys", `{"type":12,"op_val_pairs":[{"operator":{"not":true},"value":"AQ=="}]}`,
			Operator{NotBit: true}},
		{"tcp_flags_equal_true_match_false", `{"type":9,"op_val_pairs":[{"operator":{"equal":true,"match":false},"value":"Ag=="}]}`,
			Operator{MatchBit: true}},
		{"tcp_flags_greater_than_false_not_true", `{"type":9,"op_val_pairs":[{"operator":{"greater_than":false,"not":true},"value":"Ag=="}]}`,
			Operator{NotBit: true}},
		{"fragment_explicit_false", `{"type":12,"op_val_pairs":[{"operator":{"greater_than":false,"equal":false,"not":false,"match":false},"value":"AQ=="}]}`,
			Operator{}},
		{"protocol_numeric_unchanged", `{"type":3,"op_val_pairs":[{"operator":{"greater_than":true,"equal":true},"value":"Bg=="}]}`,
			Operator{GTBit: true, EQBit: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var g GenericSpec
			if err := json.Unmarshal([]byte(tt.json), &g); err != nil {
				t.Fatal(err)
			}
			if got := *g.OpVal[0].Op; got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestOperator_JSONKeepsFieldsItDoesNotSet(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Operator
	}{
		{"keeps omitted fields on a partial object", `{"EQBit":false}`, Operator{Length: 2, EOLBit: true}},
		{"keeps every field on null", `null`, Operator{Length: 2, EOLBit: true, EQBit: true}},
		{"keeps every field on an empty object", `{}`, Operator{Length: 2, EOLBit: true, EQBit: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Operator{Length: 2, EOLBit: true, EQBit: true}

			if err := json.Unmarshal([]byte(tt.input), &got); err != nil {
				t.Fatal(err)
			}

			if got != tt.want {
				t.Errorf("Unmarshal(%s) = %+v, want %+v", tt.input, got, tt.want)
			}
		})
	}

	t.Run("keeps every field when a value has the wrong type", func(t *testing.T) {
		want := Operator{Length: 2, EOLBit: true, EQBit: true}
		got := want

		err := json.Unmarshal([]byte(`{"EQBit":"bad"}`), &got)

		if err == nil {
			t.Error("Unmarshal error = nil, want an error")
		}
		if got != want {
			t.Errorf("Unmarshal changed the receiver to %+v, want %+v", got, want)
		}
	})
}

// Numeric components have no NOT or Match bit, so the not and match keys are
// ignored whatever their JSON type, and wherever type sits in the object.
func TestGenericSpec_IgnoresNotAndMatchOnNumericComponents(t *testing.T) {
	operators := []struct{ name, json string }{
		{"string not and match keys", `"not":"metadata","match":"metadata"`},
		{"boolean not and match keys", `"not":true,"match":true`},
		{"boolean NotBit and MatchBit names", `"NotBit":true,"MatchBit":true`},
		{"string NotBit and MatchBit names", `"NotBit":"metadata","MatchBit":"metadata"`},
	}
	want := Operator{EOLBit: true, Length: 1, EQBit: true}
	for _, specType := range []int{3, 10} {
		for _, op := range operators {
			for _, typeFirst := range []bool{true, false} {
				typeKey := fmt.Sprintf(`"type":%d`, specType)
				pairs := `"op_val_pairs":[{"operator":{"end_of_list_bit":true,"value_length":1,"equal":true,` + op.json + `},"value":"Bg=="}]`
				input, order := "{"+pairs+","+typeKey+"}", "after"
				if typeFirst {
					input, order = "{"+typeKey+","+pairs+"}", "before"
				}
				t.Run(fmt.Sprintf("type %d ignores %s with type %s op_val_pairs", specType, op.name, order), func(t *testing.T) {
					var g GenericSpec

					if err := json.Unmarshal([]byte(input), &g); err != nil {
						t.Fatal(err)
					}

					if got := *g.OpVal[0].Op; got != want {
						t.Errorf("got %+v, want %+v", got, want)
					}
					b, err := json.Marshal(&g)
					if err != nil {
						t.Fatal(err)
					}
					if strings.Contains(string(b), `"not"`) || strings.Contains(string(b), `"match"`) {
						t.Errorf("Marshal = %s, want no not or match key", b)
					}
				})
			}
		}
	}
}

// Types 9 and 12 read not and match wherever type sits in the object.
func TestGenericSpec_ReadsNotAndMatchWhenTypeFollowsPairs(t *testing.T) {
	input := `{"op_val_pairs":[{"operator":{"not":true,"match":true},"value":"AQ=="}],"type":12}`
	var g GenericSpec

	if err := json.Unmarshal([]byte(input), &g); err != nil {
		t.Fatal(err)
	}

	want := Operator{NotBit: true, MatchBit: true}
	if got := *g.OpVal[0].Op; got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// Decoding into a populated GenericSpec merges into its pairs, so a partial
// operator keeps the fields the JSON omits. The numeric path copies the pairs
// slice, so it is not exactly the merge encoding/json does.
func TestGenericSpec_JSONMergesIntoExistingPairs(t *testing.T) {
	t.Run("type 3 keeps omitted operator fields", func(t *testing.T) {
		g := GenericSpec{SpecType: 3, OpVal: []*OpVal{{Op: &Operator{Length: 2, EOLBit: true, EQBit: true}, Val: []byte{1, 2}}}}

		input := `{"type":3,"op_val_pairs":[{"operator":{"EQBit":false}}]}`
		if err := json.Unmarshal([]byte(input), &g); err != nil {
			t.Fatal(err)
		}

		want := Operator{Length: 2, EOLBit: true}
		if got := *g.OpVal[0].Op; got != want {
			t.Errorf("Unmarshal(%s) operator = %+v, want %+v", input, got, want)
		}
	})

	tests := []struct {
		name    string
		input   string
		wantNil bool
	}{
		{"keeps the pairs when op_val_pairs is omitted", `{"type":3}`, false},
		{"clears the pairs when op_val_pairs is null", `{"type":3,"op_val_pairs":null}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := GenericSpec{SpecType: 3, OpVal: []*OpVal{{Op: &Operator{Length: 1}}}}

			if err := json.Unmarshal([]byte(tt.input), &g); err != nil {
				t.Fatal(err)
			}

			if (g.OpVal == nil) != tt.wantNil {
				t.Errorf("Unmarshal(%s) OpVal = %v, want nil: %t", tt.input, g.OpVal, tt.wantNil)
			}
		})
	}
}

// wireGenericSpec decodes a component from wire bytes, the way a BMP message
// builds one.
func wireGenericSpec(t *testing.T, wire []byte) *GenericSpec {
	t.Helper()
	spec, _, err := makeGenericSpec(wire)
	if err != nil {
		t.Fatal(err)
	}
	return spec.(*GenericSpec)
}

// On a reused type 9 or 12 operator, a false equal, EQBit, greater_than or
// GTBit clears a bit that an earlier decode set, unless another key sets it
// true. Omitted and null keys keep the bit, a field that fails to decode keeps
// its value, and a lone match or not false keeps the bit (accepted limit).
func TestGenericSpec_JSONReusedBitmaskOperator(t *testing.T) {
	tcpSyn := []byte{9, 0x81, 0x02}       // match, end of list
	notFragment := []byte{12, 0x82, 0x02} // not, end of list
	tests := []struct {
		name  string
		wire  []byte
		input string
		want  Operator
	}{
		{"clears Match on EQBit false", tcpSyn, `{"type":9,"op_val_pairs":[{"operator":{"EQBit":false}}]}`, Operator{EOLBit: true, Length: 1}},
		{"clears Match on equal false", tcpSyn, `{"type":9,"op_val_pairs":[{"operator":{"equal":false}}]}`, Operator{EOLBit: true, Length: 1}},
		{"clears Not on greater_than false", notFragment, `{"type":12,"op_val_pairs":[{"operator":{"greater_than":false}}]}`, Operator{EOLBit: true, Length: 1}},
		{"keeps Match when another key form sets it true", tcpSyn, `{"type":9,"op_val_pairs":[{"operator":{"equal":true,"match":false}}]}`, Operator{EOLBit: true, Length: 1, MatchBit: true}},
		{"keeps Match when the key is omitted", tcpSyn, `{"type":9,"op_val_pairs":[{"operator":{"and_bit":true}}]}`, Operator{EOLBit: true, ANDBit: true, Length: 1, MatchBit: true}},
		{"keeps Match when the key is null", tcpSyn, `{"type":9,"op_val_pairs":[{"operator":{"equal":null}}]}`, Operator{EOLBit: true, Length: 1, MatchBit: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := wireGenericSpec(t, tt.wire)

			if err := json.Unmarshal([]byte(tt.input), g); err != nil {
				t.Fatal(err)
			}

			if got := *g.OpVal[0].Op; got != tt.want {
				t.Errorf("Unmarshal(%s) operator = %+v, want %+v", tt.input, got, tt.want)
			}
		})
	}

	t.Run("keeps the operator when the decode fails", func(t *testing.T) {
		g := wireGenericSpec(t, tcpSyn)

		err := json.Unmarshal([]byte(`{"type":9,"op_val_pairs":[{"operator":{"EQBit":"bad"}}]}`), g)

		if err == nil {
			t.Error("Unmarshal error = nil, want an error")
		}
		if got, want := *g.OpVal[0].Op, (Operator{EOLBit: true, Length: 1, MatchBit: true}); got != want {
			t.Errorf("operator = %+v, want %+v", got, want)
		}
	})

	t.Run("clears the bit on equal true then equal false", func(t *testing.T) {
		var g GenericSpec
		for _, input := range []string{
			`{"type":9,"op_val_pairs":[{"operator":{"equal":true}}]}`,
			`{"type":9,"op_val_pairs":[{"operator":{"equal":false}}]}`,
		} {
			if err := json.Unmarshal([]byte(input), &g); err != nil {
				t.Fatal(err)
			}
		}

		if got := *g.OpVal[0].Op; got != (Operator{}) {
			t.Errorf("operator = %+v, want no bits set", got)
		}
	})

	t.Run("leaves only Match on greater_than true then GTBit false with EQBit true", func(t *testing.T) {
		var g GenericSpec
		for _, input := range []string{
			`{"type":9,"op_val_pairs":[{"operator":{"greater_than":true}}]}`,
			`{"type":9,"op_val_pairs":[{"operator":{"GTBit":false,"EQBit":true}}]}`,
		} {
			if err := json.Unmarshal([]byte(input), &g); err != nil {
				t.Fatal(err)
			}
		}

		if got, want := *g.OpVal[0].Op, (Operator{MatchBit: true}); got != want {
			t.Errorf("operator = %+v, want %+v", got, want)
		}
	})

	t.Run("publishes equal and no match key when type 9 is reused as type 3", func(t *testing.T) {
		g := wireGenericSpec(t, tcpSyn)

		if err := json.Unmarshal([]byte(`{"type":3,"op_val_pairs":[{"operator":{"value_length":1}}]}`), g); err != nil {
			t.Fatal(err)
		}

		b, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"type":3,"op_val_pairs":[{"operator":{"end_of_list_bit":true,"value_length":1,"equal":true},"value":"Ag=="}]}`
		if string(b) != want {
			t.Errorf("Marshal = %s, want %s", b, want)
		}
	})
}

// An operator that the input detaches from the spec keeps its NOT and Match
// bits, because other Go values may still point to it.
func TestGenericSpec_JSONKeepsDetachedOperators(t *testing.T) {
	inputs := map[string]string{
		"null pairs":    `{"op_val_pairs":null}`,
		"empty pairs":   `{"op_val_pairs":[]}`,
		"null operator": `{"op_val_pairs":[{"operator":null}]}`,
	}
	for name, input := range inputs {
		t.Run("keeps bits when input has "+name, func(t *testing.T) {
			g := wireGenericSpec(t, []byte{9, 0x83, 0x02})
			kept := g.OpVal[0].Op
			want := *kept
			if err := json.Unmarshal([]byte(input), g); err != nil {
				t.Fatal(err)
			}
			if *kept != want {
				t.Errorf("detached operator = %+v, want %+v", *kept, want)
			}
		})
	}
	twoPairs := []byte{9, 0x02, 0x02, 0x81, 0x02} // not, then match with end of list
	t.Run("keeps bits of the detached and attached operator when input truncates pairs", func(t *testing.T) {
		g := wireGenericSpec(t, twoPairs)
		first, second := g.OpVal[0].Op, g.OpVal[1].Op
		wantFirst, wantSecond := *first, *second
		if err := json.Unmarshal([]byte(`{"op_val_pairs":[{}]}`), g); err != nil {
			t.Fatal(err)
		}
		if *first != wantFirst {
			t.Errorf("attached operator = %+v, want %+v", *first, wantFirst)
		}
		if *second != wantSecond {
			t.Errorf("detached operator = %+v, want %+v", *second, wantSecond)
		}
	})
	t.Run("keeps bitmask form of operators when decoding fails after truncating pairs", func(t *testing.T) {
		g := wireGenericSpec(t, twoPairs)
		first, second := g.OpVal[0].Op, g.OpVal[1].Op
		wantFirst, wantSecond := *first, *second
		input := `{"op_val_pairs":[{"operator":{"equal":"x"}}]}`
		if err := json.Unmarshal([]byte(input), g); err == nil {
			t.Fatal("Unmarshal error = nil, want a type error")
		}
		if *first != wantFirst {
			t.Errorf("attached operator = %+v, want %+v", *first, wantFirst)
		}
		if *second != wantSecond {
			t.Errorf("detached operator = %+v, want %+v", *second, wantSecond)
		}
	})
	t.Run("keeps numeric fields explicitly decoded before detaching", func(t *testing.T) {
		g := wireGenericSpec(t, []byte{9, 0x82, 0x02})
		kept := g.OpVal[0].Op
		input := `{"type":3,"op_val_pairs":[{"operator":{"equal":true},"operator":null}]}`
		if err := json.Unmarshal([]byte(input), g); err != nil {
			t.Fatal(err)
		}
		want := Operator{EOLBit: true, Length: 1, NotBit: true, EQBit: true}
		if *kept != want {
			t.Errorf("detached operator = %+v, want %+v", *kept, want)
		}
	})
}

// A bad type value is reported, but the pairs are still decoded.
func TestGenericSpec_JSONDecodesPairsWhenTypeIsInvalid(t *testing.T) {
	for _, badType := range []string{`"bad"`, `300`} {
		t.Run("type "+badType, func(t *testing.T) {
			g := wireGenericSpec(t, []byte{9, 0x81, 0x02})

			err := json.Unmarshal([]byte(`{"type":`+badType+`,"op_val_pairs":[{"operator":{},"value":"AQ=="},{"operator":{}}]}`), g)

			if err == nil {
				t.Error("Unmarshal error = nil, want an error")
			}
			if len(g.OpVal) != 2 || g.OpVal[0].Val[0] != 0x01 {
				t.Errorf("OpVal = %+v, want 2 pairs with first value 0x01", g.OpVal)
			}
		})
	}
}

func TestGenericSpec_JSONReportsWrongTypedNumericValue(t *testing.T) {
	var g GenericSpec

	err := json.Unmarshal([]byte(`{"type":3,"op_val_pairs":[{"operator":{"EQBit":"bad"}}]}`), &g)

	if err == nil {
		t.Error("Unmarshal error = nil, want an error")
	}
}

func TestGenericSpec_JSONKeepsTypeWhenOmitted(t *testing.T) {
	for _, specType := range []uint8{3, 9} {
		t.Run(fmt.Sprintf("type %d", specType), func(t *testing.T) {
			g := GenericSpec{SpecType: specType, OpVal: []*OpVal{{Op: &Operator{Length: 1}}}}

			if err := json.Unmarshal([]byte(`{"op_val_pairs":[{"operator":{"Length":1}}]}`), &g); err != nil {
				t.Fatal(err)
			}

			if g.SpecType != specType {
				t.Errorf("SpecType = %d, want %d", g.SpecType, specType)
			}
		})
	}
}

// A type 9 receiver decoding JSON without type still reads the bitmask keys.
func TestGenericSpec_JSONReadsBitmaskKeysWhenTypeIsOmitted(t *testing.T) {
	g := GenericSpec{SpecType: 9, OpVal: []*OpVal{{Op: &Operator{Length: 1}}}}

	if err := json.Unmarshal([]byte(`{"op_val_pairs":[{"operator":{"match":true}}]}`), &g); err != nil {
		t.Fatal(err)
	}

	if got, want := *g.OpVal[0].Op, (Operator{Length: 1, MatchBit: true}); got != want {
		t.Errorf("operator = %+v, want %+v", got, want)
	}
}
