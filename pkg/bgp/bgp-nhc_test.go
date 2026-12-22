package bgp

import (
	"bytes"
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"
)

func nhcTLV(code uint16, value []byte) []byte {
	return append([]byte{byte(code >> 8), byte(code), byte(len(value) >> 8), byte(len(value))}, value...)
}

func nhcValue(afi uint16, safi uint8, nextHop []byte, characteristics ...[]byte) []byte {
	b := []byte{byte(afi >> 8), byte(afi), safi, byte(len(nextHop))}
	b = append(b, nextHop...)
	for _, characteristic := range characteristics {
		b = append(b, characteristic...)
	}
	return b
}

func TestUnmarshalNHC(t *testing.T) {
	bgpID := []byte{192, 0, 2, 1, 0, 0, 253, 232}
	value := nhcValue(1, 1, []byte{198, 51, 100, 1},
		nhcTLV(5, []byte{0xaa}),
		nhcTLV(NHCCharacteristicBGPID, bgpID),
		nhcTLV(65000, nil),
	)

	nhc, err := UnmarshalNHC(value)
	if err != nil {
		t.Fatalf("UnmarshalNHC: %v", err)
	}
	if nhc.AFI != 1 || nhc.SAFI != 1 || !bytes.Equal(nhc.NextHop, []byte{198, 51, 100, 1}) {
		t.Fatalf("unexpected NHC header: %+v", nhc)
	}
	if len(nhc.Characteristics) != 3 {
		t.Fatalf("len(Characteristics) = %d, want 3", len(nhc.Characteristics))
	}
	if nhc.Characteristics[0].Code != 5 || nhc.Characteristics[2].Code != 65000 {
		t.Fatalf("out-of-order or unknown characteristics were not retained: %+v", nhc.Characteristics)
	}
	if nhc.BGPID == nil || nhc.BGPID.Identifier != "192.0.2.1" || nhc.BGPID.AS != 65000 {
		t.Fatalf("BGPID = %+v, want 192.0.2.1/65000", nhc.BGPID)
	}
}

func TestUnmarshalNHCRejectsMalformedAttribute(t *testing.T) {
	tests := map[string][]byte{
		"short header":         {0, 1, 1},
		"truncated next hop":   {0, 1, 1, 4, 192, 0},
		"truncated TLV header": nhcValue(1, 1, []byte{192, 0, 2, 1}, []byte{0, 1, 0}),
		"truncated TLV value":  nhcValue(1, 1, []byte{192, 0, 2, 1}, []byte{0, 1, 0, 2, 0xff}),
	}
	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := UnmarshalNHC(value); err == nil {
				t.Fatal("UnmarshalNHC returned nil error")
			}
		})
	}
}

func TestUnmarshalNHCRejectsEmptyCharacteristics(t *testing.T) {
	value := nhcValue(1, 1, []byte{192, 0, 2, 1})
	if _, err := UnmarshalNHC(value); err == nil {
		t.Fatal("UnmarshalNHC returned nil error")
	}
	baseAttrs, err := UnmarshalBGPBaseAttributes(buildAttr(0xc0, NHCAttributeType, value))
	if err != nil {
		t.Fatalf("UnmarshalBGPBaseAttributes: %v", err)
	}
	if baseAttrs.NHC != nil || baseAttrs.NHCMalformed || !baseAttrs.NHCEmpty || baseAttrs.NHCDiscarded || !bytes.Equal(baseAttrs.NHCAttr, value) {
		t.Fatalf("empty NHC was not discarded and retained for forensics: %+v", baseAttrs)
	}
}

func TestUnmarshalNHCBGPIDDiscardRules(t *testing.T) {
	valid := []byte{192, 0, 2, 1, 0, 0, 253, 232}
	t.Run("malformed first", func(t *testing.T) {
		value := nhcValue(2, 1, net.ParseIP("fe80::1").To16(),
			nhcTLV(NHCCharacteristicBGPID, []byte{1, 2, 3}),
			nhcTLV(4, []byte{0xaa}),
			nhcTLV(NHCCharacteristicBGPID, valid),
		)
		nhc, err := UnmarshalNHC(value)
		if err != nil {
			t.Fatalf("UnmarshalNHC: %v", err)
		}
		if nhc.BGPID != nil || len(nhc.Characteristics) != 1 || nhc.Characteristics[0].Code != 4 {
			t.Fatalf("malformed first BGPID or later instance was retained: %+v", nhc)
		}
	})
	t.Run("zero identifier", func(t *testing.T) {
		value := nhcValue(2, 1, net.ParseIP("fe80::1").To16(),
			nhcTLV(NHCCharacteristicBGPID, []byte{0, 0, 0, 0, 0, 0, 0, 1}),
			nhcTLV(4, nil),
		)
		nhc, err := UnmarshalNHC(value)
		if err != nil {
			t.Fatalf("UnmarshalNHC: %v", err)
		}
		if nhc.BGPID != nil || len(nhc.Characteristics) != 1 {
			t.Fatalf("zero BGP identifier was retained: %+v", nhc)
		}
	})
	t.Run("valid first", func(t *testing.T) {
		value := nhcValue(2, 1, net.ParseIP("fe80::1").To16(),
			nhcTLV(NHCCharacteristicBGPID, valid),
			nhcTLV(NHCCharacteristicBGPID, []byte{192, 0, 2, 2, 0, 0, 0, 2}),
		)
		nhc, err := UnmarshalNHC(value)
		if err != nil {
			t.Fatalf("UnmarshalNHC: %v", err)
		}
		if nhc.BGPID == nil || nhc.BGPID.Identifier != "192.0.2.1" || nhc.BGPID.AS != 65000 {
			t.Fatalf("BGPID = %+v, want first BGPID", nhc.BGPID)
		}
		if len(nhc.Characteristics) != 1 {
			t.Fatalf("duplicate BGPID was retained: %+v", nhc.Characteristics)
		}
	})
}

func TestUnmarshalNHCELCv3(t *testing.T) {
	nextHop := []byte{198, 51, 100, 1}
	other := nhcTLV(NHCCharacteristicIFIT, []byte{0xaa})
	tests := map[string]struct {
		tlvs      [][]byte
		want      bool
		kept      int
		discarded uint16
	}{
		"valid":                  {[][]byte{nhcTLV(NHCCharacteristicELCv3, nil), other}, true, 2, 0},
		"absent":                 {[][]byte{other}, false, 1, 0},
		"non-zero length":        {[][]byte{nhcTLV(NHCCharacteristicELCv3, []byte{1}), other}, false, 1, 1},
		"duplicate":              {[][]byte{nhcTLV(NHCCharacteristicELCv3, nil), nhcTLV(NHCCharacteristicELCv3, nil), other}, true, 2, 1},
		"valid after malformed":  {[][]byte{nhcTLV(NHCCharacteristicELCv3, []byte{1}), nhcTLV(NHCCharacteristicELCv3, nil), other}, false, 1, 2},
		"malformed second is ok": {[][]byte{nhcTLV(NHCCharacteristicELCv3, nil), nhcTLV(NHCCharacteristicELCv3, []byte{1}), other}, true, 2, 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			nhc, err := UnmarshalNHC(nhcValue(1, 4, nextHop, tt.tlvs...))
			if err != nil {
				t.Fatalf("UnmarshalNHC: %v", err)
			}
			if nhc.ELCv3 != tt.want || len(nhc.Characteristics) != tt.kept || nhc.DiscardedCharacteristics != tt.discarded {
				t.Fatalf("ELCv3 = %t, kept %d, discarded %d, want %t, %d, %d", nhc.ELCv3, len(nhc.Characteristics), nhc.DiscardedCharacteristics, tt.want, tt.kept, tt.discarded)
			}
		})
	}
}

func TestNHCDiscardELCv3(t *testing.T) {
	nextHop := []byte{198, 51, 100, 1}
	nhc, err := UnmarshalNHC(nhcValue(1, 1, nextHop, nhcTLV(NHCCharacteristicELCv3, nil), nhcTLV(NHCCharacteristicIFIT, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !nhc.DiscardELCv3() || nhc.ELCv3 || len(nhc.Characteristics) != 1 || nhc.Characteristics[0].Code != NHCCharacteristicIFIT || nhc.DiscardedCharacteristics != 1 {
		t.Fatalf("ELCv3 was not removed on its own: %+v", nhc)
	}
	nhc, err = UnmarshalNHC(nhcValue(1, 1, nextHop, nhcTLV(NHCCharacteristicELCv3, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if nhc.DiscardELCv3() {
		t.Fatalf("DiscardELCv3 reported remaining characteristics: %+v", nhc)
	}
}

func TestUnmarshalNHCNNHN(t *testing.T) {
	nextHop := []byte{198, 51, 100, 1}
	other := nhcTLV(NHCCharacteristicIFIT, []byte{0xaa})
	valid := []byte{192, 0, 2, 1, 192, 0, 2, 11, 192, 0, 2, 10}
	tests := map[string]struct {
		tlvs      [][]byte
		want      *NHCNNHN
		kept      int
		discarded uint16
	}{
		"valid, order kept": {[][]byte{nhcTLV(NHCCharacteristicNNHN, valid), other}, &NHCNNHN{"192.0.2.1", []string{"192.0.2.11", "192.0.2.10"}}, 2, 0},
		"single":            {[][]byte{nhcTLV(NHCCharacteristicNNHN, valid[:8]), other}, &NHCNNHN{"192.0.2.1", []string{"192.0.2.11"}}, 2, 0},
		"duplicate ID":      {[][]byte{nhcTLV(NHCCharacteristicNNHN, append(append([]byte{}, valid...), 192, 0, 2, 11)), other}, &NHCNNHN{"192.0.2.1", []string{"192.0.2.11", "192.0.2.10"}}, 2, 0},
		"empty":             {[][]byte{nhcTLV(NHCCharacteristicNNHN, nil), other}, nil, 1, 1},
		"next hop only":     {[][]byte{nhcTLV(NHCCharacteristicNNHN, valid[:4]), other}, nil, 1, 1},
		"not multiple of 4": {[][]byte{nhcTLV(NHCCharacteristicNNHN, valid[:10]), other}, nil, 1, 1},
		"second instance":   {[][]byte{nhcTLV(NHCCharacteristicNNHN, valid[:8]), nhcTLV(NHCCharacteristicNNHN, valid), other}, &NHCNNHN{"192.0.2.1", []string{"192.0.2.11"}}, 2, 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			nhc, err := UnmarshalNHC(nhcValue(1, 1, nextHop, tt.tlvs...))
			if err != nil {
				t.Fatalf("UnmarshalNHC: %v", err)
			}
			if !reflect.DeepEqual(nhc.NNHN, tt.want) || len(nhc.Characteristics) != tt.kept || nhc.DiscardedCharacteristics != tt.discarded {
				t.Fatalf("NNHN = %+v, kept %d, discarded %d, want %+v, %d, %d", nhc.NNHN, len(nhc.Characteristics), nhc.DiscardedCharacteristics, tt.want, tt.kept, tt.discarded)
			}
		})
	}
}

func TestNHCNNHNAndELCv3JSON(t *testing.T) {
	nhc, err := UnmarshalNHC(nhcValue(1, 4, []byte{198, 51, 100, 1},
		nhcTLV(NHCCharacteristicELCv3, nil),
		nhcTLV(NHCCharacteristicNNHN, []byte{192, 0, 2, 1, 192, 0, 2, 10})))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(nhc)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"elcv3":true`,
		`"nnhn":{"next_hop_bgp_id":"192.0.2.1","next_next_hop_bgp_ids":["192.0.2.10"]}`,
		`"characteristics":[{"code":1,"length":0},{"code":2,"length":8,`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("%s missing from JSON: %s", want, encoded)
		}
	}
}

func TestNHCSemanticallyMatchesNextHop(t *testing.T) {
	peerID := net.ParseIP("192.0.2.1")
	t.Run("IPv4 exact", func(t *testing.T) {
		nhc, err := UnmarshalNHC(nhcValue(1, 1, []byte{198, 51, 100, 1}, nhcTLV(4, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if !nhc.SemanticallyMatchesNextHop(1, 1, []byte{198, 51, 100, 1}, nil, 0) {
			t.Fatal("exact IPv4 next hop did not match")
		}
		if nhc.SemanticallyMatchesNextHop(1, 2, []byte{198, 51, 100, 1}, nil, 0) {
			t.Fatal("different SAFI matched")
		}
	})
	t.Run("IPv6 global component", func(t *testing.T) {
		global := net.ParseIP("2001:db8::1").To16()
		combined := append(append([]byte{}, global...), net.ParseIP("fe80::1").To16()...)
		nhc, err := UnmarshalNHC(nhcValue(2, 1, combined, nhcTLV(4, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if !nhc.SemanticallyMatchesNextHop(2, 1, global, nil, 0) {
			t.Fatal("global-only IPv6 next hop did not semantically match global+link-local")
		}
	})
	t.Run("IPv4 NLRI with IPv6 next hop", func(t *testing.T) {
		global := net.ParseIP("2001:db8::1").To16()
		combined := append(append([]byte{}, global...), net.ParseIP("fe80::1").To16()...)
		nhc, err := UnmarshalNHC(nhcValue(1, 1, combined, nhcTLV(4, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if !nhc.SemanticallyMatchesNextHop(1, 1, global, nil, 0) {
			t.Fatal("IPv4 NLRI global-only IPv6 next hop did not semantically match global+link-local")
		}
	})
	t.Run("VPN IPv6 global component", func(t *testing.T) {
		rd := []byte{0, 0, 0, 0, 0, 0, 0, 1}
		global := append(append([]byte{}, rd...), net.ParseIP("2001:db8::1").To16()...)
		combined := append(append([]byte{}, global...), rd...)
		combined = append(combined, net.ParseIP("fe80::1").To16()...)
		nhc, err := UnmarshalNHC(nhcValue(2, 128, combined, nhcTLV(4, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if !nhc.SemanticallyMatchesNextHop(2, 128, global, nil, 0) {
			t.Fatal("VPN global-only IPv6 next hop did not semantically match global+link-local")
		}
	})
	t.Run("link-local requires BGPID", func(t *testing.T) {
		linkLocal := net.ParseIP("fe80::1").To16()
		bgpID := []byte{192, 0, 2, 1, 0, 0, 253, 232}
		nhc, err := UnmarshalNHC(nhcValue(2, 1, linkLocal, nhcTLV(NHCCharacteristicBGPID, bgpID)))
		if err != nil {
			t.Fatal(err)
		}
		if !nhc.SemanticallyMatchesNextHop(2, 1, linkLocal, peerID, 65000) {
			t.Fatal("link-local next hop with matching BGPID did not match")
		}
		if nhc.SemanticallyMatchesNextHop(2, 1, linkLocal, peerID, 65001) {
			t.Fatal("link-local next hop with wrong peer AS matched")
		}
		withoutBGPID, err := UnmarshalNHC(nhcValue(2, 1, linkLocal, nhcTLV(4, nil)))
		if err != nil {
			t.Fatal(err)
		}
		if withoutBGPID.SemanticallyMatchesNextHop(2, 1, linkLocal, peerID, 65000) {
			t.Fatal("link-local next hop without BGPID matched")
		}
	})
}

func TestNHCBaseAttributesIntegration(t *testing.T) {
	value := nhcValue(1, 1, []byte{198, 51, 100, 1}, nhcTLV(65000, []byte{1, 2}))
	baseAttrs, err := UnmarshalBGPBaseAttributes(buildAttr(0xc0, NHCAttributeType, value))
	if err != nil {
		t.Fatalf("UnmarshalBGPBaseAttributes: %v", err)
	}
	if baseAttrs.NHC == nil || baseAttrs.NHCMalformed || !bytes.Equal(baseAttrs.NHCAttr, value) {
		t.Fatalf("NHC integration failed: %+v", baseAttrs)
	}
	encoded, err := json.Marshal(baseAttrs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"nhc":`) || !strings.Contains(string(encoded), `"code":65000`) {
		t.Fatalf("NHC missing from JSON: %s", encoded)
	}

	different, err := UnmarshalBGPBaseAttributes(buildAttr(0xc0, NHCAttributeType,
		nhcValue(1, 1, []byte{198, 51, 100, 1}, nhcTLV(65000, []byte{2, 1}))))
	if err != nil {
		t.Fatal(err)
	}
	if equal, _ := baseAttrs.Equal(different); equal {
		t.Fatal("BaseAttributes.Equal ignored different NHC values")
	}

	largeValue := bytes.Repeat([]byte{0xaa}, 260)
	extended := nhcValue(1, 1, []byte{198, 51, 100, 1}, nhcTLV(65000, largeValue))
	extendedAttrs, err := UnmarshalBGPBaseAttributes(buildAttrExtLen(0xc0, NHCAttributeType, extended))
	if err != nil {
		t.Fatalf("extended-length NHC: %v", err)
	}
	if extendedAttrs.NHC == nil || len(extendedAttrs.NHC.Characteristics[0].Value) != len(largeValue) {
		t.Fatalf("extended-length NHC was not decoded: %+v", extendedAttrs.NHC)
	}
}

func TestGetNLRITypePreservesAttributeOrder(t *testing.T) {
	update := &Update{PathAttributes: []PathAttribute{
		{AttributeType: MP_UNREACH_NLRI},
		{AttributeType: MP_REACH_NLRI},
	}}
	attributeType, index := update.GetNLRIType()
	if attributeType != MP_UNREACH_NLRI || index != 0 {
		t.Fatalf("GetNLRIType() = %d, %d, want %d, 0", attributeType, index, MP_UNREACH_NLRI)
	}
}

func TestMalformedNHCUsesAttributeDiscard(t *testing.T) {
	value := nhcValue(1, 1, []byte{198, 51, 100, 1}, []byte{0, 1, 0, 2, 0xff})
	baseAttrs, err := UnmarshalBGPBaseAttributes(buildAttr(0xc0, NHCAttributeType, value))
	if err != nil {
		t.Fatalf("malformed NHC rejected the containing attributes: %v", err)
	}
	if baseAttrs.NHC != nil || !baseAttrs.NHCMalformed || !bytes.Equal(baseAttrs.NHCAttr, value) {
		t.Fatalf("malformed NHC was not discarded and retained for forensics: %+v", baseAttrs)
	}
}
