package message

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"

	"github.com/golang/glog"
	"github.com/sbezverk/gobmp/pkg/bgp"
	"github.com/sbezverk/gobmp/pkg/bmp"
	"github.com/sbezverk/gobmp/pkg/flowspec"
)

// flowspec processes MP_REACH/UNREACH NLRI for AFI 1/2 SAFI 133 and generates Flowspec messages.
// Per RFC 8955 §4 and RFC 8956 §3, the NLRI field may contain multiple Flow Specifications.
func (p *producer) flowspec(nlri bgp.MPNLRI, op int, ph *bmp.PerPeerHeader, update *bgp.Update) ([]*Flowspec, error) {
	var operation string
	switch op {
	case 0:
		operation = "add"
	case 1:
		operation = "del"
	default:
		return nil, fmt.Errorf("unknown operation %d", op)
	}

	allNLRI, err := nlri.GetAllFlowspecNLRI()
	if err != nil {
		return nil, err
	}

	msgs := make([]*Flowspec, 0, len(allNLRI))
	for _, fsnlri := range allNLRI {
		fs := p.buildFlowspecMessage(operation, nlri, ph, update, fsnlri)
		msgs = append(msgs, fs)
	}
	return msgs, nil
}

// buildFlowspecMessage constructs a single Flowspec message. An empty NLRI produces no route records.
func (p *producer) buildFlowspecMessage(operation string, nlri bgp.MPNLRI, ph *bmp.PerPeerHeader, update *bgp.Update, fsnlri *flowspec.NLRI) *Flowspec {
	fs := &Flowspec{
		Action:         operation,
		RouterHash:     ph.Identity.RouterHash,
		RouterIP:       ph.Identity.RouterIP,
		PeerType:       uint8(ph.PeerType),
		PeerASN:        ph.PeerAS,
		LocalASN:       ph.Identity.LocalASN,
		Timestamp:      ph.GetPeerTimestamp(),
		BaseAttributes: update.BaseAttributes,
	}

	if fsnlri != nil {
		fs.SpecHash = fsnlri.GetSpecHash()
		fs.Spec = fsnlri.Spec
		fs.RD = fsnlri.RD
	}

	if ases := update.BaseAttributes.ASPath; len(ases) != 0 {
		fs.OriginAS = ases[len(ases)-1]
	}

	fs.Nexthop = nlri.GetNextHop()
	fs.PeerIP = ph.GetPeerAddrString()
	fs.IsIPv4 = !nlri.IsIPv6NLRI()
	fs.IsNexthopIPv4 = fs.Nexthop != "" && !nlri.IsNextHopIPv6()
	if f, err := ph.IsAdjRIBInPost(); err == nil {
		fs.IsAdjRIBInPost = f
	}
	if f, err := ph.IsAdjRIBOutPost(); err == nil {
		fs.IsAdjRIBOutPost = f
	}
	if f, err := ph.IsAdjRIBOut(); err == nil {
		fs.IsAdjRIBOut = f
	}
	if f, err := ph.IsLocRIB(); err == nil {
		fs.IsLocRIB = f
	}
	if f, err := ph.IsLocRIBFiltered(); err == nil {
		fs.IsLocRIBFiltered = f
	}
	// RFC 9069: Set TableName for LocRIB peers
	if fs.IsLocRIB {
		fs.TableName = p.getTableName(ph)
	}

	return fs
}

func (fs *Flowspec) UnmarshalJSON(b []byte) error {
	// Decode the schema fields normally, while keeping interface-valued Spec
	// separate so that each component can be instantiated by its type.
	type flowspecFields Flowspec
	o := Flowspec{}
	obj := struct {
		*flowspecFields
		Spec json.RawMessage `json:"spec"`
	}{flowspecFields: (*flowspecFields)(&o)}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	var objmap map[string]json.RawMessage
	if err := json.Unmarshal(b, &objmap); err != nil {
		return err
	}
	// Retain the required-field contract, including existing null/empty values.
	if err := json.Unmarshal(objmap["action"], &o.Action); err != nil {
		return err
	}
	if err := json.Unmarshal(objmap["spec_hash"], &o.SpecHash); err != nil {
		return err
	}
	if s, ok := objmap["spec"]; ok {
		var specs []map[string]interface{}
		if err := json.Unmarshal(s, &specs); err != nil {
			return err
		}
		o.Spec = make([]flowspec.Spec, 0)
		for _, spec := range specs {
			rawType, ok := spec["type"]
			if !ok {
				return fmt.Errorf("spec entry missing 'type' field")
			}
			typeVal, ok := rawType.(float64)
			if !ok {
				return fmt.Errorf("spec type must be a number, got %T", rawType)
			}
			if typeVal != math.Trunc(typeVal) || typeVal < 0 || typeVal > 255 {
				return fmt.Errorf("spec type must be an integer in [0, 255], got %v", typeVal)
			}
			switch flowspec.SpecType(typeVal) {
			case flowspec.Type1:
				fallthrough
			case flowspec.Type2:
				s, err := makePrefixSpec(spec)
				if err != nil {
					return err
				}
				o.Spec = append(o.Spec, s)
			case flowspec.Type3,
				flowspec.Type4,
				flowspec.Type5,
				flowspec.Type6,
				flowspec.Type7,
				flowspec.Type8,
				flowspec.Type9,
				flowspec.Type10,
				flowspec.Type11,
				flowspec.Type12:
				s, err := makeGenericSpec(spec)
				if err != nil {
					return err
				}
				o.Spec = append(o.Spec, s)
			default:
				glog.Errorf("Unknown type: %+v", typeVal)
			}
		}
	}
	*fs = o

	return nil
}

func makePrefixSpec(spec map[string]interface{}) (flowspec.Spec, error) {
	s := &flowspec.PrefixSpec{}
	if p, ok := spec["type"]; ok {
		v, ok := p.(float64)
		if !ok {
			return nil, fmt.Errorf("type must be a number, got %T", p)
		}
		if v != math.Trunc(v) {
			return nil, fmt.Errorf("type must be an integer, got %v", v)
		}
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("type %v out of range [0, 255]", v)
		}
		s.SpecType = uint8(v)
	}
	if p, ok := spec["prefix_len"]; ok {
		v, ok := p.(float64)
		if !ok {
			return nil, fmt.Errorf("prefix_len must be a number, got %T", p)
		}
		if v != math.Trunc(v) {
			return nil, fmt.Errorf("prefix_len must be an integer, got %v", v)
		}
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("prefix_len %v out of range [0, 255]", v)
		}
		s.PrefixLength = uint8(v)
	}
	if p, ok := spec["prefix_offset"]; ok {
		v, ok := p.(float64)
		if !ok {
			return nil, fmt.Errorf("prefix_offset must be a number, got %T", p)
		}
		if v != math.Trunc(v) {
			return nil, fmt.Errorf("prefix_offset must be an integer, got %v", v)
		}
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("prefix_offset %v out of range [0, 255]", v)
		}
		s.Offset = uint8(v)
		if s.Offset > s.PrefixLength {
			return nil, fmt.Errorf("prefix_offset %d exceeds prefix_len %d", s.Offset, s.PrefixLength)
		}
	}
	if p, ok := spec["prefix"]; ok {
		v, ok := p.(string)
		if !ok {
			return nil, fmt.Errorf("prefix must be a string, got %T", p)
		}
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, fmt.Errorf("prefix: invalid base64: %w", err)
		}
		s.Prefix = decoded
	}

	return s, nil
}

func makeGenericSpec(spec map[string]interface{}) (flowspec.Spec, error) {
	s := &flowspec.GenericSpec{}
	var err error
	if p, ok := spec["type"]; ok {
		v, ok := p.(float64)
		if !ok {
			return nil, fmt.Errorf("type must be a number, got %T", p)
		}
		s.SpecType = uint8(v)
	}
	pairs, ok := spec["op_val_pairs"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("missing or invalid op_val_pairs field")
	}
	if s.OpVal, err = makeOpValPair(pairs, s.SpecType); err != nil {
		return nil, err
	}
	s.NormalizeBitmaskOperators()
	return s, nil
}

// makeOpValPair reads the pairs of one component. Only TCP flags and fragment
// use bitmask operators (RFC 8955 Sections 4.2.2.9 and 4.2.2.12), so the not
// and match keys are ignored for every other type.
func makeOpValPair(src []interface{}, specType uint8) ([]*flowspec.OpVal, error) {
	isBitmask := specType == uint8(flowspec.Type9) || specType == uint8(flowspec.Type12)
	ovp := make([]*flowspec.OpVal, len(src))
	for i, s := range src {
		m, ok := s.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("op_val_pairs[%d]: expected object, got %T", i, s)
		}
		o := &flowspec.OpVal{}
		if p, ok := m["value"]; ok {
			v, ok := p.(string)
			if !ok {
				return nil, fmt.Errorf("op_val_pairs[%d].value: expected string, got %T", i, p)
			}
			decoded, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil, fmt.Errorf("op_val_pairs[%d].value: invalid base64: %w", i, err)
			}
			o.Val = decoded
		}
		if p, ok := m["operator"]; ok {
			opMap, ok := p.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("op_val_pairs[%d].operator: expected object, got %T", i, p)
			}
			op := &flowspec.Operator{}
			if e, ok := opMap["value_length"]; ok {
				v, ok := e.(float64)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.value_length: expected number, got %T", i, e)
				}
				op.Length = uint8(v)
			}
			if e, ok := opMap["end_of_list_bit"]; ok {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.end_of_list_bit: expected bool, got %T", i, e)
				}
				op.EOLBit = v
			}
			if e, ok := opMap["and_bit"]; ok {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.and_bit: expected bool, got %T", i, e)
				}
				op.ANDBit = v
			}
			if e, ok := opMap["less_than"]; ok {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.less_than: expected bool, got %T", i, e)
				}
				op.LTBit = v
			}
			if e, ok := opMap["greater_than"]; ok {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.greater_than: expected bool, got %T", i, e)
				}
				op.GTBit = v
			}
			if e, ok := opMap["equal"]; ok {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.equal: expected bool, got %T", i, e)
				}
				op.EQBit = v
			}
			if e, ok := opMap["not"]; ok && isBitmask {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.not: expected bool, got %T", i, e)
				}
				op.NotBit = v
			}
			if e, ok := opMap["match"]; ok && isBitmask {
				v, ok := e.(bool)
				if !ok {
					return nil, fmt.Errorf("op_val_pairs[%d].operator.match: expected bool, got %T", i, e)
				}
				op.MatchBit = v
			}
			o.Op = op
		}
		ovp[i] = o
	}

	return ovp, nil
}
