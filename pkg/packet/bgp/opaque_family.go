package bgp

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
)

// OpaqueFamilyFramer splits the next NLRI from the wire slice (after ADD-PATH
// path-ID removal, which MP_REACH_NLRI / MP_UNREACH_NLRI perform before calling
// NLRIFromSlice) and returns its total byte length together with the canonical
// destination key bytes used by GoBGP's RIB and UUID index.
type OpaqueFamilyFramer interface {
	FrameNLRI(buf []byte) (nlriLen int, routeKey []byte, err error)
}

// OpaqueFramingSpec declaratively describes how NLRIs of a plugin-defined
// (AFI, SAFI) family are framed on the wire and which bytes form their BGP
// destination primary key (RouteKey).
//
// Two framing modes are supported:
//   - FixedLen > 0: every NLRI has exact byte length FixedLen.
//   - FixedLen == 0: length-delimited NLRI with HeaderBeforeLen leading bytes
//     (e.g. a 1-byte Route Type) followed by a big-endian length field of width
//     LengthFieldLen (1 or 2 bytes) giving the byte length of the trailing
//     payload. Total NLRI byte length = HeaderBeforeLen + LengthFieldLen + payloadLen.
//
// KeyBytes specifies how many leading bytes of the framed NLRI participate in
// destination identity (RouteKey):
//   - KeyBytes == 0: the entire framed NLRI is the RouteKey.
//   - FixedLen > 0 && KeyBytes > 0: RouteKey = raw[:KeyBytes].
//   - FixedLen == 0 && KeyBytes > 0: KeyBytes must be at least
//     HeaderBeforeLen + LengthFieldLen, and RouteKey concatenates
//     raw[:HeaderBeforeLen] with raw[HeaderBeforeLen+LengthFieldLen : KeyBytes],
//     excluding the framing length field itself. Excluding the framing length
//     ensures that updating variable-length trailing non-key parameters or
//     sending a key-only MP_UNREACH_NLRI produces the exact same RouteKey.
type OpaqueFramingSpec struct {
	FixedLen        int
	HeaderBeforeLen int
	LengthFieldLen  int
	KeyBytes        int
}

type specOpaqueFramer struct {
	spec OpaqueFramingSpec
}

// MaxOpaqueNLRILen bounds operator-configured opaque framing parameters so
// length arithmetic cannot overflow on malformed specifications.
const MaxOpaqueNLRILen = 4096

// NewOpaqueFramer validates spec and returns an OpaqueFamilyFramer.
func NewOpaqueFramer(spec OpaqueFramingSpec) (OpaqueFamilyFramer, error) {
	if spec.FixedLen < 0 || spec.HeaderBeforeLen < 0 || spec.KeyBytes < 0 {
		return nil, errors.New("opaque framer: negative framing parameter")
	}
	if spec.FixedLen > MaxOpaqueNLRILen || spec.HeaderBeforeLen > MaxOpaqueNLRILen || spec.KeyBytes > MaxOpaqueNLRILen {
		return nil, fmt.Errorf("opaque framer: framing parameter exceeds maximum %d", MaxOpaqueNLRILen)
	}
	if spec.FixedLen > 0 {
		if spec.HeaderBeforeLen != 0 || spec.LengthFieldLen != 0 {
			return nil, errors.New("opaque framer: fixed_len cannot be combined with length-delimited framing")
		}
		if spec.KeyBytes > spec.FixedLen {
			return nil, fmt.Errorf("opaque framer: key_bytes (%d) exceeds fixed_len (%d)", spec.KeyBytes, spec.FixedLen)
		}
		return &specOpaqueFramer{spec: spec}, nil
	}
	if spec.LengthFieldLen != 1 && spec.LengthFieldLen != 2 {
		return nil, fmt.Errorf("opaque framer: length_field_len must be 1 or 2 when fixed_len is 0 (got %d)", spec.LengthFieldLen)
	}
	hdrLen := spec.HeaderBeforeLen + spec.LengthFieldLen
	if spec.KeyBytes != 0 && (spec.KeyBytes < hdrLen || spec.KeyBytes <= spec.LengthFieldLen) {
		return nil, fmt.Errorf("opaque framer: key_bytes (%d) must be 0 or >= header+length (%d) with non-empty key", spec.KeyBytes, hdrLen)
	}
	return &specOpaqueFramer{spec: spec}, nil
}

func (f *specOpaqueFramer) FrameNLRI(buf []byte) (int, []byte, error) {
	if f.spec.FixedLen > 0 {
		if len(buf) < f.spec.FixedLen {
			return 0, nil, fmt.Errorf("opaque NLRI truncated: got %d bytes, want %d", len(buf), f.spec.FixedLen)
		}
		keyLen := f.spec.KeyBytes
		if keyLen == 0 {
			keyLen = f.spec.FixedLen
		}
		return f.spec.FixedLen, append([]byte(nil), buf[:keyLen]...), nil
	}

	hdrLen := f.spec.HeaderBeforeLen + f.spec.LengthFieldLen
	if len(buf) < hdrLen {
		return 0, nil, fmt.Errorf("opaque NLRI header truncated: got %d bytes, want at least %d", len(buf), hdrLen)
	}
	var payloadLen int
	if f.spec.LengthFieldLen == 1 {
		payloadLen = int(buf[f.spec.HeaderBeforeLen])
	} else {
		payloadLen = int(binary.BigEndian.Uint16(buf[f.spec.HeaderBeforeLen : f.spec.HeaderBeforeLen+2]))
	}
	totalLen := hdrLen + payloadLen
	if len(buf) < totalLen {
		return 0, nil, fmt.Errorf("opaque NLRI truncated: got %d bytes, want %d", len(buf), totalLen)
	}
	if f.spec.KeyBytes == 0 {
		return totalLen, append([]byte(nil), buf[:totalLen]...), nil
	}
	if totalLen < f.spec.KeyBytes {
		return 0, nil, fmt.Errorf("opaque NLRI length %d shorter than key_bytes %d", totalLen, f.spec.KeyBytes)
	}
	key := make([]byte, 0, f.spec.KeyBytes-f.spec.LengthFieldLen)
	key = append(key, buf[:f.spec.HeaderBeforeLen]...)
	key = append(key, buf[hdrLen:f.spec.KeyBytes]...)
	return totalLen, key, nil
}

// OpaqueFamilyRegistration describes one plugin-defined (AFI, SAFI) family.
type OpaqueFamilyRegistration struct {
	Family Family
	Name   string
	Framer OpaqueFamilyFramer
	IsVPN  bool
}

var (
	opaqueFamiliesMu     sync.RWMutex
	opaqueFamiliesByCode = make(map[Family]OpaqueFamilyRegistration)
	opaqueFamiliesByName = make(map[string]Family)
)

// RegisterOpaqueFamily registers a plugin-defined (AFI, SAFI) family so GoBGP's
// packet codec, OpenConfig validator, RIB TableManager, and FSM can negotiate,
// store, update, reflect, and withdraw routes of that family without GoBGP
// understanding the NLRI schema.
func RegisterOpaqueFamily(reg OpaqueFamilyRegistration) error {
	if reg.Family.Afi() == 0 || reg.Family.Safi() == 0 {
		return fmt.Errorf("opaque family %q: AFI and SAFI must be non-zero", reg.Name)
	}
	if reg.Name == "" {
		return errors.New("opaque family: name must be non-empty")
	}
	if reg.Framer == nil {
		return fmt.Errorf("opaque family %q: framer must be non-nil", reg.Name)
	}
	if existing, builtin := AddressFamilyNameMap[reg.Family]; builtin {
		return fmt.Errorf("opaque family %q: AFI=%d SAFI=%d collides with built-in family %q",
			reg.Name, reg.Family.Afi(), reg.Family.Safi(), existing)
	}
	if _, builtin := AddressFamilyValueMap[reg.Name]; builtin {
		return fmt.Errorf("opaque family %q: name collides with a built-in family", reg.Name)
	}

	opaqueFamiliesMu.Lock()
	defer opaqueFamiliesMu.Unlock()
	if cur, ok := opaqueFamiliesByCode[reg.Family]; ok {
		if cur.Name != reg.Name || cur.IsVPN != reg.IsVPN || !sameOpaqueFramer(cur.Framer, reg.Framer) {
			return fmt.Errorf("opaque family %q: AFI=%d SAFI=%d already registered with different definition (%q)",
				reg.Name, reg.Family.Afi(), reg.Family.Safi(), cur.Name)
		}
		return nil
	}
	if other, ok := opaqueFamiliesByName[reg.Name]; ok && other != reg.Family {
		return fmt.Errorf("opaque family %q: name already registered for AFI=%d SAFI=%d",
			reg.Name, other.Afi(), other.Safi())
	}
	opaqueFamiliesByCode[reg.Family] = reg
	opaqueFamiliesByName[reg.Name] = reg.Family
	return nil
}

func sameOpaqueFramer(a, b OpaqueFamilyFramer) bool {
	sa, okA := a.(*specOpaqueFramer)
	sb, okB := b.(*specOpaqueFramer)
	if okA && okB {
		return sa.spec == sb.spec
	}
	if a == nil || b == nil {
		return a == b
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return a == b
}

// UnregisterOpaqueFamily removes a previously registered opaque family.
func UnregisterOpaqueFamily(f Family) {
	opaqueFamiliesMu.Lock()
	defer opaqueFamiliesMu.Unlock()
	if cur, ok := opaqueFamiliesByCode[f]; ok {
		delete(opaqueFamiliesByName, cur.Name)
		delete(opaqueFamiliesByCode, f)
	}
}

// LookupOpaqueFamily returns the registration for f, if any.
func LookupOpaqueFamily(f Family) (OpaqueFamilyRegistration, bool) {
	opaqueFamiliesMu.RLock()
	defer opaqueFamiliesMu.RUnlock()
	reg, ok := opaqueFamiliesByCode[f]
	return reg, ok
}

// LookupOpaqueFamilyByName returns the registration for name, if any.
func LookupOpaqueFamilyByName(name string) (OpaqueFamilyRegistration, bool) {
	opaqueFamiliesMu.RLock()
	defer opaqueFamiliesMu.RUnlock()
	f, ok := opaqueFamiliesByName[name]
	if !ok {
		return OpaqueFamilyRegistration{}, false
	}
	reg, ok := opaqueFamiliesByCode[f]
	return reg, ok
}

// RegisteredOpaqueFamilies returns a deterministic snapshot of all registered
// opaque families ordered by (AFI, SAFI).
func RegisteredOpaqueFamilies() []OpaqueFamilyRegistration {
	opaqueFamiliesMu.RLock()
	defer opaqueFamiliesMu.RUnlock()
	out := make([]OpaqueFamilyRegistration, 0, len(opaqueFamiliesByCode))
	for _, reg := range opaqueFamiliesByCode {
		out = append(out, reg)
	}
	slices.SortFunc(out, func(a, b OpaqueFamilyRegistration) int {
		if a.Family < b.Family {
			return -1
		}
		if a.Family > b.Family {
			return 1
		}
		return 0
	})
	return out
}

// PluginOpaqueNLRI carries a raw NLRI for a registered plugin-defined family
// together with its framer-derived destination primary key (Key).
//
// Family, Raw, and Key are exported so callers that deep-copy GoBGP packet
// graphs via reflection copy every slice field cleanly.
type PluginOpaqueNLRI struct {
	Family Family
	Raw    []byte
	Key    []byte
}

var _ NLRI = (*PluginOpaqueNLRI)(nil)

// NewPluginOpaqueNLRI frames raw using the registered framer for family and
// verifies that raw contains exactly one complete NLRI.
func NewPluginOpaqueNLRI(family Family, raw []byte) (*PluginOpaqueNLRI, error) {
	reg, ok := LookupOpaqueFamily(family)
	if !ok {
		return nil, fmt.Errorf("opaque family AFI=%d SAFI=%d is not registered", family.Afi(), family.Safi())
	}
	nlriLen, key, err := reg.Framer.FrameNLRI(raw)
	if err != nil {
		return nil, err
	}
	if nlriLen != len(raw) {
		return nil, fmt.Errorf("opaque NLRI length mismatch: framed %d bytes from %d-byte buffer", nlriLen, len(raw))
	}
	return &PluginOpaqueNLRI{
		Family: family,
		Raw:    append([]byte(nil), raw...),
		Key:    append([]byte(nil), key...),
	}, nil
}

func (n *PluginOpaqueNLRI) decodeFromBytes(data []byte, _ ...*MarshallingOption) error {
	reg, ok := LookupOpaqueFamily(n.Family)
	if !ok {
		return NewMessageError(BGP_ERROR_UPDATE_MESSAGE_ERROR, BGP_ERROR_SUB_INVALID_NETWORK_FIELD, nil,
			fmt.Sprintf("opaque family AFI=%d SAFI=%d is not registered", n.Family.Afi(), n.Family.Safi()))
	}
	nlriLen, key, err := reg.Framer.FrameNLRI(data)
	if err != nil {
		return NewMessageError(BGP_ERROR_UPDATE_MESSAGE_ERROR, BGP_ERROR_SUB_INVALID_NETWORK_FIELD, nil, err.Error())
	}
	n.Raw = append([]byte(nil), data[:nlriLen]...)
	n.Key = append([]byte(nil), key...)
	return nil
}

// Serialize returns a copy of the wire NLRI bytes.
func (n *PluginOpaqueNLRI) Serialize(_ ...*MarshallingOption) ([]byte, error) {
	return append([]byte(nil), n.Raw...), nil
}

// Len returns the wire byte length of the NLRI (excluding any ADD-PATH ID).
func (n *PluginOpaqueNLRI) Len(_ ...*MarshallingOption) int {
	return len(n.Raw)
}

// RouteKey returns a copy of the destination primary key bytes.
func (n *PluginOpaqueNLRI) RouteKey() []byte {
	return append([]byte(nil), n.Key...)
}

// RawBytes returns a copy of the full wire NLRI bytes.
func (n *PluginOpaqueNLRI) RawBytes() []byte {
	return append([]byte(nil), n.Raw...)
}

// String renders the destination identity using Key (not Raw), so GoBGP's
// pathTokey / uuidMap / tableKey all identify the same destination even when
// non-key trailing NLRI bytes change.
func (n *PluginOpaqueNLRI) String() string {
	return fmt.Sprintf("opaque(%d/%d):%x", n.Family.Afi(), n.Family.Safi(), n.Key)
}

func (n *PluginOpaqueNLRI) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		AFI  uint16 `json:"afi"`
		SAFI uint8  `json:"safi"`
		Key  string `json:"key"`
		Raw  string `json:"raw"`
	}{
		AFI:  n.Family.Afi(),
		SAFI: n.Family.Safi(),
		Key:  hex.EncodeToString(n.Key),
		Raw:  hex.EncodeToString(n.Raw),
	})
}

func (n *PluginOpaqueNLRI) Flat() map[string]string {
	return map[string]string{
		"afi":  fmt.Sprintf("%d", n.Family.Afi()),
		"safi": fmt.Sprintf("%d", n.Family.Safi()),
		"key":  hex.EncodeToString(n.Key),
		"raw":  hex.EncodeToString(n.Raw),
	}
}
