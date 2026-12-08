package bgp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func buildSliceSessionNLRI(rd uint32, pfxLen uint8, ipv4 [4]byte, qfi uint8, arg uint32, extra []byte) []byte {
	payloadLen := 8 + 1 + 4 + 1 + 4 + len(extra)
	buf := make([]byte, 0, 2+payloadLen)
	buf = append(buf, 1, byte(payloadLen))
	// 8-byte Type 0 RD (ASN=65000, assigned=rd)
	var rdBytes [8]byte
	binary.BigEndian.PutUint16(rdBytes[2:4], 65000)
	binary.BigEndian.PutUint32(rdBytes[4:8], rd)
	buf = append(buf, rdBytes[:]...)
	buf = append(buf, pfxLen)
	buf = append(buf, ipv4[:]...)
	buf = append(buf, qfi)
	var argBytes [4]byte
	binary.BigEndian.PutUint32(argBytes[:], arg)
	buf = append(buf, argBytes[:]...)
	buf = append(buf, extra...)
	return buf
}

func TestOpaqueFamilyFramingAndWireRoundTrip(t *testing.T) {
	fam := NewFamily(AFI_IP, 220)
	framer, err := NewOpaqueFramer(OpaqueFramingSpec{
		HeaderBeforeLen: 1,
		LengthFieldLen:  1,
		KeyBytes:        15, // [Type:1][Len:1][RD:8][PfxLen:1][IPv4:4] -> key excludes Len (14 bytes)
	})
	if err != nil {
		t.Fatalf("NewOpaqueFramer: %v", err)
	}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: fam,
		Name:   "slice_session_v4",
		Framer: framer,
		IsVPN:  true,
	}); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	defer UnregisterOpaqueFamily(fam)

	if got := fam.String(); got != "slice_session_v4" {
		t.Fatalf("Family.String() = %q, want slice_session_v4", got)
	}
	if got, err := GetFamily("slice_session_v4"); err != nil || got != fam {
		t.Fatalf("GetFamily = (%v, %v), want (%v, nil)", got, err, fam)
	}

	// Collision with built-in family must fail closed.
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: RF_IPv4_VPN,
		Name:   "hijack_vpn",
		Framer: framer,
	}); err == nil {
		t.Fatal("expected collision with built-in RF_IPv4_VPN to fail")
	}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: NewFamily(AFI_IP, 221),
		Name:   "l3vpn-ipv4-unicast",
		Framer: framer,
	}); err == nil {
		t.Fatal("expected name collision with built-in l3vpn-ipv4-unicast to fail")
	}

	raw1 := buildSliceSessionNLRI(100, 24, [4]byte{10, 200, 1, 0}, 5, 0x11112222, nil)
	raw2 := buildSliceSessionNLRI(100, 24, [4]byte{10, 200, 1, 0}, 9, 0x33334444, []byte{0xAA, 0xBB})
	rawOther := buildSliceSessionNLRI(100, 24, [4]byte{10, 200, 2, 0}, 5, 0x11112222, nil)

	n1, err := NewPluginOpaqueNLRI(fam, raw1)
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI(raw1): %v", err)
	}
	n2, err := NewPluginOpaqueNLRI(fam, raw2)
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI(raw2): %v", err)
	}
	nOther, err := NewPluginOpaqueNLRI(fam, rawOther)
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI(rawOther): %v", err)
	}

	// Changing trailing session params AND total length must preserve identical RouteKey & String().
	if !bytes.Equal(n1.RouteKey(), n2.RouteKey()) {
		t.Fatalf("RouteKey mismatch on non-key update: %x vs %x", n1.RouteKey(), n2.RouteKey())
	}
	if n1.String() != n2.String() {
		t.Fatalf("String() mismatch on non-key update: %q vs %q", n1.String(), n2.String())
	}
	if bytes.Equal(n1.RouteKey(), nOther.RouteKey()) {
		t.Fatal("distinct prefixes unexpectedly collided on RouteKey")
	}

	// Key-only MP_UNREACH_NLRI (15 bytes: [Type:1][Len=13][RD:8][PfxLen:1][IPv4:4]) must yield same RouteKey.
	keyOnly := make([]byte, 15)
	keyOnly[0] = 1
	keyOnly[1] = 13
	copy(keyOnly[2:], raw1[2:15])
	nKeyOnly, err := NewPluginOpaqueNLRI(fam, keyOnly)
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI(keyOnly): %v", err)
	}
	if !bytes.Equal(n1.RouteKey(), nKeyOnly.RouteKey()) {
		t.Fatalf("key-only withdraw RouteKey mismatch: %x vs %x", nKeyOnly.RouteKey(), n1.RouteKey())
	}

	// Multi-NLRI MP_REACH_NLRI + ADD-PATH wire round-trip.
	nh := netip.MustParseAddr("fd00:1::1")
	mpReach, err := NewPathAttributeMpReachNLRI(fam, []PathNLRI{
		{NLRI: n1, ID: 7},
		{NLRI: nOther, ID: 8},
	}, nh)
	if err != nil {
		t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
	}
	opt := &MarshallingOption{
		AddPath: map[Family]BGPAddPathMode{fam: BGP_ADD_PATH_BOTH},
	}
	wire, err := mpReach.Serialize(opt)
	if err != nil {
		t.Fatalf("MpReach.Serialize: %v", err)
	}
	var decoded PathAttributeMpReachNLRI
	if err := decoded.DecodeFromBytes(wire, opt); err != nil {
		t.Fatalf("MpReach.DecodeFromBytes: %v", err)
	}
	if len(decoded.Value) != 2 {
		t.Fatalf("decoded %d NLRIs, want 2", len(decoded.Value))
	}
	if decoded.Nexthop != nh {
		t.Fatalf("decoded nexthop = %v, want %v", decoded.Nexthop, nh)
	}
	if decoded.Value[0].ID != 7 || decoded.Value[1].ID != 8 {
		t.Fatalf("decoded ADD-PATH IDs = (%d, %d), want (7, 8)", decoded.Value[0].ID, decoded.Value[1].ID)
	}
	got0, ok := decoded.Value[0].NLRI.(*PluginOpaqueNLRI)
	if !ok || !bytes.Equal(got0.RawBytes(), raw1) || !bytes.Equal(got0.RouteKey(), n1.RouteKey()) {
		t.Fatalf("decoded NLRI[0] mismatch: %#v", decoded.Value[0].NLRI)
	}

	// Multi-NLRI MP_UNREACH_NLRI round-trip with key-only withdrawal.
	mpUnreach, err := NewPathAttributeMpUnreachNLRI(fam, []PathNLRI{{NLRI: nKeyOnly}})
	if err != nil {
		t.Fatalf("NewPathAttributeMpUnreachNLRI: %v", err)
	}
	unreachWire, err := mpUnreach.Serialize()
	if err != nil {
		t.Fatalf("MpUnreach.Serialize: %v", err)
	}
	var decodedUnreach PathAttributeMpUnreachNLRI
	if err := decodedUnreach.DecodeFromBytes(unreachWire); err != nil {
		t.Fatalf("MpUnreach.DecodeFromBytes: %v", err)
	}
	if len(decodedUnreach.Value) != 1 {
		t.Fatalf("decoded %d unreach NLRIs, want 1", len(decodedUnreach.Value))
	}
	gotUnreach, ok := decodedUnreach.Value[0].NLRI.(*PluginOpaqueNLRI)
	if !ok || !bytes.Equal(gotUnreach.RouteKey(), n1.RouteKey()) {
		t.Fatalf("decoded unreach NLRI mismatch: %#v", decodedUnreach.Value[0].NLRI)
	}
}

func TestOpaqueFramerValidationAndConflictingReregistration(t *testing.T) {
	// Rejects empty RouteKey when HeaderBeforeLen==0 and KeyBytes==LengthFieldLen.
	if _, err := NewOpaqueFramer(OpaqueFramingSpec{
		HeaderBeforeLen: 0,
		LengthFieldLen:  1,
		KeyBytes:        1,
	}); err == nil {
		t.Fatal("expected empty RouteKey TLV spec (HeaderBeforeLen=0, KeyBytes=LengthFieldLen) to fail")
	}
	if _, err := NewOpaqueFramer(OpaqueFramingSpec{
		HeaderBeforeLen: 0,
		LengthFieldLen:  2,
		KeyBytes:        2,
	}); err == nil {
		t.Fatal("expected empty RouteKey 2-byte-length TLV spec to fail")
	}
	// Rejects oversized parameters that could overflow HeaderBeforeLen + LengthFieldLen.
	if _, err := NewOpaqueFramer(OpaqueFramingSpec{
		HeaderBeforeLen: MaxOpaqueNLRILen + 1,
		LengthFieldLen:  1,
	}); err == nil {
		t.Fatal("expected oversized HeaderBeforeLen to fail")
	}
	if _, err := NewOpaqueFramer(OpaqueFramingSpec{
		FixedLen: MaxOpaqueNLRILen + 1,
	}); err == nil {
		t.Fatal("expected oversized FixedLen to fail")
	}

	// Rejects re-registering an existing family with a different framer spec.
	fam := NewFamily(AFI_IP, 222)
	f1, err := NewOpaqueFramer(OpaqueFramingSpec{FixedLen: 8, KeyBytes: 4})
	if err != nil {
		t.Fatalf("NewOpaqueFramer f1: %v", err)
	}
	f2, err := NewOpaqueFramer(OpaqueFramingSpec{FixedLen: 8, KeyBytes: 6})
	if err != nil {
		t.Fatalf("NewOpaqueFramer f2: %v", err)
	}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: fam, Name: "test_rereg_v4", Framer: f1,
	}); err != nil {
		t.Fatalf("initial RegisterOpaqueFamily: %v", err)
	}
	defer UnregisterOpaqueFamily(fam)

	// Identical re-registration is idempotent.
	f1Dup, err := NewOpaqueFramer(OpaqueFramingSpec{FixedLen: 8, KeyBytes: 4})
	if err != nil {
		t.Fatalf("NewOpaqueFramer f1Dup: %v", err)
	}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: fam, Name: "test_rereg_v4", Framer: f1Dup,
	}); err != nil {
		t.Fatalf("identical re-registration should succeed: %v", err)
	}
	// Conflicting framer must be rejected.
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: fam, Name: "test_rereg_v4", Framer: f2,
	}); err == nil {
		t.Fatal("expected conflicting framer re-registration to fail")
	}

	// Uncomparable custom framer implementation must return error (not panic) on re-registration.
	famUnc := NewFamily(AFI_IP, 226)
	uf1 := sliceOpaqueFramer{1, 2}
	uf2 := sliceOpaqueFramer{1, 2}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: famUnc, Name: "test_uncomp_v4", Framer: uf1,
	}); err != nil {
		t.Fatalf("RegisterOpaqueFamily uncomparable: %v", err)
	}
	defer UnregisterOpaqueFamily(famUnc)
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: famUnc, Name: "test_uncomp_v4", Framer: uf2,
	}); err == nil {
		t.Fatal("expected re-registering uncomparable custom framer to fail without panicking")
	}

	// Comparable struct type holding an uncomparable dynamic interface value must also not panic.
	famNested := NewFamily(AFI_IP, 227)
	nf1 := nestedAnyOpaqueFramer{state: []byte{1}}
	nf2 := nestedAnyOpaqueFramer{state: []byte{1}}
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: famNested, Name: "test_nested_uncomp_v4", Framer: nf1,
	}); err != nil {
		t.Fatalf("RegisterOpaqueFamily nested uncomparable: %v", err)
	}
	defer UnregisterOpaqueFamily(famNested)
	if err := RegisterOpaqueFamily(OpaqueFamilyRegistration{
		Family: famNested, Name: "test_nested_uncomp_v4", Framer: nf2,
	}); err == nil {
		t.Fatal("expected re-registering nested-any uncomparable custom framer to fail without panicking")
	}
}

type sliceOpaqueFramer []byte

func (sliceOpaqueFramer) FrameNLRI(buf []byte) (int, []byte, error) {
	return len(buf), append([]byte(nil), buf...), nil
}

type nestedAnyOpaqueFramer struct{ state any }

func (nestedAnyOpaqueFramer) FrameNLRI(buf []byte) (int, []byte, error) {
	return len(buf), append([]byte(nil), buf...), nil
}
