package bgp

import (
	"bytes"
	"testing"
)

func TestLSRetainUnknownWireDescriptors(t *testing.T) {
	for _, typ := range []byte{1, 2, 3, 4, 6} {
		for _, nested := range []bool{false, true} {
			var prev []byte
			for _, value := range []byte{1, 2} {
				raw := []byte{0, typ, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 42, 1, 0, 0, 8, 2, 3, 0, 4, 10, 0, 0, 1}
				unknown := []byte{0xee, 0xff, 0, 1, value}
				if nested {
					raw[16] += 5
					raw = append(raw, unknown...)
				}
				switch typ {
				case 2:
					raw = append(raw, 1, 1, 0, 8, 2, 3, 0, 4, 10, 0, 0, 2)
				case 3, 4:
					raw = append(raw, 1, 9, 0, 1, 0)
				case 6:
					raw = append(raw, 2, 6, 0, 16, 32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42)
				}
				if !nested {
					raw = append(raw, unknown...)
				}
				raw[3] = byte(len(raw) - 4)
				n, err := NLRIFromSlice(RF_LS, raw)
				if err != nil {
					t.Fatal(err)
				}
				got, err := n.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, raw) {
					t.Errorf("type %d nested=%v: serialized %x, want %x", typ, nested, got, raw)
				}
				if bytes.Equal(prev, got) {
					t.Errorf("type %d nested=%v: collapsed keys", typ, nested)
				}
				prev = got
			}
		}
	}
}

func TestLSRetainEndXExtensions(t *testing.T) {
	raw := []byte{4, 82, 0, 27, 0, 5, 0, 128, 1, 0}
	raw = append(raw, make([]byte, 16)...)
	raw = append(raw, 0xee, 0xff, 0, 1, 42)
	a := new(LsTLVSrv6EndXSID)
	if err := a.DecodeFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	out, err := a.Serialize()
	if err != nil || !bytes.Equal(out, raw) {
		t.Fatalf("round trip: %x %v", out, err)
	}
	raw[26], raw[27] = 4, 228
	if err := a.DecodeFromBytes(raw); err == nil {
		t.Fatal("accepted a one-byte SID Structure")
	}
	raw[3] = 23
	if err := a.DecodeFromBytes(raw[:27]); err == nil {
		t.Fatal("accepted a cut sub-TLV header")
	}
	p := new(PathAttributeLs)
	if err := p.DecodeFromBytes([]byte{0x80, 29, 7, 4, 71, 0, 2, 0, 2, 1}); err == nil {
		t.Fatal("accepted trailing byte")
	}
}
