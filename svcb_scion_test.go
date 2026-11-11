package dns

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// The vectors below are those of draft-john-scion-svcb, Appendix B.

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Appendix B.1: wire format.
func TestSVCBScionWireVectors(t *testing.T) {
	vectors := []struct {
		name string
		zone string // presentation value
		wire string // ISD | AS | host per 24-octet block
	}{
		{"vector 1", "1-ff00:0:110_192.0.2.1",
			"0001 ff0000000110 00000000000000000000ffffc0000201"},
		{"vector 2", "1-ff00:0:110_2001:db8::1",
			"0001 ff0000000110 20010db8000000000000000000000001"},
		{"vector 3", "15-64496_198.51.100.7",
			"000f 00000000fbf0 00000000000000000000ffffc6336407"},
		{"vector 4", "1-ff00:0:110_192.0.2.1,2-ff00:0:220_2001:db8:220::7",
			"0001 ff0000000110 00000000000000000000ffffc0000201" +
				"0002 ff0000000220 20010db8022000000000000000000007"},
	}
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			wire := mustHex(t, tc.wire)

			s := new(SVCBScion)
			if err := s.parse(tc.zone); err != nil {
				t.Fatalf("parse(%q): %v", tc.zone, err)
			}
			if s.len() != len(wire) {
				t.Fatalf("len() = %d, want %d", s.len(), len(wire))
			}
			packed, err := s.pack()
			if err != nil {
				t.Fatalf("pack(): %v", err)
			}
			if !bytes.Equal(packed, wire) {
				t.Fatalf("pack() = %x, want %x", packed, wire)
			}

			u := new(SVCBScion)
			if err := u.unpack(wire); err != nil {
				t.Fatalf("unpack(%x): %v", wire, err)
			}
			if !reflect.DeepEqual(u, s) {
				t.Fatalf("unpack() = %+v, want %+v", u, s)
			}
			if got := u.String(); got != tc.zone {
				t.Fatalf("String() = %q, want %q", got, tc.zone)
			}
		})
	}
}

// Appendix B.2: canonical rendering of the wire value.
func TestSVCBScionCanonicalRendering(t *testing.T) {
	vectors := []struct{ in, want string }{
		{"1-FF00:0000:0110_2001:DB8:0:0::1", "1-ff00:0:110_2001:db8::1"},
		{"01-0:0:fbf0_::ffff:192.0.2.1", "1-64496_192.0.2.1"},
		{"1-0:ffff:ffff_192.0.2.1", "1-4294967295_192.0.2.1"},
		{"1-1:0:0_192.0.2.1", "1-1:0:0_192.0.2.1"},
		{"1-ff00:0:110_::c000:201", "1-ff00:0:110_::c000:201"},
		// Leading zeros and range limits allowed by the ABNF.
		{"00001-0000064496_192.0.2.1", "1-64496_192.0.2.1"},
		{"65535-4294967295_192.0.2.1", "65535-4294967295_192.0.2.1"},
	}
	for _, tc := range vectors {
		t.Run(tc.in, func(t *testing.T) {
			s := new(SVCBScion)
			if err := s.parse(tc.in); err != nil {
				t.Fatalf("parse: %v", err)
			}
			wire, err := s.pack()
			if err != nil {
				t.Fatalf("pack(): %v", err)
			}
			u := new(SVCBScion)
			if err := u.unpack(wire); err != nil {
				t.Fatalf("unpack(): %v", err)
			}
			if got := u.String(); got != tc.want {
				t.Errorf("rendered %q, want %q", got, tc.want)
			}
			// Parsing alone already yields the canonical rendering.
			if got := s.String(); got != tc.want {
				t.Errorf("parsed String() = %q, want %q", got, tc.want)
			}
		})
	}
}

// Appendix B.3: invalid values, plus inputs outside the ABNF.
func TestSVCBScionInvalidPresentation(t *testing.T) {
	for _, in := range []string{
		// Appendix B.3.
		"1-ff00:0:110,192.0.2.1",
		`1-ff00:0:110\_192.0.2.1`,
		"1-4294967296_192.0.2.1",
		"70000-ff00:0:110_192.0.2.1",
		"1-ff00:0:01100_192.0.2.1",
		"0-ff00:0:110_192.0.2.1",
		"1-0_192.0.2.1",
		"1-ffff:ffff:ffff_192.0.2.1",
		"1-ff00:0:110_::",
		// Other unusable addresses.
		"1-0:0:0_192.0.2.1",
		"1-ff00:0:110_0.0.0.0",
		"1-ff00:0:110_::ffff:0.0.0.0",
		"1-ff00:0:110_224.0.0.1",
		"1-ff00:0:110_ff02::1",
		// Out of range.
		"65536-ff00:0:110_192.0.2.1",
		// Outside the ABNF.
		"",
		"1-ff00:0:110_192.0.2.1,",
		`1-ff00:0:110\095192.0.2.1`,
		"1-2:0:0:4a_192.0.2.1",
		"1-ff00:0:110_",
		"1-ff00:0:110 192.0.2.1",
		"+1-ff00:0:110_192.0.2.1",
		"000000-1_192.0.2.1",
		"1-00000000001_192.0.2.1",
		"1-ff00:0:110_fe80::1%eth0",
	} {
		t.Run(in, func(t *testing.T) {
			s := new(SVCBScion)
			if err := s.parse(in); err == nil {
				t.Fatalf("parse accepted %q: %+v", in, s.Addrs)
			}
		})
	}
}

// Appendix B.3: malformed wire values.
func TestSVCBScionMalformedWire(t *testing.T) {
	for _, n := range []int{0, 23, 25} {
		s := new(SVCBScion)
		if err := s.unpack(make([]byte, n)); err == nil {
			t.Errorf("unpack() of %d-octet value accepted", n)
		}
	}
}

// A malformed value makes the whole message fail to unpack. This is a known
// deviation: the draft (and RFC 9460 Section 2.2) requires rejecting only the
// SVCB RRset, but miekg/dns fails the message on any SvcParam unpack error.
func TestSVCBScionMalformedWireInMessage(t *testing.T) {
	m := new(Msg)
	m.SetQuestion("web.example.", TypeHTTPS)
	m.Answer = []RR{&HTTPS{SVCB{
		Hdr:      RR_Header{Name: "web.example.", Rrtype: TypeHTTPS, Class: ClassINET, Ttl: 300},
		Priority: 1,
		Target:   ".",
		Value:    []SVCBKeyValue{&SVCBLocal{KeyCode: SVCB_SCION, Data: make([]byte, 23)}},
	}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := new(Msg).Unpack(b); err == nil {
		t.Fatal("Unpack accepted a message with a malformed scion value")
	}
}

// A value with unusable addresses is well-formed: clients ignore those
// addresses rather than reject the value, so unpack keeps them for the
// caller to filter.
func TestSVCBScionUnpackKeepsUnusable(t *testing.T) {
	wire := mustHex(t, "0000 ff0000000110 00000000000000000000ffffc0000201"+
		"0001 ff0000000110 00000000000000000000ffffc0000201")
	s := new(SVCBScion)
	if err := s.unpack(wire); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(s.Addrs) != 2 || !s.Addrs[0].IsUnusable() || s.Addrs[1].IsUnusable() {
		t.Fatalf("unpack() = %+v", s.Addrs)
	}
}

func TestSVCBScionPackInvalid(t *testing.T) {
	for _, s := range []*SVCBScion{
		{},
		{Addrs: []SCIONAddr{{ISD: 1, ASN: 0xff0000000110, Host: netip.MustParseAddr("fe80::1%eth0")}}},
		{Addrs: []SCIONAddr{{ISD: 1, ASN: 1 << 48, Host: netip.MustParseAddr("192.0.2.1")}}},
		{Addrs: []SCIONAddr{{ISD: 1, ASN: 0xff0000000110}}},
	} {
		if _, err := s.pack(); err == nil {
			t.Errorf("pack() accepted %+v", s.Addrs)
		}
	}
}

func TestSCIONAddrIsUnusable(t *testing.T) {
	h := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		a    SCIONAddr
		want bool
	}{
		{SCIONAddr{ISD: 1, ASN: 0xff0000000110, Host: h}, false},
		{SCIONAddr{ISD: 0, ASN: 0xff0000000110, Host: h}, true},
		{SCIONAddr{ISD: 1, ASN: 0, Host: h}, true},
		{SCIONAddr{ISD: 1, ASN: 0xffffffffffff, Host: h}, true},
		{SCIONAddr{ISD: 1, ASN: 0xff0000000110, Host: netip.IPv6Unspecified()}, true},
		{SCIONAddr{ISD: 1, ASN: 0xff0000000110, Host: netip.MustParseAddr("::ffff:224.0.0.1")}, true},
	} {
		if got := tc.a.IsUnusable(); got != tc.want {
			t.Errorf("%v.IsUnusable() = %v, want %v", tc.a, got, tc.want)
		}
	}
}

func TestSVCBScionZoneRoundTrip(t *testing.T) {
	in := `web.example. 3600 IN HTTPS 1 . alpn=h3 scion=1-ff00:0:110_192.0.2.1,2-ff00:0:220_2001:db8:220::7`
	rr, err := NewRR(in)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", in, err)
	}
	if !strings.Contains(rr.String(), `scion="1-ff00:0:110_192.0.2.1,2-ff00:0:220_2001:db8:220::7"`) {
		t.Fatalf("String() = %q", rr.String())
	}
	rr2, err := NewRR(rr.String())
	if err != nil {
		t.Fatalf("NewRR(%q): %v", rr.String(), err)
	}
	if !reflect.DeepEqual(rr, rr2) {
		t.Fatalf("round trip mismatch:\n  %s\n  %s", rr, rr2)
	}
}

// Escape sequences are not allowed, even ones that decode to valid text.
func TestSVCBScionZoneEscapes(t *testing.T) {
	for _, in := range []string{
		`web.example. 3600 IN HTTPS 1 . scion=1-ff00:0:110\_192.0.2.1`,
		`web.example. 3600 IN HTTPS 1 . scion="1-ff00:0:110\095192.0.2.1"`,
		`web.example. 3600 IN HTTPS 1 . scion=1-ff00:0:110\\,192.0.2.1`,
	} {
		if rr, err := NewRR(in); err == nil {
			t.Errorf("NewRR(%q) accepted: %s", in, rr)
		}
	}
}

// 65281 (formerly scion-policy) is an ordinary unknown key.
func TestSVCBKey65281IsUnknown(t *testing.T) {
	if _, err := NewRR(`web.example. 3600 IN HTTPS 1 . scion-policy=latency`); err == nil {
		t.Error("NewRR accepted scion-policy")
	}
	rr, err := NewRR(`web.example. 3600 IN HTTPS 1 . key65281="abc"`)
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	if _, ok := rr.(*HTTPS).Value[0].(*SVCBLocal); !ok {
		t.Fatalf("key65281 parsed as %T", rr.(*HTTPS).Value[0])
	}
}
