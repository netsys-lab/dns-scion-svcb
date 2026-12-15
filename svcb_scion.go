package dns

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// SCIONAddr is a SCION address as used by the "scion"
// SvcParamKey (SVCB_SCION), draft-john-scion-svcb.
//
// An IPv4 host is held as a 4-byte netip.Addr; an IPv4-mapped IPv6 host
// address always denotes a SCION IPv4 host address.
type SCIONAddr struct {
	ISD  uint16
	ASN  uint64 // 48-bit AS number
	Host netip.Addr
}

// ParseSCIONAddr parses a SCION address in "ISD-AS_host" presentation
// format, e.g. "1-ff00:0:110_192.0.2.1" or "15-64496_2001:db8::1".
//
// The AS number is either decimal, for values below 2^32 only, or three
// colon-separated groups of 1-4 hexadecimal digits, for any value. The host
// is an IPv4 or IPv6 address without a zone.
func ParseSCIONAddr(s string) (SCIONAddr, error) {
	isdPart, rest, ok := strings.Cut(s, "-")
	if !ok {
		return SCIONAddr{}, errors.New("bad scion address: missing '-' between ISD and AS")
	}
	if !isDecimal(isdPart, 5) {
		return SCIONAddr{}, fmt.Errorf("bad scion address: bad ISD %q", isdPart)
	}
	isd, err := strconv.ParseUint(isdPart, 10, 16)
	if err != nil {
		return SCIONAddr{}, fmt.Errorf("bad scion address: bad ISD: %w", err)
	}

	asnPart, hostPart, ok := strings.Cut(rest, "_")
	if !ok {
		return SCIONAddr{}, errors.New("bad scion address: missing '_' between AS and host")
	}
	asn, err := parseSCIONASN(asnPart)
	if err != nil {
		return SCIONAddr{}, err
	}

	host, err := netip.ParseAddr(hostPart)
	if err != nil {
		return SCIONAddr{}, fmt.Errorf("bad scion address: bad host: %w", err)
	}
	if host.Zone() != "" {
		return SCIONAddr{}, errors.New("bad scion address: host must not have a zone")
	}

	return SCIONAddr{ISD: uint16(isd), ASN: asn, Host: host.Unmap()}, nil
}

// parseSCIONASN parses an AS number, either as a decimal number below 2^32
// or as exactly three colon-separated groups of 1-4 hex digits.
func parseSCIONASN(s string) (asn uint64, err error) {
	if strings.Contains(s, ":") {
		groups := strings.Split(s, ":")
		if len(groups) != 3 {
			return 0, fmt.Errorf("bad scion address: hex AS must have exactly 3 groups, got %d", len(groups))
		}
		for _, g := range groups {
			if len(g) == 0 || len(g) > 4 {
				return 0, fmt.Errorf("bad scion address: bad AS hex group %q", g)
			}
			v, err := strconv.ParseUint(g, 16, 16)
			if err != nil {
				return 0, fmt.Errorf("bad scion address: bad AS hex group %q: %w", g, err)
			}
			asn = asn<<16 | v
		}
		return asn, nil
	}

	if !isDecimal(s, 10) {
		return 0, fmt.Errorf("bad scion address: bad AS %q", s)
	}
	asn, _ = strconv.ParseUint(s, 10, 64) // at most 10 digits: cannot overflow
	if asn >= 1<<32 {
		return 0, errors.New("bad scion address: decimal AS must be below 2^32")
	}
	return asn, nil
}

// isDecimal reports whether s consists of 1 to max ASCII digits.
func isDecimal(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// String returns the canonical presentation format of a: the AS number in
// decimal below 2^32 and otherwise as three lowercase hex groups, and an
// IPv4-mapped host in dotted-decimal form, e.g. "1-ff00:0:110_192.0.2.1".
func (a SCIONAddr) String() string {
	var asnStr string
	if a.ASN >= 1<<32 {
		asnStr = fmt.Sprintf("%x:%x:%x", a.ASN>>32, (a.ASN>>16)&0xffff, a.ASN&0xffff)
	} else {
		asnStr = strconv.FormatUint(a.ASN, 10)
	}
	return strconv.FormatUint(uint64(a.ISD), 10) + "-" + asnStr + "_" + a.Host.Unmap().String()
}

// IsUnusable reports whether a has ISD number 0 or AS number 0 (wildcards),
// the reserved AS number ffff:ffff:ffff, or an unspecified or multicast host
// address. Zone operators must not publish such an address and clients must
// ignore it. Only zone-file parsing rejects such addresses; ParseSCIONAddr
// and wire decoding accept them.
func (a SCIONAddr) IsUnusable() bool {
	h := a.Host.Unmap()
	return a.ISD == 0 || a.ASN == 0 || a.ASN == 0xffff_ffff_ffff ||
		h.IsUnspecified() || h.IsMulticast()
}

// SVCBScion pair conveys SCION addresses at which the record's Target is
// reachable over SCION (draft-john-scion-svcb).
//
// Basic use pattern for creating a scion option:
//
//	h := new(dns.HTTPS)
//	h.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET}
//	e := new(dns.SVCBScion)
//	a, _ := dns.ParseSCIONAddr("1-ff00:0:110_192.0.2.1")
//	e.Addrs = []dns.SCIONAddr{a}
//	h.Value = append(h.Value, e)
//
// # Malformed values
//
// A SvcParamValue received on the wire that is empty or whose length is not
// a multiple of 24 octets is malformed (draft-john-scion-svcb, Section 3.1).
// Unpacking such a value does not fail, so that the rest of the DNS message
// is still usable. Instead the octets are kept verbatim, Addrs is nil and
// Malformed reports true. Packing writes the octets back unchanged.
//
// Callers that implement the key MUST treat a malformed value as making the
// whole RR malformed and reject the entire RRset it belongs to, as RFC 9460
// Section 2.2 requires. They must not use the other RRs of the set, and must
// not use Addrs of a malformed value.
type SVCBScion struct {
	Addrs []SCIONAddr

	// raw holds the wire octets of a malformed value. malformed is kept
	// separate because a malformed value may be empty.
	raw       []byte
	malformed bool
}

// Malformed reports whether the value was unpacked from a wire value whose
// length is zero or not a multiple of 24 octets. Callers MUST then reject the
// entire RRset (RFC 9460 Section 2.2). Values built in code or parsed from
// presentation format are never malformed.
func (s *SVCBScion) Malformed() bool { return s.malformed }

func (*SVCBScion) Key() SVCBKey { return SVCB_SCION }
func (s *SVCBScion) len() int {
	if s.malformed {
		return len(s.raw)
	}
	return 24 * len(s.Addrs)
}

// pack encodes each address as ISD (2 octets), AS (6 octets) and host
// (16 octets, IPv4 as IPv4-mapped IPv6).
//
// A malformed value is written back as the octets it was unpacked from.
func (s *SVCBScion) pack() ([]byte, error) {
	if s.malformed {
		return append([]byte(nil), s.raw...), nil
	}
	if len(s.Addrs) == 0 {
		return nil, errors.New("bad svcbscion: empty scion value")
	}
	b := make([]byte, 0, s.len())
	for _, a := range s.Addrs {
		if a.ASN >= 1<<48 {
			return nil, errors.New("bad svcbscion: AS out of range (must fit in 48 bits)")
		}
		if !a.Host.IsValid() || a.Host.Zone() != "" {
			return nil, errors.New("bad svcbscion: invalid host")
		}
		b = binary.BigEndian.AppendUint16(b, a.ISD)
		b = binary.BigEndian.AppendUint16(b, uint16(a.ASN>>32))
		b = binary.BigEndian.AppendUint32(b, uint32(a.ASN))
		host := a.Host.As16()
		b = append(b, host[:]...)
	}
	return b, nil
}

// unpack decodes the wire value. A value that is empty or not a multiple of
// 24 octets is not an error: it is kept as is and marked malformed, see the
// type documentation.
func (s *SVCBScion) unpack(b []byte) error {
	if len(b) == 0 || len(b)%24 != 0 {
		s.Addrs = nil
		s.raw = append([]byte{}, b...) // b aliases the message buffer
		s.malformed = true
		return nil
	}
	s.raw, s.malformed = nil, false
	addrs := make([]SCIONAddr, 0, len(b)/24)
	for ; len(b) > 0; b = b[24:] {
		addrs = append(addrs, SCIONAddr{
			ISD:  binary.BigEndian.Uint16(b),
			ASN:  uint64(binary.BigEndian.Uint16(b[2:]))<<32 | uint64(binary.BigEndian.Uint32(b[4:])),
			Host: netip.AddrFrom16([16]byte(b[8:24])).Unmap(),
		})
	}
	s.Addrs = addrs
	return nil
}

// String returns the comma-separated addresses. A malformed value is
// rendered in the generic RFC 3597 form "\# <length> <hex>", for example
// "\# 23 0001ff...". That text is not a list of addresses, so it cannot be
// mistaken for a valid value, it shows the exact octets for diagnosis, and
// parse rejects it.
func (s *SVCBScion) String() string {
	if s.malformed {
		if len(s.raw) == 0 {
			return `\# 0`
		}
		return `\# ` + strconv.Itoa(len(s.raw)) + " " + hex.EncodeToString(s.raw)
	}
	strs := make([]string, len(s.Addrs))
	for i, a := range s.Addrs {
		strs[i] = a.String()
	}
	return strings.Join(strs, ",")
}

// parse decodes a comma-separated list of addresses. Escape sequences are
// not allowed; a "\" fails to parse as part of an address.
func (s *SVCBScion) parse(b string) error {
	items := strings.Split(b, ",")
	addrs := make([]SCIONAddr, len(items))
	for i, item := range items {
		a, err := ParseSCIONAddr(item)
		if err != nil {
			return fmt.Errorf("bad svcbscion: %w", err)
		}
		if a.IsUnusable() {
			return fmt.Errorf("bad svcbscion: unusable address %q", item)
		}
		addrs[i] = a
	}
	s.Addrs = addrs
	return nil
}

func (s *SVCBScion) copy() SVCBKeyValue {
	c := &SVCBScion{Addrs: cloneSlice(s.Addrs), malformed: s.malformed}
	if s.malformed {
		c.raw = append([]byte{}, s.raw...)
	}
	return c
}
