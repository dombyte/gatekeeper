package util

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

var (
	// ErrZone is returned for an address with a zone (fe80::1%eth0).
	ErrZone = errors.New("zones are not allowed")
	// ErrHostBits is returned for a CIDR range with host bits set (10.1.2.3/8).
	ErrHostBits = errors.New("host bits set")
)

// ParsePrefix parses an IP address (as a single-address prefix) or a CIDR range. IPv4 in
// IPv6 is unmapped (requests are matched with unmapped addresses); zones and ranges with
// host bits set are refused: masking them would silently widen a mistyped or truncated
// entry (10.1.2.3/8 meant as /32, 203.0.113.0/2 cut from /24).
func ParsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a.Zone() != "" {
			return netip.Prefix{}, ErrZone
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	p = unmapPrefix(p)
	if masked := p.Masked(); masked != p {
		return netip.Prefix{}, fmt.Errorf("%w: %s is not %s", ErrHostBits, s, masked)
	}
	return p, nil
}

// unmapPrefix turns a prefix inside ::ffff:0:0/96 into the IPv4 prefix it covers.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	const mappedBits = 96
	if !p.Addr().Is4In6() || p.Bits() < mappedBits {
		return p
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-mappedBits)
}
