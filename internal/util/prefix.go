package util

import (
	"errors"
	"net/netip"
	"strings"
)

// ErrZone is returned for an address with a zone (fe80::1%eth0).
var ErrZone = errors.New("zones are not allowed")

// ParsePrefix parses an IP address (as a single-address prefix) or a CIDR range. IPv4 in
// IPv6 is unmapped (requests are matched with unmapped addresses), host bits are masked
// and zones are refused.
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
	return unmapPrefix(p).Masked(), nil
}

// unmapPrefix turns a prefix inside ::ffff:0:0/96 into the IPv4 prefix it covers.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	const mappedBits = 96
	if !p.Addr().Is4In6() || p.Bits() < mappedBits {
		return p
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-mappedBits)
}
