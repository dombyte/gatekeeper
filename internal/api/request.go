package api

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/gaissmai/bart"
)

// peerAddr returns the TCP peer of r (unmapped).
func peerAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// clientIP returns the client address from the values of the client IP header: read
// from right to left, the first address that is not a trusted proxy. Entries the client
// could have added stay ignored as long as a trusted proxy appended the real address
// after them. ok is false for a missing header, any entry before the client that is not
// an address, and a header with trusted proxies only: then the proxy did not name the
// client (it saw only another proxy, e.g. a CDN), and a proxy's address must never be
// decided as a client's.
func clientIP(values []string, trusted *bart.Lite) (ip netip.Addr, ok bool) {
	for i := len(values) - 1; i >= 0; i-- {
		v := values[i]
		for {
			j := strings.LastIndexByte(v, ',')
			addr, valid := parseForwarded(v[j+1:])
			if !valid {
				return netip.Addr{}, false
			}
			if !trusted.Contains(addr) {
				return addr, true
			}
			if j < 0 {
				break
			}
			v = v[:j]
		}
	}
	return netip.Addr{}, false
}

// parseForwarded parses one entry of a forwarded-for list: an address, optionally with
// a port ("192.0.2.1:443", "[2001:db8::1]:443"). Zones are refused.
func parseForwarded(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = ap.Addr()
	}
	if addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
