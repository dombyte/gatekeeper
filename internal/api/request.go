package api

import (
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"github.com/gaissmai/bart"
)

// Limits of request normalisation.
const (
	maxHostLength   = 255
	maxMethodLength = 32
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
// from right to left, the first address that is not a trusted proxy. When all are
// trusted, the leftmost. Entries the client could have added stay ignored as long as a
// trusted proxy appended the real address after them. ok is false for a missing header
// or any entry that is not an address.
func clientIP(values []string, trusted *bart.Lite) (ip netip.Addr, ok bool) {
	var last netip.Addr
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
			last = addr
			if j < 0 {
				break
			}
			v = v[:j]
		}
	}
	return last, last.IsValid()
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

// normalizeHost lowercases host and removes the port and a trailing dot. ok is false for
// an empty or invalid host.
func normalizeHost(host string) (string, bool) {
	if host == "" || len(host) > maxHostLength {
		return "", false
	}
	host = stripPort(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.ContainsFunc(host, invalidHostRune) {
		return "", false
	}
	return strings.ToLower(host), true
}

// stripPort removes ":port" from a host name or a bracketed IPv6 literal.
func stripPort(host string) string {
	if host[0] == '[' {
		if end := strings.IndexByte(host, ']'); end > 0 {
			return host[:end+1]
		}
		return host
	}
	if i := strings.IndexByte(host, ':'); i >= 0 && strings.Count(host, ":") == 1 {
		return host[:i]
	}
	return host
}

// invalidHostRune reports characters that are not allowed in a host name or IP literal.
func invalidHostRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	default:
		return !strings.ContainsRune("-._[]:", r)
	}
}

// normalizePath turns the forwarded URI into the path that rules match: query and
// fragment removed, percent-decoded once, path parameters (";x") removed, "." and ".."
// resolved and repeated slashes collapsed. ok is false for anything a backend could read
// differently: no leading slash, invalid encoding, control characters, backslashes and
// encodings that survive one decoding (%2e, %2f, %5c). lower lowercases the result for
// case-insensitive backends.
func normalizePath(raw string, lower bool) (string, bool) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	p, ok := decodePath(raw)
	if !ok {
		return "", false
	}
	if strings.IndexByte(p, ';') >= 0 {
		p = stripPathParams(p)
	}
	p = path.Clean(p)
	if lower {
		p = strings.ToLower(p)
	}
	return p, true
}

// decodePath percent-decodes p once; ok is false for an invalid encoding, an encoded
// delimiter left after decoding, a control character or a backslash.
func decodePath(p string) (string, bool) {
	if strings.IndexByte(p, '%') >= 0 {
		decoded, err := url.PathUnescape(p)
		if err != nil || hasEncodedDelimiter(decoded) {
			return "", false
		}
		p = decoded
	}
	return p, !strings.ContainsFunc(p, invalidPathRune)
}

// hasEncodedDelimiter reports a percent-encoded dot, slash or backslash left after one
// decoding (double encoding).
func hasEncodedDelimiter(s string) bool {
	for i := strings.IndexByte(s, '%'); i >= 0 && i+2 < len(s); {
		switch strings.ToLower(s[i+1 : i+3]) {
		case "2e", "2f", "5c":
			return true
		}
		next := strings.IndexByte(s[i+1:], '%')
		if next < 0 {
			break
		}
		i += next + 1
	}
	return false
}

// invalidPathRune reports control characters and backslashes (some backends treat a
// backslash as a slash).
func invalidPathRune(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }

// stripPathParams removes ";params" from every segment (/admin;x=1/y → /admin/y), as
// servlet containers do before routing.
func stripPathParams(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for p != "" {
		semi := strings.IndexByte(p, ';')
		if semi < 0 {
			b.WriteString(p)
			break
		}
		b.WriteString(p[:semi])
		p = p[semi:]
		if slash := strings.IndexByte(p, '/'); slash >= 0 {
			p = p[slash:]
		} else {
			p = ""
		}
	}
	return b.String()
}

// normalizeMethod uppercases method; ok is false for an empty or invalid method.
func normalizeMethod(method string) (string, bool) {
	if method == "" || len(method) > maxMethodLength {
		return "", false
	}
	method = strings.ToUpper(method)
	for i := range len(method) {
		if method[i] < 'A' || method[i] > 'Z' {
			return "", false
		}
	}
	return method, true
}
