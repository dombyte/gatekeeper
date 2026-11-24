package api

import (
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"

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

// normalizeHost lowercases host and removes the port and a trailing dot. ok is false for
// an empty or invalid host, including an empty label (".example.com", "a..b"): it would
// select a wildcard route ("*.example.com") for a name no client can resolve.
func normalizeHost(host string) (string, bool) {
	if host == "" || len(host) > maxHostLength {
		return "", false
	}
	host = stripPort(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.ContainsFunc(host, invalidHostRune) {
		return "", false
	}
	if hasEmptyLabel(host) {
		return "", false
	}
	return strings.ToLower(host), true
}

// hasEmptyLabel reports an empty label in a host name (".a.test", "a..test", "a.test.");
// IPv6 literals have no labels.
func hasEmptyLabel(host string) bool {
	if host[0] == '[' {
		return false
	}
	return host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..")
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

// normalizePath turns the forwarded URI into the path that rules match: query removed,
// percent-decoded once, path parameters (";x") removed and repeated slashes collapsed.
// ok is false for anything a backend could read differently: no leading slash, a
// leading "//" (a network-path reference), a raw '#', invalid encoding, invalid UTF-8,
// control characters, backslashes, a percent-encoding left after one decoding (double
// encoding), "." or ".." segments
// (clients resolve them before sending; a backend that does not would route the raw path
// elsewhere) and segments ending in a dot or a space (Windows and IIS drop them:
// /admin./x is /admin/x there). lower lowercases the result for case-insensitive
// backends.
func normalizePath(raw string, lower bool) (string, bool) {
	p, ok := cleanPath(raw)
	if ok && lower {
		p = strings.ToLower(p)
	}
	return p, ok
}

// cleanPath is normalizePath without lowercasing.
func cleanPath(raw string) (string, bool) {
	raw, ok := originForm(raw)
	if !ok {
		return "", false
	}
	p, ok := decodePath(raw)
	if !ok || leadingDoubleSlash(p) {
		return "", false
	}
	p = stripPathParams(p)
	if hasAmbiguousSegment(p) {
		return "", false
	}
	return path.Clean(p), true
}

// originForm strips the query and reports whether raw is an origin-form path: it starts
// with a single '/' and carries no raw '#' (a fragment a backend might read as a path).
func originForm(raw string) (string, bool) {
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" || raw[0] != '/' || strings.IndexByte(raw, '#') >= 0 {
		return "", false
	}
	return raw, true
}

// leadingDoubleSlash reports a leading "//" (also from "/%2f…" after decoding): a
// network-path reference. A backend that resolves the target as a URL reads the next
// segment as a host and serves the rest, while path.Clean would collapse it to one slash,
// so the matched path would not be what that backend routes. Interior "//" is kept
// (path.Clean collapses it the same way every backend does).
func leadingDoubleSlash(p string) bool { return len(p) > 1 && p[1] == '/' }

// decodePath percent-decodes p once; ok is false for an invalid encoding, an encoding
// left after decoding, invalid UTF-8, a control character or a backslash.
func decodePath(p string) (string, bool) {
	if strings.IndexByte(p, '%') >= 0 {
		decoded, err := url.PathUnescape(p)
		if err != nil || hasEscape(decoded) {
			return "", false
		}
		p = decoded
	}
	return p, utf8.ValidString(p) && !strings.ContainsFunc(p, invalidPathRune)
}

// hasEscape reports a percent-encoding ("%" and two hex digits) in s: left after one
// decoding, a backend that decodes again would see another path.
func hasEscape(s string) bool {
	for i := strings.IndexByte(s, '%'); i >= 0; {
		if i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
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

// isHex reports a hexadecimal digit.
func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// hasAmbiguousSegment reports a segment of p that ends in a dot or a space: "." and
// "..", and names that Windows and IIS trim ("admin.", "admin ").
func hasAmbiguousSegment(p string) bool {
	for p != "" {
		seg := p
		if i := strings.IndexByte(p, '/'); i >= 0 {
			seg, p = p[:i], p[i+1:]
		} else {
			p = ""
		}
		if seg != "" && (seg[len(seg)-1] == '.' || seg[len(seg)-1] == ' ') {
			return true
		}
	}
	return false
}

// invalidPathRune reports control characters and backslashes (some backends treat a
// backslash as a slash).
func invalidPathRune(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }

// stripPathParams removes ";params" from every segment (/admin;x=1/y → /admin/y), as
// servlet containers do before routing.
func stripPathParams(p string) string {
	if strings.IndexByte(p, ';') < 0 {
		return p
	}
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
