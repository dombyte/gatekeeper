package policy

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/util"
)

// kind is the type of a condition node.
type kind uint8

// Node kinds. A node is a small tagged struct evaluated with a switch: static calls keep
// the evaluation context on the stack (an interface method would make it escape).
const (
	kindAlways kind = iota
	kindAll
	kindAny
	kindNot
	kindLists
	kindCIDR
	kindCountry
	kindLocation
	kindASN
	kindMethod
	kindPath
	kindPathExact
	kindPathRegex
	kindHeader
)

// Header match modes.
const (
	headerPresent uint8 = iota
	headerAbsent
	headerEquals
	headerPrefix
	headerRegex
)

// node is one compiled condition.
type node struct {
	kind     kind
	children []*node
	tables   []*bart.Lite
	bits     []uint64 // countries (by util.CountryIndex) or location IDs
	numbers  []uint32 // sorted AS numbers
	strs     []string
	regexes  []*regexp.Regexp
	header   string // canonical header name
	mode     uint8  // header match mode
}

// match reports whether the request of c matches n.
func (n *node) match(c *evalCtx) bool {
	switch n.kind {
	case kindAlways:
		return true
	case kindAll, kindAny, kindNot:
		return n.matchLogic(c)
	case kindLists, kindCIDR:
		return n.matchTables(c)
	case kindCountry, kindLocation, kindASN:
		return n.matchGeo(c)
	case kindHeader:
		return n.matchHeader(c)
	default:
		return n.matchRequest(c)
	}
}

// matchLogic evaluates all, any and not, short-circuiting.
func (n *node) matchLogic(c *evalCtx) bool {
	switch n.kind {
	case kindAll:
		for _, ch := range n.children {
			if !ch.match(c) {
				return false
			}
		}
		return true
	case kindAny:
		for _, ch := range n.children {
			if ch.match(c) {
				return true
			}
		}
		return false
	default:
		return !n.children[0].match(c)
	}
}

// matchTables checks the client IP against lists or CIDR ranges.
func (n *node) matchTables(c *evalCtx) bool {
	for _, t := range n.tables {
		if t.Contains(c.ip) {
			return true
		}
	}
	return false
}

// matchGeo checks the country, location or AS number of the client IP.
func (n *node) matchGeo(c *evalCtx) bool {
	switch n.kind {
	case kindCountry:
		code, ok := c.country()
		return ok && hasBit(n.bits, util.CountryIndex(code))
	case kindLocation:
		id, ok := c.location()
		return ok && hasBit(n.bits, int(id))
	default:
		asn, ok := c.asn()
		_, found := slices.BinarySearch(n.numbers, asn)
		return ok && found
	}
}

// matchRequest checks method and path.
func (n *node) matchRequest(c *evalCtx) bool {
	switch n.kind {
	case kindMethod:
		return slices.Contains(n.strs, c.method)
	case kindPath:
		for _, p := range n.strs {
			if hasPathPrefix(c.path, p) {
				return true
			}
		}
		return false
	case kindPathExact:
		return slices.Contains(n.strs, c.path)
	default:
		return matchAnyRegex(n.regexes, c.path)
	}
}

// matchHeader checks one header of the request; any of its values may match. Names that
// differ only in '-' and '_' (and case) count as the same header: CGI, PHP and WSGI
// backends read X-Debug and X_Debug as one variable, so a deny on X-Debug must also see
// X_Debug.
func (n *node) matchHeader(c *evalCtx) bool {
	switch n.mode {
	case headerPresent:
		return n.headerPresent(c.header)
	case headerAbsent:
		return !n.headerPresent(c.header)
	}
	return n.matchAnySpelling(c.header)
}

// matchAnySpelling reports whether a value of the header, in any spelling, matches.
func (n *node) matchAnySpelling(h http.Header) bool {
	if n.matchValues(h[n.header]) {
		return true
	}
	for name, values := range h {
		if name != n.header && sameHeaderName(name, n.header) && n.matchValues(values) {
			return true
		}
	}
	return false
}

// headerPresent reports whether the request has the header in any spelling.
func (n *node) headerPresent(h http.Header) bool {
	if len(h[n.header]) > 0 {
		return true
	}
	for name, values := range h {
		if len(values) > 0 && sameHeaderName(name, n.header) {
			return true
		}
	}
	return false
}

// matchValues reports whether any of values matches.
func (n *node) matchValues(values []string) bool {
	for _, v := range values {
		if n.matchHeaderValue(v) {
			return true
		}
	}
	return false
}

// sameHeaderName reports whether a and b name the same header for a backend that maps
// names to variables: equal ignoring case, with '-' and '_' interchangeable.
func sameHeaderName(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := foldHeaderByte(a[i]), foldHeaderByte(b[i])
		if x != y {
			return false
		}
	}
	return true
}

// foldHeaderByte lowercases c and maps '_' to '-'.
func foldHeaderByte(c byte) byte {
	switch {
	case c == '_':
		return '-'
	case c >= 'A' && c <= 'Z':
		return c + ('a' - 'A')
	default:
		return c
	}
}

// matchHeaderValue checks one header value against equals, prefix or regex.
func (n *node) matchHeaderValue(v string) bool {
	switch n.mode {
	case headerEquals:
		matched := false
		for _, want := range n.strs {
			// Every value is compared in constant time (secrets such as API keys).
			matched = constantTimeEqual(v, want) || matched
		}
		return matched
	case headerPrefix:
		for _, p := range n.strs {
			if strings.HasPrefix(v, p) {
				return true
			}
		}
		return false
	default:
		return matchAnyRegex(n.regexes, v)
	}
}

// matchAnyRegex reports whether any of res matches s.
func matchAnyRegex(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// hasPathPrefix reports whether prefix matches path on a segment boundary: /admin
// matches /admin and /admin/x, not /administrator; / matches everything.
func hasPathPrefix(path, prefix string) bool {
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || prefix == "/" || path[len(prefix)] == '/'
}

// constantTimeEqual compares a and b in time that depends only on their lengths.
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range len(a) {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Bitset layout: 64 bits per word.
const (
	wordShift = 6
	wordMask  = 1<<wordShift - 1
)

// hasBit reports whether bit i is set.
func hasBit(bits []uint64, i int) bool {
	w := i >> wordShift
	return w < len(bits) && bits[w]&(1<<(uint(i)&wordMask)) != 0
}

// setBit sets bit i, growing bits as needed.
func setBit(bits []uint64, i int) []uint64 {
	w := i >> wordShift
	for len(bits) <= w {
		bits = append(bits, 0)
	}
	bits[w] |= 1 << (uint(i) & wordMask)
	return bits
}
