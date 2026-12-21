package policy

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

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
	kindContinent
	kindHeader
	kindTime
)

// Header match modes.
const (
	headerPresent uint8 = iota
	headerAbsent
	headerEquals
	headerPrefix
	headerSuffix
	headerContains
	headerRegex
)

// node is one compiled condition.
type node struct {
	kind     kind
	children []*node
	tables   []*bart.Lite
	// bits holds countries (by util.CountryIndex), continents (util.PackContinent),
	// location IDs or the minutes of the day of a time matcher.
	bits    []uint64
	numbers []uint32 // sorted AS numbers
	strs    []string // header values (equals, prefix, suffix, contains)
	regex   *regexp.Regexp
	header  string         // canonical header name
	zone    *time.Location // time zone of a time matcher
	mode    uint8          // header match mode
	days    uint8          // weekdays of a time matcher, bits by time.Weekday
	fold    bool           // header: other spellings of the name count too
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
	case kindCountry, kindContinent:
		return n.matchPlace(c)
	case kindLocation, kindASN:
		return n.matchGeo(c)
	case kindTime:
		return n.matchTime(c)
	default:
		return n.matchHeader(c)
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

// matchPlace checks the country or continent of the client IP.
func (n *node) matchPlace(c *evalCtx) bool {
	if n.kind == kindCountry {
		code, ok := c.country()
		return ok && hasBit(n.bits, util.CountryIndex(code))
	}
	continent, ok := c.continent()
	return ok && hasBit(n.bits, int(continent))
}

// matchGeo checks the location or AS number of the client IP.
func (n *node) matchGeo(c *evalCtx) bool {
	if n.kind == kindLocation {
		id, ok := c.location()
		return ok && hasBit(n.bits, int(id))
	}
	asn, ok := c.asn()
	_, found := slices.BinarySearch(n.numbers, asn)
	return ok && found
}

// matchTime checks the weekday and the minute of the day of the decision time in the
// matcher's zone.
func (n *node) matchTime(c *evalCtx) bool {
	t := c.now().In(n.zone)
	if n.days&(1<<t.Weekday()) == 0 {
		return false
	}
	h, m, _ := t.Clock()
	return hasBit(n.bits, h*minutesPerHour+m)
}

// matchHeader checks one header of the request; any of its values may match. CGI, PHP
// and WSGI backends read X-Debug and X_Debug as one variable, so a deny on X-Debug must
// also see X_Debug. Where seeing it would widen access instead (an allow), only the exact
// name counts: a client could add X_Debug next to the X-Debug the proxy set.
func (n *node) matchHeader(c *evalCtx) bool {
	switch n.mode {
	case headerPresent:
		return n.headerPresent(c.header)
	case headerAbsent:
		return !n.headerPresent(c.header)
	}
	return n.matchAnySpelling(c.header)
}

// matchAnySpelling reports whether a value of the header matches, in any spelling when
// the node folds them.
func (n *node) matchAnySpelling(h http.Header) bool {
	if n.matchValues(h[n.header]) {
		return true
	}
	if !n.fold {
		return false
	}
	for name, values := range h {
		if name != n.header && sameHeaderName(name, n.header) && n.matchValues(values) {
			return true
		}
	}
	return false
}

// headerPresent reports whether the request has the header, in any spelling when the
// node folds them.
func (n *node) headerPresent(h http.Header) bool {
	if len(h[n.header]) > 0 {
		return true
	}
	if !n.fold {
		return false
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

// matchHeaderValue checks one header value against equals, prefix, suffix, contains or
// regex.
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
		return matchAnyString(n.strs, v, strings.HasPrefix)
	case headerSuffix:
		return matchAnyString(n.strs, v, strings.HasSuffix)
	case headerContains:
		return matchAnyString(n.strs, v, strings.Contains)
	default:
		return n.regex.MatchString(v)
	}
}

// matchAnyString reports whether match(s, w) holds for any w of want.
func matchAnyString(want []string, s string, match func(s, w string) bool) bool {
	for _, w := range want {
		if match(s, w) {
			return true
		}
	}
	return false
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

// Time of day: the bits of a time matcher are the minutes of the day.
const (
	minutesPerHour = 60
	allWeekdays    = 1<<7 - 1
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
