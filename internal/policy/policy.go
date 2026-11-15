// Package policy compiles the routes, rules and conditions of the configuration into an
// immutable Snapshot and evaluates requests against it. Evaluate is the hot path of
// gatekeeper: it selects a route through an index, checks the route's rules top to
// bottom (the first match decides, nothing matched denies) and neither allocates nor
// locks.
package policy

import (
	"net/http"
	"net/netip"

	"github.com/dombyte/gatekeeper/internal/util"
)

// Action is what a matching rule does.
type Action uint8

// Actions of rules.
const (
	ActionAllow Action = iota + 1
	ActionDeny
)

// String returns allow or deny.
func (a Action) String() string {
	if a == ActionAllow {
		return "allow"
	}
	return "deny"
}

// Reason explains a decision.
type Reason uint8

// Reasons of decisions. The api layer uses the last three for requests it cannot
// evaluate.
const (
	ReasonRule Reason = iota
	ReasonDefaultDeny
	ReasonNoRoute
	ReasonUnknownRoute
	ReasonUntrustedPeer
	ReasonBadRequest
	ReasonInternalError
	reasonCount
)

// ReasonCount is the number of reasons (for tables indexed by Reason).
const ReasonCount = int(reasonCount)

// String returns the reason as used in logs and metric labels.
func (r Reason) String() string {
	switch r {
	case ReasonRule:
		return "rule"
	case ReasonDefaultDeny:
		return "default_deny"
	case ReasonNoRoute:
		return "no_route"
	case ReasonUnknownRoute:
		return "unknown_route"
	case ReasonUntrustedPeer:
		return "untrusted_peer"
	case ReasonBadRequest:
		return "bad_request"
	default:
		return "internal_error"
	}
}

// Request is a normalised request: unmapped client IP, lowercase host without port,
// clean path without query, uppercase method.
type Request struct {
	IP     netip.Addr
	Host   string
	Path   string
	Method string
	// Header holds the headers of the original request (canonical keys).
	Header http.Header
}

// Decision is the result of an evaluation. Route and Rule point into the snapshot and
// are nil when there is none.
type Decision struct {
	Allowed bool
	Reason  Reason
	Route   *Route
	Rule    *Rule
	// Country is the packed country of the client IP (util.PackCountry), 0 when unknown
	// or no country database is configured.
	Country uint16
}

// Route is a compiled route.
type Route struct {
	// Name is the route name.
	Name string
	// Index numbers the routes of a snapshot from 0, in configuration order.
	Index int
	// Hosts and Paths are the normalised host patterns and path prefixes.
	Hosts, Paths []string
	// Rules are the flattened rules, in evaluation order.
	Rules []Rule
}

// Rule is a compiled rule.
type Rule struct {
	// Name is the rule's name, or its position (#1); rules from a policy are prefixed
	// with the policy name (baseline/blocklist, baseline#2).
	Name string
	// Action is what the rule does when its condition matches.
	Action Action
	// Index numbers all rules of a snapshot from 0.
	Index int
	cond  *node
}

// GeoLookup provides the GeoIP data (implemented by geoip.Data). Methods report false
// when there is no data or no database.
type GeoLookup interface {
	Country(ip netip.Addr) (uint16, bool)
	HasCountry() bool
	Location(ip netip.Addr) (uint32, bool)
	LocationCount() int
	LocationInfo(id uint32) (country uint16, region, city string)
	ASN(ip netip.Addr) (uint32, bool)
}

// Snapshot is a compiled, immutable policy. It is safe for concurrent use.
type Snapshot struct {
	routes []*Route
	byName map[string]*Route
	index  routeIndex
	geo    GeoLookup
	rules  int
}

// Routes returns the routes in configuration order. Do not modify them.
func (s *Snapshot) Routes() []*Route { return s.routes }

// RuleCount returns the number of flattened rules of all routes.
func (s *Snapshot) RuleCount() int { return s.rules }

// Evaluate selects the route of r by host and path and decides by its rules.
func (s *Snapshot) Evaluate(r *Request) Decision {
	return s.decide(s.index.find(r.Host, r.Path), r, ReasonNoRoute)
}

// EvaluateRoute decides r by the rules of the named route, without host and path
// selection.
func (s *Snapshot) EvaluateRoute(name string, r *Request) Decision {
	return s.decide(s.byName[name], r, ReasonUnknownRoute)
}

// decide checks the rules of rt (nil: deny with missing) and adds the country.
func (s *Snapshot) decide(rt *Route, r *Request, missing Reason) Decision {
	// The fields are copied: an interface call on geo leaks the context's contents, and a
	// pointer to r there would move every caller's request to the heap.
	c := evalCtx{ip: r.IP, path: r.Path, method: r.Method, header: r.Header, geo: s.geo}
	d := Decision{Reason: missing}
	if rt != nil {
		d = Decision{Reason: ReasonDefaultDeny, Route: rt}
		for i := range rt.Rules {
			rule := &rt.Rules[i]
			if rule.cond.match(&c) {
				d = Decision{
					Allowed: rule.Action == ActionAllow, Reason: ReasonRule,
					Route: rt, Rule: rule,
				}
				break
			}
		}
	}
	if code, ok := c.country(); ok {
		d.Country = code
	}
	return d
}

// evalCtx carries one evaluation; GeoIP values are looked up at most once.
type evalCtx struct {
	ip         netip.Addr
	path       string
	method     string
	header     http.Header
	geo        GeoLookup
	looked     uint8
	countryVal uint16
	locVal     uint32
	asnVal     uint32
	found      uint8
}

// Bits of evalCtx.looked and evalCtx.found.
const (
	geoCountry uint8 = 1 << iota
	geoLocation
	geoASN
)

// country returns the packed country of the client IP.
func (c *evalCtx) country() (uint16, bool) {
	if c.looked&geoCountry == 0 {
		c.looked |= geoCountry
		if v, ok := c.geo.Country(c.ip); ok {
			c.countryVal, c.found = v, c.found|geoCountry
		}
	}
	return c.countryVal, c.found&geoCountry != 0
}

// location returns the location ID of the client IP.
func (c *evalCtx) location() (uint32, bool) {
	if c.looked&geoLocation == 0 {
		c.looked |= geoLocation
		if v, ok := c.geo.Location(c.ip); ok {
			c.locVal, c.found = v, c.found|geoLocation
		}
	}
	return c.locVal, c.found&geoLocation != 0
}

// asn returns the AS number of the client IP.
func (c *evalCtx) asn() (uint32, bool) {
	if c.looked&geoASN == 0 {
		c.looked |= geoASN
		if v, ok := c.geo.ASN(c.ip); ok {
			c.asnVal, c.found = v, c.found|geoASN
		}
	}
	return c.asnVal, c.found&geoASN != 0
}

// GeoInfo is the GeoIP data of an address, for /check and debugging.
type GeoInfo struct {
	Country string `json:"country,omitempty"`
	Region  string `json:"region,omitempty"`
	City    string `json:"city,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
}

// Geo returns the GeoIP data of ip (empty fields where there is none).
func (s *Snapshot) Geo(ip netip.Addr) GeoInfo {
	var g GeoInfo
	if c, ok := s.geo.Country(ip); ok {
		g.Country = util.UnpackCountry(c)
	}
	if id, ok := s.geo.Location(ip); ok {
		_, g.Region, g.City = s.geo.LocationInfo(id)
	}
	g.ASN, _ = s.geo.ASN(ip)
	return g
}
