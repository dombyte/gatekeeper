// Package policy compiles the policies, rules and conditions of the configuration into an
// immutable Snapshot and evaluates requests against it. Evaluate is the hot path of
// gatekeeper: it looks up the named policy, checks its rules top to bottom (the first
// match decides, nothing matched denies) and neither allocates nor locks.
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
	ReasonUnknownPolicy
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
	case ReasonUnknownPolicy:
		return "unknown_policy"
	case ReasonUntrustedPeer:
		return "untrusted_peer"
	case ReasonBadRequest:
		return "bad_request"
	default:
		return "internal_error"
	}
}

// Request is what a decision is made from: the unmapped client IP and the headers of
// the original request.
type Request struct {
	IP netip.Addr
	// Header holds the headers of the original request (canonical keys).
	Header http.Header
}

// Decision is the result of an evaluation. Policy and Rule point into the snapshot and
// are nil when there is none.
type Decision struct {
	Allowed bool
	Reason  Reason
	Policy  *Policy
	Rule    *Rule
	// Country is the packed country of the client IP (util.PackCountry), 0 when unknown
	// or no country database is configured.
	Country uint16
}

// Policy is a compiled, callable policy.
type Policy struct {
	// Name is the policy name, as in /verify/<name>.
	Name string
	// Index numbers the policies of a snapshot from 0, in name order.
	Index int
	// Rules are the flattened rules, in evaluation order.
	Rules []Rule
}

// Rule is a compiled rule.
type Rule struct {
	// Name is the rule's name, or its position (#1); rules inserted from a used policy
	// are prefixed with that policy's name (baseline/blocklist, baseline#2).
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
	policies []*Policy
	byName   map[string]*Policy
	geo      GeoLookup
	rules    int
}

// Policies returns the policies in name order. Do not modify them.
func (s *Snapshot) Policies() []*Policy { return s.policies }

// RuleCount returns the number of flattened rules of all policies.
func (s *Snapshot) RuleCount() int { return s.rules }

// Evaluate decides r by the rules of the named policy; an unknown policy is a deny with
// ReasonUnknownPolicy. The country of the client IP is added when it is known.
func (s *Snapshot) Evaluate(policy string, r *Request) Decision {
	p := s.byName[policy]
	// The fields are copied: an interface call on geo leaks the context's contents, and a
	// pointer to r there would move every caller's request to the heap.
	c := evalCtx{ip: r.IP, header: r.Header, geo: s.geo}
	d := Decision{Reason: ReasonUnknownPolicy}
	if p != nil {
		d = Decision{Reason: ReasonDefaultDeny, Policy: p}
		for i := range p.Rules {
			rule := &p.Rules[i]
			if rule.cond.match(&c) {
				d = Decision{
					Allowed: rule.Action == ActionAllow, Reason: ReasonRule,
					Policy: p, Rule: rule,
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
