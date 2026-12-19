package config

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/dombyte/gatekeeper/internal/util"
)

// hopByHopReason explains why a hop-by-hop header is refused in a matcher.
const hopByHopReason = "a hop-by-hop header is removed before the auth request"

// forbiddenHeader reports whether a `header` matcher on name is refused, and why. A matcher
// can never match the host (net/http keeps it out of the header map, and the auth
// request's Host names gatekeeper) or a hop-by-hop / Upgrade header (the reverse proxy
// strips those from the auth request, so the rule would be dead). Names are compared
// with '-' and '_' folded and case-insensitively, as the matcher compares them.
func forbiddenHeader(name string) (string, bool) {
	switch strings.ReplaceAll(strings.ToLower(name), "_", "-") {
	case "host":
		return "the auth request's host names gatekeeper, not the original request", true
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer":
		return hopByHopReason, true
	case "upgrade":
		return "the upgrade header is removed before the auth request", true
	default:
		return "", false
	}
}

// condition checks a condition and everything below it.
func (v *validator) condition(file, path string, c *Condition) {
	if c.Always {
		return
	}
	if c.isEmpty() {
		v.addf(file, path, "needs at least one matcher, or always")
		return
	}
	v.combinators(file, path, c)
	v.ipMatchers(file, path, c)
	v.geoMatchers(file, path, c)
	v.timeMatch(file, path+".time", c.Time)
	if c.Header != nil && len(c.Header) == 0 {
		// An empty map adds no matcher: the condition would match every request.
		v.addf(file, path+".header", "must not be empty")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Header)) {
		v.headerName(file, path+".header", name)
		if reason, bad := forbiddenHeader(name); bad {
			v.addf(file, joinPath(path+".header", name), "%s", reason)
		}
		v.headerMatch(file, joinPath(path+".header", name), c.Header[name])
	}
}

// isEmpty reports whether no matcher is set.
func (c *Condition) isEmpty() bool {
	return countTrue(c.All != nil, c.Any != nil, c.Not != nil, c.List != nil, c.CIDR != nil,
		c.Continent != nil, c.Country != nil, c.Region != nil, c.City != nil, c.ASN != nil,
		c.ASNOrg != nil, c.Header != nil, c.Time != nil) == 0
}

// combinators checks all, any and not.
func (v *validator) combinators(file, path string, c *Condition) {
	for key, list := range map[string][]Condition{"all": c.All, "any": c.Any} {
		if list != nil && len(list) == 0 {
			v.addf(file, joinPath(path, key), "must not be empty")
		}
		for i := range list {
			v.condition(file, indexPath(joinPath(path, key), i), &list[i])
		}
	}
	if c.Not != nil {
		v.condition(file, path+".not", c.Not)
	}
}

// ipMatchers checks list and cidr.
func (v *validator) ipMatchers(file, path string, c *Condition) {
	v.values(file, path+".list", c.List, func(name string) bool {
		return slices.ContainsFunc(v.cfg.Lists, func(l List) bool { return l.Name == name })
	}, "unknown list")
	v.values(file, path+".cidr", c.CIDR, func(s string) bool {
		_, err := util.ParsePrefix(s)
		return err == nil
	}, "no IP address or CIDR range (host bits must be zero)")
}

// geoMatchers checks continent, country, region, city, asn and asn_org and that their
// database is set.
func (v *validator) geoMatchers(file, path string, c *Condition) {
	v.values(file, path+".continent", c.Continent, isContinent,
		"no continent code ("+util.ContinentList()+")")
	v.values(file, path+".country", c.Country, isCountry,
		"no ISO 3166-1 alpha-2 code (two uppercase letters)")
	v.values(file, path+".region", c.Region, isRegion,
		"no ISO 3166-2 code (DE-BY)")
	v.values(file, path+".city", c.City, nonEmpty, "empty")
	v.values(file, path+".asn_org", c.ASNOrg, nonEmpty, "empty")
	if c.ASN != nil && len(c.ASN) == 0 {
		v.addf(file, path+".asn", "must not be empty")
	}
	if slices.Contains(c.ASN, 0) {
		v.addf(file, path+".asn", "0 is no AS number")
	}
	v.geoDatabases(file, path, c)
}

// geoDatabases reports GeoIP matchers whose database is not configured.
func (v *validator) geoDatabases(file, path string, c *Condition) {
	g := v.cfg.GeoIP
	checks := []struct {
		used, missing bool
		path, problem string
	}{
		{
			c.Country != nil, g.Country == "" && g.City == "", ".country",
			"needs geoip.country or geoip.city",
		},
		{
			c.Continent != nil, g.Country == "" && g.City == "", ".continent",
			"needs geoip.country or geoip.city",
		},
		{c.Region != nil || c.City != nil, g.City == "", "", "region and city need geoip.city"},
		{c.ASN != nil, g.ASN == "", ".asn", "needs geoip.asn"},
		{c.ASNOrg != nil, g.ASN == "", ".asn_org", "needs geoip.asn"},
	}
	for _, ch := range checks {
		if ch.used && ch.missing {
			v.addf(file, path+ch.path, "%s", ch.problem)
		}
	}
}

// headerMatch checks the match of one header.
func (v *validator) headerMatch(file, path string, h HeaderMatch) {
	if countTrue(h.Present, h.Absent, h.Equals != nil, h.Prefix != nil, h.Suffix != nil,
		h.Contains != nil, h.Regex != "") != 1 {
		v.addf(file, path,
			"needs exactly one of present, absent, equals, prefix, suffix, contains and regex")
	}
	// An empty value (e.g. an unset ${VAR:-}) would match every header (or an empty one).
	v.values(file, path+".equals", h.Equals, nonEmpty, "empty")
	v.values(file, path+".prefix", h.Prefix, nonEmpty, "empty")
	v.values(file, path+".suffix", h.Suffix, nonEmpty, "empty")
	v.values(file, path+".contains", h.Contains, nonEmpty, "empty")
	if h.Regex != "" && !compiles(h.Regex) {
		v.addf(file, path+".regex", "%q is no valid regular expression", h.Regex)
	}
}

// timeMatch checks the zone, weekdays and hours of a time matcher (nil: none).
func (v *validator) timeMatch(file, path string, t *TimeMatch) {
	if t == nil {
		return
	}
	if t.Weekdays == nil && t.Hours == nil {
		v.addf(file, path, "needs weekdays or hours")
	}
	if _, err := LoadZone(t.Zone); err != nil {
		v.addf(file, path+".zone", "%s", err)
	}
	v.values(file, path+".weekdays", t.Weekdays, func(s string) bool {
		_, err := ParseWeekdays(s)
		return err == nil
	}, errWeekday.Error())
	v.hours(file, path+".hours", t.Hours)
}

// hours checks the time ranges of a time matcher.
func (v *validator) hours(file, path string, hours StringList) {
	if hours != nil && len(hours) == 0 {
		v.addf(file, path, "must not be empty")
	}
	for _, h := range hours {
		if _, _, err := ParseHours(h); err != nil {
			v.addf(file, path, "%q: %s", h, err)
		}
	}
}

// nonEmpty reports whether s is not empty.
func nonEmpty(s string) bool { return s != "" }

// values reports an empty list and every value for which ok is false.
func (v *validator) values(file, path string, list StringList, ok func(string) bool,
	problem string,
) {
	if list != nil && len(list) == 0 {
		v.addf(file, path, "must not be empty")
	}
	for _, s := range list {
		if !ok(s) {
			v.addf(file, path, "%q: %s", s, problem)
		}
	}
}

// compiles reports whether s is a valid RE2 regular expression.
func compiles(s string) bool {
	_, err := regexp.Compile(s)
	return err == nil
}
