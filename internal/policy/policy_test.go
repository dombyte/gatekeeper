package policy

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
)

// fakeGeo is a GeoLookup backed by maps.
type fakeGeo struct {
	countries map[netip.Addr]string
	locations map[netip.Addr]uint32
	infos     []struct{ country, region, city string }
	asns      map[netip.Addr]uint32
}

func (g *fakeGeo) Country(ip netip.Addr) (uint16, bool) {
	c, ok := g.countries[ip]
	if !ok {
		return 0, false
	}
	return util.PackCountry(c)
}
func (g *fakeGeo) HasCountry() bool { return g.countries != nil }
func (g *fakeGeo) Location(ip netip.Addr) (uint32, bool) {
	id, ok := g.locations[ip]
	return id, ok
}
func (g *fakeGeo) LocationCount() int { return len(g.infos) }
func (g *fakeGeo) LocationInfo(id uint32) (uint16, string, string) {
	i := g.infos[id]
	c, _ := util.PackCountry(i.country)
	return c, i.region, i.city
}

func (g *fakeGeo) ASN(ip netip.Addr) (uint32, bool) {
	n, ok := g.asns[ip]
	return n, ok
}

var (
	ipAdmin   = netip.MustParseAddr("192.0.2.10")
	ipBlocked = netip.MustParseAddr("198.51.100.66")
	ipOther   = netip.MustParseAddr("203.0.113.5")
	ipRU      = netip.MustParseAddr("203.0.113.77")
	ipV6      = netip.MustParseAddr("2001:db8::1")
)

func testGeo() *fakeGeo {
	return &fakeGeo{
		countries: map[netip.Addr]string{
			ipAdmin: "DE", ipBlocked: "DE", ipOther: "AT", ipRU: "RU", ipV6: "CH",
		},
		locations: map[netip.Addr]uint32{ipAdmin: 0, ipOther: 1},
		infos: []struct{ country, region, city string }{
			{"DE", "DE-BY", "munich"}, {"AT", "AT-9", "vienna"},
		},
		asns: map[netip.Addr]uint32{ipBlocked: 64496},
	}
}

func table(prefixes ...string) *bart.Lite {
	t := new(bart.Lite)
	for _, p := range prefixes {
		t.Insert(netip.MustParsePrefix(p))
	}
	return t
}

const policyYAML = `version: 1
trusted_proxies: [127.0.0.1]
geoip: {country: /c.mmdb, city: /x.mmdb, asn: /a.mmdb}
lists:
  admins: [{file: a.txt}]
  blocklist: [{file: b.txt}]
policies:
  baseline:
    - {name: blocklist, deny: {list: blocklist}}
    - deny: {not: {country: [DE, AT, CH]}}
routes:
  - name: admin
    host: admin.example.com
    path: /admin
    rules:
      - {name: admins, allow: {list: admins}}
  - name: shop
    host: [example.com, "*.example.com"]
    rules:
      - use: baseline
      - allow: always
  - name: api
    host: api.example.com
    path: /api
    rules:
      - name: key
        allow: {header: {X-Api-Key: {equals: [k1, k2]}}}
      - name: read
        allow: {method: [GET, HEAD], not: {path: [/api/internal]}}
  - name: deep
    host: "*.b.example.com"
    rules: [{deny: always}]
  - name: geo
    host: geo.test
    rules:
      - {name: bavaria, allow: {region: [DE-BY]}}
      - {name: vienna, allow: {city: [Vienna, Atlantis]}}
      - {name: asn, deny: {asn: [64496]}}
      - {name: cidr, allow: {cidr: ["2001:db8::/32"]}}
  - name: paths
    host: paths.test
    rules:
      - {name: exact, allow: {path_exact: [/login]}}
      - {name: regex, allow: {path_regex: ['^/u/\d+$']}}
      - {name: bearer, allow: {header: {Authorization: {prefix: ["Bearer "]}}}}
      - {name: re, allow: {header: {X-Id: {regex: '^[a-f]+$'}}}}
      - {name: nokey, deny: {header: {X-Api-Key: absent}}}
      - {name: haskey, allow: {header: {X-Api-Key: present}}}
  - name: logic
    host: logic.test
    rules:
      - name: both
        allow: {all: [{list: admins}, {country: [DE]}]}
      - name: either
        allow: {any: [{country: [AT]}, {asn: [64496]}]}
  - name: default
    host: "*"
    path: [/public, /]
    rules:
      - {name: public, allow: {path: [/public]}}
`

func compile(t testing.TB, yaml string) (*Snapshot, []string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	snap, warnings, err := Compile(cfg, map[string]*bart.Lite{
		"admins":    table("192.0.2.0/24"),
		"blocklist": table("198.51.100.0/24", "192.0.2.10/32"),
	}, testGeo())
	require.NoError(t, err)
	return snap, warnings
}

func eval(s *Snapshot, ip netip.Addr, host, path, method string, h http.Header) Decision {
	return s.Evaluate(&Request{IP: ip, Host: host, Path: path, Method: method, Header: h})
}

func TestCompile_Warnings(t *testing.T) {
	t.Parallel()
	snap, warnings := compile(t, policyYAML)
	assert.Equal(t, []string{`city "Atlantis" is not in the GeoIP city database`}, warnings)
	assert.Len(t, snap.Routes(), 8)
	assert.Equal(t, 20, snap.RuleCount())
}

func TestEvaluate_RouteSelection(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	tests := []struct {
		host, path string
		route      string
	}{
		{"admin.example.com", "/admin", "admin"},
		{"admin.example.com", "/admin/users", "admin"},
		{"admin.example.com", "/administrator", "shop"}, // falls back to *.example.com
		{"admin.example.com", "/", "shop"},
		{"example.com", "/", "shop"},
		{"x.y.example.com", "/", "shop"},
		{"a.b.example.com", "/", "deep"}, // longest wildcard suffix
		{"b.example.com", "/", "shop"},   // *.b.example.com needs a subdomain
		{"api.example.com", "/api/v1", "api"},
		{"api.example.com", "/apix", "shop"},
		{"other.test", "/public/x", "default"},
		{"other.test", "/", "default"},
		{"", "/", "default"},
	}
	for _, tt := range tests {
		d := eval(snap, ipOther, tt.host, tt.path, "GET", nil)
		require.NotNil(t, d.Route, "%s%s", tt.host, tt.path)
		assert.Equal(t, tt.route, d.Route.Name, "%s%s", tt.host, tt.path)
	}
}

func TestEvaluate_Rules(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	key := http.Header{"X-Api-Key": {"k2"}}
	tests := []struct {
		name    string
		ip      netip.Addr
		host    string
		path    string
		method  string
		header  http.Header
		allowed bool
		reason  Reason
		rule    string
	}{
		{"admin despite blocklist", ipAdmin, "admin.example.com", "/admin", "GET", nil, true, ReasonRule, "admins"},
		{"not admin: default deny", ipOther, "admin.example.com", "/admin", "GET", nil, false, ReasonDefaultDeny, ""},
		{"blocklist via policy", ipBlocked, "example.com", "/", "GET", nil, false, ReasonRule, "baseline/blocklist"},
		{"geo block via policy", ipRU, "example.com", "/", "GET", nil, false, ReasonRule, "baseline#2"},
		{"allow always", ipOther, "example.com", "/", "GET", nil, true, ReasonRule, "#2"},
		{"api key", ipRU, "api.example.com", "/api/internal", "POST", key, true, ReasonRule, "key"},
		{"wrong key, read", ipRU, "api.example.com", "/api/x", "GET", http.Header{"X-Api-Key": {"k3"}}, true, ReasonRule, "read"},
		{"internal read denied", ipRU, "api.example.com", "/api/internal/x", "GET", nil, false, ReasonDefaultDeny, ""},
		{"write denied", ipRU, "api.example.com", "/api/x", "POST", nil, false, ReasonDefaultDeny, ""},
		{"region", ipAdmin, "geo.test", "/", "GET", nil, true, ReasonRule, "bavaria"},
		{"city", ipOther, "geo.test", "/", "GET", nil, true, ReasonRule, "vienna"},
		{"asn", ipBlocked, "geo.test", "/", "GET", nil, false, ReasonRule, "asn"},
		{"cidr v6", ipV6, "geo.test", "/", "GET", nil, true, ReasonRule, "cidr"},
		{"no geo data", ipRU, "geo.test", "/", "GET", nil, false, ReasonDefaultDeny, ""},
		{"exact", ipRU, "paths.test", "/login", "GET", nil, true, ReasonRule, "exact"},
		{"exact only", ipRU, "paths.test", "/login/x", "GET", nil, false, ReasonRule, "nokey"},
		{"regex", ipRU, "paths.test", "/u/42", "GET", nil, true, ReasonRule, "regex"},
		{"prefix header", ipRU, "paths.test", "/x", "GET", http.Header{"Authorization": {"Bearer t"}}, true, ReasonRule, "bearer"},
		{"regex header", ipRU, "paths.test", "/x", "GET", http.Header{"X-Id": {"zz", "abc"}}, true, ReasonRule, "re"},
		{"present", ipRU, "paths.test", "/x", "GET", http.Header{"X-Api-Key": {""}}, true, ReasonRule, "haskey"},
		// Backends read X_Api_Key as X-Api-Key: the matchers see both spellings.
		{"present as X_api_key", ipRU, "paths.test", "/x", "GET", http.Header{"X_api_key": {"k"}}, true, ReasonRule, "haskey"},
		{"regex on X_id", ipRU, "paths.test", "/x", "GET", http.Header{"X_id": {"abc"}}, true, ReasonRule, "re"},
		{"other header is no key", ipRU, "paths.test", "/x", "GET", http.Header{"X-Api-Kez": {"k"}}, false, ReasonRule, "nokey"},
		{"all", ipAdmin, "logic.test", "/", "GET", nil, true, ReasonRule, "both"},
		{"any country", ipOther, "logic.test", "/", "GET", nil, true, ReasonRule, "either"},
		{"any asn", ipBlocked, "logic.test", "/", "GET", nil, true, ReasonRule, "either"},
		{"none", ipRU, "logic.test", "/", "GET", nil, false, ReasonDefaultDeny, ""},
		{"public", ipRU, "x.test", "/public", "GET", nil, true, ReasonRule, "public"},
		{"default route denies", ipRU, "x.test", "/private", "GET", nil, false, ReasonDefaultDeny, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := eval(snap, tt.ip, tt.host, tt.path, tt.method, tt.header)
			assert.Equal(t, tt.allowed, d.Allowed)
			assert.Equal(t, tt.reason, d.Reason)
			if tt.rule == "" {
				assert.Nil(t, d.Rule)
				return
			}
			require.NotNil(t, d.Rule)
			assert.Equal(t, tt.rule, d.Rule.Name)
		})
	}
}

func TestEvaluate_NoRouteAndNamedRoute(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, `version: 1
trusted_proxies: [127.0.0.1]
geoip: {country: /c.mmdb}
routes:
  - {name: only, host: a.test, rules: [{allow: always}]}
`)
	d := eval(snap, ipAdmin, "b.test", "/", "GET", nil)
	assert.Equal(t, Decision{Reason: ReasonNoRoute, Country: pack("DE")}, d)
	d = snap.EvaluateRoute("only", &Request{IP: ipAdmin, Host: "b.test", Path: "/"})
	assert.True(t, d.Allowed)
	assert.Equal(t, "only", d.Route.Name)
	d = snap.EvaluateRoute("nope", &Request{IP: ipAdmin, Path: "/"})
	assert.False(t, d.Allowed)
	assert.Equal(t, ReasonUnknownRoute, d.Reason)
}

func TestEvaluate_Country(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	d := eval(snap, ipOther, "example.com", "/", "GET", nil)
	assert.Equal(t, "AT", util.UnpackCountry(d.Country))
	d = eval(snap, netip.MustParseAddr("10.0.0.1"), "example.com", "/", "GET", nil)
	assert.Zero(t, d.Country)
	assert.Equal(t, GeoInfo{Country: "DE", Region: "DE-BY", City: "munich"}, snap.Geo(ipAdmin))
	assert.Equal(t, GeoInfo{Country: "DE", ASN: 64496}, snap.Geo(ipBlocked))
}

func TestReasonAndAction(t *testing.T) {
	t.Parallel()
	names := map[Reason]string{}
	for r := range Reason(ReasonCount) {
		names[r] = r.String()
	}
	assert.Equal(t, "rule", names[ReasonRule])
	assert.Equal(t, "default_deny", names[ReasonDefaultDeny])
	assert.Equal(t, "untrusted_peer", names[ReasonUntrustedPeer])
	assert.Len(t, names, ReasonCount)
	assert.Equal(t, "allow", ActionAllow.String())
	assert.Equal(t, "deny", ActionDeny.String())
}

func TestCompile_MissingList(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`version: 1
trusted_proxies: [127.0.0.1]
lists: {a: [{file: a.txt}]}
routes: [{name: r, rules: [{allow: {list: a}}]}]
`), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	_, _, err = Compile(cfg, nil, testGeo())
	require.ErrorIs(t, err, ErrCompile)
	assert.ErrorContains(t, err, `list "a" is not loaded`)
}

func TestHelpers(t *testing.T) {
	t.Parallel()
	assert.True(t, hasPathPrefix("/admin", "/admin"))
	assert.True(t, hasPathPrefix("/admin/x", "/admin"))
	assert.False(t, hasPathPrefix("/administrator", "/admin"))
	assert.True(t, hasPathPrefix("/anything", "/"))
	assert.True(t, constantTimeEqual("abc", "abc"))
	assert.False(t, constantTimeEqual("abc", "abd"))
	assert.False(t, constantTimeEqual("abc", "ab"))
	assert.True(t, sameHeaderName("X_api_KEY", "X-Api-Key"))
	assert.False(t, sameHeaderName("X-Api-Kez", "X-Api-Key"))
	assert.False(t, sameHeaderName("X-Api-Ke", "X-Api-Key"))
	bits := setBit(nil, 130)
	assert.True(t, hasBit(bits, 130))
	assert.False(t, hasBit(bits, 129))
	assert.False(t, hasBit(bits, 1000))
}

func pack(code string) uint16 {
	c, _ := util.PackCountry(code)
	return c
}

// TestEvaluate_NoAllocations guards the hot path: no matcher may allocate.
func TestEvaluate_NoAllocations(t *testing.T) {
	snap, _ := compile(t, policyYAML)
	requests := []*Request{
		{IP: ipAdmin, Host: "admin.example.com", Path: "/admin", Method: "GET"},
		{IP: ipRU, Host: "example.com", Path: "/", Method: "GET"},
		{
			IP: ipRU, Host: "api.example.com", Path: "/api/x", Method: "POST",
			Header: http.Header{"X-Api-Key": {"k3"}},
		},
		{IP: ipOther, Host: "geo.test", Path: "/", Method: "GET"},
		{IP: ipRU, Host: "paths.test", Path: "/u/42", Method: "GET"},
		{
			IP: ipRU, Host: "paths.test", Path: "/x", Method: "GET",
			Header: http.Header{"X-Id": {"abc"}, "Authorization": {"Basic x"}},
		},
		{
			IP: ipRU, Host: "paths.test", Path: "/x", Method: "GET",
			Header: http.Header{"X_id": {"zz"}, "X_api_key": {"k"}, "Accept": {"*/*"}},
		},
		{IP: ipBlocked, Host: "logic.test", Path: "/", Method: "GET"},
		{IP: ipRU, Host: "a.b.c.unknown.test", Path: "/private", Method: "GET"},
	}
	for _, r := range requests {
		allocs := testing.AllocsPerRun(100, func() { snap.Evaluate(r) })
		assert.Zero(t, allocs, "%s%s", r.Host, r.Path)
	}
	allocs := testing.AllocsPerRun(100, func() { snap.EvaluateRoute("geo", requests[3]) })
	assert.Zero(t, allocs)
}
