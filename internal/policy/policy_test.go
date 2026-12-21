package policy

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/util"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

// fakeGeo is a GeoLookup backed by maps.
type fakeGeo struct {
	countries  map[netip.Addr]string
	continents map[netip.Addr]string
	locations  map[netip.Addr]uint32
	infos      []struct{ country, region, city string }
	asns       map[netip.Addr]uint32
	orgs       map[uint32]string
}

func (g *fakeGeo) Country(ip netip.Addr) (uint16, bool) {
	c, ok := g.countries[ip]
	if !ok {
		return 0, false
	}
	return util.PackCountry(c)
}

func (g *fakeGeo) Continent(ip netip.Addr) (uint8, bool) {
	c, ok := g.continents[ip]
	if !ok {
		return 0, false
	}
	return util.PackContinent(c)
}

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
func (g *fakeGeo) ASNOrg(asn uint32) string { return g.orgs[asn] }
func (g *fakeGeo) ASNsOfOrg(name string) []uint32 {
	var out []uint32
	for n, org := range g.orgs {
		if strings.EqualFold(org, name) {
			out = append(out, n)
		}
	}
	return out
}

var (
	ipAdmin   = netip.MustParseAddr("192.0.2.10")
	ipBlocked = netip.MustParseAddr("198.51.100.66")
	ipOther   = netip.MustParseAddr("203.0.113.5")
	ipRU      = netip.MustParseAddr("203.0.113.77")
	ipV6      = netip.MustParseAddr("2001:db8::1")
	ipHost    = netip.MustParseAddr("203.0.113.200")
)

func testGeo() *fakeGeo {
	return &fakeGeo{
		countries: map[netip.Addr]string{
			ipAdmin: "DE", ipBlocked: "DE", ipOther: "AT", ipRU: "RU", ipV6: "CH",
		},
		continents: map[netip.Addr]string{ipAdmin: "EU", ipRU: "EU", ipV6: "EU", ipHost: "NA"},
		locations:  map[netip.Addr]uint32{ipAdmin: 0, ipOther: 1},
		infos: []struct{ country, region, city string }{
			{"DE", "DE-BY", "munich"}, {"AT", "AT-9", "vienna"},
		},
		asns: map[netip.Addr]uint32{ipBlocked: 64496, ipHost: 64511},
		orgs: map[uint32]string{64511: "Example Hosting GmbH", 64512: "Example Hosting GmbH"},
	}
}

// testNow is a Monday, 10:00 in Berlin.
var testNow = time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)

// at returns a time in Berlin.
func at(t testing.TB, value string) time.Time {
	t.Helper()
	berlin, err := time.LoadLocation("Europe/Berlin")
	require.NoError(t, err)
	v, err := time.ParseInLocation("2006-01-02 15:04", value, berlin)
	require.NoError(t, err)
	return v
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
  admin:
    - {name: admins, allow: {list: admins}}
  shop:
    - use: baseline
    - allow: always
  api:
    - name: key
      allow: {header: {X-Api-Key: {equals: [k1, k2]}}}
  geo:
    - {name: bavaria, allow: {region: [DE-BY]}}
    - {name: vienna, allow: {city: [Vienna, Atlantis]}}
    - {name: asn, deny: {asn: [64496]}}
    - {name: cidr, allow: {cidr: ["2001:db8::/32"]}}
  headers:
    - {name: bearer, allow: {header: {Authorization: {prefix: ["Bearer "]}}}}
    - {name: re, allow: {header: {X-Id: {regex: '^[a-f]+$'}}}}
    - {name: dn, allow: {header: {X-Client-Dn: {suffix: [",O=Example", ",O=Other"]}}}}
    - {name: curl, deny: {header: {User-Agent: {contains: [curl/, Wget]}}}}
    - {name: nokey, deny: {header: {X-Api-Key: absent}}}
    - {name: haskey, allow: {header: {X-Api-Key: present}}}
  logic:
    - name: both
      allow: {all: [{list: admins}, {country: [DE]}]}
    - name: either
      allow: {any: [{country: [AT]}, {asn: [64496]}]}
  places:
    - {name: hoster, deny: {asn_org: [example hosting gmbh, Nowhere Inc]}}
    - {name: europe, allow: {continent: [EU, AF]}}
  office:
    - name: hours
      allow:
        time: {zone: Europe/Berlin, weekdays: [mon-fri], hours: [08:00-12:00, 13:00-18:00]}
    - {name: night, allow: {time: {hours: ["22:00-06:00"]}}}
    - {name: weekend, deny: {time: {zone: Europe/Berlin, weekdays: [sat-sun]}}}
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
	}, testDeps())
	require.NoError(t, err)
	return snap, warnings
}

func testDeps() Deps { return Deps{Geo: testGeo(), Clock: clocktest.New(testNow)} }

func eval(s *Snapshot, policy string, ip netip.Addr, h http.Header) Decision {
	return s.Evaluate(policy, &Request{IP: ip, Header: h})
}

func TestCompile_Warnings(t *testing.T) {
	t.Parallel()
	snap, warnings := compile(t, policyYAML)
	assert.Equal(t, []string{
		`city "Atlantis" is not in the GeoIP city database`,
		`asn_org "Nowhere Inc" is not in the GeoIP ASN database`,
	}, warnings)
	assert.Len(t, snap.Policies(), 9)
	assert.Equal(t, 24, snap.RuleCount(), "baseline once on its own and once in shop")
	names := make([]string, 0, len(snap.Policies()))
	for _, p := range snap.Policies() {
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{
		"admin", "api", "baseline", "geo", "headers", "logic", "office", "places", "shop",
	}, names, "name order")
}

func TestEvaluate_Rules(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	key := http.Header{"X-Api-Key": {"k2"}}
	tests := []struct {
		name    string
		policy  string
		ip      netip.Addr
		header  http.Header
		allowed bool
		reason  Reason
		rule    string
	}{
		{"admin despite blocklist", "admin", ipAdmin, nil, true, ReasonRule, "admins"},
		{"not admin: default deny", "admin", ipOther, nil, false, ReasonDefaultDeny, ""},
		{"blocklist via policy", "shop", ipBlocked, nil, false, ReasonRule, "baseline/blocklist"},
		{"geo block via policy", "shop", ipRU, nil, false, ReasonRule, "baseline#2"},
		{"allow always", "shop", ipOther, nil, true, ReasonRule, "#2"},
		{"api key", "api", ipRU, key, true, ReasonRule, "key"},
		{"wrong key", "api", ipRU, http.Header{"X-Api-Key": {"k3"}}, false, ReasonDefaultDeny, ""},
		{"region", "geo", ipAdmin, nil, true, ReasonRule, "bavaria"},
		{"city", "geo", ipOther, nil, true, ReasonRule, "vienna"},
		{"asn", "geo", ipBlocked, nil, false, ReasonRule, "asn"},
		{"cidr v6", "geo", ipV6, nil, true, ReasonRule, "cidr"},
		{"no geo data", "geo", ipRU, nil, false, ReasonDefaultDeny, ""},
		{"prefix header", "headers", ipRU, http.Header{"Authorization": {"Bearer t"}}, true, ReasonRule, "bearer"},
		{"regex header", "headers", ipRU, http.Header{"X-Id": {"zz", "abc"}}, true, ReasonRule, "re"},
		{"absent", "headers", ipRU, nil, false, ReasonRule, "nokey"},
		{"present", "headers", ipRU, http.Header{"X-Api-Key": {""}}, true, ReasonRule, "haskey"},
		// Another spelling never widens an allow: the client could add it next to the
		// header the proxy set.
		{"allow present ignores X_api_key", "headers", ipRU, http.Header{"X_api_key": {"k"}}, false, ReasonRule, "nokey"},
		{"allow regex ignores X_id", "headers", ipRU, http.Header{"X_id": {"abc"}}, false, ReasonRule, "nokey"},
		{"deny sees User_agent", "headers", ipRU, http.Header{"User_agent": {"curl/8"}}, false, ReasonRule, "curl"},
		{"other header is no key", "headers", ipRU, http.Header{"X-Api-Kez": {"k"}}, false, ReasonRule, "nokey"},
		{"suffix", "headers", ipRU, http.Header{"X-Client-Dn": {"CN=a,O=Other"}}, true, ReasonRule, "dn"},
		{"allow suffix ignores X_client_dn", "headers", ipRU, http.Header{"X_client_dn": {"CN=a,O=Example"}}, false, ReasonRule, "nokey"},
		{"no suffix", "headers", ipRU, http.Header{"X-Client-Dn": {"CN=a,O=Example,C=DE"}}, false, ReasonRule, "nokey"},
		{"contains", "headers", ipRU, http.Header{"User-Agent": {"Mozilla", "x curl/8.1"}}, false, ReasonRule, "curl"},
		{"contains is case-sensitive", "headers", ipRU, http.Header{"User-Agent": {"wget"}}, false, ReasonRule, "nokey"},
		{"asn_org", "places", ipHost, nil, false, ReasonRule, "hoster"},
		{"continent", "places", ipRU, nil, true, ReasonRule, "europe"},
		{"continent v6", "places", ipV6, nil, true, ReasonRule, "europe"},
		{"no continent", "places", ipOther, nil, false, ReasonDefaultDeny, ""},
		{"all", "logic", ipAdmin, nil, true, ReasonRule, "both"},
		{"any country", "logic", ipOther, nil, true, ReasonRule, "either"},
		{"any asn", "logic", ipBlocked, nil, true, ReasonRule, "either"},
		{"none", "logic", ipRU, nil, false, ReasonDefaultDeny, ""},
		// A building block is callable on its own; its rules have no prefix then.
		{"baseline itself: blocklist", "baseline", ipBlocked, nil, false, ReasonRule, "blocklist"},
		{"baseline itself: geo", "baseline", ipRU, nil, false, ReasonRule, "#2"},
		{"baseline itself: passes", "baseline", ipOther, nil, false, ReasonDefaultDeny, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := eval(snap, tt.policy, tt.ip, tt.header)
			assert.Equal(t, tt.allowed, d.Allowed)
			assert.Equal(t, tt.reason, d.Reason)
			require.NotNil(t, d.Policy)
			assert.Equal(t, tt.policy, d.Policy.Name)
			if tt.rule == "" {
				assert.Nil(t, d.Rule)
				return
			}
			require.NotNil(t, d.Rule)
			assert.Equal(t, tt.rule, d.Rule.Name)
		})
	}
}

func TestEvaluate_UnknownPolicy(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, `version: 1
trusted_proxies: [127.0.0.1]
geoip: {country: /c.mmdb}
policies:
  base: [{name: open, allow: always}]
  only: [{use: base}]
`)
	d := eval(snap, "only", ipAdmin, nil)
	assert.True(t, d.Allowed)
	assert.Equal(t, "only", d.Policy.Name)
	assert.Equal(t, "base/open", d.Rule.Name)
	// Only policy names are callable, not the names of their rules.
	for _, name := range []string{"nope", "", "ONLY", "base/open", "only/base"} {
		d = eval(snap, name, ipAdmin, nil)
		assert.Equal(t, Decision{Reason: ReasonUnknownPolicy, Country: pack("DE")}, d, name)
	}
}

func TestCompile_NestedUse(t *testing.T) {
	t.Parallel()
	snap, warnings := compile(t, `version: 1
trusted_proxies: [127.0.0.1]
geoip: {city: /x.mmdb}
policies:
  a: [{use: b}, {name: last, deny: always}]
  b: [{use: c}, {allow: {city: [Atlantis]}}]
  c: [{name: first, deny: {cidr: [10.0.0.0/8]}}]
`)
	var a *Policy
	for _, p := range snap.Policies() {
		if p.Name == "a" {
			a = p
		}
	}
	require.NotNil(t, a)
	names := make([]string, 0, len(a.Rules))
	for _, r := range a.Rules {
		names = append(names, r.Name)
	}
	assert.Equal(t, []string{"c/first", "b#2", "last"}, names)
	assert.Len(t, warnings, 1, "a warning of a policy used twice is reported once")
}

func TestEvaluate_Time(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	tests := []struct {
		at      string // Berlin
		allowed bool
		rule    string
	}{
		{"2026-11-16 08:00", true, "hours"}, // Monday, start included
		{"2026-11-16 11:59", true, "hours"},
		{"2026-11-16 12:00", false, ""}, // end excluded, lunch break
		{"2026-11-16 17:59", true, "hours"},
		{"2026-11-16 18:00", false, ""},
		{"2026-11-20 09:00", true, "hours"},    // Friday
		{"2026-11-21 09:00", false, "weekend"}, // Saturday
		{"2026-11-22 23:59", true, "night"},    // Sunday night: night before weekend
		// The night rule is in UTC: 22:00 UTC is 23:00 in Berlin in winter.
		{"2026-11-17 22:30", false, ""},
		{"2026-11-17 23:00", true, "night"},
		{"2026-11-18 06:59", true, "night"},
		{"2026-11-18 07:00", false, ""},
		// Summer time: 09:00 in Berlin is 07:00 UTC.
		{"2026-07-01 09:00", true, "hours"},
		{"2026-07-01 07:30", true, "night"}, // 05:30 UTC
	}
	for _, tt := range tests {
		t.Run(tt.at, func(t *testing.T) {
			t.Parallel()
			d := snap.Evaluate("office", &Request{IP: ipOther, Time: at(t, tt.at)})
			assert.Equal(t, tt.allowed, d.Allowed)
			if tt.rule == "" {
				assert.Nil(t, d.Rule)
				return
			}
			require.NotNil(t, d.Rule)
			assert.Equal(t, tt.rule, d.Rule.Name)
		})
	}
	// Without a time the clock decides: Monday, 10:00 in Berlin.
	d := eval(snap, "office", ipOther, nil)
	require.NotNil(t, d.Rule)
	assert.Equal(t, "hours", d.Rule.Name)
}

func TestCompile_MissingDependency(t *testing.T) {
	t.Parallel()
	cfg := &config.Config{}
	_, _, err := Compile(cfg, nil, Deps{Geo: testGeo()})
	require.ErrorIs(t, err, ErrMissingDependency)
	assert.ErrorContains(t, err, "Clock")
	_, _, err = Compile(cfg, nil, Deps{Clock: clocktest.New(testNow)})
	require.ErrorIs(t, err, ErrMissingDependency)
	assert.ErrorContains(t, err, "Geo")
}

func TestEvaluate_Country(t *testing.T) {
	t.Parallel()
	snap, _ := compile(t, policyYAML)
	d := eval(snap, "shop", ipOther, nil)
	assert.Equal(t, "AT", util.UnpackCountry(d.Country))
	d = eval(snap, "shop", netip.MustParseAddr("10.0.0.1"), nil)
	assert.Zero(t, d.Country)
	assert.Equal(t, GeoInfo{Continent: "EU", Country: "DE", Region: "DE-BY", City: "munich"},
		snap.Geo(ipAdmin))
	assert.Equal(t, GeoInfo{Continent: "NA", ASN: 64511, ASNOrg: "Example Hosting GmbH"},
		snap.Geo(ipHost))
	assert.Equal(t, GeoInfo{Country: "DE", ASN: 64496}, snap.Geo(ipBlocked))
}

// Other spellings of a header ('_' for '-') count only where that makes the decision
// stricter: the action, every `not` and `absent` each turn that around.
func TestEvaluate_HeaderSpellings(t *testing.T) {
	t.Parallel()
	const deny, allow = false, true
	forged := http.Header{"X-V": {"NONE"}, "X_v": {"OK"}}
	underscore := http.Header{"X_v": {"OK"}}
	tests := []struct {
		name   string
		rule   string
		header http.Header
		want   bool // allowed; a second rule decides the opposite of the first
	}{
		{"allow equals", "allow: {header: {X-V: {equals: OK}}}", forged, deny},
		{"deny equals", "deny: {header: {X-V: {equals: OK}}}", forged, deny},
		{"allow not equals", "allow: {not: {header: {X-V: {equals: OK}}}}", forged, deny},
		{"deny not equals", "deny: {not: {header: {X-V: {equals: OK}}}}", forged, deny},
		{"deny not not equals", "deny: {not: {not: {header: {X-V: {equals: OK}}}}}", forged, deny},
		{"allow present", "allow: {header: {X-V: present}}", underscore, deny},
		{"deny present", "deny: {header: {X-V: present}}", underscore, deny},
		{"allow absent", "allow: {header: {X-V: absent}}", underscore, deny},
		{"deny absent", "deny: {header: {X-V: absent}}", underscore, deny},
		{"allow not absent", "allow: {not: {header: {X-V: absent}}}", underscore, deny},
		{"deny not absent", "deny: {not: {header: {X-V: absent}}}", underscore, deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			other := "allow"
			if strings.HasPrefix(tt.rule, "allow") {
				other = "deny"
			}
			snap, _ := compile(t, "version: 1\ntrusted_proxies: [127.0.0.1]\n"+
				"policies:\n  p:\n    - "+tt.rule+"\n    - "+other+": always\n")
			assert.Equal(t, tt.want, eval(snap, "p", ipOther, tt.header).Allowed)
		})
	}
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
policies: {r: [{allow: {list: a}}]}
`), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	_, _, err = Compile(cfg, nil, testDeps())
	require.ErrorIs(t, err, ErrCompile)
	assert.ErrorContains(t, err, `list "a" is not loaded`)
}

func TestHelpers(t *testing.T) {
	t.Parallel()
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
	requests := []struct {
		policy string
		req    *Request
	}{
		{"admin", &Request{IP: ipAdmin}},
		{"shop", &Request{IP: ipRU}},
		{"api", &Request{IP: ipRU, Header: http.Header{"X-Api-Key": {"k3"}}}},
		{"geo", &Request{IP: ipOther}},
		{"headers", &Request{
			IP: ipRU, Header: http.Header{"X-Id": {"abc"}, "Authorization": {"Basic x"}},
		}},
		{"headers", &Request{
			IP: ipRU, Header: http.Header{"X_id": {"zz"}, "X_api_key": {"k"}, "Accept": {"*/*"}},
		}},
		{"logic", &Request{IP: ipBlocked}},
		{"headers", &Request{
			IP: ipRU, Header: http.Header{"X-Client-Dn": {"CN=a,O=x"}, "User-Agent": {"Wget"}},
		}},
		{"unknown", &Request{IP: ipRU}},
		{"baseline", &Request{IP: ipOther}},
		{"places", &Request{IP: ipRU}},
		{"places", &Request{IP: ipOther}},
		{"office", &Request{IP: ipOther}}, // from the clock
		{"office", &Request{IP: ipOther, Time: at(t, "2026-11-21 23:30")}},
		{"office", &Request{IP: ipOther, Time: at(t, "2026-11-18 12:30")}},
	}
	for _, r := range requests {
		allocs := testing.AllocsPerRun(100, func() { snap.Evaluate(r.policy, r.req) })
		assert.Zero(t, allocs, r.policy)
	}
}
