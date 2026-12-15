package metrics

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

type noGeo struct{}

func (noGeo) Country(netip.Addr) (uint16, bool)            { return 0, false }
func (noGeo) HasCountry() bool                             { return false }
func (noGeo) Location(netip.Addr) (uint32, bool)           { return 0, false }
func (noGeo) LocationCount() int                           { return 0 }
func (noGeo) LocationInfo(uint32) (uint16, string, string) { return 0, "", "" }
func (noGeo) ASN(netip.Addr) (uint32, bool)                { return 0, false }
func (noGeo) Continent(netip.Addr) (uint8, bool)           { return 0, false }
func (noGeo) ASNOrg(uint32) string                         { return "" }
func (noGeo) ASNsOfOrg(string) []uint32                    { return nil }

func snapshot(t *testing.T, policies string) *policy.Snapshot {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 1\ntrusted_proxies: [::1]\npolicies:\n"+
		policies), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	s, _, err := policy.Compile(cfg, map[string]*bart.Lite{}, policy.Deps{Geo: noGeo{}, Clock: clocktest.New(time.Unix(0, 0))})
	require.NoError(t, err)
	return s
}

func newMetrics(t *testing.T) (*Metrics, *clocktest.Clock) {
	t.Helper()
	clock := clocktest.New(time.Unix(1_700_000_000, 0))
	m, err := New(BuildInfo{Version: "v1.2.3", Commit: "abc", GoVersion: "go1.27.4"}, clock)
	require.NoError(t, err)
	return m, clock
}

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	require.Equal(t, http.StatusOK, w.Code)
	return w.Body.String()
}

func TestRecorder(t *testing.T) {
	t.Parallel()
	m, clock := newMetrics(t)
	s := snapshot(t, `  a: [{name: ok, allow: always}]
  b: [{deny: always}]
`)
	r := m.Bind(s, true)
	de, _ := util.PackCountry("DE")
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	r.Decision("verify", s.Evaluate("a", &policy.Request{IP: v4}), v4, time.Millisecond)
	d := s.Evaluate("b", &policy.Request{IP: v6})
	d.Country = de
	r.Decision("verify", d, v6, time.Millisecond)
	r.Decision("check", policy.Decision{Reason: policy.ReasonUntrustedPeer}, netip.Addr{}, 0)
	r.Decision("decide", policy.Decision{Reason: policy.ReasonBadRequest}, netip.Addr{}, 0)

	req := m.requestVec.WithLabelValues
	assert.InDelta(t, 1, testutil.ToFloat64(req("verify", "allow", "rule", "4")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(req("verify", "deny", "rule", "6")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(req("check", "deny", "untrusted_peer", "none")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(req("decide", "deny", "bad_request", "none")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.policyVec.WithLabelValues("a", "allow")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.ruleVec.WithLabelValues("b", "#1", "deny")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.countries.vec.WithLabelValues("DE", "deny")), 0)
	assert.InDelta(t, 2, testutil.ToFloat64(m.countries.vec.WithLabelValues("unknown", "deny")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.countries.vec.WithLabelValues("unknown", "allow")), 0)

	clock.After(90 * time.Second)
	out := scrape(t, m)
	for _, want := range []string{
		`gatekeeper_build_info{commit="abc",go_version="go1.27.4",version="v1.2.3"} 1`,
		"gatekeeper_uptime_seconds 90",
		`gatekeeper_requests_total{decision="allow",endpoint="verify",ip_version="4",reason="rule"} 1`,
		`gatekeeper_rule_matches_total{action="allow",policy="a",rule="ok"} 1`,
		`gatekeeper_request_duration_seconds_count{endpoint="verify"} 2`,
		"go_goroutines",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, `country="AT"`, "only seen countries appear")
	assert.NotContains(t, out, `reason="untrusted_peer",endpoint="verify"`)
	assert.Equal(t, 4, strings.Count(out, "gatekeeper_requests_total{"), "only used series")
}

func TestBind_DeletesRemovedSeries(t *testing.T) {
	t.Parallel()
	m, _ := newMetrics(t)
	old := snapshot(t, "  gone: [{name: x, allow: always}]\n")
	r := m.Bind(old, false)
	r.Decision("verify", old.Evaluate("gone", &policy.Request{}), netip.Addr{}, 0)
	assert.Contains(t, scrape(t, m), `policy="gone"`)

	next := snapshot(t, "  kept: [{allow: always}]\n")
	m.Bind(next, false)
	out := scrape(t, m)
	assert.NotContains(t, out, `policy="gone"`)
	assert.NotContains(t, out, "requests_by_country_total{")
}

func TestStateAndReload(t *testing.T) {
	t.Parallel()
	m, clock := newMetrics(t)
	m.SetState(State{
		Rules: 7, Policies: 3,
		Lists: []ListState{{Name: "blocklist", Entries4: 10, Entries6: 2, Sources: []SourceState{
			{Location: "https://feed/x", Up: true, LastSuccess: clock.Now(), Errors: 4},
			{Location: "/lists/b.txt"},
		}}},
		GeoIP: []GeoState{{Database: "city", Networks: 100, BuildTime: time.Unix(1_600_000_000, 0)}},
	})
	m.Reload("config", true)
	m.Reload("list", false)
	m.RestartRequired(true)
	out := scrape(t, m)
	for _, want := range []string{
		"gatekeeper_rules 7", "gatekeeper_policies 3", "gatekeeper_lists 1",
		`gatekeeper_list_entries{family="ipv4",list="blocklist"} 10`,
		`gatekeeper_list_entries{family="ipv6",list="blocklist"} 2`,
		`gatekeeper_list_source_up{list="blocklist",source="https://feed/x"} 1`,
		`gatekeeper_list_source_up{list="blocklist",source="/lists/b.txt"} 0`,
		`gatekeeper_list_source_errors_total{list="blocklist",source="https://feed/x"} 4`,
		`gatekeeper_list_source_last_success_timestamp_seconds{list="blocklist",source="https://feed/x"} 1.7e+09`,
		`gatekeeper_geoip_networks{database="city"} 100`,
		`gatekeeper_geoip_build_timestamp_seconds{database="city"} 1.6e+09`,
		`gatekeeper_reloads_total{result="success",trigger="config"} 1`,
		`gatekeeper_reloads_total{result="failure",trigger="list"} 1`,
		"gatekeeper_last_reload_successful 0",
		"gatekeeper_last_reload_success_timestamp_seconds 1.7e+09",
		"gatekeeper_restart_required 1",
	} {
		assert.Contains(t, out, want)
	}
	assert.Equal(t, 1, strings.Count(out, "gatekeeper_list_source_last_success_timestamp_seconds{"))
	m.RestartRequired(false)
	assert.Contains(t, scrape(t, m), "gatekeeper_restart_required 0")
}

func TestNew_MissingClock(t *testing.T) {
	t.Parallel()
	_, err := New(BuildInfo{}, nil)
	require.ErrorIs(t, err, ErrMissingDependency)
}

func BenchmarkDecision(b *testing.B) {
	clock := clocktest.New(time.Now())
	m, err := New(BuildInfo{}, clock)
	if err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(b.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(
		"version: 1\ntrusted_proxies: [::1]\npolicies: {a: [{allow: always}]}\n"),
		0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(path, func(string) string { return "" })
	if err != nil {
		b.Fatal(err)
	}
	s, _, err := policy.Compile(cfg, nil, policy.Deps{Geo: noGeo{}, Clock: clocktest.New(time.Unix(0, 0))})
	if err != nil {
		b.Fatal(err)
	}
	r := m.Bind(s, true)
	ip := netip.MustParseAddr("192.0.2.1")
	d := s.Evaluate("a", &policy.Request{IP: ip})
	d.Country, _ = util.PackCountry("DE")
	b.ReportAllocs()
	for b.Loop() {
		r.Decision("verify", d, ip, time.Microsecond)
	}
}

// Two sources that look alike after redaction (URLs differing in the query) must not
// break the whole /metrics page.
func TestState_SameSourceLocation(t *testing.T) {
	t.Parallel()
	m, _ := newMetrics(t)
	m.SetState(State{Lists: []ListState{{Name: "l", Sources: []SourceState{
		{Location: "https://h/p", Up: true, Errors: 1},
		{Location: "https://h/p", Up: false, Errors: 2},
	}}}})
	out := scrape(t, m)
	assert.Contains(t, out, `gatekeeper_list_source_up{list="l",source="https://h/p"} 0`)
	assert.Contains(t, out, `gatekeeper_list_source_errors_total{list="l",source="https://h/p"} 3`)
}
