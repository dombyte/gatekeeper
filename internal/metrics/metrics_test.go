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

func snapshot(t *testing.T, routes string) *policy.Snapshot {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: 1\ntrusted_proxies: [::1]\nroutes:\n"+
		routes), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	s, _, err := policy.Compile(cfg, map[string]*bart.Lite{}, noGeo{})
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
	s := snapshot(t, `  - {name: a, host: a.test, rules: [{name: ok, allow: always}]}
  - {name: b, host: b.test, rules: [{deny: {method: [POST]}}]}
`)
	r := m.Bind(s, true)
	de, _ := util.PackCountry("DE")
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	r.Decision("verify", s.Evaluate(&policy.Request{IP: v4, Host: "a.test", Path: "/"}), v4,
		time.Millisecond)
	d := s.Evaluate(&policy.Request{IP: v6, Host: "b.test", Path: "/", Method: "POST"})
	d.Country = de
	r.Decision("verify_route", d, v6, time.Millisecond)
	r.Decision("check", policy.Decision{Reason: policy.ReasonUntrustedPeer}, netip.Addr{}, 0)

	req := m.requestVec.WithLabelValues
	assert.InDelta(t, 1, testutil.ToFloat64(req("verify", "allow", "rule", "4")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(req("verify_route", "deny", "rule", "6")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(req("check", "deny", "untrusted_peer", "none")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.routeVec.WithLabelValues("a", "allow")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.ruleVec.WithLabelValues("b", "#1", "deny")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.countries.vec.WithLabelValues("DE", "deny")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.countries.vec.WithLabelValues("unknown", "deny")), 0)
	assert.InDelta(t, 1, testutil.ToFloat64(m.countries.vec.WithLabelValues("unknown", "allow")), 0)

	clock.After(90 * time.Second)
	out := scrape(t, m)
	for _, want := range []string{
		`gatekeeper_build_info{commit="abc",go_version="go1.27.4",version="v1.2.3"} 1`,
		"gatekeeper_uptime_seconds 90",
		`gatekeeper_requests_total{decision="allow",endpoint="verify",ip_version="4",reason="rule"} 1`,
		`gatekeeper_rule_matches_total{action="allow",route="a",rule="ok"} 1`,
		`gatekeeper_request_duration_seconds_count{endpoint="verify"} 1`,
		"go_goroutines",
	} {
		assert.Contains(t, out, want)
	}
	assert.NotContains(t, out, `country="AT"`, "only seen countries appear")
	assert.NotContains(t, out, `reason="untrusted_peer",endpoint="verify"`)
	assert.Equal(t, 3, strings.Count(out, "gatekeeper_requests_total{"), "only used series")
}

func TestBind_DeletesRemovedSeries(t *testing.T) {
	t.Parallel()
	m, _ := newMetrics(t)
	old := snapshot(t, "  - {name: gone, rules: [{name: x, allow: always}]}\n")
	r := m.Bind(old, false)
	r.Decision("verify", old.Evaluate(&policy.Request{Path: "/"}), netip.Addr{}, 0)
	assert.Contains(t, scrape(t, m), `route="gone"`)

	next := snapshot(t, "  - {name: kept, rules: [{allow: always}]}\n")
	m.Bind(next, false)
	out := scrape(t, m)
	assert.NotContains(t, out, `route="gone"`)
	assert.NotContains(t, out, "requests_by_country_total{")
}

func TestStateAndReload(t *testing.T) {
	t.Parallel()
	m, clock := newMetrics(t)
	m.SetState(State{
		Routes: 3, Rules: 7, Policies: 1,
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
		"gatekeeper_routes 3", "gatekeeper_rules 7", "gatekeeper_policies 1", "gatekeeper_lists 1",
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
		"version: 1\ntrusted_proxies: [::1]\nroutes: [{name: a, rules: [{allow: always}]}]\n"),
		0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(path, func(string) string { return "" })
	if err != nil {
		b.Fatal(err)
	}
	s, _, err := policy.Compile(cfg, nil, noGeo{})
	if err != nil {
		b.Fatal(err)
	}
	r := m.Bind(s, true)
	ip := netip.MustParseAddr("192.0.2.1")
	d := s.Evaluate(&policy.Request{IP: ip, Path: "/"})
	d.Country, _ = util.PackCountry("DE")
	b.ReportAllocs()
	for b.Loop() {
		r.Decision("verify", d, ip, time.Microsecond)
	}
}
