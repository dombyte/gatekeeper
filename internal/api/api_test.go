package api_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/api/mocks"
	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

// noGeo is a policy.GeoLookup without data.
type noGeo struct{}

func (noGeo) Country(netip.Addr) (uint16, bool)            { return 0, false }
func (noGeo) Location(netip.Addr) (uint32, bool)           { return 0, false }
func (noGeo) LocationCount() int                           { return 0 }
func (noGeo) LocationInfo(uint32) (uint16, string, string) { return 0, "", "" }
func (noGeo) ASN(netip.Addr) (uint32, bool)                { return 0, false }
func (noGeo) Continent(netip.Addr) (uint8, bool)           { return 0, false }
func (noGeo) ASNOrg(uint32) string                         { return "" }
func (noGeo) ASNsOfOrg(string) []uint32                    { return nil }

// recorder collects recorded decisions.
type recorder struct {
	mu        sync.Mutex
	decisions []policy.Decision
	endpoints []string
}

func (r *recorder) Decision(endpoint string, d policy.Decision, _ netip.Addr, _ time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decisions = append(r.decisions, d)
	r.endpoints = append(r.endpoints, endpoint)
}

func (r *recorder) last() (string, policy.Decision) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.endpoints[len(r.endpoints)-1], r.decisions[len(r.decisions)-1]
}

// staticState is a api.StateSource with a fixed state.
type staticState struct{ st *api.State }

func (s staticState) Current() *api.State { return s.st }

const testPolicy = `version: 1
trusted_proxies: [127.0.0.1]
lists: {admins: [{file: a.txt}]}
policies:
  admin: [{name: admins, allow: {list: admins}}]
  open: [{name: all, allow: always}]
  office: [{name: day, allow: {time: {hours: ["08:00-18:00"]}}}]
  nodebug: [{name: debug, deny: {header: {X-Debug: present}}}, {name: rest, allow: always}]
  role: [{name: guest, deny: {header: {X-Role: {equals: guest}}}}, {name: rest, allow: always}]
`

func testState(t testing.TB, rec api.Recorder) *api.State {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(testPolicy), 0o600))
	cfg, err := config.Load(path, func(string) string { return "" })
	require.NoError(t, err)
	admins := new(bart.Lite)
	admins.Insert(netip.MustParsePrefix("192.0.2.0/24"))
	// The clock stands at 1970-01-01 00:00 UTC: outside the office hours.
	snap, _, err := policy.Compile(cfg, map[string]*bart.Lite{"admins": admins},
		policy.Deps{Geo: noGeo{}, Clock: clocktest.New(time.Unix(0, 0).UTC())})
	require.NoError(t, err)
	trusted := new(bart.Lite)
	trusted.Insert(netip.MustParsePrefix("127.0.0.1/32"))
	trusted.Insert(netip.MustParsePrefix("10.0.0.0/8"))
	return &api.State{
		Policy: snap, TrustedProxies: trusted, ClientIPHeader: "X-Forwarded-For",
		AllowStatus: http.StatusOK, DenyStatus: http.StatusForbidden,
		LogIP: api.IPFull, LogDecisions: api.LogAll, Recorder: rec,
	}
}

func newPublicHandler(t testing.TB, st *api.State, log *bytes.Buffer) (*api.Public, *atomic.Bool) {
	t.Helper()
	logger := zerolog.Nop()
	if log != nil {
		logger = zerolog.New(log)
	}
	stopping := &atomic.Bool{}
	p, err := api.NewPublic(api.PublicDeps{
		State: staticState{st}, Clock: clocktest.New(time.Now()),
		Log: logger,
	}, stopping)
	require.NoError(t, err)
	return p, stopping
}

// forwarded builds a /verify/<policy> request from the proxy at peer.
func forwarded(target, peer string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	r.RemoteAddr = peer
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func fwd(ip string) map[string]string {
	return map[string]string{"X-Forwarded-For": ip}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		target  string
		peer    string
		headers map[string]string
		status  int
		reason  policy.Reason
		rule    string
	}{
		{"admin", "/verify/admin", "127.0.0.1:1", fwd("192.0.2.5"), 200, policy.ReasonRule, "admins"},
		{
			"not admin", "/verify/admin", "127.0.0.1:1", fwd("198.51.100.1"),
			403, policy.ReasonDefaultDeny, "",
		},
		{
			"spoofed xff", "/verify/admin", "127.0.0.1:1", fwd("192.0.2.5, 198.51.100.1"),
			403, policy.ReasonDefaultDeny, "",
		},
		{
			// The proxy saw only another proxy (a CDN): never decide as the proxy.
			"only proxies in xff", "/verify/open", "127.0.0.1:1", fwd("10.0.0.7, 127.0.0.1"),
			403, policy.ReasonBadRequest, "",
		},
		{
			// Host, URI and method of the original request play no part: the policy is
			// named by the proxy, so a client that gets them forwarded selects nothing.
			"forwarded host and uri are ignored", "/verify/admin", "127.0.0.1:1",
			map[string]string{
				"X-Forwarded-For": "198.51.100.1", "X-Forwarded-Host": "open.test",
				"X-Forwarded-Uri": "/verify/open", "X-Forwarded-Method": "GET",
			},
			403, policy.ReasonDefaultDeny, "",
		},
		{
			"untrusted peer", "/verify/open", "203.0.113.9:1", fwd("192.0.2.5"),
			403, policy.ReasonUntrustedPeer, "",
		},
		{
			"missing xff", "/verify/open", "127.0.0.1:1",
			map[string]string{},
			403, policy.ReasonBadRequest, "",
		},
		{"bad ip", "/verify/open", "127.0.0.1:1", fwd("nope"), 403, policy.ReasonBadRequest, ""},
		{"open policy", "/verify/open", "127.0.0.1:1", fwd("198.51.100.1"), 200, policy.ReasonRule, "all"},
		{
			"unknown policy", "/verify/nope", "127.0.0.1:1", fwd("192.0.2.5"),
			403, policy.ReasonUnknownPolicy, "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{}
			p, _ := newPublicHandler(t, testState(t, rec), nil)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, forwarded(tt.target, tt.peer, tt.headers))
			assert.Equal(t, tt.status, w.Code)
			_, d := rec.last()
			assert.Equal(t, tt.reason, d.Reason)
			if tt.rule != "" {
				require.NotNil(t, d.Rule)
				assert.Equal(t, tt.rule, d.Rule.Name)
			}
			if tt.status == http.StatusForbidden {
				assert.Equal(t, "Forbidden\n", w.Body.String())
				assert.Equal(t, "text/plain; charset=utf-8", w.Header().Get("Content-Type"))
				assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			} else {
				assert.Empty(t, w.Body.String())
			}
		})
	}
}

func TestVerify_DecisionLog(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	st := testState(t, &recorder{})
	st.LogIP, st.LogDecisions = api.IPTruncate, api.LogDeny
	p, _ := newPublicHandler(t, st, &buf)
	p.ServeHTTP(httptest.NewRecorder(), forwarded("/verify/admin", "127.0.0.1:1",
		fwd("198.51.100.77")))
	p.ServeHTTP(httptest.NewRecorder(), forwarded("/verify/open", "127.0.0.1:1",
		fwd("198.51.100.77"))) // allowed: not logged
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"decision":"deny"`)
	assert.Contains(t, lines[0], `"reason":"default_deny"`)
	assert.Contains(t, lines[0], `"policy":"admin"`)
	assert.Contains(t, lines[0], `"ip":"198.51.100.0"`)
	assert.NotContains(t, lines[0], "X-Forwarded")
}

func TestVerify_UnknownPolicyLogTruncated(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	st := testState(t, &recorder{})
	st.LogDecisions = api.LogNone
	p, _ := newPublicHandler(t, st, &buf)
	long := strings.Repeat("a", 4000)
	p.ServeHTTP(httptest.NewRecorder(), forwarded("/verify/"+long, "127.0.0.1:1",
		fwd("198.51.100.77")))
	assert.Contains(t, buf.String(), `"policy":"`+long[:64]+`"`)
	assert.NotContains(t, buf.String(), long[:65])
}

func TestVerify_SeveralClientIPLines(t *testing.T) {
	t.Parallel()
	// Several client IP header lines are one list, read from the right.
	rec := &recorder{}
	p, _ := newPublicHandler(t, testState(t, rec), nil)
	r := forwarded("/verify/admin", "127.0.0.1:1", fwd("198.51.100.1"))
	r.Header.Add("X-Forwarded-For", "192.0.2.5, 127.0.0.1")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestHealthAndShutdown(t *testing.T) {
	t.Parallel()
	p, stopping := newPublicHandler(t, testState(t, &recorder{}), nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", http.NoBody))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"status":"ok"}`, w.Body.String())
	stopping.Store(true)
	w = httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", http.NoBody))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

// panicSource panics on Current the first time, then returns st.
type panicSource struct {
	st    *api.State
	calls atomic.Int32
}

func (p *panicSource) Current() *api.State {
	if p.calls.Add(1) == 1 {
		panic("boom")
	}
	return p.st
}

func TestVerify_PanicDenies(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	var buf bytes.Buffer
	p, err := api.NewPublic(api.PublicDeps{
		State: &panicSource{st: testState(t, rec)},
		Clock: clocktest.New(time.Now()), Log: zerolog.New(&buf),
	}, &atomic.Bool{})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, forwarded("/verify/open", "127.0.0.1:1", fwd("192.0.2.5")))
	assert.Equal(t, http.StatusForbidden, w.Code)
	_, d := rec.last()
	assert.Equal(t, policy.ReasonInternalError, d.Reason)
	assert.Contains(t, buf.String(), "panic recovered")
}

func TestNewPublic_MissingDependency(t *testing.T) {
	t.Parallel()
	_, err := api.NewPublic(api.PublicDeps{}, &atomic.Bool{})
	require.ErrorIs(t, err, api.ErrMissingDependency)
	_, err = api.NewAdmin(api.AdminDeps{}, "", &atomic.Bool{})
	require.ErrorIs(t, err, api.ErrMissingDependency)
}

func newAdminHandler(t *testing.T, token string, reloadErr error) *api.Admin {
	t.Helper()
	reloader := mocks.NewMockReloader(t)
	reloader.EXPECT().Reload(mock.Anything).Return(reloadErr).Maybe()
	reporter := mocks.NewMockStateReporter(t)
	reporter.EXPECT().DebugState().Return(map[string]int{"policies": 2}).Maybe()
	a, err := api.NewAdmin(api.AdminDeps{
		State: staticState{testState(t, &recorder{})}, Reloader: reloader, Reporter: reporter,
		Metrics: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "metrics")
		}),
		Log: zerolog.Nop(),
	}, token, &atomic.Bool{})
	require.NoError(t, err)
	return a
}

func adminDo(a *api.Admin, method, target, token, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = "127.0.0.1:9090"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	return w
}

func TestAdmin_HostWithoutToken(t *testing.T) {
	t.Parallel()
	do := func(a *api.Admin, host, path string) int {
		r := httptest.NewRequest(http.MethodGet, path, http.NoBody)
		r.Host = host
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	open := newAdminHandler(t, "", nil)
	for host, want := range map[string]int{
		"127.0.0.1:9090": http.StatusOK, "[::1]:9090": http.StatusOK, "localhost:9090": http.StatusOK,
		"LOCALHOST.": http.StatusOK, "gatekeeper:9090": http.StatusOK, "": http.StatusOK,
		"rebind.attacker.example:9090": http.StatusForbidden,
		"gatekeeper.monitoring.svc":    http.StatusForbidden,
	} {
		assert.Equal(t, want, do(open, host, "/metrics"), host)
	}
	assert.Equal(t, http.StatusOK, do(open, "probe.example", "/health"), "probes")
	// With a token, the token protects the endpoints.
	w := adminDo(newAdminHandler(t, "s3cret", nil), http.MethodGet, "/metrics", "s3cret", "")
	assert.Equal(t, http.StatusOK, w.Code)
	r := httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody)
	r.Host = "gatekeeper.monitoring.svc"
	r.Header.Set("Authorization", "Bearer s3cret")
	w = httptest.NewRecorder()
	newAdminHandler(t, "s3cret", nil).ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestAdmin_CrossOriginPost(t *testing.T) {
	t.Parallel()
	a := newAdminHandler(t, "", nil)
	r := httptest.NewRequest(http.MethodPost, "/reload", http.NoBody)
	r.Host = "127.0.0.1:9090"
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.Header.Set("Origin", "https://evil.example")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, http.StatusOK, adminDo(a, http.MethodPost, "/reload", "", "").Code,
		"a request without browser headers (curl) passes")
}

func TestAdmin_Token(t *testing.T) {
	t.Parallel()
	a := newAdminHandler(t, "s3cret", nil)
	assert.Equal(t, http.StatusOK, adminDo(a, http.MethodGet, "/health", "", "").Code)
	w := adminDo(a, http.MethodGet, "/metrics", "", "")
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Header().Get("WWW-Authenticate"), "Bearer")
	assert.Equal(t, http.StatusUnauthorized, adminDo(a, http.MethodGet, "/metrics", "wrong", "").Code)
	w = adminDo(a, http.MethodGet, "/metrics", "s3cret", "")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "metrics", w.Body.String())
}

func TestAdmin_Check(t *testing.T) {
	t.Parallel()
	a := newAdminHandler(t, "", nil)
	w := adminDo(a, http.MethodPost, "/check", "", `{"policy":"admin","ip":"192.0.2.5"}`)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"allowed":true,"reason":"rule","policy":"admin","rule":"admins","geo":{}}`,
		w.Body.String())
	w = adminDo(a, http.MethodPost, "/check", "", `{"policy":"admin","ip":"198.51.100.1"}`)
	assert.JSONEq(t, `{"allowed":false,"reason":"default_deny","policy":"admin","geo":{}}`,
		w.Body.String())
	w = adminDo(a, http.MethodPost, "/check", "", `{"policy":"nope","ip":"192.0.2.5"}`)
	assert.JSONEq(t, `{"allowed":false,"reason":"unknown_policy","geo":{}}`, w.Body.String())
	// A time matcher decides at the given time, or now (the clock).
	w = adminDo(a, http.MethodPost, "/check", "",
		`{"policy":"office","ip":"192.0.2.5","time":"2026-11-16T10:00:00+01:00"}`)
	assert.JSONEq(t, `{"allowed":true,"reason":"rule","policy":"office","rule":"day","geo":{}}`,
		w.Body.String())
	w = adminDo(a, http.MethodPost, "/check", "", `{"policy":"office","ip":"192.0.2.5"}`)
	assert.JSONEq(t, `{"allowed":false,"reason":"default_deny","policy":"office","geo":{}}`,
		w.Body.String())
	for body, want := range map[string]string{
		`{"policy":"admin","ip":"192.0.2.5","time":"tomorrow"}`: "time: not an RFC 3339",
		`{"ip":"192.0.2.5"}`:                                                "policy: required",
		`{"policy":"admin","ip":"x"}`:                                       "ip: not an IP address",
		`{"policy":"admin","ip":"fe80::1%eth0"}`:                            "ip: not an IP address",
		`{"policy":"admin","ip":"192.0.2.5","path":"/"}`:                    "unknown field",
		`{"policy":"admin","ip":"192.0.2.5"}{}`:                             "data after the JSON object",
		`{` + strings.Repeat(" ", 70<<10):                                   "too large",
		`{"policy":"admin","ip":"192.0.2.5"}` + strings.Repeat(" ", 70<<10): "too large",
	} {
		w := adminDo(a, http.MethodPost, "/check", "", body)
		assert.Equal(t, http.StatusBadRequest, w.Code, body[:min(len(body), 30)])
		assert.Contains(t, w.Body.String(), want)
	}
	assert.Equal(t, http.StatusMethodNotAllowed, adminDo(a, http.MethodGet, "/check", "", "").Code)
}

// deadlines records the write deadline a handler sets.
type deadlines struct {
	*httptest.ResponseRecorder
	write []time.Time
}

func (d *deadlines) SetWriteDeadline(t time.Time) error {
	d.write = append(d.write, t)
	return nil
}

// server.write_timeout must not cut off the result of a long reload.
func TestAdmin_ReloadLiftsWriteDeadline(t *testing.T) {
	t.Parallel()
	a := newAdminHandler(t, "", nil)
	w := &deadlines{ResponseRecorder: httptest.NewRecorder()}
	a.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://localhost/reload", http.NoBody))
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, []time.Time{{}}, w.write)
}

func TestAdmin_StateAndReload(t *testing.T) {
	t.Parallel()
	a := newAdminHandler(t, "", nil)
	w := adminDo(a, http.MethodGet, "/debug/state", "", "")
	assert.JSONEq(t, `{"policies":2}`, w.Body.String())
	w = adminDo(a, http.MethodPost, "/reload", "", "")
	assert.Equal(t, http.StatusOK, w.Code)
	assert.JSONEq(t, `{"status":"reloaded"}`, w.Body.String())

	failing := newAdminHandler(t, "", errors.New("config: bad"))
	w = adminDo(failing, http.MethodPost, "/reload", "", "")
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), "config: bad")
}

func TestNewServer(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	srv := api.NewServer(http.NotFoundHandler(),
		api.Timeouts{Read: time.Second, Write: 2 * time.Second, Idle: 3 * time.Second},
		zerolog.New(&buf).Level(zerolog.DebugLevel))
	assert.Equal(t, time.Second, srv.ReadHeaderTimeout)
	assert.Equal(t, 32<<10, srv.MaxHeaderBytes)
	srv.ErrorLog.Print("tls handshake error")
	assert.Contains(t, buf.String(), "tls handshake error")
}

func TestServer_EndToEnd(t *testing.T) {
	t.Parallel()
	p, _ := newPublicHandler(t, testState(t, &recorder{}), nil)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		srv.URL+"/verify/admin", http.NoBody)
	require.NoError(t, err)
	for k, v := range fwd("192.0.2.5") {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestPublic_Routing(t *testing.T) {
	t.Parallel()
	p, _ := newPublicHandler(t, testState(t, &recorder{}), nil)
	for target, status := range map[string]int{
		"/verify/admin":   http.StatusOK,
		"/verify":         http.StatusNotFound, // the proxy must name the policy
		"/verify/admin/x": http.StatusNotFound,
		"/verify/":        http.StatusNotFound,
		"/other":          http.StatusNotFound,
	} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, forwarded(target, "127.0.0.1:1", fwd("192.0.2.5")))
		assert.Equal(t, status, w.Code, target)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/health", http.NoBody))
	assert.Equal(t, http.StatusNotFound, w.Code)
}
