package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

// pageTime is the clock of the deny page tests.
var pageTime = time.Date(2026, 11, 15, 11, 31, 12, 0, time.FixedZone("CET", 3600))

const pageText = `{{.Status}} {{.StatusText}} {{.Data.title}} ip={{.ClientIP}} ` +
	`at={{.Time}} ref={{.Ref}}`

func newPage(t testing.TB, text string, data map[string]string) *api.DenyPage {
	t.Helper()
	p, err := api.NewDenyPage(api.PageTemplate{Name: "page.html", Text: text, Data: data},
		http.StatusForbidden)
	require.NoError(t, err)
	return p
}

// pageState is the test state with a default page and a page for the policy open.
func pageState(t testing.TB) *api.State {
	t.Helper()
	st := testState(t, &recorder{})
	st.DenyPages = api.DenyPages{
		Default: newPage(t, pageText, map[string]string{"title": "default"}),
		Policies: map[string]*api.DenyPage{
			"office": newPage(t, pageText, map[string]string{"title": "office"}),
		},
	}
	return st
}

// pageHandler returns the public handler of st with the page clock and its log.
func pageHandler(t testing.TB, st *api.State) (*api.Public, *bytes.Buffer) {
	t.Helper()
	var log bytes.Buffer
	p, err := api.NewPublic(api.PublicDeps{
		State: staticState{st}, Clock: clocktest.New(pageTime), Log: zerolog.New(&log),
	}, &atomic.Bool{})
	require.NoError(t, err)
	return p, &log
}

// browser is a request from a browser behind the proxy.
func browser(target, ip string, extra map[string]string) *http.Request {
	h := map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
	for k, v := range extra {
		h[k] = v
	}
	h["X-Forwarded-For"] = ip
	return forwarded(target, "127.0.0.1:1", h)
}

var generatedRef = regexp.MustCompile(`ref=([0-9a-f]{16})$`)

func TestDenyPage_Verify(t *testing.T) {
	t.Parallel()
	p, log := pageHandler(t, pageState(t))
	w := httptest.NewRecorder()
	p.ServeHTTP(w, browser("/verify/admin", "198.51.100.1", nil))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "text/html; charset=utf-8", w.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	assert.Contains(t, w.Header().Get("Content-Security-Policy"), "default-src 'none'")
	body := w.Body.String()
	assert.True(t, strings.HasPrefix(body,
		"403 Forbidden default ip=198.51.100.1 at=2026-11-15T10:31:12Z ref="), body)
	m := generatedRef.FindStringSubmatch(body)
	require.NotNil(t, m, "a generated reference: %s", body)
	var line map[string]any
	require.NoError(t, json.Unmarshal(log.Bytes(), &line))
	assert.Equal(t, m[1], line["ref"], "the decision log has the reference of the page")
}

func TestDenyPage_Selection(t *testing.T) {
	t.Parallel()
	st := pageState(t)
	tests := []struct {
		name   string
		req    *http.Request
		status int
		body   string // prefix
	}{
		{"policy page", browser("/verify/office", "198.51.100.1", nil), 403, "403 Forbidden office"},
		{"unknown policy", browser("/verify/nope", "198.51.100.1", nil), 403, "403 Forbidden default"},
		{
			"no html wanted", forwarded("/verify/admin", "127.0.0.1:1", fwd("198.51.100.1")),
			403, "Forbidden\n",
		},
		{"allowed", browser("/verify/admin", "192.0.2.5", nil), 200, ""},
		{
			"bad request", browser("/verify/admin", "nope", nil),
			403, "403 Forbidden default ip=unknown",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, _ := pageHandler(t, st)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, tt.req)
			assert.Equal(t, tt.status, w.Code)
			assert.True(t, strings.HasPrefix(w.Body.String(), tt.body), w.Body.String())
			if tt.body == "" {
				assert.Empty(t, w.Body.String())
			}
		})
	}
}

func TestDenyPage_NoPageForPolicy(t *testing.T) {
	t.Parallel()
	// Only a policy page: every other policy keeps the plain body, and no reference is
	// generated for it.
	st := testState(t, &recorder{})
	st.LogDecisions = api.LogDeny
	st.DenyPages = api.DenyPages{Policies: map[string]*api.DenyPage{
		"office": newPage(t, pageText, map[string]string{"title": "office"}),
	}}
	p, log := pageHandler(t, st)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, browser("/verify/admin", "198.51.100.1", nil))
	assert.Equal(t, "Forbidden\n", w.Body.String())
	assert.NotContains(t, log.String(), `"ref"`)
}

func TestDenyPage_RequestIDHeader(t *testing.T) {
	t.Parallel()
	st := pageState(t)
	st.IDHeader = "X-Request-Id"
	tests := []struct {
		name, id string
		want     *regexp.Regexp
	}{
		{"proxy id", "4f1c2b9e-07aa-4c1e-9d3b-1f2e3d4c5b6a", regexp.MustCompile(
			`ref=(4f1c2b9e-07aa-4c1e-9d3b-1f2e3d4c5b6a)$`)},
		{"markup", `"><script>x</script>`, generatedRef},
		{"too long", strings.Repeat("a", 65), generatedRef},
		{"space", "a b", generatedRef},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, log := pageHandler(t, st)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, browser("/verify/admin", "198.51.100.1",
				map[string]string{"X-Request-Id": tt.id}))
			m := tt.want.FindStringSubmatch(w.Body.String())
			require.NotNil(t, m, w.Body.String())
			assert.Contains(t, log.String(), `"ref":"`+m[1]+`"`)
			assert.NotContains(t, log.String(), "script")
		})
	}
}

func TestDenyPage_IDHeaderLoggedOnAllow(t *testing.T) {
	t.Parallel()
	st := testState(t, &recorder{}) // no page: the proxy's ID is still logged
	st.IDHeader = "X-Request-Id"
	p, log := pageHandler(t, st)
	p.ServeHTTP(httptest.NewRecorder(), forwarded("/verify/admin", "127.0.0.1:1",
		map[string]string{"X-Forwarded-For": "192.0.2.5", "X-Request-Id": "abc.1"}))
	assert.Contains(t, log.String(), `"decision":"allow"`)
	assert.Contains(t, log.String(), `"ref":"abc.1"`)
}

func TestDenyPage_Denied(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	st := pageState(t)
	st.Recorder, st.IDHeader = rec, "X-Request-Id"
	p, log := pageHandler(t, st)
	for target, title := range map[string]string{
		"/denied/office": "office", "/denied/admin": "default", "/denied/nope": "default",
	} {
		w := httptest.NewRecorder()
		r := browser(target, "198.51.100.1", map[string]string{"X-Request-Id": "r1"})
		r.Method = http.MethodPost // nginx keeps the method of the original request
		p.ServeHTTP(w, r)
		assert.Equal(t, http.StatusForbidden, w.Code, target)
		assert.Equal(t, "403 Forbidden "+title+" ip=198.51.100.1 at=2026-11-15T10:31:12Z ref=r1",
			w.Body.String(), target)
	}
	assert.Empty(t, rec.decisions, "the page decides nothing")
	assert.Empty(t, log.String(), "and logs no decision")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, forwarded("/denied/admin", "127.0.0.1:1", fwd("198.51.100.1")))
	assert.Equal(t, "Forbidden\n", w.Body.String(), "no page without text/html")
	for _, target := range []string{"/denied/", "/denied/a/b", "/denied"} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, browser(target, "198.51.100.1", nil))
		assert.Equal(t, http.StatusNotFound, w.Code, target)
	}
}

func TestNewDenyPage_Contexts(t *testing.T) {
	t.Parallel()
	// The request values are written where the template printed them, in every
	// html/template context.
	st := pageState(t)
	st.IDHeader = "X-Request-Id"
	st.DenyPages.Default = newPage(t, `<a href="/r?ref={{.Ref}}" title='{{.ClientIP}}'>`+
		`{{.Time}}</a><style>p::after{content:"{{.Ref}}"}</style>`+
		`<script>var at = {{.Time}};</script>{{.Ref}}{{.Ref}}`, nil)
	p, _ := pageHandler(t, st)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, browser("/verify/admin", "2001:db8::1", map[string]string{
		"X-Request-Id": "r-1",
	}))
	assert.Equal(t, `<a href="/r?ref=r-1" title='2001:db8::1'>2026-11-15T10:31:12Z</a>`+
		`<style>p::after{content:"r-1"}</style>`+
		`<script>var at = "2026-11-15T10:31:12Z";</script>r-1r-1`, w.Body.String())
}

func TestNewDenyPage_Errors(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"syntax":      "{{.Data.title",
		"missing key": "{{.Data.nope}}",
		"unknown":     "{{.Policy}}",
		"function":    "{{nope .Data}}",
	} {
		_, err := api.NewDenyPage(api.PageTemplate{
			Name: "p.html", Text: text,
			Data: map[string]string{"title": "t"},
		}, http.StatusForbidden)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "p.html", name)
	}
}

func TestDenyPage_EscapesData(t *testing.T) {
	t.Parallel()
	page := newPage(t, "<p>{{.Data.msg}}</p>", map[string]string{"msg": "<b>&</b>"})
	st := pageState(t)
	st.DenyPages.Default = page
	p, _ := pageHandler(t, st)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, browser("/verify/admin", "198.51.100.1", nil))
	assert.Equal(t, "<p>&lt;b&gt;&amp;&lt;/b&gt;</p>", w.Body.String())
}

func TestDenyPage_NoAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector makes sync.Pool drop buffers")
	}
	st := pageState(t)
	st.LogDecisions = api.LogNone
	st.Recorder = nopRecorder{}
	p, _ := pageHandler(t, st)
	r := browser("/verify/admin", "198.51.100.1", nil)
	w := &nopWriter{h: http.Header{}}
	p.ServeHTTP(w, r)
	assert.Zero(t, testing.AllocsPerRun(100, func() { p.ServeHTTP(w, r) }))
}
