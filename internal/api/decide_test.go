package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util/clocktest"
)

const clientToken = "client-secret-token"

var tokenHash = sha256.Sum256([]byte(clientToken))

// withClient adds the client "app" with clientToken, permitted the given policies.
func withClient(st *api.State, policies ...string) *api.State {
	allowed := map[string]bool{}
	for _, p := range policies {
		allowed[p] = true
	}
	st.Clients = map[[sha256.Size]byte]*api.Client{
		tokenHash: {Name: "app", Policies: allowed},
	}
	return st
}

// decideReq builds a POST /decide request with token from an address that is no
// trusted proxy: a client is trusted by its token, not its address.
func decideReq(target, token, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:1"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

var refBody = regexp.MustCompile(`^\{"allowed":(true|false),"ref":"[0-9a-f]{16}"\}\n$`)

func TestDecide(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, target, body string
		status             int
		reason             policy.Reason
		rule               string
	}{
		{"allowed", "/decide/admin", `{"ip":"192.0.2.5"}`, 200, policy.ReasonRule, "admins"},
		{"denied", "/decide/admin", `{"ip":"198.51.100.1"}`, 403, policy.ReasonDefaultDeny, ""},
		{"mapped ip", "/decide/admin", `{"ip":"::ffff:192.0.2.5"}`, 200, policy.ReasonRule, "admins"},
		{
			"headers", "/decide/nodebug", `{"ip":"192.0.2.5","headers":{"x-debug":"1"}}`,
			403, policy.ReasonRule, "debug",
		},
		{"no headers", "/decide/nodebug", `{"ip":"192.0.2.5"}`, 200, policy.ReasonRule, "rest"},
		// A policy the client may not ask for looks like one that does not exist.
		{"not permitted", "/decide/open", `{"ip":"192.0.2.5"}`, 403, policy.ReasonUnknownPolicy, ""},
		{"unknown policy", "/decide/nope", `{"ip":"192.0.2.5"}`, 403, policy.ReasonUnknownPolicy, ""},
		{"no body", "/decide/admin", ``, 403, policy.ReasonBadRequest, ""},
		{"not json", "/decide/admin", `ip=192.0.2.5`, 403, policy.ReasonBadRequest, ""},
		{
			"unknown field", "/decide/admin", `{"ip":"192.0.2.5","policy":"open"}`,
			403, policy.ReasonBadRequest, "",
		},
		{"no ip", "/decide/admin", `{}`, 403, policy.ReasonBadRequest, ""},
		{
			"junk after json", "/decide/admin", `{"ip":"192.0.2.5"}x`,
			403, policy.ReasonBadRequest, "",
		},
		{"bad ip", "/decide/admin", `{"ip":"nope"}`, 403, policy.ReasonBadRequest, ""},
		{"zone", "/decide/admin", `{"ip":"fe80::1%eth0"}`, 403, policy.ReasonBadRequest, ""},
		{"too large", "/decide/admin", `{"ip":"192.0.2.5","headers":{"a":"` +
			strings.Repeat("x", 70<<10) + `"}}`, 403, policy.ReasonBadRequest, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{}
			p, _ := newPublicHandler(t, withClient(testState(t, rec), "admin", "nodebug"), nil)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, decideReq(tt.target, clientToken, tt.body))
			assert.Equal(t, tt.status, w.Code)
			assert.Regexp(t, refBody, w.Body.String())
			assert.Equal(t, tt.status == http.StatusOK,
				strings.Contains(w.Body.String(), `"allowed":true`))
			assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
			assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			endpoint, d := rec.last()
			assert.Equal(t, api.EndpointDecide, endpoint)
			assert.Equal(t, tt.reason, d.Reason)
			if tt.rule != "" {
				require.NotNil(t, d.Rule)
				assert.Equal(t, tt.rule, d.Rule.Name)
			}
		})
	}
}

func TestDecide_Unauthorized(t *testing.T) {
	t.Parallel()
	for name, auth := range map[string][]string{
		"no token":    nil,
		"wrong token": {"Bearer nope"},
		"empty token": {"Bearer "},
		"basic":       {"Basic " + clientToken},
		"no scheme":   {clientToken},
		"two headers": {"Bearer " + clientToken, "Bearer " + clientToken},
		// The configured hash is no token.
		"hash as token": {"Bearer " + hex.EncodeToString(tokenHash[:])},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := &recorder{}
			p, _ := newPublicHandler(t, withClient(testState(t, rec), "open"), nil)
			r := decideReq("/decide/open", "", `{"ip":"192.0.2.5"}`)
			r.Header["Authorization"] = auth
			w := httptest.NewRecorder()
			p.ServeHTTP(w, r)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Empty(t, w.Body.String())
			assert.Equal(t, `Bearer realm="gatekeeper"`, w.Header().Get("WWW-Authenticate"))
			assert.Empty(t, rec.decisions, "no decision without a client")
		})
	}
}

func TestDecide_WithoutClients(t *testing.T) {
	t.Parallel()
	p, _ := newPublicHandler(t, testState(t, &recorder{}), nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, decideReq("/decide/open", clientToken, `{"ip":"192.0.2.5"}`))
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestDecide_Method(t *testing.T) {
	t.Parallel()
	rec := &recorder{}
	p, _ := newPublicHandler(t, withClient(testState(t, rec), "open"), nil)
	r := decideReq("/decide/open", clientToken, "")
	r.Method = http.MethodGet
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	assert.Equal(t, http.MethodPost, w.Header().Get("Allow"))
	assert.Empty(t, w.Body.String())
	assert.Empty(t, rec.decisions)
}

func TestDecide_RefAndLog(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	st := withClient(testState(t, &recorder{}), "admin")
	st.IDHeader = "X-Request-Id"
	p, _ := newPublicHandler(t, st, &log)
	r := decideReq("/decide/admin", clientToken, `{"ip":"192.0.2.5","headers":{"X-A":"v"}}`)
	r.Header.Set("X-Request-Id", "req-42")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, `{"allowed":true,"ref":"req-42"}`+"\n", w.Body.String())
	line := log.String()
	assert.Contains(t, line, `"client":"app"`)
	assert.Contains(t, line, `"ref":"req-42"`)
	assert.Contains(t, line, `"policy":"admin"`)
	assert.NotContains(t, line, clientToken)
	assert.NotContains(t, line, `"v"`, "header values are never logged")
}

func TestDecide_Routing(t *testing.T) {
	t.Parallel()
	p, _ := newPublicHandler(t, withClient(testState(t, &recorder{}), "open"), nil)
	for _, target := range []string{"/decide", "/decide/", "/decide/open/x"} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, decideReq(target, clientToken, `{"ip":"192.0.2.5"}`))
		assert.Equal(t, http.StatusNotFound, w.Code, target)
	}
}

// Header names that differ only in case are one header with two values, as on /verify:
// none may replace the other, which Go's random map order would decide.
func TestDecide_HeaderSpellings(t *testing.T) {
	t.Parallel()
	const body = `"ip":"192.0.2.5","headers":{"x-role":"guest","X-Role":"admin"}`
	p, _ := newPublicHandler(t, withClient(testState(t, &recorder{}), "role"), nil)
	a := newAdminHandler(t, "", nil)
	for range 50 {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, decideReq("/decide/role", clientToken, "{"+body+"}"))
		require.Equal(t, http.StatusForbidden, w.Code)
		c := adminDo(a, http.MethodPost, "/check", "", `{"policy":"role",`+body+"}")
		require.Contains(t, c.Body.String(), `"allowed": false`)
	}
}

// A panic is counted for the endpoint it happened on: /decide keeps its JSON answer and
// /denied, which decides nothing, is not counted.
func TestPublic_PanicPerEndpoint(t *testing.T) {
	t.Parallel()
	serve := func(r *http.Request) (*httptest.ResponseRecorder, *recorder) {
		rec := &recorder{}
		p, err := api.NewPublic(api.PublicDeps{
			State: &panicSource{st: testState(t, rec)},
			Clock: clocktest.New(time.Now()), Log: zerolog.Nop(),
		}, &atomic.Bool{})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		assert.Equal(t, http.StatusForbidden, w.Code)
		return w, rec
	}
	w, rec := serve(decideReq("/decide/open", clientToken, `{"ip":"192.0.2.5"}`))
	assert.Regexp(t, refBody, w.Body.String())
	endpoint, d := rec.last()
	assert.Equal(t, api.EndpointDecide, endpoint)
	assert.Equal(t, policy.ReasonInternalError, d.Reason)

	_, rec = serve(forwarded("/denied/open", "127.0.0.1:1", fwd("192.0.2.5")))
	assert.Empty(t, rec.decisions)
}

// panicRecorder panics on the first decision it records.
type panicRecorder struct {
	recorder
	once sync.Once
}

func (p *panicRecorder) Decision(endpoint string, d policy.Decision, ip netip.Addr,
	elapsed time.Duration,
) {
	p.once.Do(func() { panic("boom") })
	p.recorder.Decision(endpoint, d, ip, elapsed)
}

// A panic after the decision must not append a deny to an allow already written, and the
// ref of the answer is in the panic line.
func TestDecide_PanicAfterDecision(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	st := withClient(testState(t, &panicRecorder{}), "open")
	p, _ := newPublicHandler(t, st, &log)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, decideReq("/decide/open", clientToken, `{"ip":"192.0.2.5"}`))
	assert.Equal(t, http.StatusForbidden, w.Code)
	require.Regexp(t, refBody, w.Body.String())
	ref := strings.Split(w.Body.String(), `"`)[5]
	assert.Contains(t, log.String(), `"ref":"`+ref+`"`)
}
