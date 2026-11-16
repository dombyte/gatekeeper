package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

// maxCheckBody bounds the body of POST /check.
const maxCheckBody = 64 << 10

// AdminDeps are the dependencies of the admin handler.
type AdminDeps struct {
	State    StateSource
	Reloader Reloader
	Reporter StateReporter
	Metrics  http.Handler
	Log      zerolog.Logger
}

// Admin serves /health, /metrics, /check, /debug/state and /reload.
type Admin struct {
	d     AdminDeps
	token []byte
	mux   *http.ServeMux
}

// NewAdmin returns the admin handler. With a token, every endpoint but /health needs
// "Authorization: Bearer <token>".
func NewAdmin(d AdminDeps, token string, stopping *atomic.Bool) (*Admin, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "State", OK: d.State != nil},
		util.Requirement{Name: "Reloader", OK: d.Reloader != nil},
		util.Requirement{Name: "Reporter", OK: d.Reporter != nil},
		util.Requirement{Name: "Metrics", OK: d.Metrics != nil},
		util.Requirement{Name: "stopping", OK: stopping != nil},
	); err != nil {
		return nil, err
	}
	a := &Admin{d: d, token: []byte(token), mux: http.NewServeMux()}
	a.mux.HandleFunc("GET /health", health(stopping))
	a.mux.Handle("GET /metrics", a.auth(d.Metrics))
	a.mux.Handle("POST /check", a.auth(http.HandlerFunc(a.check)))
	a.mux.Handle("GET /debug/state", a.auth(http.HandlerFunc(a.debugState)))
	a.mux.Handle("POST /reload", a.auth(http.HandlerFunc(a.reload)))
	return a, nil
}

// ServeHTTP serves the admin endpoints; a panic is answered with 500.
func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if v := recover(); v != nil {
			logPanic(a.d.Log, r, v)
			writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
		}
	}()
	a.mux.ServeHTTP(w, r)
}

// auth requires the bearer token when one is configured (compared in constant time).
func (a *Admin) auth(next http.Handler) http.Handler {
	if len(a.token) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), a.token) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="gatekeeper"`)
			writeJSON(w, http.StatusUnauthorized, errorBody{"unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CheckRequest is the body of POST /check.
type CheckRequest struct {
	IP      string            `json:"ip"`
	Host    string            `json:"host"`
	Path    string            `json:"path"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Route   string            `json:"route"`
}

// CheckResponse is the answer of POST /check.
type CheckResponse struct {
	Allowed bool           `json:"allowed"`
	Reason  string         `json:"reason"`
	Route   string         `json:"route,omitempty"`
	Rule    string         `json:"rule,omitempty"`
	Geo     policy.GeoInfo `json:"geo"`
}

// check evaluates a request given as JSON, like /verify but without peer check.
func (a *Admin) check(w http.ResponseWriter, r *http.Request) {
	var in CheckRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCheckBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{"invalid body: " + err.Error()})
		return
	}
	st := a.d.State.Current()
	req, err := CheckRequestFor(&in, st.Request.LowercasePaths)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody{err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, Evaluate(st.Policy, req, in.Route))
}

// Evaluate decides req (by the named route when route is set) and describes the
// decision; it serves /check and the check command.
func Evaluate(p *policy.Snapshot, req *policy.Request, route string) CheckResponse {
	d := p.Evaluate(req)
	if route != "" {
		d = p.EvaluateRoute(route, req)
	}
	out := CheckResponse{Allowed: d.Allowed, Reason: d.Reason.String(), Geo: p.Geo(req.IP)}
	if d.Route != nil {
		out.Route = d.Route.Name
	}
	if d.Rule != nil {
		out.Rule = d.Rule.Name
	}
	return out
}

// Errors of check requests.
var (
	errCheckIP     = errors.New("ip: not an IP address")
	errCheckHost   = errors.New("host: invalid")
	errCheckPath   = errors.New("path: invalid")
	errCheckMethod = errors.New("method: invalid")
)

// CheckRequestFor validates and normalises a check request (path default /, method GET).
func CheckRequestFor(in *CheckRequest, lowercasePaths bool) (*policy.Request, error) {
	ip, err := netip.ParseAddr(in.IP)
	if err != nil {
		return nil, errCheckIP
	}
	req := &policy.Request{IP: ip.Unmap(), Header: http.Header{}}
	if in.Host != "" {
		var ok bool
		if req.Host, ok = normalizeHost(in.Host); !ok {
			return nil, errCheckHost
		}
	}
	var ok bool
	if req.Path, ok = normalizePath(defaultString(in.Path, "/"), lowercasePaths); !ok {
		return nil, errCheckPath
	}
	if req.Method, ok = normalizeMethod(defaultString(in.Method, http.MethodGet)); !ok {
		return nil, errCheckMethod
	}
	for k, v := range in.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// defaultString returns s, or def when s is empty.
func defaultString(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// debugState writes the runtime state.
func (a *Admin) debugState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, a.d.Reporter.DebugState())
}

// reload runs the reload pipeline and reports its result.
func (a *Admin) reload(w http.ResponseWriter, r *http.Request) {
	if err := a.d.Reloader.Reload(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody{err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

// errorBody is the JSON body of an error response.
type errorBody struct {
	Error string `json:"error"`
}

// writeJSON writes v as the JSON body with status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v) //nolint:errcheck // status sent; a client gone away is no error of ours
}
