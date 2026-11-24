package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

// ErrMissingDependency is wrapped by constructor errors for a nil dependency.
var ErrMissingDependency = errors.New("api: missing dependency")

// PublicDeps are the dependencies of the public handler.
type PublicDeps struct {
	State StateSource
	Clock util.Clock
	Log   zerolog.Logger
}

// Warnings about single requests (untrusted peer, unknown route) are sampled: a client
// hammering the public port must not flood the log. Metrics count every request.
const (
	warnBurst  = 5
	warnPeriod = time.Minute
)

// Public serves /verify, /verify/{route} and /health for the reverse proxy.
type Public struct {
	d        PublicDeps
	warn     zerolog.Logger
	stopping *atomic.Bool
	health   http.HandlerFunc
	headers  responseHeaders
}

// NewPublic returns the public handler. stopping makes /health answer 503 during
// shutdown; it is shared with the admin handler.
func NewPublic(d PublicDeps, stopping *atomic.Bool) (*Public, error) {
	if err := util.RequireAll(ErrMissingDependency,
		util.Requirement{Name: "State", OK: d.State != nil},
		util.Requirement{Name: "Clock", OK: d.Clock != nil},
		util.Requirement{Name: "stopping", OK: stopping != nil},
	); err != nil {
		return nil, err
	}
	return &Public{
		d: d, stopping: stopping, health: health(stopping), headers: newResponseHeaders(),
		warn: d.Log.Sample(&zerolog.BurstSampler{Burst: warnBurst, Period: warnPeriod}),
	}, nil
}

// ServeHTTP serves /verify (any method), /verify/<route> and GET /health; anything else
// is 404. The three endpoints are matched directly: a ServeMux allocates per request. A
// panic is answered with a deny.
func (p *Public) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer p.recoverDeny(w, r)
	switch endpoint, route := publicEndpoint(r); endpoint {
	case EndpointVerify, EndpointVerifyRoute:
		p.verify(w, r, endpoint, route)
	case endpointHealth:
		p.health(w, r)
	default:
		http.NotFound(w, r)
	}
}

// endpointHealth is /health (not recorded in metrics).
const endpointHealth = "health"

// publicEndpoint returns the endpoint of r and, for /verify/<route>, the route name; ""
// when r matches no endpoint.
func publicEndpoint(r *http.Request) (endpoint, route string) {
	path := r.URL.Path
	if path == "/verify" {
		return EndpointVerify, ""
	}
	if route, ok := strings.CutPrefix(path, "/verify/"); ok {
		if route == "" || strings.Contains(route, "/") {
			return "", ""
		}
		return EndpointVerifyRoute, route
	}
	if path == "/health" && isRead(r.Method) {
		return endpointHealth, ""
	}
	return "", ""
}

// isRead reports GET and HEAD.
func isRead(method string) bool { return method == http.MethodGet || method == http.MethodHead }

// verify decides one forwarded request and answers allow or deny.
func (p *Public) verify(w http.ResponseWriter, r *http.Request, endpoint, route string) {
	start := p.d.Clock.Now()
	st := p.d.State.Current()
	req, reason := p.request(r, st, route != "")
	var d policy.Decision
	switch {
	case reason != policy.ReasonRule:
		d = policy.Decision{Reason: reason}
	case route != "":
		d = st.Policy.EvaluateRoute(route, &req)
	default:
		d = st.Policy.Evaluate(&req)
	}
	p.respond(w, st, d.Allowed)
	st.Recorder.Decision(endpoint, d, req.IP, p.d.Clock.Now().Sub(start))
	if d.Reason == policy.ReasonUnknownRoute {
		p.warn.Warn().Str("route", route).Msg("verify for an unknown route")
	}
	logDecision(p.d.Log, st, d, &req)
}

// request builds the normalised request from the forwarded headers. The reason is
// ReasonRule when the request can be evaluated, else why it cannot.
func (p *Public) request(r *http.Request, st *State, named bool) (policy.Request, policy.Reason) {
	peer, ok := peerAddr(r)
	if !ok || !st.TrustedProxies.Contains(peer) {
		p.warn.Warn().Str("peer", formatIP(peer, st.LogIP)).Msg("request from an untrusted peer")
		return policy.Request{IP: peer}, policy.ReasonUntrustedPeer
	}
	h, s := r.Header, st.Request
	req := policy.Request{Header: h}
	var valid [7]bool
	req.IP, valid[0] = clientIP(h[s.ClientIPHeader], st.TrustedProxies)
	uri, method, host := h[s.URIHeader], h[s.MethodHeader], h[s.HostHeader]
	// Two values of a header that names one thing are ambiguous: the proxy and the
	// backend could each use another one.
	valid[1], valid[2], valid[3] = len(uri) <= 1, len(method) <= 1, len(host) <= 1
	req.Path, valid[4] = normalizePath(first(uri), s.LowercasePaths)
	req.Method, valid[5] = normalizeMethod(first(method))
	req.Host, valid[6] = forwardedHost(first(host), named)
	if valid != [7]bool{true, true, true, true, true, true, true} {
		return req, policy.ReasonBadRequest
	}
	return req, policy.ReasonRule
}

// forwardedHost normalises the forwarded host; it may be missing for a named route.
func forwardedHost(host string, named bool) (string, bool) {
	if named && host == "" {
		return "", true
	}
	return normalizeHost(host)
}

// first returns the first value of a header, or "".
func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// respond writes the allow status with an empty body, or the deny status with
// "Forbidden". Nothing in the response names the route or rule: proxies pass a deny
// response on to the client.
func (p *Public) respond(w http.ResponseWriter, st *State, allowed bool) {
	if allowed {
		w.WriteHeader(st.AllowStatus)
		return
	}
	p.headers.set(w.Header())
	w.WriteHeader(st.DenyStatus)
	// The status is sent; a client that went away is no error of ours.
	_, _ = w.Write(p.headers.body) //nolint:errcheck // see above
}

// recoverDeny answers a panic with a deny and logs it with the stack.
func (p *Public) recoverDeny(w http.ResponseWriter, r *http.Request) {
	v := recover()
	if v == nil {
		return
	}
	logPanic(p.d.Log, r, v)
	st := p.d.State.Current()
	p.respond(w, st, false)
	st.Recorder.Decision(EndpointVerify, policy.Decision{Reason: policy.ReasonInternalError},
		netip.Addr{}, 0)
}
