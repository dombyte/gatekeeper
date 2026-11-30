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

// Warnings about single requests (untrusted peer, unknown policy) are sampled: a client
// hammering the public port must not flood the log. Metrics count every request.
const (
	warnBurst  = 5
	warnPeriod = time.Minute
)

// Public serves /verify/{policy} and /health for the reverse proxy.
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

// ServeHTTP serves /verify/<policy> (any method) and GET /health; anything else is 404.
// The endpoints are matched directly: a ServeMux allocates per request. A panic is
// answered with a deny.
func (p *Public) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer p.recoverDeny(w, r)
	switch endpoint, name := publicEndpoint(r); endpoint {
	case EndpointVerify:
		p.verify(w, r, name)
	case endpointHealth:
		p.health(w, r)
	default:
		http.NotFound(w, r)
	}
}

// endpointHealth is /health (not recorded in metrics).
const endpointHealth = "health"

// publicEndpoint returns the endpoint of r and, for /verify/<policy>, the policy name;
// "" when r matches no endpoint. /verify without a name is no endpoint: the proxy always
// names the policy, so nothing it forwards decides which rules apply.
func publicEndpoint(r *http.Request) (endpoint, name string) {
	path := r.URL.Path
	if name, ok := strings.CutPrefix(path, "/verify/"); ok {
		if name == "" || strings.Contains(name, "/") {
			return "", ""
		}
		return EndpointVerify, name
	}
	if path == "/health" && isRead(r.Method) {
		return endpointHealth, ""
	}
	return "", ""
}

// isRead reports GET and HEAD.
func isRead(method string) bool { return method == http.MethodGet || method == http.MethodHead }

// maxLogName bounds a policy name in a log line: for an unknown policy it is whatever
// the caller put in the URL.
const maxLogName = 64

// verify decides one forwarded request by the named policy and answers allow or deny.
func (p *Public) verify(w http.ResponseWriter, r *http.Request, name string) {
	start := p.d.Clock.Now()
	st := p.d.State.Current()
	req, reason := p.request(r, st)
	d := policy.Decision{Reason: reason}
	if reason == policy.ReasonRule {
		d = st.Policy.Evaluate(name, &req)
	}
	p.respond(w, st, d.Allowed)
	st.Recorder.Decision(EndpointVerify, d, req.IP, p.d.Clock.Now().Sub(start))
	if d.Reason == policy.ReasonUnknownPolicy {
		p.warn.Warn().Str("policy", truncate(name, maxLogName)).
			Msg("verify for an unknown policy")
	}
	logDecision(p.d.Log, st, d, &req)
}

// request builds the request from the peer and the client IP header. The reason is
// ReasonRule when the request can be evaluated, else why it cannot.
func (p *Public) request(r *http.Request, st *State) (policy.Request, policy.Reason) {
	peer, ok := peerAddr(r)
	if !ok || !st.TrustedProxies.Contains(peer) {
		p.warn.Warn().Str("peer", formatIP(peer, st.LogIP)).Msg("request from an untrusted peer")
		return policy.Request{IP: peer}, policy.ReasonUntrustedPeer
	}
	req := policy.Request{Header: r.Header}
	if req.IP, ok = clientIP(r.Header[st.ClientIPHeader], st.TrustedProxies); !ok {
		return req, policy.ReasonBadRequest
	}
	return req, policy.ReasonRule
}

// respond writes the allow status with an empty body, or the deny status with
// "Forbidden". Nothing in the response names the policy or rule: proxies pass a deny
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
