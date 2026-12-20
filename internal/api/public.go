package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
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

// pageBufSize is the initial size of a deny page buffer.
const pageBufSize = 4 << 10

// Public serves /verify/{policy}, /denied/{policy} and /health for the reverse proxy, and
// /decide/{policy} for programs with a client token.
type Public struct {
	d        PublicDeps
	warn     zerolog.Logger
	stopping *atomic.Bool
	health   http.HandlerFunc
	headers  responseHeaders
	// pages holds *[]byte buffers for writing deny pages without allocating.
	pages sync.Pool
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
	p := &Public{
		d: d, stopping: stopping, health: health(stopping), headers: newResponseHeaders(),
		warn: d.Log.Sample(&zerolog.BurstSampler{Burst: warnBurst, Period: warnPeriod}),
	}
	p.pages.New = func() any {
		b := make([]byte, 0, pageBufSize)
		return &b
	}
	return p, nil
}

// ServeHTTP serves /verify/<policy> and /denied/<policy> (any method), POST
// /decide/<policy> and GET /health;
// anything else is 404.
// The endpoints are matched directly: a ServeMux allocates per request. A panic is
// answered with a deny.
func (p *Public) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	endpoint, name := publicEndpoint(r)
	defer p.recoverDeny(w, r, endpoint)
	switch endpoint {
	case EndpointVerify:
		p.verify(w, r, name)
	case endpointDenied:
		p.denied(w, r, name)
	case EndpointDecide:
		p.decide(w, r, name)
	case endpointHealth:
		p.health(w, r)
	default:
		http.NotFound(w, r)
	}
}

// Endpoints that are not recorded in metrics: /health, and /denied/<policy>, the deny
// page for a proxy that does not pass the body of the auth response (nginx).
const (
	endpointHealth = "health"
	endpointDenied = "denied"
)

// publicEndpoint returns the endpoint of r and, for /verify, /denied and /decide, the
// policy name; "" when r matches no endpoint. /verify without a name is no endpoint: the
// proxy always names the policy, so nothing it forwards decides which rules apply.
func publicEndpoint(r *http.Request) (endpoint, name string) {
	path := r.URL.Path
	if name, ok := strings.CutPrefix(path, "/verify/"); ok {
		return named(EndpointVerify, name)
	}
	if name, ok := strings.CutPrefix(path, "/denied/"); ok {
		return named(endpointDenied, name)
	}
	if name, ok := strings.CutPrefix(path, "/decide/"); ok {
		return named(EndpointDecide, name)
	}
	if path == "/health" && isRead(r.Method) {
		return endpointHealth, ""
	}
	return "", ""
}

// named returns endpoint and name, or no endpoint for an empty name or one with a '/'.
func named(endpoint, name string) (string, string) {
	if name == "" || strings.Contains(name, "/") {
		return "", ""
	}
	return endpoint, name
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
	var dn denial
	dn.ref.read(r.Header, st.IDHeader)
	if !d.Allowed {
		dn.page, dn.ip, dn.at = st.DenyPages.For(name), req.IP, start
		if dn.page != nil {
			dn.ref.generate()
		}
	}
	p.respond(w, r, st, d.Allowed, &dn)
	st.Recorder.Decision(EndpointVerify, d, req.IP, p.d.Clock.Now().Sub(start))
	if d.Reason == policy.ReasonUnknownPolicy {
		p.warn.Warn().Str("policy", truncate(name, maxLogName)).
			Msg("verify for an unknown policy")
	}
	logDecision(p.d.Log, st, d, &req, &dn.ref)
}

// denied answers with the deny page of the named policy (the default page for an
// unknown name) and decides nothing: nginx's auth_request drops the body of the auth
// response, so its error_page fetches the page here. The reference is the proxy's
// request ID, which the decision log line of the auth request has as well.
func (p *Public) denied(w http.ResponseWriter, r *http.Request, name string) {
	st := p.d.State.Current()
	req, _ := p.request(r, st)
	dn := denial{page: st.DenyPages.For(name), ip: req.IP, at: p.d.Clock.Now()}
	dn.ref.read(r.Header, st.IDHeader)
	dn.ref.generate()
	p.respond(w, r, st, false, &dn)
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

// respond writes the allow status with an empty body, or the deny status with the deny
// page (to a client that accepts HTML) or "Forbidden". Nothing in the response names
// the policy or rule: proxies pass a deny response on to the client.
func (p *Public) respond(w http.ResponseWriter, r *http.Request, st *State, allowed bool,
	dn *denial,
) {
	if allowed {
		w.WriteHeader(st.AllowStatus)
		return
	}
	if dn.page == nil || !acceptsHTML(r) {
		p.headers.set(w.Header())
		w.WriteHeader(st.DenyStatus)
		// The status is sent; a client that went away is no error of ours.
		_, _ = w.Write(p.headers.body) //nolint:errcheck // see above
		return
	}
	p.headers.setHTML(w.Header())
	w.WriteHeader(st.DenyStatus)
	bp, ok := p.pages.Get().(*[]byte)
	if !ok {
		bp = new([]byte)
	}
	*bp = dn.page.appendTo((*bp)[:0], dn)
	_, _ = w.Write(*bp) //nolint:errcheck // see above
	p.pages.Put(bp)
}

// recoverDeny answers a panic on endpoint with a deny, logs it with the stack and counts
// it when the endpoint decides.
func (p *Public) recoverDeny(w http.ResponseWriter, r *http.Request, endpoint string) {
	v := recover()
	if v == nil {
		return
	}
	st := p.d.State.Current()
	var ref requestRef
	ref.read(r.Header, st.IDHeader)
	if endpoint == EndpointDecide {
		ref.generate()
	}
	logPanic(p.d.Log, r, v, ref)
	if endpoint == EndpointDecide {
		p.writeDecision(w, st, false, &ref)
	} else {
		p.respond(w, r, st, false, &denial{})
	}
	if endpoint == EndpointVerify || endpoint == EndpointDecide {
		st.Recorder.Decision(endpoint, policy.Decision{Reason: policy.ReasonInternalError},
			netip.Addr{}, 0)
	}
}
