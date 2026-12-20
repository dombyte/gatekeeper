package api

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dombyte/gatekeeper/internal/policy"
)

// maxDecideBody bounds the body of POST /decide/<policy>.
const maxDecideBody = 64 << 10

// DecideRequest is the body of POST /decide/<policy>: the client to decide on.
type DecideRequest struct {
	// IP is the client address.
	IP string `json:"ip"`
	// Headers are the client's request headers the policy may match.
	Headers map[string]string `json:"headers"`
}

// decide answers a program that asks whether its client may pass: the same evaluation
// as /verify, with the client address in the body instead of a forwarded header, so the
// caller is authenticated by its token instead of its address. The answer is the
// decision and its reference; everything that prevents a decision (a broken body, a
// policy the client may not ask for) is a deny, and only a missing or unknown token is
// answered with 401 and no decision.
func (p *Public) decide(w http.ResponseWriter, r *http.Request, name string) {
	start := p.d.Clock.Now()
	st := p.d.State.Current()
	if r.Method != http.MethodPost {
		w.Header()["Allow"] = p.headers.post
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	c := st.client(r.Header)
	if c == nil {
		p.unauthorized(w, r, st)
		return
	}
	req, d := p.decideFor(w, r, st, c, name)
	var ref requestRef
	ref.read(r.Header, st.IDHeader)
	ref.generate()
	st.Recorder.Decision(EndpointDecide, d, req.IP, p.d.Clock.Now().Sub(start))
	if st.logs(d) { // the client's logger allocates
		logDecision(p.d.Log.With().Str("client", c.Name).Logger(), st, d, &req, &ref)
	}
	// Written last: a panic above must not add a deny to an answer already sent.
	p.writeDecision(w, st, d.Allowed, &ref)
}

// decideFor reads the request from the body and decides it by the named policy, when
// client c may ask for it; a policy it may not ask for is denied as unknown, so the
// answer does not tell which policies exist.
func (p *Public) decideFor(w http.ResponseWriter, r *http.Request, st *State, c *Client,
	name string,
) (policy.Request, policy.Decision) {
	req, reason := decideRequest(w, r)
	if reason != policy.ReasonRule {
		return req, policy.Decision{Reason: reason}
	}
	if !c.Policies[name] {
		p.warnUnknownPolicy(c, name)
		return req, policy.Decision{Reason: policy.ReasonUnknownPolicy}
	}
	d := st.Policy.Evaluate(name, &req)
	if d.Reason == policy.ReasonUnknownPolicy {
		p.warnUnknownPolicy(c, name) // permitted, but removed by a reload
	}
	return req, d
}

// warnUnknownPolicy logs (sampled) a decide for a policy the client may not ask for.
func (p *Public) warnUnknownPolicy(c *Client, name string) {
	p.warn.Warn().Str("client", c.Name).Str("policy", truncate(name, maxLogName)).
		Msg("decide for an unknown policy or one the client may not ask for")
}

// client returns the client whose token the request carries as a bearer token, or nil.
// Clients are found by the SHA-256 of the token: the configuration holds only that.
func (st *State) client(h http.Header) *Client {
	v := h["Authorization"]
	if len(v) != 1 {
		return nil
	}
	token, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok || token == "" {
		return nil
	}
	return st.Clients[sha256.Sum256([]byte(token))]
}

// unauthorized answers a request without a known token: 401 and no body.
func (p *Public) unauthorized(w http.ResponseWriter, r *http.Request, st *State) {
	peer, _ := peerAddr(r)
	p.warn.Warn().Str("peer", formatIP(peer, st.LogIP)).Msg("decide without a known token")
	w.Header()["Www-Authenticate"] = p.headers.bearer
	w.WriteHeader(http.StatusUnauthorized)
}

// decideRequest reads the body of a decide. The reason is ReasonRule when the request
// can be evaluated, else ReasonBadRequest.
func decideRequest(w http.ResponseWriter, r *http.Request) (policy.Request, policy.Reason) {
	var in DecideRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDecideBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return policy.Request{}, policy.ReasonBadRequest
	}
	ip, err := checkIP(in.IP)
	if err != nil {
		return policy.Request{}, policy.ReasonBadRequest
	}
	req := policy.Request{IP: ip, Header: make(http.Header, len(in.Headers))}
	for k, v := range in.Headers {
		req.Header.Add(k, v) // x-a and X-A: two values, none replaced
	}
	return req, policy.ReasonRule
}

// Bodies of a decide answer around the reference; it needs no escaping (refChars).
const (
	decideAllow = `{"allowed":true,"ref":"`
	decideDeny  = `{"allowed":false,"ref":"`
	decideEnd   = "\"}\n"
)

// writeDecision writes the answer of a decide: the allow or deny status and
// {"allowed":…,"ref":"…"}. Nothing names the policy or rule: the caller may show the
// answer to its client.
func (p *Public) writeDecision(w http.ResponseWriter, st *State, allowed bool,
	ref *requestRef,
) {
	h := w.Header()
	h["Content-Type"] = p.headers.jsonType
	h["X-Content-Type-Options"] = p.headers.noSniff
	h["Cache-Control"] = p.headers.noStore
	status, body := st.DenyStatus, decideDeny
	if allowed {
		status, body = st.AllowStatus, decideAllow
	}
	b := make([]byte, 0, len(decideDeny)+maxRefLen+len(decideEnd))
	b = ref.appendTo(append(b, body...))
	w.WriteHeader(status)
	_, _ = w.Write(append(b, decideEnd...)) //nolint:errcheck // see Public.respond
}
