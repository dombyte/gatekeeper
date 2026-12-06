// Package api serves gatekeeper over HTTP: the public listener with the forward-auth
// endpoints for the reverse proxy and the admin listener with metrics, checks, state and
// reload. Handlers normalise requests and call the policy; they hold no business logic.
package api

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"time"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/policy"
)

// Endpoints as recorded in metrics and logs.
const (
	EndpointVerify = "verify"
	EndpointCheck  = "check"
	EndpointDecide = "decide"
)

// IPMode says how client addresses appear in logs.
type IPMode uint8

// IP modes (log.ip).
const (
	IPFull IPMode = iota
	IPTruncate
	IPNone
)

// DecisionLog says which decisions are logged.
type DecisionLog uint8

// Decision log modes (log.decisions).
const (
	LogDeny DecisionLog = iota
	LogAll
	LogNone
)

// State is everything a request needs, swapped atomically on reload: the policy and the
// settings that may change at runtime. It is never modified after it was published.
type State struct {
	// Policy decides requests.
	Policy *policy.Snapshot
	// TrustedProxies may call /verify and name the client in the client IP header.
	TrustedProxies *bart.Lite
	// ClientIPHeader names the header with the client address (canonical form).
	ClientIPHeader string
	// IDHeader names the header with the proxy's request ID (canonical form; "" for
	// none).
	IDHeader string
	// AllowStatus and DenyStatus are the response status codes.
	AllowStatus, DenyStatus int
	// DenyPages are the HTML deny pages.
	DenyPages DenyPages
	// LogIP and LogDecisions configure the decision log.
	LogIP        IPMode
	LogDecisions DecisionLog
	// Recorder records metrics for this state's policies and rules.
	Recorder Recorder
	// Clients may ask for decisions on /decide/<policy>, by the SHA-256 of their token.
	Clients map[[sha256.Size]byte]*Client
}

// Client is a program that asks for decisions on /decide/<policy>.
type Client struct {
	// Name is the client name, logged as client.
	Name string
	// Policies are the policies the client may ask for.
	Policies map[string]bool
}

// StateSource returns the current state.
type StateSource interface {
	Current() *State
}

// Recorder records a decision in the metrics.
type Recorder interface {
	Decision(endpoint string, d policy.Decision, ip netip.Addr, elapsed time.Duration)
}

// Reloader runs the reload pipeline.
type Reloader interface {
	Reload(ctx context.Context) error
}

// StateReporter returns the runtime state shown on /debug/state (JSON-encodable).
type StateReporter interface {
	DebugState() any
}
