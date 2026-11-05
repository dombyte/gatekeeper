// Package models provides domain data structures for the gatekeeper API.
// These are pure data structures with no business logic, used across all layers.
// All models use standard Go types and follow the principle of being simple data containers.
package models

import "net/netip"

// Decision represents the result of evaluating a request against access rules.
// It contains the allow/deny decision along with detailed reasoning and metadata.
type Decision struct {
	// Allowed indicates whether the request is allowed
	Allowed bool
	// Reason provides a human-readable explanation
	Reason string
	// Rule is the name of the rule that produced this decision
	Rule string
	// MatchedRules lists all rules that matched the request
	MatchedRules []string
	// EvaluationTimeNS is the time taken to evaluate in nanoseconds
	EvaluationTimeNS int64
	// IP is the client IP address from the request
	IP netip.Addr
}
