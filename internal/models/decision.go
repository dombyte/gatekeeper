package models

import "net/netip"

// Decision represents the result of evaluating a request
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
