// Package models provides domain data structures for the gatekeeper API.
// These are pure data structures with no business logic, used across all layers.
package models

import "net/netip"

// Request represents an incoming request to be evaluated against access rules.
// It contains the essential information needed to match against rules and make decisions.
type Request struct {
	// IP is the client IP address
	IP netip.Addr
	// Host is the request host header value
	Host string
	// Path is the request URL path
	Path string
	// Method is the HTTP method (optional)
	Method string
}
