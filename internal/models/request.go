package models

import "net/netip"

// Request represents an incoming request to be evaluated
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
