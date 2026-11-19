package iplist

import (
	"crypto/tls"
	"errors"
	"net/http"
	"time"
)

// Limits of the HTTP client used for URL sources.
const (
	maxRedirects        = 3
	maxIdleConns        = 10
	tlsHandshakeTimeout = 10 * time.Second
	idleConnTimeout     = 90 * time.Second
)

var (
	errTooManyRedirects = errors.New("too many redirects")
	errDowngrade        = errors.New("redirect from https to http refused")
)

// NewClient returns the HTTP client for URL sources: certificates always verified
// (TLS 1.2 or newer), the proxy from the environment, at most 3 redirects and never from
// https to http. Each fetch has its own timeout (context).
func NewClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdleConns,
		ExpectContinueTimeout: time.Second,
	}
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.TLSHandshakeTimeout = tlsHandshakeTimeout
	transport.IdleConnTimeout = idleConnTimeout
	return &http.Client{Transport: transport, CheckRedirect: checkRedirect}
}

// checkRedirect limits redirects and refuses a downgrade to plain http. A redirect to
// another host gets none of the source's headers: net/http drops only Authorization
// and Cookie, and a header such as an API key would reach the other host.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errTooManyRedirects
	}
	if req.URL.Scheme != "https" {
		return errDowngrade
	}
	if len(via) > 0 && req.URL.Host != via[0].URL.Host {
		for name := range req.Header {
			if !keepOnRedirect(name) {
				req.Header.Del(name)
			}
		}
	}
	return nil
}

// keepOnRedirect reports the headers sent to another host after a redirect: the ones
// gatekeeper sets itself, never the source's configured headers.
func keepOnRedirect(name string) bool {
	switch name {
	case "User-Agent", "If-None-Match", "If-Modified-Since":
		return true
	default:
		return false
	}
}
