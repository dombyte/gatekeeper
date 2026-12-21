package api

import (
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"

	"github.com/rs/zerolog"
)

// responseHeaders are the preallocated header values of a deny response, so writing
// them allocates nothing.
type responseHeaders struct {
	contentType, htmlType, noSniff, noStore, csp []string
	// jsonType, post and bearer are the headers of /decide answers.
	jsonType, post, bearer []string
	// body is the body of a deny response without a page.
	body []byte
}

// pageCSP is the Content-Security-Policy of a deny page. The page is served on the
// protected host, where every other resource is denied as well: it must be
// self-contained (inline styles, data: images), and it runs no scripts.
const pageCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func newResponseHeaders() responseHeaders {
	return responseHeaders{
		contentType: []string{"text/plain; charset=utf-8"},
		htmlType:    []string{"text/html; charset=utf-8"},
		noSniff:     []string{"nosniff"},
		noStore:     []string{"no-store"},
		csp:         []string{pageCSP},
		jsonType:    []string{"application/json"},
		post:        []string{http.MethodPost},
		bearer:      []string{`Bearer realm="gatekeeper"`},
		body:        []byte("Forbidden\n"),
	}
}

// set sets the deny headers on h.
func (rh responseHeaders) set(h http.Header) {
	h["Content-Type"] = rh.contentType
	h["X-Content-Type-Options"] = rh.noSniff
	h["Cache-Control"] = rh.noStore
}

// setHTML sets the headers of a deny page on h.
func (rh responseHeaders) setHTML(h http.Header) {
	h["Content-Type"] = rh.htmlType
	h["X-Content-Type-Options"] = rh.noSniff
	h["Cache-Control"] = rh.noStore
	h["Content-Security-Policy"] = rh.csp
}

// acceptsHTML reports whether the client asks for HTML (a browser); API clients and
// tools get the plain text body.
func acceptsHTML(r *http.Request) bool {
	for _, v := range r.Header["Accept"] {
		if strings.Contains(v, "text/html") {
			return true
		}
	}
	return false
}

// health answers 200 while serving and 503 during shutdown.
func health(stopping *atomic.Bool) http.HandlerFunc {
	ok := []byte(`{"status":"ok"}` + "\n")
	shuttingDown := []byte(`{"status":"shutting_down"}` + "\n")
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if stopping.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(shuttingDown) //nolint:errcheck // see Public.respond
			return
		}
		_, _ = w.Write(ok) //nolint:errcheck // see Public.respond
	}
}

// logPanic logs a recovered panic with the request, its reference and the stack.
func logPanic(log zerolog.Logger, r *http.Request, v any, ref requestRef) {
	ref.addTo(log.Error()).Str("method", r.Method).Str("path", r.URL.Path).
		Str("panic", fmt.Sprint(v)).Bytes("stack", debug.Stack()).Msg("panic recovered")
}
