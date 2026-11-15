package api

import (
	"fmt"
	"net/http"
	"runtime/debug"
	"sync/atomic"

	"github.com/rs/zerolog"
)

// responseHeaders are the preallocated header values of a deny response, so writing
// them allocates nothing.
type responseHeaders struct {
	contentType, noSniff, noStore []string
	// body is the body of a deny response.
	body []byte
}

func newResponseHeaders() responseHeaders {
	return responseHeaders{
		contentType: []string{"text/plain; charset=utf-8"},
		noSniff:     []string{"nosniff"},
		noStore:     []string{"no-store"},
		body:        []byte("Forbidden\n"),
	}
}

// set sets the deny headers on h.
func (rh responseHeaders) set(h http.Header) {
	h["Content-Type"] = rh.contentType
	h["X-Content-Type-Options"] = rh.noSniff
	h["Cache-Control"] = rh.noStore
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

// logPanic logs a recovered panic with the request and the stack.
func logPanic(log zerolog.Logger, r *http.Request, v any) {
	log.Error().Str("method", r.Method).Str("path", r.URL.Path).
		Str("panic", fmt.Sprint(v)).Bytes("stack", debug.Stack()).Msg("panic recovered")
}
