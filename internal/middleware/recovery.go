package middleware

import (
	"net/http"
	"runtime/debug"

	"github.com/rs/zerolog/log"
)

// Recoverer is a middleware that recovers from panics in HTTP handlers.
// It catches panics, logs them with stack traces, and returns a 500 Internal Server Error
// response. This prevents crashes from taking down the entire server.
//
// Note: This follows the panic policy of this project: panics should only occur
// during startup, not at runtime. This middleware provides a safety net for unexpected panics.
//
// Returns:
//   - A middleware function that can be used with chi router
func Recoverer() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if err := recover(); err != nil {
					// Log the panic with full context for debugging
					log.Error().
						Interface("panic", err).
						Str("method", r.Method).
						Str("path", r.URL.Path).
						Str("stack", string(debug.Stack())).
						Msg("panic recovered")

					// Return 500 error to client
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte("Internal Server Error"))
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}
