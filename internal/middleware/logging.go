package middleware

import (
	"net/http"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/rs/zerolog/log"
)

// DecisionLogger is an interface that allows handlers to store decision information
// for centralized logging. This avoids circular dependencies.
type DecisionLogger interface {
	SetDecision(dec *models.Decision)
}

// responseWriter wraps http.ResponseWriter to capture the status code and decision
// It also stores decision information that can be set by handlers
type responseWriter struct {
	http.ResponseWriter
	status   int
	decision *models.Decision
}

// SetDecision stores the decision for logging
func (rw *responseWriter) SetDecision(dec *models.Decision) {
	rw.decision = dec
}

// WriteHeader implements http.ResponseWriter
func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

// Flush implements http.Flusher interface
func (rw *responseWriter) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Logger is a middleware that logs HTTP requests
func Logger(cfg *static.Config) func(http.Handler) http.Handler {
	isDebug := cfg.Log.Level == "DEBUG"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			// Wrap response writer to capture status code and decision
			wrapped := &responseWriter{ResponseWriter: w, status: 200}

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)

			// For INFO level: simple log with ip, allowed, reason
			// For DEBUG level: full details
			if isDebug {
				// Build detailed log event
				event := log.Debug().
					Str("method", r.Method).
					Str("path", r.URL.Path).
					Str("remote_addr", r.RemoteAddr).
					Int("status", wrapped.status).
					Int64("duration_ns", duration.Nanoseconds()).
					Dur("duration_ms", duration)

				// Add decision information if available
				if wrapped.decision != nil {
					dec := wrapped.decision
					event = event.
						Bool("allowed", dec.Allowed).
						Str("rule", dec.Rule).
						Str("reason", dec.Reason).
						Int64("evaluation_time_ns", dec.EvaluationTimeNS)
					if len(dec.MatchedRules) > 0 {
						event = event.Strs("matched_rules", dec.MatchedRules)
					}
				}

				event.Msg("request completed")
			} else {
				// Simple log for INFO level: ip, allowed, reason
				if wrapped.decision != nil && wrapped.decision.Reason != "" {
					// If we have decision info, use it with IP from decision
					log.Info().
						Str("ip", wrapped.decision.IP.String()).
						Bool("allowed", wrapped.decision.Allowed).
						Str("reason", wrapped.decision.Reason).
						Msg("request")
				} else {
					// Fallback to basic info
					log.Info().
						Str("ip", r.RemoteAddr).
						Str("path", r.URL.Path).
						Int("status", wrapped.status).
						Msg("request")
				}
			}
		})
	}
}
