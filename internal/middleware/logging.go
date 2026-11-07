// Package middleware provides HTTP middleware for the gatekeeper API.
// It includes request logging, error recovery, and other cross-cutting concerns.
// All middleware follows the chi middleware signature: func(http.Handler) http.Handler
package middleware

import (
	"net/http"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/rs/zerolog/log"
)

// DecisionLogger is an interface that allows handlers to store decision information
// for centralized logging. This avoids circular dependencies by allowing handlers
// to pass decision data to the middleware without direct coupling.
type DecisionLogger interface {
	// SetDecision stores the decision for logging by the middleware
	SetDecision(dec *models.Decision)
}

// responseWriter wraps http.ResponseWriter to capture the status code and decision.
// It also stores decision information that can be set by handlers for centralized logging.
type responseWriter struct {
	// http.ResponseWriter is the underlying response writer
	http.ResponseWriter
	// status captures the HTTP status code written
	status int
	// decision stores the decision made by the service for logging
	decision *models.Decision
}

// SetDecision stores the decision for logging.
// This is called by handlers to pass decision information to the middleware.
func (w *responseWriter) SetDecision(dec *models.Decision) {
	w.decision = dec
}

// WriteHeader implements http.ResponseWriter and captures the status code.
// This allows the middleware to log the final status code of the response.
func (w *responseWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Flush implements http.Flusher interface for response flushing support.
// This delegates to the underlying ResponseWriter if it supports flushing.
func (w *responseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Logger is a middleware that logs HTTP requests with decision information.
// It captures request details, response status codes, and decision information
// for comprehensive request logging. The logging level (INFO vs DEBUG) determines
// the amount of detail logged.
//
// Parameters:
//   - cfg: Static configuration containing log level settings
//
// Returns:
//   - A middleware function that can be used with chi router
func Logger(cfg *static.Config) func(http.Handler) http.Handler {
	isDebug := cfg.Log.Level == "DEBUG"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			processRequest(next, w, r, isDebug)
		})
	}
}

// processRequest handles the request processing and logging.
func processRequest(
	next http.Handler,
	w http.ResponseWriter,
	r *http.Request,
	isDebug bool,
) {
	start := time.Now()

	// Wrap response writer to capture status code and decision
	wrapped := &responseWriter{ResponseWriter: w, status: 200}

	next.ServeHTTP(wrapped, r)

	duration := time.Since(start)
	dec := wrapped.decision

	// Only log denied requests
	if dec != nil && !dec.Allowed {
		logDeniedRequest(wrapped, r, dec, isDebug, duration)
	}
}

// logDeniedRequest logs a denied request with appropriate detail level.
func logDeniedRequest(
	wrapped *responseWriter,
	r *http.Request,
	dec *models.Decision,
	isDebug bool,
	duration time.Duration,
) {
	if isDebug {
		// Build detailed log event for DEBUG level
		event := log.Debug().
			Str("method", r.Method).
			Str("path", r.URL.Path).
			Str("remote_addr", r.RemoteAddr).
			Int("status", wrapped.status).
			Int64("duration_ns", duration.Nanoseconds()).
			Dur("duration_ms", duration).
			Bool("allowed", dec.Allowed).
			Str("rule", dec.Rule).
			Str("reason", dec.Reason).
			Int64("evaluation_time_ns", dec.EvaluationTimeNS)
		if len(dec.MatchedRules) > 0 {
			event = event.Strs("matched_rules", dec.MatchedRules)
		}
		event.Msg("request denied")
	} else if dec.Reason != "" {
		// Simple log for INFO level with decision info
		log.Info().
			Str("ip", dec.IP.String()).
			Bool("allowed", dec.Allowed).
			Str("reason", dec.Reason).
			Msg("request denied")
	}
}
