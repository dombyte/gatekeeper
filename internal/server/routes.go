package server

import (
	"github.com/go-chi/chi/v5"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/handler"
)

// RegisterRoutes registers all HTTP routes on the provided chi router.
// It sets up endpoints for health checks, request evaluation, verification, and debug routes.
//
// Parameters:
//   - router: The chi router to register routes on
//   - cfg: Static configuration for endpoint behavior
//   - decisionSvc: Decision service for evaluating requests
//
// Routes registered:
//   - GET /health - Health check endpoint
//   - POST /check - Evaluate a request against rules
//   - GET /verify - Verify the configuration is working
//   - GET /verify/{rule-name} - Verify a specific rule
//   - GET /debug/* - Debug endpoints (only when log level is DEBUG)
func RegisterRoutes(router chi.Router, cfg *static.Config, decisionSvc handler.DecisionService) {
	// Health check endpoint
	router.Get("/health", handler.HealthHandler())

	// Check endpoint
	router.Post("/check", handler.CheckHandler(decisionSvc, cfg))

	// Verify endpoint
	router.Get("/verify", handler.VerifyHandler(decisionSvc, cfg))
	router.Get("/verify/{rule-name}", handler.VerifyRuleHandler(decisionSvc, cfg))

	// Debug endpoints (only enabled when log level is DEBUG)
	if cfg.Log.Level == "DEBUG" {
		router.Route("/debug", func(r chi.Router) {
			r.Get("/", handler.DebugHandler(cfg))
			r.Get("/reload", handler.DebugReloadHandler())
			r.Get("/config", handler.DebugConfigHandler(decisionSvc))
		})
	}
}
