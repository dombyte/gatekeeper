package server

import (

	"github.com/go-chi/chi/v5"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/handler"
)

// RegisterRoutes registers all HTTP routes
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
