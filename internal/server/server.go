// Package server provides HTTP server setup and route registration for the gatekeeper API.
// It uses chi router for routing and provides middleware registration.
// The server is configured with timeout settings and supports graceful shutdown.
package server

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/handler"
	"github.com/dombyte/gatekeeper/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
)

// Server wraps the HTTP server and provides route management.
// It encapsulates the chi router and http.Server with gatekeeper-specific configuration.
type Server struct {
	// router is the chi router for HTTP request routing
	router *chi.Mux
	// httpServer is the underlying Go HTTP server
	httpServer *http.Server
	// config contains the static configuration for the server
	config *static.Config
	// logger is the injected logger for server operations
	logger zerolog.Logger
}

// SetLogger sets the logger for the server (used by factory).
func (s *Server) SetLogger(logger zerolog.Logger) {
	s.logger = logger
}

// NewServer creates a new HTTP server with optional configuration.
// It sets up the chi router, registers middleware, and configures the HTTP server
// with timeout settings from the provided configuration.
//
// Parameters:
//   - cfg: Static configuration containing port, timeout, and other settings
//   - decisionSvc: Decision service for request evaluation
//
// Returns:
//   - *Server: Configured HTTP server ready to serve requests
//   - error: Error if server creation fails
func NewServer(
	cfg *static.Config,
	decisionSvc handler.DecisionService,
) (*Server, error) {
	// Create router
	router := chi.NewRouter()

	// Add middleware
	router.Use(
		middleware.Recoverer(),
		middleware.Logger(cfg),
	)

	// Register routes
	RegisterRoutes(router, cfg, decisionSvc)

	// Create HTTP server
	httpServer := &http.Server{
		Handler:      router,
		Addr:         fmt.Sprintf(":%d", cfg.Port),
		WriteTimeout: time.Duration(cfg.Timeout) * time.Second,
		ReadTimeout:  time.Duration(cfg.Timeout) * time.Second,
		IdleTimeout:  time.Duration(cfg.Timeout*2) * time.Second,
	}

	return &Server{
		router:     router,
		httpServer: httpServer,
		config:     cfg,
	}, nil
}

// ListenAndServe starts the HTTP server on the specified address.
// It listens for incoming HTTP requests and serves them using the configured router.
//
// Parameters:
//   - addr: The address to listen on (e.g., ":8080")
//
// Returns:
//   - error: Error if the server fails to start or encounters an error while serving
func (s *Server) ListenAndServe(addr string) error {
	s.httpServer.Addr = addr
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the HTTP server.
// It stops the server from accepting new connections and waits for existing
// connections to finish processing before returning.
//
// Parameters:
//   - ctx: Context that controls the shutdown timeout
//
// Returns:
//   - error: Error if shutdown fails or the context deadline is exceeded
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
