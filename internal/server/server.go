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
)

// Server wraps the HTTP server
type Server struct {
	router     *chi.Mux
	httpServer *http.Server
	config     *static.Config
}

// NewServer creates a new HTTP server
func NewServer(cfg *static.Config, decisionSvc handler.DecisionService) (*Server, error) {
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

// ListenAndServe starts the HTTP server
func (s *Server) ListenAndServe(addr string) error {
	s.httpServer.Addr = addr
	return s.httpServer.ListenAndServe()
}

// Shutdown shuts down the HTTP server
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
