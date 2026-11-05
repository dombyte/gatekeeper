// Package services provides factory functions for service creation.
// It centralizes service initialization with proper dependency injection.
// This package implements the factory pattern for creating all application services.
package services

import (
	"github.com/dombyte/gatekeeper/internal/conditions"
	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/handler"
	"github.com/dombyte/gatekeeper/internal/server"
	"github.com/dombyte/gatekeeper/internal/services/decision"
	"github.com/dombyte/gatekeeper/internal/services/ipmanager"
	"github.com/rs/zerolog"
)

// IPManagerOption is a functional option for IPManager configuration.
type IPManagerOption func(*ipmanager.Manager)

// WithIPManagerLogger sets the logger for IPManager.
// This enables component-specific logging with context.
func WithIPManagerLogger(logger zerolog.Logger) IPManagerOption {
	return func(m *ipmanager.Manager) {
		m.SetLogger(logger)
	}
}

// CreateIPManager creates a new IP Manager with optional configuration.
// It constructs the IP manager and applies any provided functional options.
//
// Parameters:
//   - cfg: The IP list configuration map
//   - opts: Optional functional options for IPManager configuration
//
// Returns:
//   - *ipmanager.Manager: The initialized IP manager
//   - error: Error if IP manager creation fails
func CreateIPManager(
	cfg map[string]dynamic.IPListConfig,
	opts ...IPManagerOption,
) (*ipmanager.Manager, error) {
	m, err := ipmanager.NewIPManager(cfg)
	if err != nil {
		return nil, err
	}

	for _, opt := range opts {
		opt(m)
	}

	return m, nil
}

// DecisionServiceOption is a functional option for DecisionService configuration.
type DecisionServiceOption func(*decision.Service)

// WithDecisionServiceLogger sets the logger for DecisionService.
// This enables component-specific logging with context.
func WithDecisionServiceLogger(logger zerolog.Logger) DecisionServiceOption {
	return func(s *decision.Service) {
		s.SetLogger(logger)
	}
}

// CreateDecisionService creates a new Decision Service with optional configuration.
// It constructs the decision service and applies any provided functional options.
//
// Parameters:
//   - ruleConfigs: The rule configurations to load
//   - ipManager: The IP list checker for IP lookups
//   - opts: Optional functional options for DecisionService configuration
//
// Returns:
//   - *decision.Service: The initialized decision service
//   - error: Error if decision service creation fails
func CreateDecisionService(
	ruleConfigs []dynamic.Rule,
	ipManager conditions.IPListChecker,
	opts ...DecisionServiceOption,
) (*decision.Service, error) {
	svc, err := decision.NewDecisionService(ruleConfigs, ipManager)
	if err != nil {
		return nil, err
	}

	for _, opt := range opts {
		opt(svc)
	}

	return svc, nil
}

// ServerOption is a functional option for Server configuration.
type ServerOption func(*server.Server)

// WithServerLogger sets the logger for Server.
// This enables component-specific logging with context.
func WithServerLogger(logger zerolog.Logger) ServerOption {
	return func(s *server.Server) {
		s.SetLogger(logger)
	}
}

// CreateServer creates a new HTTP Server with optional configuration.
// It constructs the HTTP server and applies any provided functional options.
//
// Parameters:
//   - staticCfg: The static configuration for server settings
//   - decisionSvc: The decision service for request evaluation
//   - opts: Optional functional options for Server configuration
//
// Returns:
//   - *server.Server: The initialized HTTP server
//   - error: Error if server creation fails
func CreateServer(
	staticCfg *static.Config,
	decisionSvc handler.DecisionService,
	opts ...ServerOption,
) (*server.Server, error) {
	s, err := server.NewServer(staticCfg, decisionSvc)
	if err != nil {
		return nil, err
	}

	for _, opt := range opts {
		opt(s)
	}

	return s, nil
}

// InitializeAllServices creates and initializes all services with proper dependency injection
// and functional options support. This is the recommended way to initialize services.
// It creates component-specific loggers and sets up all service dependencies.
//
// Parameters:
//   - staticCfg: The static configuration for the application
//   - dynamicCfg: The dynamic configuration containing rules and IP lists
//   - logger: The root logger for the application
//
// Returns:
//   - *ipmanager.Manager: The initialized IP manager
//   - *decision.Service: The initialized decision service
//   - *server.Server: The initialized HTTP server
//   - error: Error if any service fails to initialize
func InitializeAllServices(
	staticCfg *static.Config,
	dynamicCfg *dynamic.Config,
	logger zerolog.Logger,
) (*ipmanager.Manager, *decision.Service, *server.Server, error) {
	// Create logger with component context for each service
	ipManagerLogger := logger.With().Str("component", "ipmanager").Logger()
	decisionLogger := logger.With().Str("component", "decision_service").Logger()
	serverLogger := logger.With().Str("component", "http_server").Logger()

	// Create IP Manager with logger
	ipManager, err := CreateIPManager(
		dynamicCfg.IPList,
		WithIPManagerLogger(ipManagerLogger),
	)
	if err != nil {
		return nil, nil, nil, err
	}

	// Create Decision Service with logger
	decisionSvc, err := CreateDecisionService(
		dynamicCfg.Rules,
		ipManager,
		WithDecisionServiceLogger(decisionLogger),
	)
	if err != nil {
		return nil, nil, nil, err
	}

	// Create HTTP Server with logger
	// decisionSvc is *decision.Service which implements handler.DecisionService interface
	httpServer, err := CreateServer(
		staticCfg,
		decisionSvc,
		WithServerLogger(serverLogger),
	)
	if err != nil {
		return nil, nil, nil, err
	}

	return ipManager, decisionSvc, httpServer, nil
}
