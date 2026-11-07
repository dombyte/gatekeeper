package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/server"
	"github.com/dombyte/gatekeeper/internal/services"
	"github.com/dombyte/gatekeeper/internal/services/decision"
	"github.com/dombyte/gatekeeper/internal/services/ipmanager"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the gatekeeper server",
	RunE:  serveRunE,
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

// loadAndSetupConfig loads and validates static configuration and sets up logging.
//
// Returns:
//   - *static.Config: The loaded and validated static configuration
//   - *zerolog.Logger: The configured logger instance
//   - error: Error if configuration loading or logger setup fails
func loadAndSetupConfig() (*static.Config, *zerolog.Logger, error) {
	staticCfg, err := loadAndValidateStaticConfig()
	if err != nil {
		return nil, nil, err
	}

	logger, err := logging.SetupLogger(staticCfg.Log)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to setup logger: %w", err)
	}

	log.Logger = *logger
	return staticCfg, logger, nil
}

// loadAndInitializeServices loads dynamic configuration and initializes all services.
//
// Parameters:
//   - staticCfg: The static configuration
//   - logger: The logger instance for component logging
//
// Returns:
//   - *dynamic.Config: The loaded and validated dynamic configuration
//   - *ipmanager.Manager: The initialized IP manager
//   - *decision.Service: The initialized decision service
//   - *server.Server: The initialized HTTP server
//   - error: Error if any step fails
func loadAndInitializeServices(
	staticCfg *static.Config,
	logger zerolog.Logger,
) (*dynamic.Config, *ipmanager.Manager, *decision.Service, *server.Server, error) {
	dynamicCfg, err := loadAndValidateDynamicConfig(staticCfg)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	ipManager, decisionSvc, httpServer, err := services.InitializeAllServices(
		staticCfg, dynamicCfg, logger)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return dynamicCfg, ipManager, decisionSvc, httpServer, nil
}

// startWatchers starts all configured watchers (IP list and dynamic config).
//
// Parameters:
//   - staticCfg: The static configuration
//   - ipManager: The IP manager to start watching
//   - decisionSvc: The decision service for config reload
func startWatchers(
	staticCfg *static.Config,
	ipManager *ipmanager.Manager,
	decisionSvc *decision.Service,
) {
	ipManager.StartWatching()

	if staticCfg.Providers.File.Watch {
		startDynamicConfigWatcher(staticCfg, ipManager, decisionSvc)
	}
}

func serveRunE(_ *cobra.Command, _ []string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	staticCfg, logger, err := loadAndSetupConfig()
	if err != nil {
		return err
	}

	log.Info().Msg("starting gatekeeper server")

	_, ipManager, decisionSvc, httpServer, err := loadAndInitializeServices(staticCfg, *logger)
	if err != nil {
		return err
	}

	startWatchers(staticCfg, ipManager, decisionSvc)

	if err := startHTTPServer(ctx, httpServer, staticCfg); err != nil {
		return err
	}

	log.Info().Msg("server stopped")
	return nil
}

// loadAndValidateStaticConfig loads and validates static configuration
func loadAndValidateStaticConfig() (*static.Config, error) {
	staticCfg, err := static.LoadConfig(viper.GetViper())
	if err != nil {
		return nil, fmt.Errorf("failed to load static config: %w", err)
	}

	if err := static.Validate(staticCfg); err != nil {
		return nil, fmt.Errorf("invalid static config: %w", err)
	}

	return staticCfg, nil
}

// loadAndValidateDynamicConfig loads and validates dynamic configuration
func loadAndValidateDynamicConfig(staticCfg *static.Config) (*dynamic.Config, error) {
	dynamicCfg, err := dynamic.LoadConfig(staticCfg.Providers.File.Path)
	if err != nil {
		return nil, fmt.Errorf("failed to load dynamic config: %w", err)
	}

	if err := dynamic.Validate(dynamicCfg); err != nil {
		return nil, fmt.Errorf("invalid dynamic config: %w", err)
	}

	return dynamicCfg, nil
}

// startDynamicConfigWatcher starts a goroutine to watch dynamic config for changes
func startDynamicConfigWatcher(
	staticCfg *static.Config,
	ipManager *ipmanager.Manager,
	decisionSvc *decision.Service,
) {
	_ = staticCfg
	_ = ipManager
	_ = decisionSvc

	go runConfigWatcher(staticCfg, ipManager, decisionSvc)
}

// runConfigWatcher runs the dynamic config watcher in a goroutine.
func runConfigWatcher(
	staticCfg *static.Config,
	ipManager *ipmanager.Manager,
	decisionSvc *decision.Service,
) {
	handler := createConfigReloadHandler(ipManager, decisionSvc)
	watcher := dynamic.NewWatcher(staticCfg.Providers.File.Path, handler)
	if err := watcher.Watch(); err != nil {
		log.Error().Err(err).Msg("file watcher error")
	}
}

// createConfigReloadHandler creates the handler function for config reload.
func createConfigReloadHandler(
	ipManager *ipmanager.Manager,
	decisionSvc *decision.Service,
) func(*dynamic.Config) error {
	return func(cfg *dynamic.Config) error {
		return reloadConfigComponents(ipManager, decisionSvc, cfg)
	}
}

// reloadConfigComponents reloads IP lists and rules from the new config.
func reloadConfigComponents(
	ipManager *ipmanager.Manager,
	decisionSvc *decision.Service,
	cfg *dynamic.Config,
) error {
	log.Info().Msg("dynamic config changed, reloading...")

	// Reload IP lists
	if err := ipManager.Reload(cfg.IPList); err != nil {
		log.Error().Err(err).Msg("failed to reload IP lists")
		return err
	}

	// Reload rules
	if err := decisionSvc.ReloadRules(cfg.Rules); err != nil {
		log.Error().Err(err).Msg("failed to reload rules")
		return err
	}

	log.Info().Msg("dynamic config reloaded successfully")
	return nil
}

// startHTTPServer starts the HTTP server with graceful shutdown.
// It stops accepting new connections on signal and waits for existing
// connections to complete within the timeout period.
//
// Parameters:
//   - ctx: The parent context for cancellation
//   - httpServer: The HTTP server to start
//   - staticCfg: The static configuration
//
// Returns:
//   - error: Error if server fails to start
func startHTTPServer(
	ctx context.Context,
	httpServer *server.Server,
	staticCfg *static.Config,
) error {
	port := getServerPort(staticCfg)
	startServerInGoroutine(httpServer, port)

	sigChan := setupSignalHandling()
	<-sigChan
	log.Info().Msg("shutdown signal received: stopping new connections")

	return performGracefulShutdown(ctx, httpServer)
}

// getServerPort returns the port from config or viper flag.
func getServerPort(staticCfg *static.Config) int {
	port := staticCfg.Port
	if p := viper.GetInt("port"); p != 0 {
		port = p
	}
	return port
}

// startServerInGoroutine starts the HTTP server in a background goroutine.
func startServerInGoroutine(httpServer *server.Server, port int) {
	go func() {
		addr := fmt.Sprintf(":%d", port)
		log.Info().Int("port", port).Msg("server listening")
		if err := httpServer.ListenAndServe(addr); err != nil && err != http.ErrServerClosed {
			log.Error().Err(err).Msg("server error")
		}
	}()
}

// setupSignalHandling creates a signal channel for graceful shutdown.
func setupSignalHandling() chan os.Signal {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	return sigChan
}

// performGracefulShutdown waits for existing connections to complete.
func performGracefulShutdown(ctx context.Context, httpServer *server.Server) error {
	gracefulTimeout := 10 * time.Second
	shutdownCtx, shutdownCancel := context.WithTimeout(ctx, gracefulTimeout)
	defer shutdownCancel()

	log.Info().Msg("waiting for existing connections to complete...")
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Error().Err(err).Msg("server shutdown error")
	}
	return nil
}
