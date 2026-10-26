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
	"github.com/dombyte/gatekeeper/internal/services/decision"
	"github.com/dombyte/gatekeeper/internal/services/ipmanager"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the gatekeeper server",
	Long:  "Start the gatekeeper HTTP server with the configured settings.",
	RunE:  serveRunE,
}

func init() {
	rootCmd.AddCommand(serveCmd)
}

func serveRunE(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Load static configuration
	staticCfg, err := static.LoadConfig(viper.GetViper())
	if err != nil {
		return fmt.Errorf("failed to load static config: %w", err)
	}

	// Validate static config
	if err := static.Validate(staticCfg); err != nil {
		return fmt.Errorf("invalid static config: %w", err)
	}

	// Setup logging
	logger, err := logging.SetupLogger(staticCfg.Log)
	if err != nil {
		return fmt.Errorf("failed to setup logger: %w", err)
	}
	log.Logger = *logger

	log.Info().Msg("starting gatekeeper server")

	// Load dynamic configuration
	dynamicCfg, err := dynamic.LoadConfig(staticCfg.Providers.File.Path)
	if err != nil {
		return fmt.Errorf("failed to load dynamic config: %w", err)
	}

	// Validate dynamic config
	if err := dynamic.Validate(dynamicCfg); err != nil {
		return fmt.Errorf("invalid dynamic config: %w", err)
	}

	// Initialize IP List Manager
	ipManager, err := ipmanager.NewIPManager(dynamicCfg.IPList)
	if err != nil {
		return fmt.Errorf("failed to initialize IP manager: %w", err)
	}

	// Start watching IP list source files for changes
	ipManager.StartWatching()

	// Initialize Decision Service
	decisionSvc, err := decision.NewDecisionService(dynamicCfg.Rules, ipManager)
	if err != nil {
		return fmt.Errorf("failed to initialize decision service: %w", err)
	}

	// Create HTTP server
	httpServer, err := server.NewServer(staticCfg, decisionSvc)
	if err != nil {
		return fmt.Errorf("failed to create HTTP server: %w", err)
	}

	// Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start watching dynamic config if enabled
	if staticCfg.Providers.File.Watch {
		go func() {
			watcher := dynamic.NewWatcher(staticCfg.Providers.File.Path, func(cfg *dynamic.Config) error {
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
			})
			if err := watcher.Watch(); err != nil {
				log.Error().Err(err).Msg("file watcher error")
			}
		}()
	}

	// Start server in goroutine
	go func() {
		port := staticCfg.Port
		if p := viper.GetInt("port"); p != 0 {
			port = p
		}

		log.Info().Int("port", port).Msg("server listening")
		if err := httpServer.ListenAndServe(fmt.Sprintf(":%d", port)); err != nil && err != http.ErrServerClosed {
			log.Error().Err(err).Msg("server error")
		}
	}()

	// Wait for signal
	<-sigChan
	log.Info().Msg("shutting down...")

	// Shutdown gracefully
	shutdownCtx, shutdownCancel := context.WithTimeout(ctx, 10*time.Second)
	defer shutdownCancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Error().Err(err).Msg("server shutdown error")
	}

	log.Info().Msg("server stopped")
	return nil
}
