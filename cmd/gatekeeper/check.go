// Package main provides the check command for gatekeeper.
// The check command validates IP addresses against access rules.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/services/decision"
	"github.com/dombyte/gatekeeper/internal/services/ipmanager"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check if an IP is allowed or denied",
	RunE:  checkRunE,
}

func init() {
	rootCmd.AddCommand(checkCmd)

	checkCmd.Flags().StringP("ip", "i", "", "IP address to check")
	checkCmd.Flags().StringP("host", "H", "", "Host header value")
	checkCmd.Flags().StringP("path", "p", "/", "Request path")
	checkCmd.Flags().StringP("config", "c", "", "Path to dynamic config file")
	_ = checkCmd.MarkFlagRequired("ip")
}

// checkRunE validates an IP address against the configured rules and outputs the result.
func checkRunE(cmd *cobra.Command, _ []string) error {
	ctx := context.Background()

	// Get and validate flags
	ip, host, path, configPath, err := getCheckFlags(cmd)
	if err != nil {
		return err
	}

	// Setup logging configuration
	if err := setupCheckLogging(); err != nil {
		return err
	}

	// Load and validate dynamic configuration
	dynamicCfg, err := loadAndValidateDynamicConfigFromPath(configPath)
	if err != nil {
		return err
	}

	// Initialize services and evaluate
	return evaluateAndOutput(ctx, ip, host, path, dynamicCfg)
}

// getCheckFlags retrieves and validates all CLI flags.
func getCheckFlags(cmd *cobra.Command) (netip.Addr, string, string, string, error) {
	ip, err := getAndParseIP(cmd)
	if err != nil {
		return netip.Addr{}, "", "", "", err
	}
	host, path, configPath := getRequestParameters(cmd)
	return ip, host, path, configPath, nil
}

// setupCheckLogging sets up logging configuration for the check command.
func setupCheckLogging() error {
	logger, err := setupLoggingFromConfig()
	if err != nil {
		return err
	}
	log.Logger = *logger
	return nil
}

// evaluateAndOutput initializes services, evaluates the request, and outputs the result.
func evaluateAndOutput(
	ctx context.Context,
	ip netip.Addr,
	host, path string,
	dynamicCfg *dynamic.Config,
) error {
	_, decisionSvc, err := initializeServices(dynamicCfg)
	if err != nil {
		return err
	}

	req := &models.Request{
		IP:   ip,
		Host: host,
		Path: path,
	}

	dec, err := decisionSvc.EvaluateRequest(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to evaluate: %w", err)
	}

	return outputDecisionResult(ip, host, path, dec)
}

// getAndParseIP retrieves the IP flag and parses it into a netip.Addr.
func getAndParseIP(cmd *cobra.Command) (netip.Addr, error) {
	ipStr, _ := cmd.Flags().GetString("ip")
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address: %w", err)
	}
	return ip, nil
}

// getRequestParameters retrieves host, path, and config path flags.
func getRequestParameters(cmd *cobra.Command) (string, string, string) {
	host, _ := cmd.Flags().GetString("host")
	path, _ := cmd.Flags().GetString("path")
	configPath, _ := cmd.Flags().GetString("config")
	return host, path, configPath
}

// setupLoggingFromConfig loads static config and sets up logging.
func setupLoggingFromConfig() (*zerolog.Logger, error) {
	staticCfg, err := static.LoadConfig(viper.GetViper())
	if err != nil {
		log.Warn().Err(err).Msg("failed to load static config, using defaults")
		staticCfg = &static.Config{}
	}

	logger, err := logging.SetupLogger(staticCfg.Log)
	if err != nil {
		return nil, fmt.Errorf("failed to setup logger: %w", err)
	}
	return logger, nil
}

// loadAndValidateDynamicConfigFromPath loads and validates the dynamic configuration
// from a given path.
func loadAndValidateDynamicConfigFromPath(configPath string) (*dynamic.Config, error) {
	dynamicCfg, err := dynamic.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load dynamic config: %w", err)
	}

	if err := dynamic.Validate(dynamicCfg); err != nil {
		return nil, fmt.Errorf("invalid dynamic config: %w", err)
	}
	return dynamicCfg, nil
}

// initializeServices creates the IP manager and decision service.
func initializeServices(cfg *dynamic.Config) (*ipmanager.Manager, *decision.Service, error) {
	ipManager, err := ipmanager.NewIPManager(cfg.IPList)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize IP manager: %w", err)
	}

	decisionSvc, err := decision.NewDecisionService(cfg.Rules, ipManager)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize decision service: %w", err)
	}
	return ipManager, decisionSvc, nil
}

// outputDecisionResult formats and prints the decision result as JSON.
func outputDecisionResult(ip netip.Addr, host, path string, dec *models.Decision) error {
	result := map[string]interface{}{
		"ip":                 ip.String(),
		"host":               host,
		"path":               path,
		"allowed":            dec.Allowed,
		"reason":             dec.Reason,
		"rule":               dec.Rule,
		"matched_rules":      dec.MatchedRules,
		"evaluation_time_ns": dec.EvaluationTimeNS,
	}

	jsonBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal result: %w", err)
	}

	fmt.Println(string(jsonBytes))
	return nil
}
