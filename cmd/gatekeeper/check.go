package main

import (

	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/models"
	"github.com/dombyte/gatekeeper/internal/services/decision"
	"github.com/dombyte/gatekeeper/internal/services/ipmanager"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check if an IP is allowed or denied",
	Long:  "Check if an IP address is allowed or denied based on the configured rules.",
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

func checkRunE(cmd *cobra.Command, args []string) error {
	ctx := context.Background()

	// Get flags
	ipStr, _ := cmd.Flags().GetString("ip")
	host, _ := cmd.Flags().GetString("host")
	path, _ := cmd.Flags().GetString("path")
	configPath, _ := cmd.Flags().GetString("config")

	// Parse IP
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return fmt.Errorf("invalid IP address: %w", err)
	}

	// Load static configuration for logging
	staticCfg, err := static.LoadConfig(viper.GetViper())
	if err != nil {
		log.Warn().Err(err).Msg("failed to load static config, using defaults")
		staticCfg = &static.Config{}
	}

	// Setup logging
	logger, err := logging.SetupLogger(staticCfg.Log)
	if err != nil {
		return fmt.Errorf("failed to setup logger: %w", err)
	}
	log.Logger = *logger

	// Load dynamic configuration
	dynamicCfg, err := dynamic.LoadConfig(configPath)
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

	// Initialize Decision Service
	decisionSvc, err := decision.NewDecisionService(dynamicCfg.Rules, ipManager)
	if err != nil {
		return fmt.Errorf("failed to initialize decision service: %w", err)
	}

	// Create request
	req := &models.Request{
		IP:   ip,
		Host: host,
		Path: path,
	}

	// Evaluate
	dec, err := decisionSvc.EvaluateRequest(ctx, req)
	if err != nil {
		return fmt.Errorf("failed to evaluate: %w", err)
	}

	// Output result
	result := map[string]interface{}{
		"ip":               ip.String(),
		"host":             host,
		"path":             path,
		"allowed":          dec.Allowed,
		"reason":           dec.Reason,
		"rule":             dec.Rule,
		"matched_rules":    dec.MatchedRules,
		"evaluation_time_ns": dec.EvaluationTimeNS,
	}

	jsonBytes, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal result: %w", err)
	}

	fmt.Fprintln(os.Stdout, string(jsonBytes))
	return nil
}
