package main

import (
	"fmt"
	"os"

	"github.com/dombyte/gatekeeper/internal/config/dynamic"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration files",
	RunE:  validateRunE,
}

func init() {
	rootCmd.AddCommand(validateCmd)

	validateCmd.Flags().StringP("static", "s", "", "Path to static config file")
	validateCmd.Flags().StringP("dynamic", "d", "", "Path to dynamic config file")
}

func validateRunE(cmd *cobra.Command, args []string) error {
	// Setup basic logging
	log.Logger = log.Output(os.Stdout)

	staticPath, _ := cmd.Flags().GetString("static")
	dynamicPath, _ := cmd.Flags().GetString("dynamic")

	// Validate static config if path provided or if both are empty (use defaults)
	if staticPath != "" || (staticPath == "" && dynamicPath == "") {
		if err := validateStaticConfig(staticPath); err != nil {
			return err
		}
	}

	// Validate dynamic config if path provided
	if dynamicPath != "" {
		if err := validateDynamicConfig(dynamicPath); err != nil {
			return err
		}
	}

	// If both paths are empty, also try default configs
	if staticPath == "" && dynamicPath == "" {
		if err := validateDefaultConfigs(); err != nil {
			return err
		}
	}

	fmt.Println("\nAll configuration files are valid")
	return nil
}

// validateStaticConfig validates static configuration from a given path or defaults
func validateStaticConfig(path string) error {
	staticCfg, err := static.LoadConfigFromFile(path)
	if err != nil {
		return fmt.Errorf("failed to load static config: %w", err)
	}

	if err := static.Validate(staticCfg); err != nil {
		return fmt.Errorf("invalid static config: %w", err)
	}

	fmt.Println("Static configuration is valid")
	return nil
}

// validateDynamicConfig validates dynamic configuration from a given path
func validateDynamicConfig(path string) error {
	dynamicCfg, err := dynamic.LoadConfig(path)
	if err != nil {
		return fmt.Errorf("failed to load dynamic config: %w", err)
	}

	if err := dynamic.Validate(dynamicCfg); err != nil {
		return fmt.Errorf("invalid dynamic config: %w", err)
	}

	fmt.Println("Dynamic configuration is valid")
	return nil
}

// validateDefaultConfigs validates default configuration files
func validateDefaultConfigs() error {
	// Try to load default static config
	staticCfg, err := static.LoadConfig(viper.GetViper())
	if err != nil {
		log.Warn().Err(err).Msg("no static config found")
	} else {
		if err := static.Validate(staticCfg); err != nil {
			return fmt.Errorf("invalid static config: %w", err)
		}
		fmt.Println("Static configuration is valid")
	}

	// Try to load default dynamic config
	staticCfg2, _ := static.LoadConfig(viper.GetViper())
	if staticCfg2 != nil && staticCfg2.Providers.File.Path != "" {
		if err := validateDynamicConfigFromStatic(staticCfg2); err != nil {
			return err
		}
	}

	return nil
}

// validateDynamicConfigFromStatic loads and validates dynamic config from static config path
func validateDynamicConfigFromStatic(staticCfg *static.Config) error {
	dynamicCfg, err := dynamic.LoadConfig(staticCfg.Providers.File.Path)
	if err != nil {
		return fmt.Errorf("failed to load dynamic config: %w", err)
	}

	if err := dynamic.Validate(dynamicCfg); err != nil {
		return fmt.Errorf("invalid dynamic config: %w", err)
	}

	fmt.Println("Dynamic configuration is valid")
	return nil
}
