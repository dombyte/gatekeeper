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
	Long:  "Validate both static and dynamic configuration files for syntax and semantic errors.",
	RunE:  validateRunE,
}

func init() {
	rootCmd.AddCommand(validateCmd)

	validateCmd.Flags().StringP("static", "s", "", "Path to static config file")
	validateCmd.Flags().StringP("dynamic", "d", "", "Path to dynamic config file")
}

func validateRunE(cmd *cobra.Command, args []string) error {
	staticPath, _ := cmd.Flags().GetString("static")
	dynamicPath, _ := cmd.Flags().GetString("dynamic")

	// Setup basic logging
	log.Logger = log.Output(os.Stdout)

	// Validate static config
	if staticPath != "" || (staticPath == "" && dynamicPath == "") {
		staticCfg, err := static.LoadConfigFromFile(staticPath)
		if err != nil {
			return fmt.Errorf("failed to load static config: %w", err)
		}

		if err := static.Validate(staticCfg); err != nil {
			return fmt.Errorf("invalid static config: %w", err)
		}

		fmt.Println("✓ Static configuration is valid")
	}

	// Validate dynamic config
	if dynamicPath != "" {
		dynamicCfg, err := dynamic.LoadConfig(dynamicPath)
		if err != nil {
			return fmt.Errorf("failed to load dynamic config: %w", err)
		}

		if err := dynamic.Validate(dynamicCfg); err != nil {
			return fmt.Errorf("invalid dynamic config: %w", err)
		}

		fmt.Println("✓ Dynamic configuration is valid")
	}

	// If both paths provided or both empty (use defaults)
	if staticPath == "" && dynamicPath == "" {
		// Try to load default static config
		staticCfg, err := static.LoadConfig(viper.GetViper())
		if err != nil {
			log.Warn().Err(err).Msg("no static config found")
		} else {
			if err := static.Validate(staticCfg); err != nil {
				return fmt.Errorf("invalid static config: %w", err)
			}
			fmt.Println("✓ Static configuration is valid")
		}

		// Try to load default dynamic config
		staticCfg2, _ := static.LoadConfig(viper.GetViper())
		if staticCfg2 != nil && staticCfg2.Providers.File.Path != "" {
			dynamicCfg, err := dynamic.LoadConfig(staticCfg2.Providers.File.Path)
			if err != nil {
				return fmt.Errorf("failed to load dynamic config: %w", err)
			}

			if err := dynamic.Validate(dynamicCfg); err != nil {
				return fmt.Errorf("invalid dynamic config: %w", err)
			}

			fmt.Println("✓ Dynamic configuration is valid")
		}
	}

	fmt.Println("\nAll configuration files are valid!")
	return nil
}
