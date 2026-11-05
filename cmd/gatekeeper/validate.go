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

// validateRunE is the main entry point for the validate command.
// It validates static and dynamic configuration files based on provided flags.
func validateRunE(cmd *cobra.Command, _ []string) error {
	// Setup basic logging
	log.Logger = log.Output(os.Stdout)

	staticPath, _ := cmd.Flags().GetString("static")
	dynamicPath, _ := cmd.Flags().GetString("dynamic")

	// Validate configurations based on provided paths
	if err := validateConfigs(staticPath, dynamicPath); err != nil {
		return err
	}

	fmt.Println("\nAll configuration files are valid")
	return nil
}

// validateConfigs validates both static and dynamic configurations based on the provided paths.
// If no paths are provided, it validates default configurations.
func validateConfigs(staticPath, dynamicPath string) error {
	// Validate static config if path provided or if both are empty
	if shouldValidateStatic(staticPath, dynamicPath) {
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

	return nil
}

// shouldValidateStatic determines if static config should be validated.
func shouldValidateStatic(staticPath, dynamicPath string) bool {
	return staticPath != "" || (staticPath == "" && dynamicPath == "")
}

// configValidator defines the interface for loading and validating configuration.
type configValidator interface {
	Load(path string) (interface{}, error)
	Validate(cfg interface{}) error
	GetSuccessMessage() string
}

// staticConfigValidator implements configValidator for static configuration.
type staticConfigValidator struct{}

func (staticConfigValidator) Load(path string) (interface{}, error) {
	return static.LoadConfigFromFile(path)
}

func (staticConfigValidator) Validate(cfg interface{}) error {
	return static.Validate(cfg.(*static.Config))
}

func (staticConfigValidator) GetSuccessMessage() string {
	return "Static configuration is valid"
}

// dynamicConfigValidator implements configValidator for dynamic configuration.
type dynamicConfigValidator struct{}

func (dynamicConfigValidator) Load(path string) (interface{}, error) {
	return dynamic.LoadConfig(path)
}

func (dynamicConfigValidator) Validate(cfg interface{}) error {
	return dynamic.Validate(cfg.(*dynamic.Config))
}

func (dynamicConfigValidator) GetSuccessMessage() string {
	return "Dynamic configuration is valid"
}

// validateConfigWithValidator validates configuration using a validator interface.
func validateConfigWithValidator(v configValidator, path string) error {
	cfg, err := v.Load(path)
	if err != nil {
		return err
	}

	if err := v.Validate(cfg); err != nil {
		return err
	}

	fmt.Println(v.GetSuccessMessage())
	return nil
}

// validateStaticConfig validates static configuration from a given path or defaults.
// It loads the configuration, validates it, and prints a success message.
func validateStaticConfig(path string) error {
	return validateConfigWithValidator(staticConfigValidator{}, path)
}

// validateDynamicConfig validates dynamic configuration from a given path.
// It loads the configuration, validates it, and prints a success message.
func validateDynamicConfig(path string) error {
	return validateConfigWithValidator(dynamicConfigValidator{}, path)
}

// validateDefaultConfigs validates default configuration files.
// It attempts to load and validate the default static config and any associated dynamic config.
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
		// Try to load default dynamic config from static config path
		if staticCfg.Providers.File.Path != "" {
			if err := validateDynamicConfig(staticCfg.Providers.File.Path); err != nil {
				return err
			}
		}
	}

	return nil
}
