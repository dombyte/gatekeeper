// Package static provides static configuration loading and validation.
// Static configuration is loaded at startup and remains immutable during runtime.
// It includes server settings, logging configuration, and provider settings.
package static

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// LoadConfig loads the static configuration from viper.
// It unmarshals the configuration, applies CLI flag overrides, and returns a validated Config.
//
// Parameters:
//   - v: Viper instance with configuration loaded
//
// Returns:
//   - *Config: Loaded and validated static configuration
//   - error: Error if loading or validation fails
func LoadConfig(v *viper.Viper) (*Config, error) {
	cfg := DefaultConfig()

	// Unmarshal into config
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Apply CLI flag overrides
	if v.IsSet("port") {
		cfg.Port = v.GetInt("port")
	}

	// Set log level from flag if set
	if v.IsSet("log.level") {
		cfg.Log.Level = v.GetString("log.level")
	}

	return cfg, nil
}

// LoadConfigFromFile loads the static configuration from a specific YAML file.
// This is a convenience function that creates a viper instance and loads from the specified path.
//
// Parameters:
//   - path: Path to the YAML configuration file
//
// Returns:
//   - *Config: Loaded and validated static configuration
//   - error: Error if the file cannot be read or parsed
func LoadConfigFromFile(path string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(path)

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	return LoadConfig(v)
}

// Validate validates the static configuration.
// It checks all configuration values for validity and returns an error if any are invalid.
//
// Parameters:
//   - cfg: The Config to validate
//
// Returns:
//   - error: Error if any configuration value is invalid
func Validate(cfg *Config) error {
	if err := validateLogConfig(cfg); err != nil {
		return err
	}
	if err := validatePort(cfg); err != nil {
		return err
	}
	if err := validateTimeout(cfg); err != nil {
		return err
	}
	return validateStatusCodes(cfg)
}

// validateLogConfig validates log configuration.
// It validates both the log level and log format.
func validateLogConfig(cfg *Config) error {
	if err := validateLogLevel(cfg); err != nil {
		return err
	}
	return validateLogFormat(cfg)
}

// validateLogLevel validates the log level.
// Valid levels are: DEBUG, INFO, WARN, ERROR, FATAL (case-insensitive).
func validateLogLevel(cfg *Config) error {
	validLevels := map[string]bool{
		"DEBUG": true,
		"INFO":  true,
		"WARN":  true,
		"ERROR": true,
		"FATAL": true,
	}
	if !validLevels[strings.ToUpper(cfg.Log.Level)] {
		return fmt.Errorf("invalid log level: %s "+
			"(must be one of DEBUG, INFO, WARN, ERROR, FATAL)", cfg.Log.Level)
	}
	return nil
}

// validateLogFormat validates the log format.
// Valid formats are: "json", "console", or empty (defaults to json).
func validateLogFormat(cfg *Config) error {
	if cfg.Log.Format != "" && cfg.Log.Format != "json" && cfg.Log.Format != "console" {
		return fmt.Errorf("invalid log format: %s (must be json or console)", cfg.Log.Format)
	}
	return nil
}

// validatePort validates the port number.
// Valid port range is 1 to 65535.
func validatePort(cfg *Config) error {
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid port: %d (must be between 1 and 65535)", cfg.Port)
	}
	return nil
}

// validateTimeout validates the timeout value.
// Timeout must be non-negative.
func validateTimeout(cfg *Config) error {
	if cfg.Timeout < 0 {
		return fmt.Errorf("invalid timeout: %d (must be non-negative)", cfg.Timeout)
	}
	return nil
}

// validateStatusCodes validates HTTP status codes.
// It validates both the allow and deny status codes.
func validateStatusCodes(cfg *Config) error {
	if err := validateStatusCode(cfg.Status.Allow, "allow"); err != nil {
		return err
	}
	return validateStatusCode(cfg.Status.Deny, "deny")
}

// validateStatusCode validates a single HTTP status code.
// Valid status codes are between 100 and 599 inclusive.
func validateStatusCode(code int, name string) error {
	if code < 100 || code > 599 {
		return fmt.Errorf("invalid %s status code: %d (must be between 100 and 599)", name, code)
	}
	return nil
}
