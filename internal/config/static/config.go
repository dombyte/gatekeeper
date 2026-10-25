package static

import (

	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// LoadConfig loads the static configuration from viper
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

// LoadConfigFromFile loads the static configuration from a specific file
func LoadConfigFromFile(path string) (*Config, error) {
	v := viper.New()
	v.SetConfigFile(path)

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	return LoadConfig(v)
}

// Validate validates the static configuration
func Validate(cfg *Config) error {
	// Validate log level
	validLevels := map[string]bool{
		"DEBUG": true,
		"INFO":  true,
		"WARN":  true,
		"ERROR": true,
		"FATAL": true,
	}
	if !validLevels[strings.ToUpper(cfg.Log.Level)] {
		return fmt.Errorf("invalid log level: %s (must be one of DEBUG, INFO, WARN, ERROR, FATAL)", cfg.Log.Level)
	}

	// Validate log format
	if cfg.Log.Format != "" && cfg.Log.Format != "json" && cfg.Log.Format != "console" {
		return fmt.Errorf("invalid log format: %s (must be json or console)", cfg.Log.Format)
	}

	// Validate port
	if cfg.Port < 1 || cfg.Port > 65535 {
		return fmt.Errorf("invalid port: %d (must be between 1 and 65535)", cfg.Port)
	}

	// Validate timeout
	if cfg.Timeout < 0 {
		return fmt.Errorf("invalid timeout: %d (must be non-negative)", cfg.Timeout)
	}

	// Validate status codes
	if cfg.Status.Allow < 100 || cfg.Status.Allow > 599 {
		return fmt.Errorf("invalid allow status code: %d (must be between 100 and 599)", cfg.Status.Allow)
	}
	if cfg.Status.Deny < 100 || cfg.Status.Deny > 599 {
		return fmt.Errorf("invalid deny status code: %d (must be between 100 and 599)", cfg.Status.Deny)
	}

	return nil
}
