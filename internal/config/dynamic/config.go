package dynamic

import (

	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// LoadConfig loads the dynamic configuration from a file
func LoadConfig(path string) (*Config, error) {
	// Get absolute path
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to get absolute path: %w", err)
	}

	// Check if file exists
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("dynamic config file not found: %s", absPath)
	}

	// Read file
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read dynamic config file: %w", err)
	}

	// Parse YAML
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse dynamic config: %w", err)
	}

	return cfg, nil
}

// LoadConfigFromViper loads the dynamic configuration from viper
func LoadConfigFromViper(v *viper.Viper) (*Config, error) {
	cfg := DefaultConfig()

	// Unmarshal into config
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal dynamic config: %w", err)
	}

	return cfg, nil
}

// Validate validates the dynamic configuration
func Validate(cfg *Config) error {
	// Validate IP lists - check for duplicate names
	ipListNames := make(map[string]bool)
	for name, listCfg := range cfg.IPList {
		if name == "" {
			return fmt.Errorf("IP list name cannot be empty")
		}
		if ipListNames[name] {
			return fmt.Errorf("duplicate IP list name: '%s'", name)
		}
		ipListNames[name] = true

		if len(listCfg) == 0 {
			return fmt.Errorf("IP list '%s' has no sources", name)
		}
		for _, source := range listCfg {
			if source.File == "" && source.Remote == "" {
				return fmt.Errorf("IP list source for '%s' must have either file or remote", name)
			}
			if source.File != "" && source.Remote != "" {
				return fmt.Errorf("IP list source for '%s' cannot have both file and remote", name)
			}
			if source.MaxSize <= 0 {
				source.MaxSize = 10 // Default to 10MB
			}
		}
	}

	// Validate rules - check for duplicate names
	ruleNames := make(map[string]bool)
	for i, rule := range cfg.Rules {
		if rule.Name == "" {
			return fmt.Errorf("rule %d: name cannot be empty", i+1)
		}
		if ruleNames[rule.Name] {
			return fmt.Errorf("duplicate rule name: '%s'", rule.Name)
		}
		ruleNames[rule.Name] = true

		// From and Path are optional - if not provided, rule matches all
		// This allows for rules that match based on IP conditions only
		if rule.From == "" {
			cfg.Rules[i].From = "*"
		}
		if rule.Path == "" {
			cfg.Rules[i].Path = "*"
		}

		// Validate precedence
		if rule.Precedence != "" && rule.Precedence != "allow" && rule.Precedence != "deny" {
			return fmt.Errorf("rule '%s': invalid precedence '%s' (must be 'allow' or 'deny')", rule.Name, rule.Precedence)
		}

		// Normalize precedence (default to deny)
		if rule.Precedence == "" {
			cfg.Rules[i].Precedence = "deny"
		}
	}

	return nil
}

// SaveConfig saves the dynamic configuration to a file
func SaveConfig(cfg *Config, path string) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// MatchDomain checks if a domain matches a pattern
func MatchDomain(pattern, domain string) bool {
	// Exact match
	if pattern == domain {
		return true
	}

	// Wildcard match
	if strings.HasPrefix(pattern, "*") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(domain, suffix)
	}

	return false
}

// MatchPath checks if a path matches a pattern
func MatchPath(pattern, path string) bool {
	// Exact match
	if pattern == path {
		return true
	}

	// Wildcard match
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "/*")
		return strings.HasPrefix(path, prefix) || path == prefix
	}

	// Wildcard in the middle or beginning
	if strings.Contains(pattern, "*") {
		// Simple wildcard matching
		// For more complex pattern matching, consider using filepath.Match or a library
		return strings.HasPrefix(path, strings.TrimSuffix(pattern, "*"))
	}

	return false
}
