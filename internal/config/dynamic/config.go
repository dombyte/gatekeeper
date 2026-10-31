package dynamic

import (
	"fmt"
	"os"
	"path/filepath"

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

// Validate validates the dynamic configuration
func Validate(cfg *Config) error {
	if err := validateIPLists(cfg); err != nil {
		return err
	}
	return validateRules(cfg)
}

// validateIPLists validates IP list configurations
func validateIPLists(cfg *Config) error {
	ipListNames := make(map[string]bool)
	for name, listCfg := range cfg.IPList {
		if err := validateIPList(name, listCfg, ipListNames); err != nil {
			return err
		}
		ipListNames[name] = true
	}
	return nil
}

// validateIPList validates a single IP list configuration
func validateIPList(name string, listCfg IPListConfig, existingNames map[string]bool) error {
	if name == "" {
		return fmt.Errorf("IP list name cannot be empty")
	}
	if existingNames[name] {
		return fmt.Errorf("duplicate IP list name: '%s'", name)
	}
	if len(listCfg) == 0 {
		return fmt.Errorf("IP list '%s' has no sources", name)
	}
	return validateIPListSources(name, listCfg)
}

// validateIPListSources validates sources for an IP list
func validateIPListSources(listName string, sources IPListConfig) error {
	for _, source := range sources {
		if err := validateIPListSource(listName, source); err != nil {
			return err
		}
	}
	return nil
}

// validateIPListSource validates a single IP list source
func validateIPListSource(listName string, source IPListSource) error {
	if source.File == "" && source.Remote == "" {
		return fmt.Errorf("IP list source for '%s' must have either file or remote", listName)
	}
	if source.File != "" && source.Remote != "" {
		return fmt.Errorf("IP list source for '%s' cannot have both file and remote", listName)
	}
	if source.MaxSize <= 0 {
		source.MaxSize = 10 // Default to 10MB
	}
	return nil
}

// validateRules validates rule configurations
func validateRules(cfg *Config) error {
	ruleNames := make(map[string]bool)
	for i, rule := range cfg.Rules {
		if err := validateRule(i+1, &rule, ruleNames); err != nil {
			return err
		}
		ruleNames[rule.Name] = true
		cfg.Rules[i] = rule
	}
	return nil
}

// validateRule validates a single rule
func validateRule(index int, rule *Rule, existingNames map[string]bool) error {
	if rule.Name == "" {
		return fmt.Errorf("rule %d: name cannot be empty", index)
	}
	if existingNames[rule.Name] {
		return fmt.Errorf("duplicate rule name: '%s'", rule.Name)
	}
	if err := validateRuleFields(rule); err != nil {
		return err
	}
	return nil
}

// validateRuleFields validates and normalizes rule fields
func validateRuleFields(rule *Rule) error {
	// Normalize From field
	if rule.From == "" {
		rule.From = "*"
	}

	// Normalize Path field
	if rule.Path == "" {
		rule.Path = "*"
	}

	// Validate precedence
	if rule.Precedence != "" && rule.Precedence != "allow" && rule.Precedence != "deny" {
		return fmt.Errorf("rule '%s': invalid precedence '%s' (must be 'allow' or 'deny')", rule.Name, rule.Precedence)
	}

	// Normalize precedence (default to deny)
	if rule.Precedence == "" {
		rule.Precedence = "deny"
	}

	return nil
}
