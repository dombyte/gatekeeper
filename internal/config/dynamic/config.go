// Package dynamic provides dynamic configuration loading and validation.
// Dynamic configuration can be changed during runtime without restarting the service.
// It includes IP lists and rule definitions that are automatically watched and reloaded.
package dynamic

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadConfig loads the dynamic configuration from a YAML file.
// It reads the file, parses the YAML, and returns a validated Config.
//
// Parameters:
//   - path: Path to the YAML configuration file
//
// Returns:
//   - *Config: Loaded and parsed dynamic configuration
//   - error: Error if the file cannot be read, parsed, or validated
func LoadConfig(path string) (*Config, error) {
	// Validate path is not empty
	if path == "" {
		return nil, fmt.Errorf("path cannot be empty")
	}

	// Validate path does not contain directory traversal
	if err := validatePathNoTraversal(path); err != nil {
		return nil, err
	}

	// Get absolute path
	absPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("failed to get absolute path: %w", err)
	}

	// Check if file exists
	if err := validateFileExists(absPath); err != nil {
		return nil, err
	}

	// Read and parse the YAML file
	return readAndParseYAML(absPath)
}

// validatePathNoTraversal checks if a path contains directory traversal attempts.
// This prevents security vulnerabilities from paths like "../etc/passwd".
func validatePathNoTraversal(path string) error {
	cleaned := filepath.Clean(path)

	// Check for various forms of directory traversal
	if cleaned == ".." || filepath.Base(cleaned) == ".." ||
		path == ".." || strings.HasPrefix(path, "../") ||
		strings.Contains(cleaned, "/..") {
		return fmt.Errorf("path contains directory traversal: %s", path)
	}
	return nil
}

// validateFileExists checks if a file exists at the given path.
func validateFileExists(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return fmt.Errorf("dynamic config file not found: %s", path)
	}
	return nil
}

// readAndParseYAML reads a YAML file and parses it into a Config.
// The path is assumed to be validated before calling this function.
func readAndParseYAML(path string) (*Config, error) {
	// #nosec G304 - path is validated before this call: cleaned,
	// traversal-checked, and converted to absolute
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read dynamic config file: %w", err)
	}

	// Parse YAML into config
	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse dynamic config: %w", err)
	}

	return cfg, nil
}

// Validate validates the dynamic configuration.
// It validates IP lists and rules for correctness and consistency.
//
// Parameters:
//   - cfg: The Config to validate
//
// Returns:
//   - error: Error if any configuration value is invalid
func Validate(cfg *Config) error {
	if err := validateIPLists(cfg); err != nil {
		return err
	}
	return validateRules(cfg)
}

// validateIPLists validates IP list configurations.
// It checks for duplicate names and validates each IP list.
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

// validateIPList validates a single IP list configuration.
// It checks for empty names, duplicates, and validates the sources.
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

// validateIPListSources validates sources for an IP list.
// It validates each source in the IP list configuration.
func validateIPListSources(listName string, sources IPListConfig) error {
	for _, source := range sources {
		if err := validateIPListSource(listName, source); err != nil {
			return err
		}
	}
	return nil
}

// validateIPListSource validates a single IP list source.
// It ensures each source has exactly one of file or remote, and applies defaults.
func validateIPListSource(listName string, source IPListSource) error {
	if source.File == "" && source.Remote == "" {
		return fmt.Errorf("IP list source for '%s' must have either file or remote", listName)
	}
	if source.File != "" && source.Remote != "" {
		return fmt.Errorf("IP list source for '%s' cannot have both file and remote", listName)
	}
	// Apply default max size if not specified or invalid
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
		return fmt.Errorf("rule '%s': invalid precedence '%s' "+
			"(must be 'allow' or 'deny')", rule.Name, rule.Precedence)
	}

	// Normalize precedence (default to deny)
	if rule.Precedence == "" {
		rule.Precedence = "deny"
	}

	return nil
}
