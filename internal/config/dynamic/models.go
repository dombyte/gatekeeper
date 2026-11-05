// Package dynamic provides dynamic configuration management for gatekeeper.
// It handles loading, validation, and hot-reloading of configuration that can change
// during runtime, including IP lists and access control rules.
// Dynamic configuration is loaded from YAML files and can be watched for changes.
package dynamic

// Config represents the dynamic configuration that can be changed during runtime.
// It contains IP lists and access control rules that define the gatekeeper's behavior.
type Config struct {
	// IPList contains named IP lists
	IPList map[string]IPListConfig `mapstructure:"ip_list" yaml:"ip_list"`
	// Rules contains access control rules
	Rules []Rule `mapstructure:"rules" yaml:"rules"`
}

// IPListConfig contains configuration for a named IP list
// It's a list of sources, not a struct with a Sources field
type IPListConfig []IPListSource

// IPListSource represents a source for an IP list
type IPListSource struct {
	// File is the path to a local file
	File string `mapstructure:"file" yaml:"file"`
	// Remote is the URL to a remote file
	Remote string `mapstructure:"remote" yaml:"remote"`
	// Cron is the update interval in cron syntax (for remote sources)
	Cron string `mapstructure:"cron" yaml:"cron"`
	// MaxSize is the maximum file size in MB
	MaxSize int `mapstructure:"max_size" yaml:"max_size"`
	// Insecure indicates whether to accept any TLS certificate
	Insecure bool `mapstructure:"insecure" yaml:"insecure"`
	// Headers contains custom HTTP headers for remote fetch
	Headers map[string]string `mapstructure:"headers" yaml:"headers"`
}

// Rule represents an access control rule
type Rule struct {
	// Name is the unique name of the rule
	Name string `mapstructure:"name" yaml:"name"`
	// From is the domain pattern (exact or wildcard with *)
	From string `mapstructure:"from" yaml:"from"`
	// Path is the URL path pattern (exact or wildcard with *)
	Path string `mapstructure:"path" yaml:"path"`
	// Method is the HTTP method pattern (optional)
	Method string `mapstructure:"method" yaml:"method"`
	// Precedence determines which takes precedence when both allow and deny match
	// "deny" (default) or "allow"
	Precedence string `mapstructure:"precedence" yaml:"precedence"`
	// Allow contains the allow conditions
	Allow interface{} `mapstructure:"allow" yaml:"allow"`
	// Deny contains the deny conditions
	Deny interface{} `mapstructure:"deny" yaml:"deny"`
}

// DefaultConfig returns a Config with default values.
// This provides a safe starting point for configuration that can be modified as needed.
//
// Returns:
//   - *Config: A new Config with initialized empty maps and slices
func DefaultConfig() *Config {
	return &Config{
		IPList: make(map[string]IPListConfig),
		Rules:  make([]Rule, 0),
	}
}
