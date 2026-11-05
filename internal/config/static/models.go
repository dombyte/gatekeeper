// Package static provides static configuration loading and validation.
// Static configuration is loaded at startup and remains immutable during runtime.
// It includes server settings, logging configuration, and provider settings.
package static

// Config represents the static configuration that is loaded at startup
// and remains immutable during runtime. It contains all settings that
// don't change during the application lifecycle.
type Config struct {
	// Port is the HTTP server port
	Port int `mapstructure:"port" yaml:"port"`
	// Timeout is the request timeout in seconds
	Timeout int `mapstructure:"timeout" yaml:"timeout"`
	// Log contains logging configuration
	Log LogConfig `mapstructure:"log" yaml:"log"`
	// Providers contains configuration provider settings
	Providers ProvidersConfig `mapstructure:"providers" yaml:"providers"`
	// Status contains HTTP status code mappings
	Status StatusConfig `mapstructure:"status" yaml:"status"`
	// Headers contains HTTP header names
	Headers HeadersConfig `mapstructure:"headers" yaml:"headers"`
}

// LogConfig contains logging configuration for zerolog.
// It supports file-based logging with rotation or console output.
type LogConfig struct {
	// FilePath is the path to the log file (empty for stdout)
	FilePath string `mapstructure:"filePath" yaml:"filePath"`
	// Format is the log format: "json" or "console"
	Format string `mapstructure:"format" yaml:"format"`
	// Level is the log level: DEBUG, INFO, WARN, ERROR, FATAL
	Level string `mapstructure:"level" yaml:"level"`
	// MaxSize is the maximum size in megabytes before rotation (default: 100)
	MaxSize int `mapstructure:"maxSize" yaml:"maxSize"`
	// MaxAge is the maximum days to retain old log files (0 = no age-based removal)
	MaxAge int `mapstructure:"maxAge" yaml:"maxAge"`
	// MaxBackups is the maximum old log files to retain (0 = retain all)
	MaxBackups int `mapstructure:"maxBackups" yaml:"maxBackups"`
	// Compression selects the algorithm for compressing rotated log files: "none", "gzip", "zstd"
	Compression string `mapstructure:"compression" yaml:"compression"`
}

// ProvidersConfig contains configuration provider settings.
// Currently only file-based providers are supported.
type ProvidersConfig struct {
	// File contains file-based provider configuration
	File FileProviderConfig `mapstructure:"file" yaml:"file"`
}

// FileProviderConfig contains file-based provider configuration.
// It specifies where to load dynamic configuration from and whether to watch for changes.
type FileProviderConfig struct {
	// Path is the path to the dynamic config file (YAML format)
	Path string `mapstructure:"path" yaml:"path"`
	// Watch indicates whether to watch for file changes and auto-reload
	Watch bool `mapstructure:"watch" yaml:"watch"`
}

// StatusConfig contains HTTP status code mappings for responses.
// It allows customization of the status codes returned for allowed and denied requests.
type StatusConfig struct {
	// Allow is the HTTP status code to return when request is allowed (default: 200)
	Allow int `mapstructure:"allow" yaml:"allow"`
	// Deny is the HTTP status code to return when request is denied (default: 403)
	Deny int `mapstructure:"deny" yaml:"deny"`
}

// HeadersConfig contains HTTP header names for extracting request information.
// These headers are used when the application is behind a proxy or load balancer.
type HeadersConfig struct {
	// ClientIPHeader is the header name for client IP (default: X-Forwarded-For)
	ClientIPHeader string `mapstructure:"client_ip_header" yaml:"client_ip_header"`
	// HostHeader is the header name for host (default: X-Forwarded-Host)
	HostHeader string `mapstructure:"host_header" yaml:"host_header"`
	// URIHeader is the header name for URI (default: X-Forwarded-Uri)
	URIHeader string `mapstructure:"uri_header" yaml:"uri_header"`
	// MethodHeader is the header name for HTTP method (default: X-Forwarded-Method)
	MethodHeader string `mapstructure:"method_header" yaml:"method_header"`
	// ProtoHeader is the header name for protocol (default: X-Forwarded-Proto)
	ProtoHeader string `mapstructure:"proto_header" yaml:"proto_header"`
}

// DefaultConfig returns a Config with default values
func DefaultConfig() *Config {
	return &Config{
		Port:    8080,
		Timeout: 30,
		Log: LogConfig{
			FilePath:    "",
			Format:      "json",
			Level:       "INFO",
			MaxSize:     100,
			MaxAge:      0,
			MaxBackups:  0,
			Compression: "gzip",
		},
		Providers: ProvidersConfig{
			File: FileProviderConfig{
				Path:  "configs/dynamic.yaml",
				Watch: true,
			},
		},
		Status: StatusConfig{
			Allow: 200,
			Deny:  403,
		},
		Headers: HeadersConfig{
			ClientIPHeader: "X-Forwarded-For",
			HostHeader:     "X-Forwarded-Host",
			URIHeader:      "X-Forwarded-Uri",
			MethodHeader:   "X-Forwarded-Method",
			ProtoHeader:    "X-Forwarded-Proto",
		},
	}
}
