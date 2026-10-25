package static

// Config represents the static configuration that is loaded at startup
// and immutable during runtime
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

// LogConfig contains logging configuration
type LogConfig struct {
	// FilePath is the path to the log file (empty for stdout)
	FilePath string `mapstructure:"filePath" yaml:"filePath"`
	// Format is the log format (json or console)
	Format string `mapstructure:"format" yaml:"format"`
	// Level is the log level (DEBUG, INFO, WARN, ERROR, FATAL)
	Level string `mapstructure:"level" yaml:"level"`
	// MaxSize is the maximum size in megabytes before rotation
	MaxSize int `mapstructure:"maxSize" yaml:"maxSize"`
	// MaxAge is the maximum days to retain old log files (0 = no age-based removal)
	MaxAge int `mapstructure:"maxAge" yaml:"maxAge"`
	// MaxBackups is the maximum old log files to retain (0 = retain all)
	MaxBackups int `mapstructure:"maxBackups" yaml:"maxBackups"`
	// Compress indicates whether to compress rotated log files
	Compress bool `mapstructure:"compress" yaml:"compress"`
}

// ProvidersConfig contains configuration provider settings
type ProvidersConfig struct {
	// File contains file-based provider configuration
	File FileProviderConfig `mapstructure:"file" yaml:"file"`
}

// FileProviderConfig contains file-based provider configuration
type FileProviderConfig struct {
	// Path is the path to the dynamic config file
	Path string `mapstructure:"path" yaml:"path"`
	// Watch indicates whether to watch for changes and auto-reload
	Watch bool `mapstructure:"watch" yaml:"watch"`
}

// StatusConfig contains HTTP status code mappings
type StatusConfig struct {
	// Allow is the HTTP status code to return when request is allowed
	Allow int `mapstructure:"allow" yaml:"allow"`
	// Deny is the HTTP status code to return when request is denied
	Deny int `mapstructure:"deny" yaml:"deny"`
}

// HeadersConfig contains HTTP header names
type HeadersConfig struct {
	// ClientIPHeader is the header name for client IP
	ClientIPHeader string `mapstructure:"client_ip_header" yaml:"client_ip_header"`
	// HostHeader is the header name for host
	HostHeader string `mapstructure:"host_header" yaml:"host_header"`
	// URIHeader is the header name for URI
	URIHeader string `mapstructure:"uri_header" yaml:"uri_header"`
	// MethodHeader is the header name for HTTP method
	MethodHeader string `mapstructure:"method_header" yaml:"method_header"`
	// ProtoHeader is the header name for protocol
	ProtoHeader string `mapstructure:"proto_header" yaml:"proto_header"`
}

// DefaultConfig returns a Config with default values
func DefaultConfig() *Config {
	return &Config{
		Port:     8080,
		Timeout:  30,
		Log: LogConfig{
			FilePath:    "",
			Format:      "json",
			Level:       "INFO",
			MaxSize:     100,
			MaxAge:      0,
			MaxBackups:  0,
			Compress:    true,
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
