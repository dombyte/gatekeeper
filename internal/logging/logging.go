// Package logging provides centralized logging configuration for the gatekeeper.
// It sets up zerolog with configurable output, format, level, and log rotation.
// This package ensures consistent logging across all components with proper context.
package logging

import (
	"io"
	"os"
	"strings"

	"github.com/DeRuina/timberjack"
	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// SetupLogger sets up the logger based on the provided log configuration.
// It configures log level, output destination (stdout or file), and format (JSON or console).
// If a file path is provided, it sets up log rotation with the specified parameters.
//
// Parameters:
//   - cfg: The log configuration containing level, format, and file settings
//
// Returns:
//   - *zerolog.Logger: The configured logger instance
//   - error: Error if logger setup fails
func SetupLogger(cfg static.LogConfig) (*zerolog.Logger, error) {
	// Get log level
	level, err := zerolog.ParseLevel(strings.ToUpper(cfg.Level))
	if err != nil {
		level = zerolog.InfoLevel
		log.Warn().Str("level", cfg.Level).Msg("invalid log level, defaulting to INFO")
	}

	// Configure zerolog
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	zerolog.MessageFieldName = "message"

	// Determine output
	var output io.Writer = os.Stdout
	if cfg.FilePath != "" {
		// Configure timberjack for log rotation
		timberjackLogger := &timberjack.Logger{
			Filename:    cfg.FilePath,
			MaxSize:     cfg.MaxSize,     // megabytes
			MaxAge:      cfg.MaxAge,      // days
			MaxBackups:  cfg.MaxBackups,  // number of files
			Compression: cfg.Compression, // compression algorithm: "none", "gzip", "zstd"
			LocalTime:   false,           // use UTC
		}
		output = timberjackLogger
	}

	// Wrap output in console writer if console format is requested
	finalOutput := output
	if strings.ToLower(cfg.Format) == "console" {
		finalOutput = zerolog.ConsoleWriter{
			Out:        output,
			TimeFormat: zerolog.TimeFormatUnix,
		}
	}

	// Create logger
	logger := zerolog.New(finalOutput).
		Level(level).
		With().
		Timestamp().
		Logger()

	// Set global logger
	log.Logger = logger

	return &logger, nil
}
