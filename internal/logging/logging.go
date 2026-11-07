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
	level := parseLogLevel(cfg)
	configureZerolog()

	output := determineOutput(cfg)
	finalOutput := wrapOutputIfConsole(cfg, output)

	logger := createLogger(finalOutput, level)
	log.Logger = logger

	return &logger, nil
}

// parseLogLevel parses the log level from configuration.
func parseLogLevel(cfg static.LogConfig) zerolog.Level {
	level, err := zerolog.ParseLevel(strings.ToUpper(cfg.Level))
	if err != nil {
		log.Warn().Str("level", cfg.Level).Msg("invalid log level, defaulting to INFO")
		return zerolog.InfoLevel
	}
	return level
}

// configureZerolog configures global zerolog settings.
func configureZerolog() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	zerolog.MessageFieldName = "message"
}

// determineOutput determines the output writer based on configuration.
func determineOutput(cfg static.LogConfig) io.Writer {
	if cfg.FilePath != "" {
		return createTimberjackLogger(cfg)
	}
	return os.Stdout
}

// createTimberjackLogger creates a timberjack logger for log rotation.
func createTimberjackLogger(cfg static.LogConfig) io.Writer {
	return &timberjack.Logger{
		Filename:    cfg.FilePath,
		MaxSize:     cfg.MaxSize,     // megabytes
		MaxAge:      cfg.MaxAge,      // days
		MaxBackups:  cfg.MaxBackups,  // number of files
		Compression: cfg.Compression, // compression algorithm: "none", "gzip", "zstd"
		LocalTime:   false,           // use UTC
	}
}

// wrapOutputIfConsole wraps the output in console writer if console format is requested.
func wrapOutputIfConsole(cfg static.LogConfig, output io.Writer) io.Writer {
	if strings.ToLower(cfg.Format) == "console" {
		return zerolog.ConsoleWriter{
			Out:        output,
			TimeFormat: zerolog.TimeFormatUnix,
		}
	}
	return output
}

// createLogger creates and configures a zerolog logger.
func createLogger(output io.Writer, level zerolog.Level) zerolog.Logger {
	return zerolog.New(output).
		Level(level).
		With().
		Timestamp().
		Logger()
}
