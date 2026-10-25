package logging

import (

	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// SetupLogger sets up the logger based on the provided log configuration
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
		file, err := os.Create(cfg.FilePath)
		if err != nil {
			return nil, fmt.Errorf("failed to create log file: %w", err)
		}
		output = file
	}

	// Create logger
	logger := zerolog.New(output).
		Level(level).
		With().
		Timestamp().
		Logger()

	// Set global logger
	log.Logger = logger

	return &logger, nil
}

// GetLogger returns the current global logger
func GetLogger() *zerolog.Logger {
	return &log.Logger
}

// NewRequestLogger creates a logger for a specific request
func NewRequestLogger(requestID string) *zerolog.Logger {
	l := log.Logger.With().
		Str("request_id", requestID).
		Logger()
	return &l
}
