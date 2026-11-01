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
		// Configure timberjack for log rotation
		timberjackLogger := &timberjack.Logger{
			Filename:   cfg.FilePath,
			MaxSize:    cfg.MaxSize,    // megabytes
			MaxAge:     cfg.MaxAge,     // days
			MaxBackups: cfg.MaxBackups, // number of files
			Compress:   cfg.Compress,   // gzip compression (uses legacy field)
			LocalTime:  false,          // use UTC
		}
		output = timberjackLogger
	}

	// Wrap output in console writer if console format is requested
	var finalOutput io.Writer = output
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


