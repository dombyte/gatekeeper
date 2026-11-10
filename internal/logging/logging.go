// Package logging creates the zerolog logger of the process: level, JSON or console
// format, stdout or a file with size-based rotation. It never touches zerolog's global
// logger or settings.
package logging

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/DeRuina/timberjack"
	"github.com/rs/zerolog"
)

// ErrInvalid is wrapped by every invalid setting.
var ErrInvalid = errors.New("logging: invalid setting")

// Settings describe the logger (log section of the configuration).
type Settings struct {
	// Level is debug, info, warn or error.
	Level string
	// Format is json or console.
	Format string
	// File is the log file; empty writes to the given standard output.
	File string
	// Rotate configures the rotation of File.
	Rotate Rotate
}

// Rotate configures size-based rotation of the log file.
type Rotate struct {
	// MaxSizeMB rotates the file when it reaches this size.
	MaxSizeMB int
	// MaxAgeDays removes rotated files older than this; 0 keeps them.
	MaxAgeDays int
	// MaxBackups keeps at most this many rotated files; 0 keeps all.
	MaxBackups int
	// Compression is none, gzip or zstd.
	Compression string
}

// New returns the logger described by s, writing to stdout when s.File is empty. The
// returned Closer closes the log file (a no-op for stdout); call it on shutdown.
func New(s Settings, stdout io.Writer) (zerolog.Logger, io.Closer, error) {
	level, err := zerolog.ParseLevel(strings.ToLower(s.Level))
	if err != nil || level == zerolog.NoLevel {
		return zerolog.Nop(), nil, fmt.Errorf("%w: level %q", ErrInvalid, s.Level)
	}
	out := stdout
	closer := io.Closer(nopCloser{})
	if s.File != "" {
		// timberjack opens the file in append mode; an existing log is never truncated.
		file := &timberjack.Logger{
			Filename:    s.File,
			MaxSize:     s.Rotate.MaxSizeMB,
			MaxAge:      s.Rotate.MaxAgeDays,
			MaxBackups:  s.Rotate.MaxBackups,
			Compression: s.Rotate.Compression,
		}
		out, closer = file, file
	}
	out, err = formatWriter(s.Format, out)
	if err != nil {
		return zerolog.Nop(), nil, err
	}
	return zerolog.New(out).Level(level).With().Timestamp().Logger(), closer, nil
}

// Console returns the logger used before the configuration is loaded and by the CLI
// commands: info level, on w, in the given format (json or console).
func Console(w io.Writer, format string) (zerolog.Logger, error) {
	out, err := formatWriter(format, w)
	if err != nil {
		return zerolog.Nop(), err
	}
	return zerolog.New(out).Level(zerolog.InfoLevel).With().Timestamp().Logger(), nil
}

// formatWriter wraps out for the format: json writes as is, console is human-readable.
func formatWriter(format string, out io.Writer) (io.Writer, error) {
	switch format {
	case "", "json":
		return out, nil
	case "console":
		return zerolog.ConsoleWriter{Out: out, TimeFormat: time.RFC3339}, nil
	default:
		return nil, fmt.Errorf("%w: format %q", ErrInvalid, format)
	}
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }
