package logging

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dombyte/gatekeeper/internal/config/static"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestSetupLogger_FileWithRotation(t *testing.T) {
	// Create a temporary directory for the test
	tmpDir := t.TempDir()
	logFilePath := filepath.Join(tmpDir, "test.log")

	cfg := static.LogConfig{
		FilePath:    logFilePath,
		Format:      "json",
		Level:       "DEBUG",
		MaxSize:     1,      // 1 MB
		MaxAge:      30,     // 30 days
		MaxBackups:  3,      // 3 backup files
		Compression: "gzip", // compress old files
	}

	// Setup logger
	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	// Logger should not be nil
	if logger == nil {
		t.Fatal("Expected non-nil logger")
	}

	// Write some logs to verify it works
	logger.Info().Msg("test info message")
	logger.Warn().Msg("test warning message")
	logger.Error().Msg("test error message")

	// Verify the log file was created
	if _, err := os.Stat(logFilePath); os.IsNotExist(err) {
		t.Fatal("Log file was not created")
	}

	// Read and verify log content
	content, err := os.ReadFile(logFilePath) // #nosec G304
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	// Check that log messages are present
	if !bytes.Contains(content, []byte("test info message")) {
		t.Errorf("Expected log file to contain 'test info message', got: %s", string(content))
	}
	if !bytes.Contains(content, []byte("test warning message")) {
		t.Errorf("Expected log file to contain 'test warning message', got: %s", string(content))
	}
	if !bytes.Contains(content, []byte("test error message")) {
		t.Errorf("Expected log file to contain 'test error message', got: %s", string(content))
	}
}

func TestSetupLogger_Stdout(t *testing.T) {
	cfg := static.LogConfig{
		FilePath:    "",
		Format:      "json",
		Level:       "INFO",
		MaxSize:     100,
		MaxAge:      30,
		MaxBackups:  5,
		Compression: "gzip",
	}

	// Capture stdout
	old := log.Logger
	defer func() { log.Logger = old }()

	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	if logger == nil {
		t.Fatal("Expected non-nil logger")
	}

	// Verify it uses stdout (no file created)
	// Just verify it doesn't panic
	logger.Info().Msg("test stdout message")
}

func TestSetupLogger_InvalidLevel(t *testing.T) {
	cfg := static.LogConfig{
		FilePath:    "",
		Format:      "json",
		Level:       "INVALID_LEVEL",
		MaxSize:     100,
		MaxAge:      30,
		MaxBackups:  5,
		Compression: "gzip",
	}

	// This should not fail, just default to INFO
	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	if logger == nil {
		t.Fatal("Expected non-nil logger")
	}

	// The level should have defaulted to INFO
	if logger.GetLevel() != zerolog.InfoLevel {
		t.Errorf("Expected level to default to INFO, got: %v", logger.GetLevel())
	}
}

func TestSetupLogger_AllRotationOptions(t *testing.T) {
	// Test with various rotation configurations
	testCases := []struct {
		name        string
		maxSize     int
		maxAge      int
		maxBackups  int
		compression string
	}{
		{
			name:        "default values",
			maxSize:     100,
			maxAge:      0,
			maxBackups:  0,
			compression: "gzip",
		},
		{
			name:        "small size",
			maxSize:     1,
			maxAge:      7,
			maxBackups:  5,
			compression: "none",
		},
		{
			name:        "no compression",
			maxSize:     10,
			maxAge:      30,
			maxBackups:  10,
			compression: "none",
		},
		{
			name:        "no rotation",
			maxSize:     0,
			maxAge:      0,
			maxBackups:  0,
			compression: "none",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			logFilePath := filepath.Join(tmpDir, "test.log")

			cfg := static.LogConfig{
				FilePath:    logFilePath,
				Format:      "json",
				Level:       "DEBUG",
				MaxSize:     tc.maxSize,
				MaxAge:      tc.maxAge,
				MaxBackups:  tc.maxBackups,
				Compression: tc.compression,
			}

			logger, err := SetupLogger(cfg)
			if err != nil {
				t.Fatalf("SetupLogger failed: %v", err)
			}

			if logger == nil {
				t.Fatal("Expected non-nil logger")
			}

			// Write a test log
			logger.Info().Msg("test message")

			// Verify file was created
			if _, err := os.Stat(logFilePath); os.IsNotExist(err) {
				t.Error("Log file was not created")
			}
		})
	}
}

func TestSetupLogger_WritesToFile(t *testing.T) {
	tmpDir := t.TempDir()
	logFilePath := filepath.Join(tmpDir, "test.log")

	cfg := static.LogConfig{
		FilePath:    logFilePath,
		Format:      "console",
		Level:       "DEBUG",
		MaxSize:     10,
		MaxAge:      7,
		MaxBackups:  3,
		Compression: "gzip",
	}

	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	// Write multiple logs
	for i := 0; i < 5; i++ {
		logger.Info().Int("iteration", i).Msg("test message")
	}

	// Read file content
	content, err := os.ReadFile(logFilePath) // #nosec G304
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	// Verify all messages are present
	for i := 0; i < 5; i++ {
		expected := "test message"
		if !strings.Contains(string(content), expected) {
			t.Errorf("Expected log file to contain message for iteration %d", i)
		}
	}
}

func TestSetupLogger_ConsoleFormat(t *testing.T) {
	tmpDir := t.TempDir()
	logFilePath := filepath.Join(tmpDir, "console_test.log")

	cfg := static.LogConfig{
		FilePath:    logFilePath,
		Format:      "console",
		Level:       "DEBUG",
		MaxSize:     10,
		MaxAge:      7,
		MaxBackups:  3,
		Compression: "none",
	}

	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	logger.Info().Str("test", "value").Msg("console test")

	// Read file content
	content, err := os.ReadFile(logFilePath) // #nosec G304
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	output := string(content)

	// Console format should NOT contain JSON fields
	if strings.Contains(output, `"level"`) {
		t.Errorf("Console format should not contain JSON 'level' field, got: %s", output)
	}
	if strings.Contains(output, `"time"`) {
		t.Errorf("Console format should not contain JSON 'time' field, got: %s", output)
	}
	if strings.Contains(output, `"test":"value"`) {
		t.Errorf("Console format should not contain JSON fields, got: %s", output)
	}

	// Console format should contain plain text
	if !strings.Contains(output, "console test") {
		t.Errorf("Expected console output to contain 'console test', got: %s", output)
	}
}

func TestSetupLogger_JsonFormat(t *testing.T) {
	tmpDir := t.TempDir()
	logFilePath := filepath.Join(tmpDir, "json_test.log")

	cfg := static.LogConfig{
		FilePath:    logFilePath,
		Format:      "json",
		Level:       "DEBUG",
		MaxSize:     10,
		MaxAge:      7,
		MaxBackups:  3,
		Compression: "none",
	}

	logger, err := SetupLogger(cfg)
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}

	logger.Info().Str("test", "value").Msg("json test")

	// Read file content
	content, err := os.ReadFile(logFilePath) // #nosec G304
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	output := string(content)

	// JSON format should contain JSON fields
	if !strings.Contains(output, `"level"`) {
		t.Errorf("JSON format should contain 'level' field, got: %s", output)
	}
	if !strings.Contains(output, `"message":"json test"`) &&
		!strings.Contains(output, `"message": "json test"`) {
		t.Errorf("JSON format should contain message field, got: %s", output)
	}
}
