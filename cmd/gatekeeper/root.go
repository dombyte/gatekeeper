package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Build info variables set at compile time via ldflags
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = "unknown"
	GoVersion = "unknown"

	cfgFile  string
	infoFlag bool

	rootCmd = &cobra.Command{
		Use:          "gatekeeper",
		Short:        "Gatekeeper decision API",
		SilenceUsage: true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			// Skip config init if --info flag is set
			if infoFlag {
				return nil
			}
			return initConfig()
		},
		Run: runRootCommand,
	}
)

func Execute() error {
	return rootCmd.Execute()
}

// safeCreate creates a file at the given path after validating it against directory traversal.
// It converts the path to an absolute path and cleans it to prevent path traversal attacks.
func safeCreate(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("path cannot be empty")
	}

	cleaned, err := validateAndCleanPath(path)
	if err != nil {
		return nil, err
	}

	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, fmt.Errorf("failed to get absolute path: %w", err)
	}

	// #nosec G304 - path is validated: cleaned, traversal-checked, and converted to absolute
	return os.Create(absPath)
}

// validateAndCleanPath validates a path against directory traversal and cleans it.
func validateAndCleanPath(path string) (string, error) {
	// Clean the path to normalize it (removes . and resolves .. where possible)
	cleaned := filepath.Clean(path)

	// Reject paths that start with .. or contain .. as a path component
	// This prevents directory traversal attacks
	if cleaned == ".." || filepath.Base(cleaned) == ".." ||
		path == ".." || strings.HasPrefix(path, "../") ||
		strings.Contains(cleaned, "/..") {
		return "", fmt.Errorf("path contains directory traversal: %s", path)
	}

	return cleaned, nil
}

// runRootCommand is the Run function for the root cobra command.
func runRootCommand(cmd *cobra.Command, args []string) {
	if infoFlag {
		printBuildInfo()
		os.Exit(0)
	}
	// If no args and no subcommand, show help
	if len(args) == 0 {
		if err := cmd.Help(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to show help: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func printBuildInfo() {
	fmt.Printf("gatekeeper build information:\n")
	fmt.Printf("  Version:    %s\n", Version)
	fmt.Printf("  Commit:     %s\n", Commit)
	fmt.Printf("  BuildDate:  %s\n", BuildDate)
	fmt.Printf("  GoVersion:  %s\n", GoVersion)
}

func init() {
	// Disable the default help command since --help works with any command
	rootCmd.SetHelpCommand(&cobra.Command{Hidden: true})

	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "",
		"Path to static config file (default: config.yaml or configs/config.yaml)")
	_ = viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))

	rootCmd.PersistentFlags().StringP("log-level", "l", "INFO",
		"Log level (DEBUG, INFO, WARN, ERROR, FATAL)")
	_ = viper.BindPFlag("log.level", rootCmd.PersistentFlags().Lookup("log-level"))

	rootCmd.PersistentFlags().Int("port", 0, "Server port (overrides config)")
	_ = viper.BindPFlag("port", rootCmd.PersistentFlags().Lookup("port"))

	rootCmd.Flags().BoolVar(&infoFlag, "info", false, "Show build information")

	viper.SetEnvPrefix("GATEKEEPER")
	viper.AutomaticEnv()

	cobra.OnInitialize(initLogger)
}

func initConfig() error {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		// Try default config paths
		viper.AddConfigPath(".")
		viper.AddConfigPath("configs")
		viper.SetConfigType("yaml")
		viper.SetConfigName("config")
	}

	// Read configuration
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			log.Warn().Msg("no static config file found, using defaults")
		} else {
			return fmt.Errorf("failed to read config file: %w", err)
		}
	}

	return nil
}

func initLogger() {
	// Get log level from config or flag
	logLevel := viper.GetString("log.level")
	level, err := zerolog.ParseLevel(logLevel)
	if err != nil {
		level = zerolog.InfoLevel
	}

	// Configure zerolog
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	zerolog.MessageFieldName = "message"

	// Check if we should log to file
	logFilePath := viper.GetString("log.filePath")
	if logFilePath != "" {
		file, err := safeCreate(logFilePath)
		if err != nil {
			return
		}
		defer func() {
			if err := file.Close(); err != nil {
				log.Error().Err(err).Str("file", logFilePath).Msg("failed to close log file")
			}
		}()
		log.Logger = zerolog.New(file).Level(level).With().Timestamp().Logger()
	} else {
		log.Logger = zerolog.New(os.Stdout).Level(level).With().Timestamp().Logger()
	}
}
