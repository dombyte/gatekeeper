package main

import (

	"fmt"
	"os"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	cfgFile string
	rootCmd = &cobra.Command{
		Use:   "gatekeeper",
		Short: "IPBlock decision API based on bart.lite",
		Long: `Gatekeeper is a high-performance IP-based access control service.
It evaluates requests against configurable rules with support for:
- IP whitelists and blacklists
- Complex boolean logic (AND, OR, NOT)
- Rule precedence (deny/allow)
- Dynamic configuration reload
- Multiple IP list sources (file, remote)`,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			return initConfig()
		},
	}
)

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	cobra.OnInitialize(initLogger)

	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Path to static config file (default: config.yaml or configs/config.yaml)")
	_ = viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))

	rootCmd.PersistentFlags().StringP("log-level", "l", "INFO", "Log level (DEBUG, INFO, WARN, ERROR, FATAL)")
	_ = viper.BindPFlag("log.level", rootCmd.PersistentFlags().Lookup("log-level"))

	rootCmd.PersistentFlags().Int("port", 0, "Server port (overrides config)")
	_ = viper.BindPFlag("port", rootCmd.PersistentFlags().Lookup("port"))

	viper.SetEnvPrefix("GATEKEEPER")
	viper.AutomaticEnv()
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
		log.Warn().Str("level", logLevel).Msg("invalid log level, defaulting to INFO")
	}

	// Configure zerolog
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	zerolog.MessageFieldName = "message"

	// Check if we should log to file
	logFilePath := viper.GetString("log.filePath")
	if logFilePath != "" {
		file, err := os.Create(logFilePath)
		if err != nil {
			log.Error().Err(err).Str("path", logFilePath).Msg("failed to create log file")
			return
		}
		defer file.Close()
		log.Logger = zerolog.New(file).Level(level).With().Timestamp().Logger()
	} else {
		log.Logger = zerolog.New(os.Stdout).Level(level).With().Timestamp().Logger()
	}

	log.Info().Str("level", level.String()).Msg("logger initialized")
}
