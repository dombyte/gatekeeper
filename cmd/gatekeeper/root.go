package main

import (
	"fmt"
	"os"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// Build info variables set at compile time via ldflags
var (
	Version   string = "dev"
	Commit    string = "unknown"
	BuildDate string = "unknown"
	GoVersion string = "unknown"

	cfgFile   string
	infoFlag  bool

	rootCmd = &cobra.Command{
		Use:   "gatekeeper",
		Short: "Gatekeeper decision API",
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			// Skip config init if --info flag is set
			if infoFlag {
				return nil
			}
			return initConfig()
		},
		Run: func(cmd *cobra.Command, args []string) {
			if infoFlag {
				printBuildInfo()
				os.Exit(0)
			}
			// If no args and no subcommand, show help
			if len(args) == 0 {
				cmd.Help()
				os.Exit(0)
			}
		},
	}
)

func Execute() error {
	return rootCmd.Execute()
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

	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Path to static config file (default: config.yaml or configs/config.yaml)")
	_ = viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))

	rootCmd.PersistentFlags().StringP("log-level", "l", "INFO", "Log level (DEBUG, INFO, WARN, ERROR, FATAL)")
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
		file, err := os.Create(logFilePath)
		if err != nil {
			return
		}
		defer file.Close()
		log.Logger = zerolog.New(file).Level(level).With().Timestamp().Logger()
	} else {
		log.Logger = zerolog.New(os.Stdout).Level(level).With().Timestamp().Logger()
	}
}
