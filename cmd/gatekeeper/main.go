// Command gatekeeper is a forward-auth decision service: reverse proxies ask it whether a
// request may pass, and it answers from IP lists, GeoIP, headers and the time.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/dombyte/gatekeeper/internal/app"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/metrics"
)

// Build information, set by the linker.
var (
	Version   = "dev"     //nolint:gochecknoglobals // written by the linker at build time
	Commit    = "unknown" //nolint:gochecknoglobals // written by the linker at build time
	BuildDate = "unknown" //nolint:gochecknoglobals // written by the linker at build time
	GoVersion = "unknown" //nolint:gochecknoglobals // written by the linker at build time
)

// defaultConfig is the configuration file without --config or GATEKEEPER_CONFIG.
const defaultConfig = "/etc/gatekeeper/config.yaml"

// Exit codes.
const (
	exitOK     = 0
	exitError  = 1
	exitDenied = 2
)

// errShutdownDeadline is returned when the shutdown takes longer than allowed.
var errShutdownDeadline = errors.New("shutdown deadline exceeded")

// exitCodeError ends the process with a code other than 1.
type exitCodeError struct{ code int }

func (e exitCodeError) Error() string { return fmt.Sprintf("exit code %d", e.code) }

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRoot(stdout, stderr)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	var code exitCodeError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &code):
		return code.code
	default:
		fmt.Fprintln(stderr, "error:", err)
		return exitError
	}
}

// cli holds the global flags and the output streams.
type cli struct {
	config    string
	logFormat string
	stdout    io.Writer
	stderr    io.Writer
}

// newRoot builds the command tree.
func newRoot(stdout, stderr io.Writer) *cobra.Command {
	c := &cli{stdout: stdout, stderr: stderr}
	root := &cobra.Command{
		Use: "gatekeeper", Short: "Forward-auth decision service",
		Version: Version, SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_ = cmd.Help() //nolint:errcheck // help output only
			return exitCodeError{code: exitError}
		},
		PersistentPreRunE: func(*cobra.Command, []string) error {
			_, err := logging.Console(io.Discard, c.logFormat)
			return err
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().StringVarP(&c.config, "config", "c", configDefault(),
		"main configuration file (env GATEKEEPER_CONFIG)")
	root.PersistentFlags().StringVar(&c.logFormat, "log-format", "console",
		"format of the messages before the configuration is loaded: console or json")
	root.AddCommand(c.serveCommand(), c.validateCommand(), c.checkCommand(),
		c.healthcheckCommand(), c.tokenCommand(), c.versionCommand())
	return root
}

// configDefault returns GATEKEEPER_CONFIG or the default path.
func configDefault() string {
	if p := os.Getenv("GATEKEEPER_CONFIG"); p != "" {
		return p
	}
	return defaultConfig
}

// options returns the application options.
func (c *cli) options() app.Options {
	return app.Options{
		ConfigPath: c.config, Stdout: c.stdout, Getenv: os.Getenv,
		Build: metrics.BuildInfo{Version: Version, Commit: Commit, GoVersion: GoVersion},
	}
}

// serveCommand runs the service until SIGINT or SIGTERM.
func (c *cli) serveCommand() *cobra.Command {
	return &cobra.Command{
		Use: "serve", Short: "Run the decision service", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return c.serve(cmd.Context())
		},
	}
}

// serve starts the application and stops it within app.ShutdownTimeout after a signal.
func (c *cli) serve(ctx context.Context) error {
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	boot, err := logging.Console(c.stderr, c.logFormat)
	if err != nil {
		return err
	}
	boot.Info().Str("version", Version).Str("commit", Commit).Str("build_date", BuildDate).
		Str("go_version", GoVersion).Str("config", c.config).Msg("starting gatekeeper")
	a, err := app.New(ctx, c.options())
	if err != nil {
		return startupError(ctx, boot, err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	select {
	case err := <-done:
		return err
	case <-time.After(app.ShutdownTimeout):
		return errShutdownDeadline
	}
}

// startupError returns err, or nil when a signal ended the startup: a requested stop.
func startupError(ctx context.Context, log zerolog.Logger, err error) error {
	if ctx.Err() == nil {
		return err
	}
	log.Info().Err(err).Msg("stopped during startup")
	return nil
}

// versionCommand prints the build information.
func (c *cli) versionCommand() *cobra.Command {
	return &cobra.Command{
		Use: "version", Short: "Print build information", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := fmt.Fprintf(c.stdout, "gatekeeper %s\ncommit:     %s\nbuild date: %s\n"+
				"go version: %s\n", Version, Commit, BuildDate, GoVersion)
			return err
		},
	}
}

// healthcheckCommand asks the running instance for /health (container HEALTHCHECK).
func (c *cli) healthcheckCommand() *cobra.Command {
	return &cobra.Command{
		Use: "healthcheck", Short: "Check the health of the running instance", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return app.Healthcheck(cmd.Context(), c.options())
		},
	}
}
