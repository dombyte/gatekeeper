// Package app is the composition root: it loads the configuration, creates every
// component, builds the first state, runs the listeners, the watcher, the list
// refreshers and the reloader, and shuts everything down. It is the only package that
// names concrete types.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/geoip"
	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/metrics"
	"github.com/dombyte/gatekeeper/internal/util"
	"github.com/dombyte/gatekeeper/internal/watch"
)

// Timing of the lifecycle.
const (
	// DrainTimeout bounds the graceful stop of the listeners.
	DrainTimeout = 10 * time.Second
	// ShutdownTimeout is the hard deadline main gives Run after the signal.
	ShutdownTimeout = 15 * time.Second
	// debounce is the quiet time after file changes before a reload.
	debounce = 500 * time.Millisecond
	// retryBase and retryMax bound the doubling wait before a configuration rejected for
	// a URL list without data is tried again.
	retryBase = time.Minute
	retryMax  = time.Hour
)

// Options configure the application.
type Options struct {
	// ConfigPath is the main configuration file.
	ConfigPath string
	// Build is exported as gatekeeper_build_info.
	Build metrics.BuildInfo
	// Stdout receives the log when log.file is empty.
	Stdout io.Writer
	// Getenv expands ${VAR} in the configuration (os.Getenv).
	Getenv func(string) string
}

// App is the running gatekeeper.
type App struct {
	opts     Options
	running  *config.Config // the startup configuration: restart-only settings
	cfg      *config.Config // the applied configuration; reloader only
	log      zerolog.Logger
	closeLog io.Closer
	clock    util.Clock
	metrics  *metrics.Metrics
	lists    *iplist.Registry
	geo      geoip.Loader
	watcher  *watch.Watcher
	rejected error         // why the configuration on disk is not applied; reloader only
	pending  []watch.Path  // files only the rejected configuration has; reloader only
	stopped  chan struct{} // closed when the reloader ended
	// retry fires when a rejected configuration is tried again; reloader only.
	retry      <-chan time.Time
	retryDelay time.Duration
	state      atomic.Pointer[api.State]
	debug      atomic.Pointer[debugState]
	stopping   atomic.Bool
	public     *http.Server
	admin      *http.Server
	requests   chan reloadRequest
}

// reloadRequest asks the reloader for a manual reload.
type reloadRequest struct {
	done chan error
}

// New loads the configuration and creates every component; nothing listens yet. Any
// error (configuration, a list without data, a GeoIP file) is returned before a port is
// opened. ctx bounds the fetches of URL lists.
func New(ctx context.Context, opts Options) (*App, error) {
	cfg, err := config.Load(opts.ConfigPath, opts.Getenv)
	if err != nil {
		return nil, err
	}
	log, closeLog, err := logging.New(logSettings(cfg), opts.Stdout)
	if err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	a := &App{
		opts: opts, running: cfg, log: log, closeLog: closeLog,
		clock: util.NewRealClock(), requests: make(chan reloadRequest),
		stopped: make(chan struct{}),
	}
	if err := a.create(); err != nil {
		a.close()
		return nil, err
	}
	// Watch before loading, so an edit made while the lists are fetched is not lost.
	a.watcher.Set(watchPaths(cfg))
	if err := a.apply(ctx, "startup", cfg); err != nil {
		a.close()
		return nil, err
	}
	if cfg.Admin.Token == "" && !isLoopback(cfg.Admin.Listen) {
		a.log.Warn().Str("listen", cfg.Admin.Listen).
			Msg("the admin listener is not on loopback and has no token: set admin.token")
	}
	return a, nil
}

// isLoopback reports whether listen binds a loopback address only.
func isLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// create builds the components.
func (a *App) create() error {
	var err error
	if a.metrics, err = metrics.New(a.opts.Build, a.clock); err != nil {
		return err
	}
	a.lists, err = iplist.NewRegistry(iplist.Settings{CacheDir: a.running.CacheDir},
		iplist.Deps{Client: iplist.NewClient(), Clock: a.clock, Log: a.component("iplist")})
	if err != nil {
		return err
	}
	if a.watcher, err = watch.New(watch.Deps{Clock: a.clock, Log: a.component("watch")},
		debounce); err != nil {
		return err
	}
	return a.createServers()
}

// createServers builds the public and the admin server.
func (a *App) createServers() error {
	apiLog := a.component("api")
	public, err := api.NewPublic(api.PublicDeps{State: a, Clock: a.clock, Log: apiLog},
		&a.stopping)
	if err != nil {
		return err
	}
	admin, err := api.NewAdmin(api.AdminDeps{
		State: a, Reloader: a, Reporter: a,
		Metrics: a.metrics.Handler(), Log: apiLog,
	}, a.running.Admin.Token, &a.stopping)
	if err != nil {
		return err
	}
	t := timeouts(a.running)
	a.public, a.admin = api.NewServer(public, t, apiLog), api.NewServer(admin, t, apiLog)
	return nil
}

// component returns the logger of a component.
func (a *App) component(name string) zerolog.Logger {
	return a.log.With().Str("component", name).Logger()
}

// Current returns the state requests are decided with.
func (a *App) Current() *api.State { return a.state.Load() }

// Run serves until ctx ends or a component fails, then stops everything within
// DrainTimeout. It returns nil after a requested stop.
func (a *App) Run(ctx context.Context) error {
	defer a.close()
	publicLn, err := listen(a.running.Server.Listen)
	if err != nil {
		return err
	}
	adminLn, err := listen(a.running.Admin.Listen)
	if err != nil {
		_ = publicLn.Close()
		return err
	}
	a.log.Info().Str("public", publicLn.Addr().String()).Str("admin", adminLn.Addr().String()).
		Msg("gatekeeper listening")
	g, gctx := errgroup.WithContext(ctx)
	events := make(chan watch.Kind, 1)
	g.Go(func() error { return serve(a.public, publicLn) })
	g.Go(func() error { return serve(a.admin, adminLn) })
	g.Go(func() error { return a.watcher.Run(gctx, events) })
	g.Go(func() error { return a.reloader(gctx, events) })
	g.Go(func() error { <-gctx.Done(); return a.shutdown() })
	return g.Wait()
}

// listen opens a TCP listener.
func listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("app: listen %s: %w", addr, err)
	}
	return ln, nil
}

// serve runs srv on ln; a server stopped by Shutdown is no error.
func serve(srv *http.Server, ln net.Listener) error {
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("app: serve: %w", err)
	}
	return nil
}

// shutdown marks the process as stopping (/health answers 503) and drains both servers.
func (a *App) shutdown() error {
	a.stopping.Store(true)
	a.log.Info().Msg("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), DrainTimeout)
	defer cancel()
	return errors.Join(a.public.Shutdown(ctx), a.admin.Shutdown(ctx))
}

// close stops the list refreshers, releases the watcher (also when Run never started
// it) and closes the log file.
func (a *App) close() {
	if a.watcher != nil {
		if err := a.watcher.Close(); err != nil {
			a.log.Error().Err(err).Msg("closing the file watcher failed")
		}
	}
	if a.lists != nil {
		a.lists.Close()
	}
	if err := a.closeLog.Close(); err != nil {
		a.log.Error().Err(err).Msg("closing the log file failed")
	}
}
