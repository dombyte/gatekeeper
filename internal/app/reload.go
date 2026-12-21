package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/watch"
)

// reloader is the only goroutine that builds and publishes states. It reloads on file
// changes, on new data of a URL source and on request.
func (a *App) reloader(ctx context.Context, events <-chan watch.Kind) error {
	defer close(a.stopped)
	for {
		select {
		case <-ctx.Done():
			return nil
		case k := <-events:
			a.autoReload(ctx, k.String(), k)
		case <-a.retry:
			a.autoReload(ctx, "list", watch.AllKinds)
		case <-a.lists.Updates():
			a.listsUpdated(ctx)
		case req := <-a.requests:
			a.lists.RefreshAll()
			req.done <- a.reload(ctx, "manual", watch.AllKinds)
		}
	}
}

// listsUpdated handles a result of a refresher.
func (a *App) listsUpdated(ctx context.Context) {
	if a.lists.DataChanged() {
		a.autoReload(ctx, "list", 0) // new data, no file changed
		return
	}
	a.publishListStatus()
}

// Reload runs a manual reload (POST /reload): the configuration and all files are read
// again, and every URL source is asked to refetch (its new data is applied when it
// arrives). It fails with errStopping once the reloader ended.
func (a *App) Reload(ctx context.Context) error {
	req := reloadRequest{done: make(chan error, 1)}
	select {
	case a.requests <- req:
	case <-a.stopped:
		return errStopping
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// errStopping answers a manual reload during shutdown.
var errStopping = errors.New("app: shutting down")

// autoReload reloads after a change; a failure is logged and counted by reload.
func (a *App) autoReload(ctx context.Context, trigger string, changed watch.Kind) {
	_ = a.reload(ctx, trigger, changed) //nolint:errcheck // reload records its failure
}

// reload builds and applies a new state after changed files. The configuration is read
// again when it changed, and on any file change while the one on disk is rejected (the
// file may be what it was missing). One that cannot be applied stays rejected, and
// changed lists and GeoIP files still go into the running one: a rejected edit must not
// keep a blocklist from growing. While already rejected they go first, as trying the
// disk may wait for a dead URL.
func (a *App) reload(ctx context.Context, trigger string, changed watch.Kind) error {
	retry := a.rejected != nil && changed != 0
	if changed&watch.KindConfig == 0 && !retry {
		return a.applyRunning(ctx, trigger)
	}
	return a.reloadDisk(ctx, trigger, changed)
}

// reloadDisk applies the configuration on disk, and the changed lists and GeoIP files to
// the running one when it cannot.
func (a *App) reloadDisk(ctx context.Context, trigger string, changed watch.Kind) error {
	data := changed&(watch.KindList|watch.KindGeoIP) != 0
	first := data && a.rejected == nil
	if data && !first {
		_ = a.applyRunning(ctx, trigger) //nolint:errcheck // it records its own failure
	}
	err := a.applyDisk(ctx, trigger)
	if err == nil {
		return nil
	}
	a.rejected = err
	a.scheduleRetry(err)
	a.failed(trigger, err)
	if first {
		_ = a.applyRunning(ctx, trigger) //nolint:errcheck // it records its own failure
	}
	return err
}

// scheduleRetry tries a rejected configuration again later when a URL list had no data:
// its server may answer by then, and no file would change.
func (a *App) scheduleRetry(err error) {
	a.retry = nil
	if !errors.Is(err, iplist.ErrNoData) {
		return
	}
	a.retryDelay = min(max(a.retryDelay+a.retryDelay, retryBase), retryMax)
	a.retry = a.clock.After(a.retryDelay)
}

// applyRunning applies the running configuration with the current lists and GeoIP files.
func (a *App) applyRunning(ctx context.Context, trigger string) error {
	err := a.apply(ctx, trigger, a.cfg)
	if err != nil {
		a.failed(trigger, err)
	}
	return err
}

// applyDisk reads the configuration and applies it.
func (a *App) applyDisk(ctx context.Context, trigger string) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	return a.apply(ctx, trigger, cfg)
}

// loadConfig reads the configuration and already watches the files it adds: they are
// not to be missed while it is applied, and when it cannot be applied (a list file or a
// template that is not there yet), their arrival reads the configuration again.
func (a *App) loadConfig() (*config.Config, error) {
	cfg, err := config.Load(a.opts.ConfigPath, a.opts.Getenv)
	if cfg != nil { // also with an error: it names what to watch
		a.pending = addedPaths(a.cfg, cfg)
		a.watch(a.cfg)
	}
	return cfg, err
}

// watch watches the files of cfg and the pending ones.
func (a *App) watch(cfg *config.Config) {
	a.watcher.Set(append(watchPaths(cfg), a.pending...))
}

// failed records a failed reload.
func (a *App) failed(trigger string, err error) {
	a.log.Error().Str("trigger", trigger).Err(err).Msg("reload failed, keeping the current state")
	a.metrics.Reload(trigger, false)
	a.recordReload(trigger, err)
}

// apply builds the state of cfg (lists, GeoIP, policy) and publishes it. Nothing is
// published unless every step succeeded.
func (a *App) apply(ctx context.Context, trigger string, cfg *config.Config) error {
	pages, err := denyPages(cfg)
	if err != nil {
		return err
	}
	specs := listSpecs(cfg, true)
	lists, err := a.lists.Build(ctx, specs)
	if err != nil {
		return err
	}
	geo, err := a.geo.Load(geoPaths(cfg))
	if err != nil {
		return err
	}
	snap, warnings, err := policy.Compile(cfg, tables(lists),
		policy.Deps{Geo: geo, Clock: a.clock})
	if err != nil {
		return err
	}
	for _, w := range warnings {
		a.log.Warn().Msg(w)
	}
	a.state.Store(&api.State{
		Policy: snap, TrustedProxies: proxyTable(cfg), ClientIPHeader: clientIPHeader(cfg),
		IDHeader:    requestIDHeader(cfg),
		AllowStatus: cfg.Response.AllowStatus, DenyStatus: cfg.Response.DenyStatus,
		DenyPages: pages,
		LogIP:     ipMode(cfg.Log.IP), LogDecisions: decisionLog(cfg.Log.Decisions),
		Recorder: a.metrics.Bind(snap, geo.HasCountry()), Clients: clients(cfg),
	})
	if cfg != a.cfg { // newly read, so nothing is rejected anymore
		a.rejected, a.pending, a.retry, a.retryDelay = nil, nil, nil, 0
	}
	a.cfg = cfg
	a.lists.Commit()
	a.watch(cfg)
	a.published(trigger, cfg, snap, lists, geo.Infos())
	return nil
}

// published logs and exports a newly applied state.
func (a *App) published(trigger string, cfg *config.Config, snap *policy.Snapshot,
	lists map[string]*iplist.List, geo []geoInfo,
) {
	restart := config.RestartFields(a.running, cfg)
	if len(restart) > 0 {
		a.log.Warn().Strs("fields", restart).Msg("changed settings need a restart to apply")
	}
	a.metrics.RestartRequired(len(restart) > 0)
	a.metrics.SetState(metricsState(a.storeDebug(cfg, snap, lists, geo, restart)))
	a.metrics.Reload(trigger, true)
	// Lists and GeoIP are applied with the running configuration; while the one on disk
	// is rejected, the last reload stays failed.
	if a.rejected != nil {
		a.metrics.ConfigRejected()
	}
	a.recordReload(trigger, a.rejected)
	a.log.Info().Str("trigger", trigger).Int("policies", len(snap.Policies())).
		Int("rules", snap.RuleCount()).Int("lists", len(lists)).Msg("configuration applied")
}

// publishListStatus exports the source statuses after a refresher failed or found no
// change, without rebuilding the state.
func (a *App) publishListStatus() {
	statuses := a.lists.Statuses(listSpecs(a.cfg, true))
	d := a.debug.Load()
	if d == nil {
		return
	}
	next := *d
	next.Lists = withStatuses(d.Lists, statuses)
	a.debug.Store(&next)
	a.metrics.SetState(metricsState(&next))
}

// errorText returns err's message, or "" for nil.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(err))
}
