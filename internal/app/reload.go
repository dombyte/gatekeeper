package app

import (
	"context"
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
	for {
		select {
		case <-ctx.Done():
			return nil
		case k := <-events:
			a.autoReload(ctx, k.String(), k&watch.KindConfig != 0)
		case <-a.lists.Updates():
			if a.lists.DataChanged() {
				a.autoReload(ctx, "list", false)
			} else {
				a.publishListStatus()
			}
		case req := <-a.requests:
			a.lists.RefreshAll()
			req.done <- a.reload(ctx, "manual", true)
		}
	}
}

// Reload runs a manual reload (POST /reload): the configuration and all files are read
// again, and every URL source is asked to refetch (its new data is applied when it
// arrives).
func (a *App) Reload(ctx context.Context) error {
	req := reloadRequest{done: make(chan error, 1)}
	select {
	case a.requests <- req:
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

// autoReload reloads after a change; a failure is logged and counted by reload.
func (a *App) autoReload(ctx context.Context, trigger string, readConfig bool) {
	if a.reload(ctx, trigger, readConfig) != nil {
		return
	}
}

// reload builds and applies a new state. With readConfig the configuration is read
// again; otherwise the current one is used with the changed lists or GeoIP files. A
// failure keeps the current state.
func (a *App) reload(ctx context.Context, trigger string, readConfig bool) error {
	cfg := a.cfg
	if readConfig {
		var err error
		if cfg, err = config.Load(a.opts.ConfigPath, a.opts.Getenv); err != nil {
			a.failed(trigger, err)
			return err
		}
	}
	if err := a.apply(ctx, trigger, cfg); err != nil {
		a.failed(trigger, err)
		return err
	}
	return nil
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
	geo, _, err := a.geo.Load(geoPaths(cfg))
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
	a.cfg = cfg
	a.lists.Commit()
	a.watcher.Set(watchPaths(cfg))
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
	a.metrics.SetState(metricsState(cfg, snap, lists, geo))
	a.metrics.Reload(trigger, true)
	a.storeDebug(cfg, snap, lists, geo, restart)
	a.recordReload(trigger, nil)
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
	a.metrics.SetState(metricsStateFromDebug(&next))
}

// errorText returns err's message, or "" for nil.
func errorText(err error) string {
	if err == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(err))
}
