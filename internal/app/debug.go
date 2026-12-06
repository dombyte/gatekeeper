package app

import (
	"slices"
	"time"

	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/geoip"
	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/metrics"
	"github.com/dombyte/gatekeeper/internal/policy"
)

type geoInfo = geoip.Info

// debugState is the content of /debug/state. It never holds secrets: no tokens, no
// header values, URLs without user info and query.
type debugState struct {
	Files           []string      `json:"files"`
	Applied         time.Time     `json:"applied"`
	Policies        []debugPolicy `json:"policies"`
	Lists           []debugList   `json:"lists"`
	Clients         []debugClient `json:"clients"`
	GeoIP           []geoInfo     `json:"geoip"`
	RestartRequired []string      `json:"restart_required"`
	LastReload      debugReload   `json:"last_reload"`
}

type debugPolicy struct {
	Name  string      `json:"name"`
	Rules []debugRule `json:"rules"`
}

type debugRule struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

type debugList struct {
	Name     string                `json:"name"`
	Entries4 int                   `json:"entries_ipv4"`
	Entries6 int                   `json:"entries_ipv6"`
	Sources  []iplist.SourceStatus `json:"sources"`
}

// debugClient is a client of /decide without its token hash.
type debugClient struct {
	Name     string   `json:"name"`
	Policies []string `json:"policies"`
}

type debugReload struct {
	Time    time.Time `json:"time"`
	Trigger string    `json:"trigger"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
}

// DebugState returns the state shown on /debug/state.
func (a *App) DebugState() any {
	if d := a.debug.Load(); d != nil {
		return d
	}
	return debugState{}
}

// storeDebug records the newly applied state.
func (a *App) storeDebug(cfg *config.Config, snap *policy.Snapshot,
	lists map[string]*iplist.List, geo []geoInfo, restart []string,
) {
	d := &debugState{
		Files: slices.Concat(cfg.Files, cfg.TemplateFiles()), Applied: a.clock.Now(),
		GeoIP: geo, RestartRequired: restart,
	}
	if prev := a.debug.Load(); prev != nil {
		d.LastReload = prev.LastReload
	}
	for _, p := range snap.Policies() {
		dp := debugPolicy{Name: p.Name}
		for _, rule := range p.Rules {
			dp.Rules = append(dp.Rules, debugRule{Name: rule.Name, Action: rule.Action.String()})
		}
		d.Policies = append(d.Policies, dp)
	}
	for _, l := range cfg.Lists {
		built := lists[l.Name]
		d.Lists = append(d.Lists, debugList{
			Name: l.Name, Entries4: built.Table.Size4(),
			Entries6: built.Table.Size6(), Sources: built.Sources,
		})
	}
	for _, c := range cfg.Clients {
		d.Clients = append(d.Clients, debugClient{Name: c.Name, Policies: c.Policies})
	}
	a.debug.Store(d)
}

// recordReload records the result of the last reload attempt.
func (a *App) recordReload(trigger string, err error) {
	prev := a.debug.Load()
	next := debugState{}
	if prev != nil {
		next = *prev
	}
	next.LastReload = debugReload{
		Time: a.clock.Now(), Trigger: trigger, OK: err == nil,
		Error: errorText(err),
	}
	a.debug.Store(&next)
}

// withStatuses returns lists with the current source statuses.
func withStatuses(lists []debugList, statuses map[string][]iplist.SourceStatus) []debugList {
	out := make([]debugList, len(lists))
	for i, l := range lists {
		out[i] = l
		if s, ok := statuses[l.Name]; ok {
			out[i].Sources = s
		}
	}
	return out
}

// metricsState returns the exported state of a newly applied configuration.
func metricsState(cfg *config.Config, snap *policy.Snapshot, lists map[string]*iplist.List,
	geo []geoInfo,
) metrics.State {
	s := metrics.State{Rules: snap.RuleCount(), Policies: len(snap.Policies())}
	for _, l := range cfg.Lists {
		built := lists[l.Name]
		s.Lists = append(s.Lists, listState(l.Name, built.Table.Size4(), built.Table.Size6(),
			built.Sources))
	}
	s.GeoIP = geoStates(geo)
	return s
}

// metricsStateFromDebug returns the exported state after a status update.
func metricsStateFromDebug(d *debugState) metrics.State {
	s := metrics.State{Policies: len(d.Policies), GeoIP: geoStates(d.GeoIP)}
	for _, p := range d.Policies {
		s.Rules += len(p.Rules)
	}
	for _, l := range d.Lists {
		s.Lists = append(s.Lists, listState(l.Name, l.Entries4, l.Entries6, l.Sources))
	}
	return s
}

// listState maps one list.
func listState(name string, v4, v6 int, sources []iplist.SourceStatus) metrics.ListState {
	l := metrics.ListState{Name: name, Entries4: v4, Entries6: v6}
	for _, src := range sources {
		l.Sources = append(l.Sources, metrics.SourceState{
			Location: src.Location, Up: src.Up,
			LastSuccess: src.LastSuccess, Errors: src.Errors,
		})
	}
	return l
}

// geoStates maps the GeoIP databases.
func geoStates(geo []geoInfo) []metrics.GeoState {
	out := make([]metrics.GeoState, 0, len(geo))
	for _, g := range geo {
		out = append(out, metrics.GeoState{
			Database: g.Kind, Networks: g.Networks,
			BuildTime: g.BuildTime,
		})
	}
	return out
}
