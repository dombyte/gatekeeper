package app

import (
	"net/http"
	"time"

	"github.com/gaissmai/bart"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/geoip"
	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/logging"
	"github.com/dombyte/gatekeeper/internal/watch"
)

// The mapping of the configuration onto the settings of the other packages: only this
// package (and policy, for the rule tree) reads config types.

// listSpecs returns the lists of cfg for the registry; with urls false, URL sources are
// left out (validate).
func listSpecs(cfg *config.Config, urls bool) []iplist.ListSpec {
	specs := make([]iplist.ListSpec, 0, len(cfg.Lists))
	for _, l := range cfg.Lists {
		spec := iplist.ListSpec{Name: l.Name}
		for _, s := range l.Sources {
			if s.URL != "" && !urls {
				continue
			}
			spec.Sources = append(spec.Sources, iplist.SourceSpec{
				File: s.File, URL: s.URL, MaxSize: int64(s.MaxSize),
				Refresh: time.Duration(s.Refresh), Timeout: time.Duration(s.Timeout),
				Headers: s.Headers,
			})
		}
		specs = append(specs, spec)
	}
	return specs
}

// tables returns the table of every list by name.
func tables(lists map[string]*iplist.List) map[string]*bart.Lite {
	out := make(map[string]*bart.Lite, len(lists))
	for name, l := range lists {
		out[name] = l.Table
	}
	return out
}

// geoPaths returns the GeoIP files of cfg.
func geoPaths(cfg *config.Config) geoip.Paths {
	return geoip.Paths{Country: cfg.GeoIP.Country, City: cfg.GeoIP.City, ASN: cfg.GeoIP.ASN}
}

// proxyTable returns the trusted proxies as a table.
func proxyTable(cfg *config.Config) *bart.Lite {
	t := new(bart.Lite)
	for _, p := range cfg.TrustedProxies {
		t.Insert(p)
	}
	return t
}

// requestSettings returns the forwarded header names in canonical form.
func requestSettings(cfg *config.Config) api.RequestSettings {
	r := cfg.Request
	return api.RequestSettings{
		ClientIPHeader: http.CanonicalHeaderKey(r.ClientIPHeader),
		HostHeader:     http.CanonicalHeaderKey(r.HostHeader),
		URIHeader:      http.CanonicalHeaderKey(r.URIHeader),
		MethodHeader:   http.CanonicalHeaderKey(r.MethodHeader),
		LowercasePaths: r.LowercasePaths,
	}
}

// ipMode maps log.ip.
func ipMode(s string) api.IPMode {
	switch s {
	case "truncate":
		return api.IPTruncate
	case "none":
		return api.IPNone
	default:
		return api.IPFull
	}
}

// decisionLog maps log.decisions.
func decisionLog(s string) api.DecisionLog {
	switch s {
	case "all":
		return api.LogAll
	case "none":
		return api.LogNone
	default:
		return api.LogDeny
	}
}

// logSettings maps the log section.
func logSettings(cfg *config.Config) logging.Settings {
	l := cfg.Log
	return logging.Settings{
		Level: l.Level, Format: l.Format, File: l.File,
		Rotate: logging.Rotate{
			MaxSizeMB: l.Rotate.MaxSizeMB, MaxAgeDays: l.Rotate.MaxAgeDays,
			MaxBackups: l.Rotate.MaxBackups, Compression: l.Rotate.Compression,
		},
	}
}

// timeouts maps the server timeouts.
func timeouts(cfg *config.Config) api.Timeouts {
	s := cfg.Server
	return api.Timeouts{
		Read: time.Duration(s.ReadTimeout), Write: time.Duration(s.WriteTimeout),
		Idle: time.Duration(s.IdleTimeout),
	}
}

// listPaths returns the list files of cfg.
func listPaths(cfg *config.Config) []watch.Path {
	var out []watch.Path
	for _, l := range cfg.Lists {
		for _, s := range l.Sources {
			if s.File != "" {
				out = append(out, watch.Path{Name: s.File, Kind: watch.KindList})
			}
		}
	}
	return out
}

// watchPaths returns every file and directory a change of which needs a reload.
func watchPaths(cfg *config.Config) []watch.Path {
	var out []watch.Path
	for _, f := range cfg.Files {
		out = append(out, watch.Path{Name: f, Kind: watch.KindConfig})
	}
	for _, d := range cfg.SourceDirs {
		out = append(out, watch.Path{Name: d, Kind: watch.KindConfig, Dir: true})
	}
	out = append(out, listPaths(cfg)...)
	for _, f := range []string{cfg.GeoIP.Country, cfg.GeoIP.City, cfg.GeoIP.ASN} {
		if f != "" {
			out = append(out, watch.Path{Name: f, Kind: watch.KindGeoIP})
		}
	}
	return out
}
