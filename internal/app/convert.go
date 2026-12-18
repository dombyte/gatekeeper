package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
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

// clientIPHeader returns the client IP header name in canonical form.
func clientIPHeader(cfg *config.Config) string {
	return http.CanonicalHeaderKey(cfg.Request.ClientIPHeader)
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
	for _, f := range slices.Concat(cfg.Files, cfg.TemplateFiles()) {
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

// addedPaths returns the paths next watches and running does not, as configuration.
func addedPaths(running, next *config.Config) []watch.Path {
	watched := map[string]bool{}
	for _, p := range watchPaths(running) {
		watched[p.Name] = true
	}
	var out []watch.Path
	for _, p := range watchPaths(next) {
		if !watched[p.Name] {
			p.Kind = watch.KindConfig
			out = append(out, p)
		}
	}
	return out
}

// requestIDHeader returns the request ID header name in canonical form ("" for none).
func requestIDHeader(cfg *config.Config) string {
	if cfg.Request.IDHeader == "" {
		return ""
	}
	return http.CanonicalHeaderKey(cfg.Request.IDHeader)
}

// denyPages renders the deny pages of cfg. A policy's page takes the default template
// when it has none of its own, and its data over the default data.
func denyPages(cfg *config.Config) (api.DenyPages, error) {
	dp := cfg.Response.DenyPage
	status := cfg.Response.DenyStatus
	var out api.DenyPages
	var err error
	if dp.Text != "" {
		out.Default, err = newPage(cfg, "response.deny_page", dp.Page, status)
		if err != nil {
			return api.DenyPages{}, err
		}
	}
	for name, page := range dp.Policies {
		if page.Template == "" {
			page.Template, page.Text = dp.Template, dp.Text
		}
		page.Data = mergeData(dp.Data, page.Data)
		p, err := newPage(cfg, "response.deny_page.policies."+name, page, status)
		if err != nil {
			return api.DenyPages{}, err
		}
		if out.Policies == nil {
			out.Policies = map[string]*api.DenyPage{}
		}
		out.Policies[name] = p
	}
	return out, nil
}

// newPage renders one page; an error names the field of the configuration.
func newPage(cfg *config.Config, path string, p config.Page, status int) (*api.DenyPage, error) {
	page, err := api.NewDenyPage(api.PageTemplate{
		Name: filepath.Base(p.Template), Text: p.Text, Data: p.Data,
	}, status)
	if err != nil {
		return nil, fmt.Errorf("config: %w", &config.FieldError{
			File: cfg.Files[0], Path: path + ".template", Problem: err.Error(),
		})
	}
	return page, nil
}

// mergeData returns base with the values of over replacing those of the same key.
func mergeData(base, over map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(over))
	maps.Copy(out, base)
	maps.Copy(out, over)
	return out
}

// clients returns the clients of cfg by the SHA-256 of their token (validated by
// config.Load, so the hash decodes).
func clients(cfg *config.Config) map[[sha256.Size]byte]*api.Client {
	out := make(map[[sha256.Size]byte]*api.Client, len(cfg.Clients))
	for _, c := range cfg.Clients {
		var key [sha256.Size]byte
		if _, err := hex.Decode(key[:], []byte(c.Token)); err != nil {
			continue // never valid: validation refuses such a hash
		}
		policies := make(map[string]bool, len(c.Policies))
		for _, p := range c.Policies {
			policies[p] = true
		}
		out[key] = &api.Client{Name: c.Name, Policies: policies}
	}
	return out
}
