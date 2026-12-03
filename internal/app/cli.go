package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/rs/zerolog"

	"github.com/dombyte/gatekeeper/internal/api"
	"github.com/dombyte/gatekeeper/internal/config"
	"github.com/dombyte/gatekeeper/internal/geoip"
	"github.com/dombyte/gatekeeper/internal/iplist"
	"github.com/dombyte/gatekeeper/internal/policy"
	"github.com/dombyte/gatekeeper/internal/util"
)

// healthTimeout bounds the healthcheck request.
const healthTimeout = 3 * time.Second

// ErrUnhealthy is returned by Healthcheck for a status other than 200.
var ErrUnhealthy = errors.New("app: unhealthy")

// Report is the result of Validate.
type Report struct {
	// Config is the loaded configuration.
	Config *config.Config
	// Policy is the compiled policy (URL lists are empty in it).
	Policy *policy.Snapshot
	// Lists are the lists with their local sources loaded.
	Lists map[string]*iplist.List
	// GeoIP describes the loaded databases.
	GeoIP []geoip.Info
	// Warnings are problems that do not make the configuration invalid.
	Warnings []string
	// unfetched: URL sources were not fetched (Validate).
	unfetched bool
}

// Sources describes the sources of a list for output: file paths, and URLs without user
// info and query (they may hold credentials) marked "not checked" when they were not
// fetched.
func (r *Report) Sources(list string) []string {
	var out []string
	for _, l := range r.Config.Lists {
		if l.Name != list {
			continue
		}
		for _, s := range l.Sources {
			if s.URL == "" {
				out = append(out, s.File)
				continue
			}
			loc := iplist.Redact(s.URL)
			if r.unfetched {
				loc += " (not checked)"
			}
			out = append(out, loc)
		}
	}
	return out
}

// Validate loads the configuration, renders the deny pages, parses the local list files,
// loads the GeoIP files and compiles the policy. URL sources are not fetched.
func Validate(opts Options) (*Report, error) {
	cfg, err := config.Load(opts.ConfigPath, opts.Getenv)
	if err != nil {
		return nil, err
	}
	r, err := build(context.Background(), cfg, iplist.Settings{NoRefresh: true}, false)
	if err != nil {
		return nil, err
	}
	r.unfetched = true
	return r, nil
}

// Check loads everything like serve (URL sources are fetched; their cache is read but
// not written) and evaluates one request.
func Check(ctx context.Context, opts Options, in *api.CheckRequest) (api.CheckResponse, error) {
	cfg, err := config.Load(opts.ConfigPath, opts.Getenv)
	if err != nil {
		return api.CheckResponse{}, err
	}
	r, err := build(ctx, cfg, iplist.Settings{
		CacheDir: cfg.CacheDir, ReadOnlyCache: true,
		NoRefresh: true,
	}, true)
	if err != nil {
		return api.CheckResponse{}, err
	}
	req, err := api.CheckRequestFor(in)
	if err != nil {
		return api.CheckResponse{}, err
	}
	return api.Evaluate(r.Policy, req, in.Policy), nil
}

// build renders the deny pages, loads lists and GeoIP and compiles the policy of cfg
// once.
func build(ctx context.Context, cfg *config.Config, s iplist.Settings, urls bool,
) (*Report, error) {
	if _, err := denyPages(cfg); err != nil {
		return nil, err
	}
	reg, err := iplist.NewRegistry(s, iplist.Deps{
		Client: iplist.NewClient(),
		Clock:  util.NewRealClock(), Log: zerolog.Nop(),
	})
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	lists, err := reg.Build(ctx, listSpecs(cfg, urls))
	if err != nil {
		return nil, err
	}
	var loader geoip.Loader
	geo, _, err := loader.Load(geoPaths(cfg))
	if err != nil {
		return nil, err
	}
	snap, warnings, err := policy.Compile(cfg, tables(lists),
		policy.Deps{Geo: geo, Clock: util.NewRealClock()})
	if err != nil {
		return nil, err
	}
	return &Report{
		Config: cfg, Policy: snap, Lists: lists, GeoIP: geo.Infos(),
		Warnings: warnings,
	}, nil
}

// healthURL returns the /health URL of the admin listener; a wildcard address is
// reached on loopback.
func healthURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("app: admin.listen: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/health", nil
}

// Healthcheck asks the admin listener of the configuration for /health (for the
// container's HEALTHCHECK, which has no shell or curl).
func Healthcheck(ctx context.Context, opts Options) error {
	cfg, err := config.Load(opts.ConfigPath, opts.Getenv)
	if err != nil {
		return err
	}
	url, err := healthURL(cfg.Admin.Listen)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return fmt.Errorf("app: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("app: health: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s", ErrUnhealthy, resp.Status)
	}
	return nil
}
